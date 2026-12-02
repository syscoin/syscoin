// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/quorums_chainlocks.h>
#include <llmq/btc_header_policy.h>
#include <llmq/pq_btcc.h>
#include <llmq/pq_hidden_slot_signer.h>
#include <llmq/pq_quorum_overlay.h>

#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <common/system.h>
#include <consensus/params.h>
#include <consensus/pq_migration_config.h>
#include <consensus/validation.h>
#include <dbwrapper.h>
#include <evo/deterministicmns.h>
#include <evo/pq_registry.h>
#include <governance/governanceclasses.h>
#include <logging.h>
#include <memusage.h>
#include <masternode/activemasternode.h>
#include <masternode/masternodesync.h>
#include <net.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <node/blockstorage.h>
#include <protocol.h>
#include <random.h>
#include <scheduler.h>
#include <services/nevmconsensus.h>
#include <spork.h>
#include <streams.h>
#include <util/signalinterrupt.h>
#include <util/thread.h>
#include <util/time.h>
#include <util/translation.h>
#include <validation.h>
#include <version.h>

#include <algorithm>
#include <chrono>
#include <iterator>
#include <limits>
#include <set>
#include <stdexcept>
#include <utility>

namespace llmq {
namespace {

constexpr std::size_t MAX_PQ_CHAINLOCK_VERIFY_THREADS{16};
constexpr std::string_view BTCC_NEVM_REPLAY_PRUNE_LOCK{"btcc-nevm-replay"};
constexpr std::string_view PAYMENT_AUDIT_REPLAY_PRUNE_LOCK{
    "payment-audit-replay"};
constexpr std::size_t PQ_CHAINLOCK_PREFIX_SIZE{
    pq::FinalChainLock::WIRE_SIZE -
    pq::FINAL_SIGNATURE_COUNT * pq::AuthenticatedChildSignature::WIRE_SIZE};
constexpr std::chrono::seconds PAYMENT_AUDIT_FINALIZATION_RETRY_INTERVAL{30};

std::optional<int32_t> BTCCCertificateServeUntilHeightInternal(
    const pq::ChainLockFinalityStoreConfig& config,
    const pq::BTCCReceipt& receipt) noexcept
{
    if (!config.IsValid() || !receipt.IsStructurallyValid()) {
        return std::nullopt;
    }
    // The target remains in the relay inventory until this many newer
    // cadence slots could have displaced it from the bounded recent set.
    const int64_t serve_until{
        static_cast<int64_t>(receipt.chainlock_target_height) +
        static_cast<int64_t>(config.recent_chainlocks_capacity) *
            config.chainlock_schedule.chainlock_period +
        static_cast<int64_t>(config.chainlock_schedule.sign_lag)};
    if (serve_until < 0 ||
        serve_until > std::numeric_limits<int32_t>::max()) {
        return std::nullopt;
    }
    return static_cast<int32_t>(serve_until);
}

std::optional<int32_t> PaymentAuditCertificateServeUntilHeight(
    const pq::ChainLockFinalityStoreConfig& config,
    const pq::PaymentAuditReceipt& receipt) noexcept
{
    if (!config.IsValid() || !receipt.IsStructurallyValid()) {
        return std::nullopt;
    }
    // Window-owner retention keeps this exact seal and its authorization
    // base servable until the next audit seal starts a new window.
    const auto schedule{pq::BuildPaymentAuditEpochSchedule(
        {config.chainlock_schedule, config.btcc_schedule},
        receipt.epoch)};
    if (!schedule || receipt.carrier_height < schedule->carrier_start_height ||
        receipt.carrier_height >= schedule->carrier_end_height_exclusive) {
        return std::nullopt;
    }
    return schedule->carrier_end_height_exclusive;
}

pq::RosterResetVerificationPolicy MakeRosterResetVerificationPolicy(
    const pq::ChainLockFinalityStoreConfig& config)
{
    return {config.chainlock_schedule, config.btcc_schedule,
            config.activation_predecessor_height};
}

uint256 GetActiveMasternodeRelayIdentity()
{
    uint256 local_pro_tx_hash;
    uint32_t local_key_version{0};
    pq::GlobalPublicKey local_public_key{};
    CService local_service;
    if (!GetActiveMasternodeIdentity(
            local_pro_tx_hash, local_key_version,
            local_public_key, local_service)) {
        return {};
    }
    return local_pro_tx_hash;
}

std::shared_ptr<const PQRelayPlan> BuildPQRelayPlanForCurrentIdentity(
    const std::array<pq::FrozenQuorumRoster, pq::ACTIVE_QUORUMS>& rosters)
{
    return BuildPQRelayPlan(
        rosters, GetActiveMasternodeRelayIdentity());
}

bool IsPQRelayPlanForActiveIdentity(
    const std::shared_ptr<const PQRelayPlan>& plan)
{
    return plan && !plan->relay_members.empty() &&
           IsPQRelayPlanForIdentity(
               *plan, GetActiveMasternodeRelayIdentity());
}

bool IsPQRelayPlanForIdentityState(
    const std::shared_ptr<const PQRelayPlan>& plan,
    const uint256& active_identity)
{
    if (!plan || plan->authorized_recipients.empty()) return false;
    if (active_identity.IsNull()) {
        return plan->local_pro_tx_hash.IsNull() &&
               plan->relay_members.empty();
    }
    return IsPQRelayPlanForIdentity(*plan, active_identity) &&
           std::all_of(
               plan->relay_members.begin(),
               plan->relay_members.end(),
               [&](const uint256& member) {
                   return plan->authorized_recipients.contains(member);
               });
}

bool IsPQRelayPlanForCurrentIdentityState(
    const std::shared_ptr<const PQRelayPlan>& plan)
{
    return IsPQRelayPlanForIdentityState(
        plan, GetActiveMasternodeRelayIdentity());
}

bool HasBitmapBits(const pq::QuorumBitmap& bitmap) noexcept
{
    return std::any_of(bitmap.begin(), bitmap.end(),
                       [](uint8_t byte) { return byte != 0; });
}

pq::QuorumBitmap MissingBitmap(
    const pq::QuorumBitmap& available,
    const pq::QuorumBitmap& excluded) noexcept
{
    pq::QuorumBitmap result{};
    for (std::size_t byte{0}; byte < result.size(); ++byte) {
        result[byte] = available[byte] &
                       static_cast<uint8_t>(~excluded[byte]);
    }
    return result;
}

void AddBitmap(pq::QuorumBitmap& target,
               const pq::QuorumBitmap& added) noexcept
{
    for (std::size_t byte{0}; byte < target.size(); ++byte) {
        target[byte] |= added[byte];
    }
}

void RemoveBitmap(pq::QuorumBitmap& target,
                  const pq::QuorumBitmap& removed) noexcept
{
    for (std::size_t byte{0}; byte < target.size(); ++byte) {
        target[byte] &= static_cast<uint8_t>(~removed[byte]);
    }
}

bool SamePaymentAuditOpenRowIdentity(
    const pq::PaymentAuditOpenRowMetadata& first,
    const pq::PaymentAuditOpenRowMetadata& second) noexcept
{
    return first.expected == second.expected &&
           first.deadline_height == second.deadline_height &&
           first.response_block_hash == second.response_block_hash &&
           first.subject_valid_members == second.subject_valid_members &&
           first.response_advance == second.response_advance;
}

bool SameFrozenQuorumRoster(const pq::FrozenQuorumRoster& first,
                            const pq::FrozenQuorumRoster& second)
{
    if (first.descriptor != second.descriptor) return false;
    for (std::size_t member{0}; member < first.members.size(); ++member) {
        const auto& left{first.members[member]};
        const auto& right{second.members[member]};
        if (left.pro_tx_hash != right.pro_tx_hash ||
            left.eligible != right.eligible ||
            left.child_root != right.child_root) {
            return false;
        }
    }
    return true;
}

std::optional<pq::PQPaymentProbationTransitionView>
DerivePaymentAuditProbationTransition(
    const pq::PaymentAuditCommitment& commitment,
    const pq::FrozenQuorumRoster& subject,
    const CBlockIndex& carrier_parent,
    int32_t carrier_height,
    const uint256& result_hash,
    const pq::QuorumBitmap& observed_members,
    bool* local_error = nullptr)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    if (local_error != nullptr) *local_error = false;
    if (deterministicMNManager == nullptr) {
        if (local_error != nullptr) *local_error = true;
        return std::nullopt;
    }
    if (carrier_parent.nHeight == std::numeric_limits<int32_t>::max() ||
        carrier_parent.nHeight + 1 != carrier_height ||
        commitment.seal_height >= carrier_height || result_hash.IsNull() ||
        commitment.previous_probation_state_hash.IsNull() ||
        carrier_parent.pqPaymentProbationStateHash !=
            commitment.previous_probation_state_hash) {
        return std::nullopt;
    }
    pq::PQPaymentProbationTransitionContext context;
    context.receipt = {
        commitment.seed.epoch, carrier_height, result_hash};
    context.roster_valid_members = commitment.subject_valid_members;
    context.observed_members = observed_members;
    for (std::size_t member{0}; member < pq::QUORUM_SIZE; ++member) {
        context.frozen_roster[member] =
            subject.members[member].pro_tx_hash;
    }
    auto outcome{deterministicMNManager->ApplyPaymentProbationTransition(
        carrier_parent, context)};
    if (outcome.status !=
            pq::PQPaymentProbationTransitionStatus::READY ||
        !outcome.transition) {
        if (local_error != nullptr) {
            *local_error = outcome.status !=
                pq::PQPaymentProbationTransitionStatus::INVALID;
        }
        return std::nullopt;
    }
    return std::move(outcome.transition);
}

class ScopedFinalitySnapshotVerificationRetention final
{
private:
    CDeterministicMNManager* const m_manager;

public:
    explicit ScopedFinalitySnapshotVerificationRetention(
        CDeterministicMNManager* manager) : m_manager{manager}
    {
        if (m_manager) {
            m_manager->BeginFinalitySnapshotVerificationRetention();
        }
    }

    ~ScopedFinalitySnapshotVerificationRetention()
    {
        if (m_manager) {
            m_manager->EndFinalitySnapshotVerificationRetention();
        }
    }

    ScopedFinalitySnapshotVerificationRetention(
        const ScopedFinalitySnapshotVerificationRetention&) = delete;
    ScopedFinalitySnapshotVerificationRetention& operator=(
        const ScopedFinalitySnapshotVerificationRetention&) = delete;
};

uint256 ReadChainLockLogicalIdPrefix(const CDataStream& payload,
                                     const uint256& genesis_hash)
{
    SpanReader reader{
        payload.GetType(), payload.GetVersion(),
        MakeUCharSpan(payload).first(PQ_CHAINLOCK_PREFIX_SIZE)};
    pq::ChainLockStatement statement;
    uint8_t selected_quorum_mask{0};
    std::array<pq::QuorumBitmap, pq::ACTIVE_QUORUMS> signer_bitmaps{};
    uint16_t signature_count{0};
    reader >> statement >> selected_quorum_mask;
    if (!statement.IsStructurallyValid() ||
        !pq::IsSelectedQuorumMask(selected_quorum_mask)) {
        throw std::ios_base::failure("invalid PQ ChainLock prefix");
    }
    for (std::size_t slot{0}; slot < signer_bitmaps.size(); ++slot) {
        reader >> signer_bitmaps[slot];
        const bool selected{
            (selected_quorum_mask & (uint8_t{1} << slot)) != 0};
        const std::size_t count{pq::CountSet(signer_bitmaps[slot])};
        if ((selected && count != pq::QUORUM_THRESHOLD) ||
            (!selected && count != 0)) {
            throw std::ios_base::failure("invalid PQ ChainLock bitmap prefix");
        }
    }
    reader >> signature_count;
    if (!reader.empty() || signature_count != pq::FINAL_SIGNATURE_COUNT) {
        throw std::ios_base::failure("invalid PQ ChainLock signature prefix");
    }
    return pq::GetLogicalChainLockId(genesis_hash, statement);
}

std::array<pq::QuorumDescriptor, pq::ACTIVE_QUORUMS> Descriptors(
    const std::array<pq::FrozenQuorumRoster, pq::ACTIVE_QUORUMS>& rosters)
{
    std::array<pq::QuorumDescriptor, pq::ACTIVE_QUORUMS> descriptors;
    for (std::size_t slot{0}; slot < descriptors.size(); ++slot) {
        descriptors[slot] = rosters[slot].descriptor;
    }
    return descriptors;
}

std::unique_ptr<pq::FrozenQuorumRoster> BuildHistoricalFrozenRoster(
    const uint256& genesis_hash,
    const pq::QuorumBuildConfig& config,
    const pq::FrozenQuorumRosterCache& roster_cache,
    uint32_t epoch,
    const CBlockIndex& branch_tip,
    const pq::RosterBeaconSeed& beacon_seed,
    pq::QuorumBuildError* error)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    if (error != nullptr) *error = pq::QuorumBuildError::NONE;
    const auto base_height{
        pq::EpochBaseHeight(config.schedule, epoch)};
    const auto snapshot_height{pq::RegistrationCutoffHeight(
        config.schedule, epoch, config.roster_snapshot_lag_blocks)};
    if (!base_height || !snapshot_height ||
        *snapshot_height >= *base_height || !beacon_seed.IsReady() ||
        beacon_seed.epoch != epoch ||
        beacon_seed.anchor_kind != pq::RosterBeaconAnchorKind::NORMAL) {
        if (error != nullptr) {
            *error = pq::QuorumBuildError::INVALID_ROSTER_BEACON;
        }
        return nullptr;
    }
    const CBlockIndex* base{branch_tip.GetAncestor(*base_height)};
    const CBlockIndex* snapshot{branch_tip.GetAncestor(*snapshot_height)};
    if (base == nullptr || snapshot == nullptr) {
        if (error != nullptr) {
            *error = pq::QuorumBuildError::MISSING_BRANCH_ANCESTOR;
        }
        return nullptr;
    }
    std::optional<pq::QuorumSnapshotState> snapshot_state;
    try {
        snapshot_state = roster_cache.LookupSnapshot(*snapshot);
    } catch (const std::exception&) {
        if (error != nullptr) {
            *error = pq::QuorumBuildError::SNAPSHOT_LOOKUP_FAILED;
        }
        return nullptr;
    }
    if (!snapshot_state || snapshot_state->deterministic_mns.IsNull() ||
        snapshot_state->deterministic_mns.GetHeight() != *snapshot_height ||
        snapshot_state->deterministic_mns.GetBlockHash() !=
            snapshot->GetBlockHash() ||
        !snapshot_state->operator_key_states) {
        if (error != nullptr) {
            *error = pq::QuorumBuildError::SNAPSHOT_MISMATCH;
        }
        return nullptr;
    }
    return pq::BuildFrozenQuorumRoster(
        genesis_hash, config, epoch, base->GetBlockHash(), beacon_seed,
        snapshot_state->deterministic_mns,
        std::span<const pq::OperatorKeyState>{
            snapshot_state->operator_key_states->data(),
            snapshot_state->operator_key_states->size()},
        error, snapshot);
}

std::optional<pq::BTCCReceiptState> IndexedBTCCReceiptState(
    const CBlockIndex& index)
{
    pq::BTCCReceiptState state{
        pq::BTCCursor{index.pqBTCCReceiptCursorHeight,
                       index.pqBTCCReceiptCursorSysHash,
                       index.pqBTCCReceiptCursorBTCHash},
        index.pqBTCCReceiptStateHash,
        index.pqBTCCReceiptLatestTargetHeight,
        index.pqBTCCReceiptLatestCarrierHeight};
    if (!state.IsStructurallyValid()) return std::nullopt;
    return state;
}

std::optional<pq::PaymentAuditReceiptState>
IndexedPaymentAuditReceiptState(const CBlockIndex& index)
{
    pq::PaymentAuditReceiptState state{
        pq::PaymentAuditReceiptCursor{
            index.pqPaymentAuditReceiptCursorHeight,
            index.pqPaymentAuditReceiptCursorEpoch,
            index.pqPaymentAuditReceiptCursorSealHash,
            index.pqPaymentAuditReceiptCursorLogicalId,
            index.pqPaymentAuditReceiptCursorWitnessId},
        index.pqPaymentAuditReceiptStateHash};
    if (!state.IsStructurallyValid()) return std::nullopt;
    return state;
}

bool HasBTCCIndexProvenance(const CBlockIndex& index) noexcept
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    return (index.nStatus &
            (BLOCK_PQ_RECEIPT_INDEX_VALIDATED |
             BLOCK_PQ_BTCC_INDEX_VALIDATED)) != 0;
}

bool HasFullReceiptIndexProvenance(const CBlockIndex& index) noexcept
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    return (index.nStatus & BLOCK_PQ_RECEIPT_INDEX_VALIDATED) != 0;
}

struct PaymentAuditSeedReceiptContext {
    PaymentAuditContextStatus status{PaymentAuditContextStatus::LOCAL_ERROR};
    std::optional<pq::PaymentAuditSeedPoint> seed_point;
};

PaymentAuditSeedReceiptContext GetPaymentAuditSeedReceiptContext(
    const uint256& genesis_hash,
    const pq::PaymentAuditScheduleConfig& config,
    int32_t activation_predecessor_height,
    const pq::PaymentAuditEpochSchedule& schedule,
    const CBlockIndex& seal)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    if (!schedule.IsStructurallyValid(config) ||
        seal.nHeight != schedule.seal_height) {
        return {PaymentAuditContextStatus::INVALID, std::nullopt};
    }
    const int64_t carrier_height{
        static_cast<int64_t>(schedule.anchor_height) +
        config.btcc.nevm_injection_lag};
    if (carrier_height > std::numeric_limits<int32_t>::max() ||
        carrier_height >= seal.nHeight ||
        !pq::IsBTCCReceiptCarrierHeight(
            config.btcc, static_cast<int32_t>(carrier_height))) {
        return {PaymentAuditContextStatus::INVALID, std::nullopt};
    }
    const CBlockIndex* carrier{
        seal.GetAncestor(static_cast<int32_t>(carrier_height))};
    if (carrier == nullptr || carrier->pprev == nullptr) {
        return {PaymentAuditContextStatus::LOCAL_ERROR, std::nullopt};
    }
    if ((carrier->nStatus | carrier->pprev->nStatus) & BLOCK_FAILED_MASK) {
        return {PaymentAuditContextStatus::INVALID, std::nullopt};
    }
    if (carrier->IsAssumedValid() || carrier->pprev->IsAssumedValid() ||
        !carrier->IsValid(BLOCK_VALID_SCRIPTS) ||
        !carrier->pprev->IsValid(BLOCK_VALID_SCRIPTS) ||
        !HasFullReceiptIndexProvenance(*carrier) ||
        !HasFullReceiptIndexProvenance(*carrier->pprev)) {
        return {PaymentAuditContextStatus::LOCAL_ERROR, std::nullopt};
    }
    const auto previous{IndexedBTCCReceiptState(*carrier->pprev)};
    const auto current{IndexedBTCCReceiptState(*carrier)};
    if (!previous || !current) {
        return {PaymentAuditContextStatus::LOCAL_ERROR, std::nullopt};
    }
    const auto receipt{pq::ReconstructBTCCReceipt(
        genesis_hash, config.chainlock, config.btcc,
        activation_predecessor_height, *carrier, *previous, *current,
        carrier->pqBTCCReceiptLogicalId)};
    if (!receipt) {
        return {PaymentAuditContextStatus::LOCAL_ERROR, std::nullopt};
    }
    if (receipt->IsNull()) {
        return {PaymentAuditContextStatus::READY, std::nullopt};
    }
    const auto seed_point{
        pq::PaymentAuditSeedPointFromBTCCReceipt(*receipt)};
    if (!seed_point) {
        return {PaymentAuditContextStatus::LOCAL_ERROR, std::nullopt};
    }
    if (seed_point->target_height != schedule.anchor_height) {
        return {PaymentAuditContextStatus::READY, std::nullopt};
    }
    return {PaymentAuditContextStatus::READY, seed_point};
}

PaymentAuditContextStatus ClassifyHistoricalReceiptIndexRange(
    const CBlockIndex& last, int32_t first_height,
    HistoricalIndexValidationCache& cache,
    uint64_t provenance_revocation_revision,
    std::size_t block_budget =
        HistoricalIndexValidationCache::BLOCK_BUDGET)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    return cache.Validate(
        last, first_height,
        HistoricalIndexValidationMode::FULL_RECEIPT,
        provenance_revocation_revision, block_budget);
}

bool HasChainLockTargetValidation(const CBlockIndex& candidate,
                                  int32_t predecessor_height,
                                  HistoricalIndexValidationMode mode,
                                  HistoricalIndexValidationCache& cache,
                                  uint64_t provenance_revocation_revision,
                                  std::size_t block_budget =
                                      HistoricalIndexValidationCache::BLOCK_BUDGET)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    bool target_provenance{false};
    switch (mode) {
    case HistoricalIndexValidationMode::BTCC_COMPAT:
        target_provenance = HasBTCCIndexProvenance(candidate);
        break;
    case HistoricalIndexValidationMode::FULL_RECEIPT:
        target_provenance = HasFullReceiptIndexProvenance(candidate);
        break;
    case HistoricalIndexValidationMode::FULL_FINALITY: {
        constexpr uint32_t required{
            BLOCK_PQ_BTCC_INDEX_VALIDATED |
            BLOCK_PQ_RECEIPT_INDEX_VALIDATED};
        target_provenance = (candidate.nStatus & required) == required;
        break;
    }
    }
    if (predecessor_height < 0 ||
        predecessor_height >= candidate.nHeight ||
        !target_provenance ||
        cache.Validate(
            candidate, predecessor_height + 1,
            mode,
            provenance_revocation_revision, block_budget) !=
            PaymentAuditContextStatus::READY) {
        return false;
    }
    return true;
}

uint256 CandidateContextToken(const CBlockIndex& candidate,
                              const pq::ChainLockCandidateContextRequest& request,
                              const CBlockIndex* active_tip = nullptr,
                              const uint256& historical_token = {})
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_CHAINLOCK_RUNTIME_CONTEXT_V1"}
           << candidate.GetBlockHash() << candidate.nHeight
           << candidate.nStatus << candidate.nChainTx
           << request.local_best.height << request.local_best.block_hash
           << request.local_best.btcc_cursor
           << request.has_local_chainlock
           << request.statement
           << static_cast<uint8_t>(request.admission)
           << historical_token
           << request.declared_predecessor_btcc_cursor.has_value();
    if (request.declared_predecessor_btcc_cursor) {
        writer << *request.declared_predecessor_btcc_cursor;
    }
    if (request.admission == pq::ChainLockCandidateAdmission::CATCHUP ||
        request.admission ==
            pq::ChainLockCandidateAdmission::PRESEAL_RECEIPT) {
        writer << (active_tip != nullptr);
        if (active_tip != nullptr) {
            writer << active_tip->nHeight << active_tip->GetBlockHash()
                   << ArithToUint256(active_tip->nChainWork);
        }
    }
    return writer.GetHash();
}

uint256 BTCCPresealStateToken(const pq::BTCCPresealState& state)
{
    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_BTCC_PRESEAL_ADMISSION_V1"};
    const auto write_marker = [&](const auto& marker) {
        writer << marker.has_value();
        if (!marker) return;
        writer << marker->earliest_carrier_height
               << marker->earliest_carrier_hash
               << marker->predecessor_receipt_state
               << marker->terminal_carrier_height
               << marker->terminal_carrier_hash
               << marker->terminal_parent_receipt_state
               << marker->terminal_receipt
               << marker->revision;
    };
    write_marker(state.active);
    write_marker(state.prospective);
    return writer.GetHash();
}

uint256 BoundedBTCCPresealSourceToken(
    const pq::BTCCPresealState& state,
    uint64_t provenance_revocation_revision)
{
    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_BTCC_BOUNDED_RECOVERY_V1"}
           << BTCCPresealStateToken(state)
           << provenance_revocation_revision;
    return writer.GetHash();
}

uint256 LiveBTCCCertificateSourceToken(
    uint64_t provenance_revocation_revision,
    const pq::ChainLockPredecessor& durable_predecessor,
    int32_t target_height,
    const uint256& target_hash)
{
    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_BTCC_LIVE_CERTIFICATE_NEED_V1"}
           << provenance_revocation_revision
           << durable_predecessor.height
           << durable_predecessor.block_hash
           << durable_predecessor.btcc_cursor
           << target_height << target_hash;
    return writer.GetHash();
}

uint256 PaymentAuditPresealStateToken(
    const pq::PaymentAuditPresealState& state)
{
    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_PAYMENT_AUDIT_PRESEAL_ADMISSION_V1"};
    const auto write_marker = [&](const auto& marker) {
        writer << marker.has_value();
        if (!marker) return;
        writer << marker->earliest_carrier_height
               << marker->earliest_carrier_hash
               << marker->predecessor_receipt_state
               << marker->predecessor_probation_state_hash
               << marker->terminal_carrier_height
               << marker->terminal_carrier_hash
               << marker->terminal_receipt
               << marker->revision;
    };
    write_marker(state.active);
    write_marker(state.prospective);
    return writer.GetHash();
}

uint256 PaymentAuditCheckpointToken(
    const std::optional<pq::PaymentAuditStoreCheckpoint>& checkpoint)
{
    if (!checkpoint) return {};
    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_PAYMENT_AUDIT_CHECKPOINT_SOURCE_V1"}
           << checkpoint->prune_through_epoch
           << checkpoint->covered_through_height
           << checkpoint->covered_through_hash
           << checkpoint->authenticated_receipt_state
           << checkpoint->authenticated_probation_state_hash
           << checkpoint->authorizing_target_height
           << checkpoint->authorizing_target_hash
           << checkpoint->authorizing_chainlock_logical_id
           << checkpoint->authorizing_chainlock_witness_id;
    return writer.GetHash();
}

uint256 PresealAdmissionToken(
    const pq::BTCCPresealState& btcc_state,
    const pq::PaymentAuditPresealState& payment_audit_state)
{
    if (btcc_state.IsEmpty() && payment_audit_state.IsEmpty()) {
        return {};
    }
    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_COMBINED_PRESEAL_ADMISSION_V1"}
           << !btcc_state.IsEmpty();
    if (!btcc_state.IsEmpty()) {
        writer << BTCCPresealStateToken(btcc_state);
    }
    writer << !payment_audit_state.IsEmpty();
    if (!payment_audit_state.IsEmpty()) {
        writer << PaymentAuditPresealStateToken(payment_audit_state);
    }
    return writer.GetHash();
}

std::optional<int32_t> OldestRosterSnapshotHeight(
    const pq::QuorumBuildConfig& config,
    int32_t target_height,
    uint32_t snapshot_lag)
{
    const auto active_epochs{
        pq::ActiveEpochsAtHeight(config.schedule, target_height)};
    if (!active_epochs) return std::nullopt;
    int32_t oldest{std::numeric_limits<int32_t>::max()};
    for (const auto& identity : *active_epochs) {
        const auto snapshot{pq::RegistrationCutoffHeight(
            config.schedule, identity.epoch,
            snapshot_lag)};
        if (!snapshot) return std::nullopt;
        oldest = std::min(oldest, *snapshot);
    }
    return oldest == std::numeric_limits<int32_t>::max()
        ? std::nullopt
        : std::optional<int32_t>{oldest};
}

std::optional<int32_t> OldestRosterSnapshotHeight(
    const pq::QuorumBuildConfig& config,
    int32_t target_height)
{
    return OldestRosterSnapshotHeight(
        config, target_height, config.roster_snapshot_lag_blocks);
}

std::optional<int32_t> FirstObjectiveRecoveryKeySnapshotHeight(
    const pq::QuorumBuildConfig& config,
    const pq::ChainLockFinalityStoreConfig& finality_config,
    const pq::BTCCPresealMarker& marker)
{
    const int32_t receipted_target{
        marker.predecessor_receipt_state
            .latest_chainlock_target_height};
    const auto receipt_epoch{pq::EpochForHeight(
        config.schedule, receipted_target)};
    const auto carrier_epoch{pq::EpochForHeight(
        config.schedule, marker.earliest_carrier_height)};
    if (!receipt_epoch || !carrier_epoch ||
        *receipt_epoch > std::numeric_limits<uint32_t>::max() - 2) {
        return std::nullopt;
    }

    uint64_t recovery_epoch{std::max<uint64_t>(
        static_cast<uint64_t>(*receipt_epoch) + 2,
        *carrier_epoch)};
    const uint64_t phase{
        static_cast<uint64_t>(pq::ACTIVE_QUORUMS - 1)};
    const uint64_t remainder{
        recovery_epoch % pq::ACTIVE_QUORUMS};
    recovery_epoch +=
        (phase + pq::ACTIVE_QUORUMS - remainder) %
        pq::ACTIVE_QUORUMS;
    if (recovery_epoch > std::numeric_limits<uint32_t>::max()) {
        return std::nullopt;
    }
    auto canonical{pq::CanonicalRosterRecoveryTargetHeight(
        config.schedule, finality_config.btcc_schedule,
        static_cast<uint32_t>(recovery_epoch))};
    if (!canonical) return std::nullopt;
    if (*canonical < marker.earliest_carrier_height) {
        recovery_epoch += pq::ACTIVE_QUORUMS;
        if (recovery_epoch > std::numeric_limits<uint32_t>::max()) {
            return std::nullopt;
        }
        canonical = pq::CanonicalRosterRecoveryTargetHeight(
            config.schedule, finality_config.btcc_schedule,
            static_cast<uint32_t>(recovery_epoch));
        if (!canonical ||
            *canonical < marker.earliest_carrier_height) {
            return std::nullopt;
        }
    }
    const uint32_t first_epoch{
        static_cast<uint32_t>(recovery_epoch) -
        static_cast<uint32_t>(pq::ACTIVE_QUORUMS - 1)};
    return pq::RegistrationCutoffHeight(
        config.schedule, first_epoch,
        config.registration_cutoff_blocks);
}

bool BTCCPresealAuxiliaryRetentionFloor(
    const pq::BTCCPresealState& state,
    const pq::QuorumBuildConfig& config,
    const pq::ChainLockFinalityStoreConfig& finality_config,
    std::optional<int32_t>& floor)
{
    floor.reset();
    const auto inspect = [&](const auto& marker) {
        if (!marker) return true;
        const auto initial_target{pq::NextEligibleChainLockTargetHeight(
            finality_config.chainlock_schedule,
            finality_config.activation_predecessor_height)};
        const auto ordinary_target{pq::BTCCSourceHeightForNEVMInjection(
            finality_config.btcc_schedule,
            marker->earliest_carrier_height)};
        const auto earliest_target{
            marker->predecessor_receipt_state.cursor.IsNull()
                ? initial_target
                : ordinary_target};
        if (!earliest_target) return false;
        const auto roster_floor{OldestRosterSnapshotHeight(
            config, *earliest_target)};
        if (!roster_floor || marker->earliest_carrier_height <= 0) {
            return false;
        }
        int32_t marker_floor{std::min(
            static_cast<int32_t>(marker->earliest_carrier_height - 1),
            *roster_floor)};
        // INITIALIZE is the only admissible mode until its first receipt, so
        // it has no recovery-key dependency. An established outage retains
        // the key cutoff for the first phase-3 recovery target that can cover
        // the deferred carrier; a canonical target in [E, C) is too early to
        // authenticate that carrier and the next four-epoch group is used.
        if (!marker->predecessor_receipt_state.cursor.IsNull()) {
            const auto recovery_key_floor{
                FirstObjectiveRecoveryKeySnapshotHeight(
                    config, finality_config, *marker)};
            if (!recovery_key_floor) return false;
            marker_floor = std::min(marker_floor,
                                    *recovery_key_floor);
        }
        floor = floor ? std::min(*floor, marker_floor) : marker_floor;
        return true;
    };
    return inspect(state.active) && inspect(state.prospective) &&
           (state.IsEmpty() || floor.has_value());
}

bool PaymentAuditPresealAuxiliaryRetentionFloor(
    const pq::PaymentAuditPresealState& state,
    const pq::ChainLockFinalityStoreConfig& finality_config,
    const pq::QuorumBuildConfig& quorum_config,
    std::optional<int32_t>& floor)
{
    floor.reset();
    if (!state.IsEmpty()) {
        // The first missing audit can depend on older ordinary certificate
        // ancestry. Preserve its roster inputs from marker creation/restart,
        // before the transient dependency walker discovers that ancestry.
        const auto first_target{pq::NextEligibleChainLockTargetHeight(
            finality_config.chainlock_schedule,
            finality_config.activation_predecessor_height)};
        const auto first_roster_floor{first_target
            ? OldestRosterSnapshotHeight(quorum_config, *first_target)
            : std::nullopt};
        if (!first_roster_floor) return false;
        floor = std::min(finality_config.activation_predecessor_height,
                         *first_roster_floor);
    }
    const pq::PaymentAuditScheduleConfig audit_schedule{
        finality_config.chainlock_schedule,
        finality_config.btcc_schedule};
    const auto inspect = [&](const auto& marker) {
        if (!marker) return true;
        const auto epoch{pq::PaymentAuditReceiptSlotEpoch(
            audit_schedule, marker->earliest_carrier_height)};
        if (!epoch || marker->earliest_carrier_height <= 0) return false;
        const auto snapshot{pq::RegistrationCutoffHeight(
            quorum_config.schedule, *epoch,
            quorum_config.roster_snapshot_lag_blocks)};
        if (!snapshot) return false;
        const int32_t marker_floor{std::min(
            marker->earliest_carrier_height - 1, *snapshot)};
        floor = floor ? std::min(*floor, marker_floor) : marker_floor;
        return true;
    };
    return inspect(state.active) && inspect(state.prospective) &&
           (state.IsEmpty() || floor.has_value());
}

std::optional<uint32_t> LatestFullyCoveredPaymentAuditEpoch(
    const pq::PaymentAuditScheduleConfig& config,
    int32_t target_height)
{
    const auto target_epoch{
        pq::EpochForHeight(config.chainlock, target_height)};
    if (!target_epoch) return std::nullopt;
    // A subject window is carried one or two epochs later. Search a small
    // schedule-derived neighborhood rather than scanning chain history.
    constexpr uint32_t SEARCH_EPOCHS{pq::ACTIVE_QUORUMS + 2};
    for (uint32_t offset{0}; offset <= SEARCH_EPOCHS; ++offset) {
        if (*target_epoch < offset) break;
        const uint32_t epoch{*target_epoch - offset};
        const auto window{pq::BuildPaymentAuditCarrierWindow(config, epoch)};
        if (window && window->end_height_exclusive > 0 &&
            static_cast<int64_t>(window->end_height_exclusive) <=
                static_cast<int64_t>(target_height) + 1) {
            return epoch;
        }
    }
    return std::nullopt;
}

uint256 CatchupValidationDomainToken(
    const ChainstateManager& chainman,
    const pq::ChainLockFinalityStoreConfig& config,
    const uint256& marker_token)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    const auto& anchor{config.btcc_receipt_assumption_anchor};
    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_CATCHUP_VALIDATION_DOMAIN_V1"}
           << anchor.height << anchor.block_hash << anchor.receipt_state
           << chainman.GetPQProvenanceRevocationRevision()
           << chainman.AssumedValidBlock()
           << chainman.IsSnapshotActive()
           << chainman.IsSnapshotValidated()
           << marker_token;
    return writer.GetHash();
}

uint256 CatchupHistoricalContextToken(
    const CBlockIndex& candidate,
    const ChainstateManager& chainman,
    const pq::ChainLockFinalityStoreConfig& config,
    const uint256& marker_token)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    const auto indexed_state{IndexedBTCCReceiptState(candidate)};
    const auto& anchor{config.btcc_receipt_assumption_anchor};
    const auto& cl{config.chainlock_schedule};
    const auto& btcc{config.btcc_schedule};
    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_CATCHUP_HISTORY_V1"}
           << candidate.nHeight << candidate.GetBlockHash()
           << candidate.nStatus << candidate.nChainTx
           << anchor.height << anchor.block_hash
           << anchor.receipt_state
           << cl.epoch_origin << cl.epoch_blocks << cl.chainlock_period
           << cl.sign_lag << cl.active_epochs
           << btcc.candidate_origin << btcc.candidate_period
           << btcc.nevm_injection_lag
           << chainman.AssumedValidBlock()
           << chainman.IsSnapshotActive()
           << chainman.IsSnapshotValidated()
           << marker_token
           << indexed_state.has_value();
    if (indexed_state) writer << *indexed_state;
    return writer.GetHash();
}

BTCCCatchupRangeStatus GetFullyValidatedBTCCCatchupRangeStatusImpl(
    const ChainstateManager& chainman,
    const CBlockIndex& candidate,
    const pq::BTCCReceiptAssumptionAnchor& anchor,
    HistoricalIndexValidationCache& cache,
    uint64_t provenance_revocation_revision,
    std::size_t block_budget =
        HistoricalIndexValidationCache::BLOCK_BUDGET)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    if (!chainman.IsBaseBlockSyncComplete() ||
        (chainman.IsSnapshotActive() && !chainman.IsSnapshotValidated())) {
        return BTCCCatchupRangeStatus::TRANSIENT_UNAVAILABLE;
    }
    // SYSCOIN: Equality is the pinned receipt boundary itself, not an
    // unvalidated earlier range. Its exact block hash and indexed receipt
    // state are still checked below; the caller separately requires the
    // marker token and all 801 signatures before reaching this disk proof.
    if (anchor.IsDisabled() || candidate.nHeight < anchor.height) {
        return BTCCCatchupRangeStatus::DEFINITIVE_INVALID;
    }
    const CBlockIndex* anchor_index{candidate.GetAncestor(anchor.height)};
    if (anchor_index == nullptr ||
        anchor_index->GetBlockHash() != anchor.block_hash) {
        return BTCCCatchupRangeStatus::DEFINITIVE_INVALID;
    }
    const auto indexed_anchor_state{IndexedBTCCReceiptState(*anchor_index)};
    if (!indexed_anchor_state ||
        *indexed_anchor_state != anchor.receipt_state) {
        return BTCCCatchupRangeStatus::DEFINITIVE_INVALID;
    }

    const uint256& assumed_hash{chainman.AssumedValidBlock()};
    if (!assumed_hash.IsNull()) {
        const CBlockIndex* assumed{
            chainman.m_blockman.LookupBlockIndex(assumed_hash)};
        if (assumed == nullptr) {
            // A late header can resolve this dependency without changing the anchor.
            return BTCCCatchupRangeStatus::TRANSIENT_UNAVAILABLE;
        }
        if (assumed->nHeight > anchor.height) {
            return BTCCCatchupRangeStatus::DEFINITIVE_INVALID;
        }
    }

    if (candidate.nHeight == anchor.height) {
        return BTCCCatchupRangeStatus::VALID;
    }
    const auto range_status{cache.Validate(
        candidate, anchor.height + 1,
        HistoricalIndexValidationMode::BTCC_COMPAT,
        provenance_revocation_revision, block_budget)};
    if (range_status == PaymentAuditContextStatus::INVALID) {
        return BTCCCatchupRangeStatus::DEFINITIVE_INVALID;
    }
    if (range_status != PaymentAuditContextStatus::READY) {
        // Background script/index validation and storage recovery can advance
        // without changing the candidate index token. Historical governance
        // is supplied only by the preverified 801-signature certificate.
        return BTCCCatchupRangeStatus::TRANSIENT_UNAVAILABLE;
    }
    return BTCCCatchupRangeStatus::VALID;
}

const char* FinalityErrorString(pq::ChainLockFinalityError error)
{
    switch (error) {
    case pq::ChainLockFinalityError::NONE: return "none";
    case pq::ChainLockFinalityError::INVALID_CONFIG: return "invalid-config";
    case pq::ChainLockFinalityError::INVALID_CHAINLOCK: return "invalid-chainlock";
    case pq::ChainLockFinalityError::INELIGIBLE_HEIGHT: return "ineligible-height";
    case pq::ChainLockFinalityError::REJECTED_WITNESS: return "rejected-witness";
    case pq::ChainLockFinalityError::DUPLICATE_WITNESS: return "duplicate-witness";
    case pq::ChainLockFinalityError::DUPLICATE_LOGICAL: return "duplicate-logical";
    case pq::ChainLockFinalityError::STALE_HEIGHT: return "stale-height";
    case pq::ChainLockFinalityError::HEIGHT_CONFLICT: return "height-conflict";
    case pq::ChainLockFinalityError::PREDECESSOR_MISMATCH: return "predecessor-mismatch";
    case pq::ChainLockFinalityError::CONTEXT_CHANGED: return "context-changed";
    case pq::ChainLockFinalityError::UNKNOWN_BLOCK: return "unknown-block";
    case pq::ChainLockFinalityError::BLOCK_MISMATCH: return "block-mismatch";
    case pq::ChainLockFinalityError::BLOCK_NOT_FULLY_VALIDATED: return "block-not-fully-validated";
    case pq::ChainLockFinalityError::NOT_PREDECESSOR_DESCENDANT: return "not-predecessor-descendant";
    case pq::ChainLockFinalityError::INVALID_BTCC_TRANSITION: return "invalid-btcc-transition";
    case pq::ChainLockFinalityError::INVALID_CONTEXT_TOKEN: return "invalid-context-token";
    case pq::ChainLockFinalityError::INVALID_SIGNATURES: return "invalid-signatures";
    case pq::ChainLockFinalityError::INVALID_PREPARATION_TOKEN: return "invalid-preparation-token";
    case pq::ChainLockFinalityError::PERSISTED_IMPORT_NOT_EMPTY: return "persisted-import-not-empty";
    case pq::ChainLockFinalityError::PERSISTENCE_FAILURE: return "persistence-failure";
    }
    return "unknown";
}

uint256 RosterRecoveryPrecommitToken(
    const uint256& genesis_hash,
    const pq::RosterRecoveryPrecommit& precommit)
{
    if (genesis_hash.IsNull() || !precommit.IsStructurallyValid()) {
        return {};
    }
    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_ROSTER_RECOVERY_CAPABILITY_V1"}
           << genesis_hash << precommit;
    return writer.GetHash();
}

uint256 MutableSigningContextToken(
    const uint256& payment_audit_checkpoint_token,
    const uint256& roster_recovery_precommit_token)
{
    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_MUTABLE_SIGNING_CONTEXT_V1"}
           << payment_audit_checkpoint_token
           << roster_recovery_precommit_token;
    return writer.GetHash();
}

bool DoesStagedRosterSeedAuthorizeReady(
    const pq::RosterBeaconSeed& durable_seed,
    const pq::RosterBeaconSeed& ready_seed) noexcept
{
    return durable_seed.state == pq::RosterBeaconState::PENDING
        ? pq::IsExactRosterBeaconReveal(durable_seed, ready_seed)
        : durable_seed.IsReady() && durable_seed == ready_seed;
}

// A normal final certificate is authorized only by rosters inherited from
// the durable prior state. These facts reconstruct its signed transition;
// they are not local Bitcoin-policy results and must never authorize RESET or
// a local share. Full threshold verification is the authentication boundary.
std::optional<pq::ValidatedRosterBeaconAnchor>
ThresholdCertificateRosterBeaconAnchor(
    const pq::RosterBeaconSeed& seed) noexcept
{
    if (seed.state != pq::RosterBeaconState::PENDING ||
        !seed.IsStructurallyValid() || seed.anchor_btc_height < 0) {
        return std::nullopt;
    }
    return pq::ValidatedRosterBeaconAnchor{
        seed.anchor_cursor, seed.anchor_btc_height,
        seed.anchor_btc_height, true};
}

std::optional<pq::ValidatedRosterBeaconRange>
ThresholdCertificateRosterBeaconRange(
    const pq::RosterBeaconSeed& seed) noexcept
{
    const auto future_height{seed.FutureBTCHeight()};
    if (!seed.IsReady() || !future_height ||
        *future_height >
            std::numeric_limits<int32_t>::max() -
                static_cast<int32_t>(
                    pq::ROSTER_BEACON_MIN_FUTURE_CONFIRMATIONS - 1)) {
        return std::nullopt;
    }
    return pq::ValidatedRosterBeaconRange{
        seed.anchor_cursor.btc_hash, seed.anchor_btc_height,
        seed.future_btc_hash, *future_height,
        *future_height + static_cast<int32_t>(
                             pq::ROSTER_BEACON_MIN_FUTURE_CONFIRMATIONS - 1),
        true};
}

std::optional<pq::ChainLockSigningWindow> StagedRecoverySigningWindowImpl(
    const pq::ChainLockScheduleConfig& schedule,
    const pq::BTCCScheduleConfig& btcc,
    const pq::RosterRecoveryPrecommit& precommit,
    int32_t durable_predecessor_height,
    int32_t tip_height) noexcept
{
    if (!precommit.IsStructurallyValid()) return std::nullopt;
    const int32_t target{
        precommit.pending_seed.anchor_cursor.sys_height};
    const auto current{pq::CurrentRosterInitializationTargetHeight(
        schedule, btcc, durable_predecessor_height, tip_height)};
    const auto epoch{pq::EpochForHeight(schedule, target)};
    if (!current || target != *current || !epoch ||
        *epoch != precommit.pending_seed.epoch) {
        return std::nullopt;
    }
    return pq::ChainLockSigningWindow{target, durable_predecessor_height};
}

} // namespace

std::optional<int32_t> BTCCCertificateServeUntilHeight(
    const pq::ChainLockFinalityStoreConfig& config,
    const pq::BTCCReceipt& receipt) noexcept
{
    return BTCCCertificateServeUntilHeightInternal(config, receipt);
}

std::optional<int32_t> GetBTCCPresealAuxiliaryRetentionFloor(
    const pq::BTCCPresealState& state,
    const pq::QuorumBuildConfig& quorum_config,
    const pq::ChainLockFinalityStoreConfig& finality_config)
{
    if (!state.IsStructurallyValid() || !quorum_config.IsValid() ||
        !finality_config.IsValid()) {
        return std::nullopt;
    }
    std::optional<int32_t> floor;
    if (!BTCCPresealAuxiliaryRetentionFloor(
            state, quorum_config, finality_config, floor)) {
        return std::nullopt;
    }
    return floor;
}

bool CanReuseRetainedChainLockVerification(
    const pq::VerifiedRosterAuthorizationBaseView& retained,
    const pq::FinalChainLock& chainlock,
    const pq::PreparedChainLockContext& current,
    const uint256& genesis_hash,
    const pq::ChainLockScheduleConfig& schedule)
{
    const uint256 logical_id{chainlock.GetLogicalId(genesis_hash)};
    const uint256 witness_id{chainlock.GetWitnessId(genesis_hash)};
    const auto& prior{retained.verification_context};
    return retained.certificate && prior &&
        retained.metadata.logical_id == logical_id &&
        retained.metadata.witness_id == witness_id &&
        *retained.certificate == chainlock &&
        prior->GenesisHash() == genesis_hash &&
        prior->Schedule() == schedule &&
        prior->Statement() == chainlock.statement &&
        prior->StatementLogicalId() == logical_id &&
        current.GenesisHash() == genesis_hash &&
        current.Schedule() == schedule &&
        current.Statement() == chainlock.statement &&
        current.StatementLogicalId() == logical_id &&
        prior->AuthorizationMask() == current.AuthorizationMask() &&
        prior->Rosters() == current.Rosters();
}

std::optional<pq::ChainLockSigningWindow> StagedRecoverySigningWindow(
    const pq::ChainLockScheduleConfig& chainlock,
    const pq::BTCCScheduleConfig& btcc,
    const pq::RosterRecoveryPrecommit& precommit,
    int32_t durable_predecessor_height,
    int32_t tip_height) noexcept
{
    return StagedRecoverySigningWindowImpl(
        chainlock, btcc, precommit,
        durable_predecessor_height, tip_height);
}

CChainLocksHandler* chainLocksHandler{nullptr};

PaymentAuditContextStatus HistoricalIndexValidationCache::Validate(
    const CBlockIndex& last,
    int32_t first_height,
    HistoricalIndexValidationMode mode,
    uint64_t provenance_revocation_revision,
    std::size_t block_budget,
    std::size_t* examined_blocks)
{
    AssertLockHeld(cs_main);
    if (examined_blocks != nullptr) *examined_blocks = 0;
    if (first_height < 0 || last.nHeight < first_height ||
        last.GetBlockHash().IsNull()) {
        return PaymentAuditContextStatus::INVALID;
    }
    if (block_budget == 0) {
        return PaymentAuditContextStatus::LOCAL_ERROR;
    }

    const auto classify = [&](const CBlockIndex& index)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (index.nStatus & BLOCK_FAILED_MASK) {
            return PaymentAuditContextStatus::INVALID;
        }
        const bool provenance{
            mode == HistoricalIndexValidationMode::BTCC_COMPAT
                ? HasBTCCIndexProvenance(index)
                : HasFullReceiptIndexProvenance(index)};
        if (index.IsAssumedValid() ||
            !index.IsValid(BLOCK_VALID_SCRIPTS) || !provenance ||
            (mode == HistoricalIndexValidationMode::FULL_FINALITY &&
             CSuperblock::IsValidBlockHeight(index.nHeight) &&
             !(index.nStatus & BLOCK_GOVERNANCE_VALIDATED))) {
            return PaymentAuditContextStatus::LOCAL_ERROR;
        }
        return PaymentAuditContextStatus::READY;
    };

    const uint256 last_hash{last.GetBlockHash()};
    Entry* entry{nullptr};
    for (auto& candidate : m_entries) {
        if (candidate.occupied && candidate.mode == mode &&
            candidate.provenance_revocation_revision ==
                provenance_revocation_revision &&
            candidate.last_height == last.nHeight &&
            candidate.last_hash == last_hash &&
            candidate.first_height == first_height) {
            candidate.recently_used = true;
            entry = &candidate;
            break;
        }
    }
    if (entry == nullptr) {
        std::optional<std::size_t> victim;
        for (std::size_t index{0}; index < m_entries.size(); ++index) {
            if (!m_entries[index].occupied) {
                victim = index;
                break;
            }
        }
        while (!victim) {
            const std::size_t index{m_clock};
            m_clock = (m_clock + 1) % m_entries.size();
            if (!m_entries[index].recently_used) {
                victim = index;
            } else {
                m_entries[index].recently_used = false;
            }
        }
        entry = &m_entries[*victim];
        *entry = Entry{};
        entry->occupied = true;
        entry->recently_used = true;
        entry->mode = mode;
        entry->provenance_revocation_revision =
            provenance_revocation_revision;
        entry->last_height = last.nHeight;
        entry->last_hash = last_hash;
        entry->first_height = first_height;
        entry->next_height = last.nHeight;
    }

    if (entry->next_height < first_height) {
        return classify(last);
    }
    if (entry->next_height > last.nHeight) {
        entry->next_height = last.nHeight;
    }
    const CBlockIndex* walk{last.GetAncestor(entry->next_height)};
    for (std::size_t examined{0};
         walk != nullptr && walk->nHeight >= first_height &&
         examined < block_budget;
         ++examined) {
        if (examined_blocks != nullptr) ++*examined_blocks;
        const auto status{classify(*walk)};
        if (status != PaymentAuditContextStatus::READY) return status;
        entry->next_height = walk->nHeight - 1;
        walk = walk->pprev;
    }
    return entry->next_height < first_height
        ? PaymentAuditContextStatus::READY
        : PaymentAuditContextStatus::LOCAL_ERROR;
}

BoundedActiveRangePlan BoundedActiveRangeFrontier::Plan(
    const CChain& active_chain,
    const CBlockIndex& active_tip,
    int32_t floor_height,
    const uint256& floor_hash,
    const uint256& source_token,
    std::size_t block_budget)
{
    AssertLockHeld(cs_main);
    m_plan_pending = false;
    if (source_token.IsNull() || block_budget == 0 || floor_height < -1 ||
        active_tip.nHeight < floor_height ||
        active_chain[active_tip.nHeight] != &active_tip ||
        (floor_height < 0) != floor_hash.IsNull()) {
        return {};
    }
    const CBlockIndex* floor{
        floor_height < 0 ? nullptr : active_chain[floor_height]};
    if (floor_height >= 0 &&
        (floor == nullptr || floor->GetBlockHash() != floor_hash)) {
        return {};
    }

    bool reset{!m_initialized || m_source_token != source_token ||
               m_floor_height != floor_height ||
               m_floor_hash != floor_hash ||
               m_validated_through_height < floor_height};
    if (!reset) {
        const CBlockIndex* through{
            m_validated_through_height < 0
                ? nullptr
                : active_chain[m_validated_through_height]};
        reset = (m_validated_through_height < 0) !=
                    m_validated_through_hash.IsNull() ||
                (m_validated_through_height >= 0 &&
                 (through == nullptr ||
                  through->GetBlockHash() !=
                      m_validated_through_hash));
    }
    if (reset) {
        m_initialized = true;
        m_source_token = source_token;
        m_floor_height = floor_height;
        m_floor_hash = floor_hash;
        m_validated_through_height = floor_height;
        m_validated_through_hash = floor_hash;
    }
    if (m_validated_through_height >= active_tip.nHeight) {
        return {BoundedActiveRangeStatus::COMPLETE, -1, -1, reset};
    }

    const int64_t first{
        static_cast<int64_t>(m_validated_through_height) + 1};
    const uint64_t remaining{
        static_cast<uint64_t>(active_tip.nHeight - first) + 1};
    const uint64_t span{std::min<uint64_t>(block_budget, remaining)};
    const int64_t last{first + static_cast<int64_t>(span) - 1};
    if (first < 0 || last > std::numeric_limits<int32_t>::max()) {
        return {};
    }
    m_plan_pending = true;
    m_planned_first = static_cast<int32_t>(first);
    m_planned_last = static_cast<int32_t>(last);
    return {BoundedActiveRangeStatus::WORK,
            m_planned_first, m_planned_last, reset};
}

bool BoundedActiveRangeFrontier::CommitThrough(
    const CChain& active_chain,
    int32_t through_height)
{
    AssertLockHeld(cs_main);
    if (!m_plan_pending || through_height < m_planned_first - 1 ||
        through_height > m_planned_last) {
        return false;
    }
    const CBlockIndex* through{
        through_height < 0 ? nullptr : active_chain[through_height]};
    if ((through_height < 0) != (through == nullptr) ||
        (through != nullptr && through->nHeight != through_height)) {
        return false;
    }
    m_validated_through_height = through_height;
    m_validated_through_hash =
        through == nullptr ? uint256{} : through->GetBlockHash();
    m_plan_pending = false;
    return true;
}

bool BoundedActiveRangeFrontier::IsComplete(
    const CBlockIndex& active_tip) const noexcept
{
    AssertLockHeld(cs_main);
    return m_initialized && !m_plan_pending &&
           m_validated_through_height == active_tip.nHeight &&
           m_validated_through_hash == active_tip.GetBlockHash();
}

bool PaymentAuditCandidateMetadataSnapshot::IsStructurallyValid() const noexcept
{
    if (candidate_revision == 0 ||
        ordered_candidates.size() >
            pq::PaymentAuditStore::MAX_LIVE_CANDIDATES + 1) {
        return false;
    }
    for (std::size_t index{0}; index < ordered_candidates.size(); ++index) {
        const auto& candidate{ordered_candidates[index]};
        if (!candidate.statement.IsStructurallyValid() ||
            candidate.statement.commitment.seed.epoch != epoch ||
            candidate.logical_id.IsNull() || candidate.witness_id.IsNull() ||
            candidate.commitment_hash.IsNull() ||
            candidate.result_hash.IsNull()) {
            return false;
        }
        const auto& valid_members{
            candidate.statement.commitment.subject_valid_members};
        if (!pq::IsQuorumBitmapSubset(candidate.online_members,
                                      valid_members)) {
            return false;
        }
        for (std::size_t prior{0}; prior < index; ++prior) {
            if (ordered_candidates[prior].witness_id ==
                candidate.witness_id) {
                return false;
            }
        }
    }
    return true;
}

bool PaymentAuditCandidateMetadataSnapshot::ContainsExactStatement(
    const pq::PaymentAuditStatement& statement) const noexcept
{
    return statement.IsStructurallyValid() &&
           std::any_of(
               ordered_candidates.begin(), ordered_candidates.end(),
               [&](const auto& candidate) {
                   return candidate.statement == statement;
               });
}

PaymentAuditCandidateMetadataSnapshotPtr
PaymentAuditCandidateMetadataCache::Get(const Key& key) const
{
    LOCK(m_mutex);
    for (auto& entry : m_entries) {
        if (entry.occupied && entry.key == key) {
            entry.recently_used = true;
            ++m_hits;
            return entry.snapshot;
        }
    }
    return {};
}

PaymentAuditCandidateMetadataSnapshotPtr
PaymentAuditCandidateMetadataCache::Publish(
    const Key& key, PaymentAuditCandidateMetadataSnapshot snapshot)
{
    if (key.candidate_revision == 0 || key.epoch != snapshot.epoch ||
        key.candidate_revision != snapshot.candidate_revision ||
        !snapshot.IsStructurallyValid()) {
        return {};
    }

    LOCK(m_mutex);
    ++m_builds;
    for (auto& entry : m_entries) {
        if (!entry.occupied || entry.key != key) continue;
        entry.recently_used = true;
        if (!entry.snapshot || *entry.snapshot != snapshot) {
            ++m_conflicts;
            return {};
        }
        return entry.snapshot;
    }

    std::optional<std::size_t> victim;
    for (std::size_t index{0}; index < m_entries.size(); ++index) {
        if (!m_entries[index].occupied) {
            victim = index;
            break;
        }
    }
    while (!victim) {
        const std::size_t index{m_clock};
        m_clock = (m_clock + 1) % m_entries.size();
        auto& candidate{m_entries[index]};
        if (!candidate.recently_used) {
            victim = index;
        } else {
            candidate.recently_used = false;
        }
    }

    auto& entry{m_entries[*victim]};
    entry.key = key;
    entry.snapshot =
        std::make_shared<const PaymentAuditCandidateMetadataSnapshot>(
            std::move(snapshot));
    entry.occupied = true;
    entry.recently_used = true;
    return entry.snapshot;
}

PaymentAuditCandidateMetadataSnapshotPtr
PaymentAuditCandidateMetadataCache::GetOrBuild(
    const pq::PaymentAuditStore& store,
    const uint256& genesis_hash,
    uint32_t epoch)
{
    if (genesis_hash.IsNull()) return {};
    const auto observed_revision{store.ObserveCandidateRevision()};
    if (!observed_revision || *observed_revision == 0) return {};
    const Key observed_key{epoch, *observed_revision};
    if (const auto cached{Get(observed_key)}) {
        return store.IsCandidateRevisionCurrent(*observed_revision)
            ? cached
            : PaymentAuditCandidateMetadataSnapshotPtr{};
    }

    LOCK(m_build_mutex);
    const auto current_revision{store.ObserveCandidateRevision()};
    if (!current_revision || *current_revision == 0) return {};
    Key key{epoch, *current_revision};
    if (const auto cached{Get(key)}) {
        return store.IsCandidateRevisionCurrent(*current_revision)
            ? cached
            : PaymentAuditCandidateMetadataSnapshotPtr{};
    }

    const auto source{store.GetEpochCandidateSnapshot(epoch)};
    if (!source || source->epoch != epoch || source->revision == 0) return {};
    key.candidate_revision = source->revision;
    if (const auto cached{Get(key)}) {
        return store.IsCandidateRevisionCurrent(source->revision)
            ? cached
            : PaymentAuditCandidateMetadataSnapshotPtr{};
    }

    PaymentAuditCandidateMetadataSnapshot derived{
        source->revision, source->epoch, {}};
    derived.ordered_candidates.reserve(source->ordered_candidates.size());
    for (const auto& source_candidate : source->ordered_candidates) {
        const auto& audit{source_candidate.audit};
        if (source_candidate.logical_id.IsNull() ||
            source_candidate.witness_id.IsNull() ||
            audit.statement.commitment.seed.epoch != epoch) {
            return {};
        }
        const auto classification{pq::ClassifyPaymentAuditReports(audit)};
        if (!classification) return {};
        const uint256 commitment_hash{pq::GetPaymentAuditCommitmentHash(
            genesis_hash, audit.statement.commitment)};
        const uint256 result_hash{pq::GetPaymentAuditResultHash(
            genesis_hash, audit, *classification)};
        if (commitment_hash.IsNull() || result_hash.IsNull()) return {};
        derived.ordered_candidates.push_back(
            PaymentAuditCandidateMetadata{
                audit.statement, source_candidate.logical_id,
                source_candidate.witness_id, commitment_hash, result_hash,
                classification->online_members});
    }
    if (!derived.IsStructurallyValid() ||
        !store.IsCandidateRevisionCurrent(source->revision)) {
        return {};
    }
    const auto published{Publish(key, std::move(derived))};
    if (!published ||
        !store.IsCandidateRevisionCurrent(source->revision)) {
        return {};
    }
    return published;
}

void PaymentAuditCandidateMetadataCache::Clear()
{
    LOCK(m_build_mutex);
    LOCK(m_mutex);
    m_entries = {};
    m_clock = 0;
}

PaymentAuditCandidateMetadataCache::Stats
PaymentAuditCandidateMetadataCache::StatsForTesting() const
{
    LOCK(m_mutex);
    return Stats{
        static_cast<std::size_t>(std::count_if(
            m_entries.begin(), m_entries.end(),
            [](const Entry& entry) { return entry.occupied; })),
        m_hits,
        m_builds,
        m_conflicts};
}

std::optional<pq::PaymentAuditReceipt> PaymentAuditReceiptCache::Get(
    const Key& key) const
{
    LOCK(m_mutex);
    for (auto& entry : m_entries) {
        if (entry.occupied && entry.key == key) {
            entry.recently_used = true;
            ++m_hits;
            return entry.receipt;
        }
    }
    return std::nullopt;
}

std::optional<pq::PaymentAuditReceipt> PaymentAuditReceiptCache::Publish(
    const Key& key, const pq::PaymentAuditReceipt& receipt)
{
    if (receipt.IsNull() || !receipt.IsStructurallyValid()) {
        return std::nullopt;
    }

    LOCK(m_mutex);
    ++m_builds;
    for (auto& entry : m_entries) {
        if (!entry.occupied || entry.key != key) continue;
        entry.recently_used = true;
        if (entry.receipt != receipt) {
            ++m_conflicts;
            return std::nullopt;
        }
        return entry.receipt;
    }

    std::optional<std::size_t> victim;
    for (std::size_t index{0}; index < m_entries.size(); ++index) {
        if (!m_entries[index].occupied) {
            victim = index;
            break;
        }
    }
    while (!victim) {
        const std::size_t index{m_clock};
        m_clock = (m_clock + 1) % m_entries.size();
        auto& candidate{m_entries[index]};
        if (!candidate.recently_used) {
            victim = index;
        } else {
            candidate.recently_used = false;
        }
    }

    auto& entry{m_entries[*victim]};
    entry.key = key;
    entry.receipt = receipt;
    entry.occupied = true;
    entry.recently_used = true;
    return entry.receipt;
}

void PaymentAuditReceiptCache::Clear()
{
    LOCK(m_mutex);
    m_entries = {};
    m_clock = 0;
}

PaymentAuditReceiptCache::Stats
PaymentAuditReceiptCache::StatsForTesting() const
{
    LOCK(m_mutex);
    return Stats{
        static_cast<std::size_t>(std::count_if(
            m_entries.begin(), m_entries.end(),
            [](const Entry& entry) { return entry.occupied; })),
        m_hits,
        m_builds,
        m_conflicts};
}

class VerifiedPaymentAuditReceiptTransition final {
private:
    VerifiedPaymentAuditReceiptTransition(
        pq::PaymentAuditReceipt receipt,
        pq::PaymentAuditStatement statement,
        uint256 carrier_parent_hash,
        int32_t carrier_parent_height,
        uint256 parent_probation_state_hash,
        uint64_t archive_revision,
        uint64_t roster_source_generation,
        uint64_t probation_state_view_generation,
        int32_t reconstruction_floor,
        uint8_t authorization_mask,
        pq::PQPaymentProbationTransitionView transition);

    const pq::PaymentAuditReceipt m_receipt;
    const pq::PaymentAuditStatement m_statement;
    const uint256 m_carrier_parent_hash;
    const int32_t m_carrier_parent_height;
    const uint256 m_parent_probation_state_hash;
    const uint64_t m_archive_revision;
    const uint64_t m_roster_source_generation;
    const uint64_t m_probation_state_view_generation;
    const int32_t m_reconstruction_floor;
    const uint8_t m_authorization_mask;
    const pq::PQPaymentProbationTransitionView m_transition;

    friend class CChainLocksHandler;
    friend class VerifiedPaymentAuditReceiptTransitionCache;
    friend const pq::PQPaymentProbationTransitionView*
    GetVerifiedPaymentAuditReceiptTransition(
        const VerifiedPaymentAuditReceiptTransitionPtr&) noexcept;
};

const pq::PQPaymentProbationTransitionView*
GetVerifiedPaymentAuditReceiptTransition(
    const VerifiedPaymentAuditReceiptTransitionPtr& verified) noexcept
{
    return verified ? &verified->m_transition : nullptr;
}

VerifiedPaymentAuditReceiptTransition::
    VerifiedPaymentAuditReceiptTransition(
        pq::PaymentAuditReceipt receipt,
        pq::PaymentAuditStatement statement,
        uint256 carrier_parent_hash,
        int32_t carrier_parent_height,
        uint256 parent_probation_state_hash,
        uint64_t archive_revision,
        uint64_t roster_source_generation,
        uint64_t probation_state_view_generation,
        int32_t reconstruction_floor,
        uint8_t authorization_mask,
        pq::PQPaymentProbationTransitionView transition)
    : m_receipt{std::move(receipt)},
      m_statement{std::move(statement)},
      m_carrier_parent_hash{std::move(carrier_parent_hash)},
      m_carrier_parent_height{carrier_parent_height},
      m_parent_probation_state_hash{std::move(parent_probation_state_hash)},
      m_archive_revision{archive_revision},
      m_roster_source_generation{roster_source_generation},
      m_probation_state_view_generation{probation_state_view_generation},
      m_reconstruction_floor{reconstruction_floor},
      m_authorization_mask{authorization_mask},
      m_transition{std::move(transition)}
{
}

class VerifiedPaymentAuditReceiptTransitionCache final {
public:
    static constexpr std::size_t CAPACITY{8};

    struct Key {
        uint256 carrier_parent_hash;
        int32_t carrier_parent_height{-1};
        uint256 parent_probation_state_hash;
        int32_t carrier_height{-1};
        pq::PaymentAuditReceipt receipt;
        uint64_t archive_revision{0};
        uint64_t roster_source_generation{0};
        uint64_t probation_state_view_generation{0};

        friend bool operator==(const Key&, const Key&) = default;
    };

    [[nodiscard]] VerifiedPaymentAuditReceiptTransitionPtr Get(
        const Key& key) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        for (auto& entry : m_entries) {
            if (entry.transition && entry.key == key) {
                entry.recently_used = true;
                return entry.transition;
            }
        }
        return nullptr;
    }

    [[nodiscard]] VerifiedPaymentAuditReceiptTransitionPtr Publish(
        const Key& key,
        VerifiedPaymentAuditReceiptTransitionPtr transition)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        if (!transition || !transition->m_transition.IsValid() ||
            transition->m_transition.ProvenanceGeneration() !=
                key.probation_state_view_generation ||
            transition->m_receipt != key.receipt ||
            transition->m_carrier_parent_hash != key.carrier_parent_hash ||
            transition->m_carrier_parent_height != key.carrier_parent_height ||
            transition->m_parent_probation_state_hash !=
                key.parent_probation_state_hash ||
            transition->m_receipt.carrier_height != key.carrier_height ||
            transition->m_archive_revision != key.archive_revision ||
            transition->m_roster_source_generation !=
                key.roster_source_generation ||
            transition->m_probation_state_view_generation !=
                key.probation_state_view_generation) {
            return nullptr;
        }

        LOCK(m_mutex);
        for (auto& entry : m_entries) {
            if (!entry.transition || entry.key != key) continue;
            entry.recently_used = true;
            return entry.transition;
        }

        std::optional<std::size_t> victim;
        for (std::size_t index{0}; index < m_entries.size(); ++index) {
            if (!m_entries[index].transition) {
                victim = index;
                break;
            }
        }
        while (!victim) {
            const std::size_t index{m_clock};
            m_clock = (m_clock + 1) % m_entries.size();
            auto& candidate{m_entries[index]};
            if (!candidate.recently_used) {
                victim = index;
            } else {
                candidate.recently_used = false;
            }
        }

        auto& entry{m_entries[*victim]};
        entry.key = key;
        entry.transition = std::move(transition);
        entry.recently_used = true;
        return entry.transition;
    }

    void Clear() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        m_entries = {};
        m_clock = 0;
    }

private:
    struct Entry {
        Key key;
        VerifiedPaymentAuditReceiptTransitionPtr transition;
        bool recently_used{false};
    };

    mutable Mutex m_mutex;
    mutable std::array<Entry, CAPACITY> m_entries GUARDED_BY(m_mutex);
    mutable std::size_t m_clock GUARDED_BY(m_mutex){0};
};

bool IsCurrentChainLockCatchupCandidateAdmissible(
    const pq::ChainLockScheduleConfig& schedule,
    const CBlockIndex& active_tip,
    const CBlockIndex& candidate) noexcept
{
    return IsLiveChainLockCandidateAdmissible(
        schedule, active_tip, candidate);
}

bool IsCurrentChainLockCandidateBlockedByPreseal(
    bool candidate_is_active,
    bool current_round_candidate,
    bool has_btcc_preseal,
    bool has_payment_audit_preseal) noexcept
{
    return !candidate_is_active && current_round_candidate &&
           (has_btcc_preseal || has_payment_audit_preseal);
}

bool IsHistoricalLocalPredecessorCursorCompatible(
    bool current_round_candidate,
    bool declared_predecessor_is_local,
    const pq::BTCCursor& declared_cursor,
    const pq::BTCCursor& local_cursor) noexcept
{
    return current_round_candidate || !declared_predecessor_is_local ||
           declared_cursor == local_cursor;
}

bool IsLiveChainLockCandidateAdmissible(
    const pq::ChainLockScheduleConfig& schedule,
    const CBlockIndex& active_tip,
    const CBlockIndex& candidate) noexcept
{
    const auto latest{pq::LatestEligibleChainLockTargetHeight(
        schedule, active_tip.nHeight)};
    if (!latest || candidate.nHeight != *latest ||
        candidate.nHeight < static_cast<int32_t>(schedule.sign_lag)) {
        return false;
    }

    // Finality may choose between branches visible during this signing round,
    // but a delayed signature must not reopen an older round or cross its
    // chain-derived boundary after peers have moved on.
    const int32_t anchor_height{
        candidate.nHeight - static_cast<int32_t>(schedule.sign_lag)};
    const CBlockIndex* active_anchor{active_tip.GetAncestor(anchor_height)};
    const CBlockIndex* candidate_anchor{candidate.GetAncestor(anchor_height)};
    return active_anchor != nullptr && candidate_anchor == active_anchor;
}

namespace {

std::optional<pq::BTCCCursorReconciliationProof>
BuildCandidateBoundNullCarrierReconciliation(
    const uint256& genesis_hash,
    const pq::ChainLockFinalityStoreConfig& config,
    const CBlockIndex& target,
    const pq::BTCCReceiptState& target_receipt_state,
    const pq::FinalChainLockRecordMetadata& durable_best)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    if (!config.IsValid() ||
        !durable_best.IsInternallyConsistent(genesis_hash)) {
        return std::nullopt;
    }
    const auto& durable{durable_best.statement};
    const auto& skipped{durable.accepted_btcc_cursor};
    const auto& authenticated{durable.btcc_receipt_state.cursor};
    if (skipped.IsNull() ||
        !pq::IsBTCCCandidateHeight(config.btcc_schedule,
                                   skipped.sys_height) ||
        (!authenticated.IsNull() &&
         authenticated.sys_height >= skipped.sys_height) ||
        target_receipt_state != durable.btcc_receipt_state ||
        pq::IsDurableBTCCursorMonotonic(
            skipped, target_receipt_state.cursor)) {
        return std::nullopt;
    }

    const int64_t carrier_height{
        static_cast<int64_t>(skipped.sys_height) +
        config.btcc_schedule.nevm_injection_lag};
    if (carrier_height > std::numeric_limits<int32_t>::max() ||
        target.nHeight < carrier_height) {
        return std::nullopt;
    }
    const CBlockIndex* best_index{target.GetAncestor(durable.height)};
    const CBlockIndex* source{target.GetAncestor(skipped.sys_height)};
    const CBlockIndex* carrier{
        target.GetAncestor(static_cast<int32_t>(carrier_height))};
    if (best_index == nullptr || source == nullptr || carrier == nullptr ||
        carrier->pprev == nullptr ||
        best_index->GetBlockHash() != durable.block_hash ||
        source->GetBlockHash() != skipped.sys_hash ||
        source->btcpPrevCommitment != skipped.btc_hash ||
        carrier->GetAncestor(skipped.sys_height) != source ||
        ((best_index->nStatus | source->nStatus | carrier->nStatus |
          carrier->pprev->nStatus) &
         BLOCK_FAILED_MASK) ||
        best_index->IsAssumedValid() || source->IsAssumedValid() ||
        carrier->IsAssumedValid() ||
        carrier->pprev->IsAssumedValid() ||
        !best_index->IsValid(BLOCK_VALID_SCRIPTS) ||
        !source->IsValid(BLOCK_VALID_SCRIPTS) ||
        !carrier->IsValid(BLOCK_VALID_SCRIPTS) ||
        !carrier->pprev->IsValid(BLOCK_VALID_SCRIPTS) ||
        !HasFullReceiptIndexProvenance(*best_index) ||
        !HasFullReceiptIndexProvenance(*source) ||
        !HasFullReceiptIndexProvenance(*carrier) ||
        !HasFullReceiptIndexProvenance(*carrier->pprev)) {
        return std::nullopt;
    }
    pq::BTCCValidationError transition_error{
        pq::BTCCValidationError::NONE};
    if (!pq::ValidateBTCCursorTransition(
            config.btcc_schedule, *best_index,
            durable.previous_btcc_cursor, durable.accepted_btcc_cursor,
            durable.btcc_advance, &transition_error)) {
        return std::nullopt;
    }
    const auto best_state{IndexedBTCCReceiptState(*best_index)};
    const auto previous_state{IndexedBTCCReceiptState(*carrier->pprev)};
    const auto current_state{IndexedBTCCReceiptState(*carrier)};
    if (!best_state || !previous_state || !current_state ||
        *best_state != durable.btcc_receipt_state ||
        *previous_state != durable.btcc_receipt_state ||
        *current_state != *previous_state) {
        return std::nullopt;
    }
    const auto receipt{pq::ReconstructBTCCReceipt(
        genesis_hash, config.chainlock_schedule, config.btcc_schedule,
        config.activation_predecessor_height, *carrier, *previous_state,
        *current_state,
        carrier->pqBTCCReceiptLogicalId)};
    if (!receipt || !receipt->IsNull()) return std::nullopt;

    pq::BTCCCursorReconciliationProof proof;
    proof.carrier_height = carrier->nHeight;
    proof.carrier_hash = carrier->GetBlockHash();
    proof.carrier_parent_hash = carrier->pprev->GetBlockHash();
    proof.skipped_cursor = skipped;
    proof.previous_receipt_state = *previous_state;
    proof.current_receipt_state = *current_state;
    proof.receipt_logical_id = carrier->pqBTCCReceiptLogicalId;
    return proof.IsStructurallyValid()
        ? std::optional<pq::BTCCCursorReconciliationProof>{proof}
        : std::nullopt;
}

bool MatchesCurrentChainLockBTCCSelection(
    const CurrentChainLockBTCCSelection& canonical,
    const pq::ChainLockStatement& statement,
    const pq::BTCCursor& durable_cursor,
    std::optional<pq::BTCCCursorReconciliationProof>* reconciliation = nullptr)
{
    if (reconciliation != nullptr) reconciliation->reset();
    if (statement.previous_btcc_cursor != canonical.previous_cursor) {
        return false;
    }
    const bool exact_selection{
        statement.accepted_btcc_cursor == canonical.selected.cursor &&
        statement.btcc_advance == canonical.selected.advance};
    const bool policy_keep{
        canonical.selected.advance == pq::BTCCAdvance::ADVANCE &&
        statement.accepted_btcc_cursor == canonical.previous_cursor &&
        statement.btcc_advance == pq::BTCCAdvance::KEEP};
    if (!exact_selection && !policy_keep) return false;

    const bool cursor_regresses{!pq::IsDurableBTCCursorMonotonic(
        durable_cursor, statement.accepted_btcc_cursor)};
    if (cursor_regresses && !canonical.cursor_reconciliation) {
        return false;
    }
    if (cursor_regresses && reconciliation != nullptr) {
        *reconciliation = canonical.cursor_reconciliation;
    }
    return true;
}

} // namespace

std::optional<CurrentChainLockBTCCSelection>
SelectCurrentChainLockBTCC(
    const uint256& genesis_hash,
    const pq::ChainLockFinalityStoreConfig& config,
    const CBlockIndex& target,
    const pq::FinalChainLockRecordMetadata* durable_best)
{
    AssertLockHeld(cs_main);
    const pq::BTCCursor durable_cursor{
        durable_best ? durable_best->statement.accepted_btcc_cursor
                     : pq::BTCCursor{}};
    if (!config.IsValid() || !durable_cursor.IsStructurallyValid()) {
        return std::nullopt;
    }
    const auto indexed_receipt_state{IndexedBTCCReceiptState(target)};
    if (!indexed_receipt_state) return std::nullopt;

    if (durable_best != nullptr) {
        if (!durable_best->IsInternallyConsistent(genesis_hash)) {
            return std::nullopt;
        }
        const CBlockIndex* best_index{
            target.GetAncestor(durable_best->statement.height)};
        const auto best_state{best_index == nullptr
            ? std::optional<pq::BTCCReceiptState>{}
            : IndexedBTCCReceiptState(*best_index)};
        if (best_index == nullptr ||
            best_index->GetBlockHash() !=
                durable_best->statement.block_hash ||
            !best_state ||
            *best_state != durable_best->statement.btcc_receipt_state) {
            return std::nullopt;
        }
    }

    const auto indexed_selection{pq::SelectBTCCForChainLock(
        config.btcc_schedule, target, indexed_receipt_state->cursor)};
    if (!indexed_selection) return std::nullopt;
    const bool indexed_cursor_is_monotonic{
        pq::IsDurableBTCCursorMonotonic(
            durable_cursor, indexed_receipt_state->cursor)};
    if (indexed_cursor_is_monotonic) {
        return CurrentChainLockBTCCSelection{
            indexed_receipt_state->cursor, *indexed_selection, std::nullopt};
    }

    if (!durable_cursor.IsNull() &&
        !indexed_receipt_state->cursor.IsNull() &&
        durable_cursor.sys_height ==
            indexed_receipt_state->cursor.sys_height) {
        return std::nullopt;
    }
    if (durable_best == nullptr ||
        *indexed_receipt_state !=
            durable_best->statement.btcc_receipt_state) {
        return std::nullopt;
    }
    const int64_t carrier_height{
        static_cast<int64_t>(durable_cursor.sys_height) +
        config.btcc_schedule.nevm_injection_lag};
    if (carrier_height > std::numeric_limits<int32_t>::max()) {
        return std::nullopt;
    }
    if (target.nHeight >= carrier_height) {
        const auto proof{BuildCandidateBoundNullCarrierReconciliation(
            genesis_hash, config, target, *indexed_receipt_state,
            *durable_best)};
        if (!proof) return std::nullopt;
        return CurrentChainLockBTCCSelection{
            indexed_receipt_state->cursor, *indexed_selection, proof};
    }

    const auto durable_selection{pq::SelectBTCCForChainLock(
        config.btcc_schedule, target, durable_cursor)};
    if (!durable_selection) return std::nullopt;
    return CurrentChainLockBTCCSelection{
        durable_cursor, *durable_selection, std::nullopt};
}

static bool FlushChainstatesForPaymentAuditGC(
    ChainstateManager& chainman, BlockValidationState& state)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    try {
        for (Chainstate* chainstate : chainman.GetAllForPersistence()) {
            if (chainstate->CoinsTip().GetBestBlock().IsNull()) {
                if (!chainstate->CoinsDB().GetHeadBlocks().empty()) {
                    return state.Error("Unrecovered coins heads before payment-audit GC");
                }
                continue;
            }
            // ALWAYS orders auxiliary state before coins, but its ordinary
            // coins write is asynchronous. Fence every recoverable chainstate,
            // including disabled snapshot owners, before an irreversible floor
            // can discard roots behind its currently visible coins marker.
            if (!chainstate->FlushStateToDisk(state, FlushStateMode::ALWAYS)) {
                return false;
            }
            if (!chainstate->CoinsDB().FlushWithSync(chainstate->CoinsTip())) {
                return state.Error("Failed to sync coins before payment-audit GC");
            }
        }
    } catch (const std::exception& exception) {
        return state.Error(strprintf(
            "Failed to persist coins before payment-audit GC: %s",
            exception.what()));
    }
    return true;
}

std::optional<std::vector<uint256>>
CollectChainstatePaymentProbationRoots(ChainstateManager& chainman)
{
    AssertLockHeld(cs_main);
    std::vector<uint256> roots;
    std::string recovery_error;
    const auto recovery_indexes{
        chainman.GetAllRecoveryBlockIndexes(recovery_error)};
    if (!recovery_indexes) {
        LogPrintf("%s -- invalid chainstate recovery markers: %s\n",
                  __func__, recovery_error);
        return std::nullopt;
    }
    for (const CBlockIndex* pindex : *recovery_indexes) {
        const uint256& root{pindex->pqPaymentProbationStateHash};
        if (!root.IsNull() &&
            std::find(roots.begin(), roots.end(), root) == roots.end()) {
            roots.push_back(root);
        }
    }
    return roots;
}

bool HasSamePaymentAuditCheckpointBoundary(
    const pq::PaymentAuditStoreCheckpoint& left,
    const pq::PaymentAuditStoreCheckpoint& right) noexcept
{
    return left.IsStructurallyValid() && right.IsStructurallyValid() &&
           left.prune_through_epoch == right.prune_through_epoch &&
           left.covered_through_height == right.covered_through_height &&
           left.covered_through_hash == right.covered_through_hash &&
           left.authenticated_receipt_state ==
               right.authenticated_receipt_state &&
           left.authenticated_probation_state_hash ==
               right.authenticated_probation_state_hash;
}

bool ShouldRunPaymentAuditDurableGC(
    bool reuse_archive_checkpoint,
    bool probation_gc_complete) noexcept
{
    return !reuse_archive_checkpoint || !probation_gc_complete;
}

CChainLocksHandler::PaymentAuditGCMaintenancePlan
CChainLocksHandler::SelectPaymentAuditGCMaintenancePlan(
    const std::optional<pq::PaymentAuditStoreCheckpoint>& pending_archive,
    const std::optional<pq::PaymentAuditStoreCheckpoint>& pending_probation,
    std::span<const uint256> pending_probation_roots,
    const std::optional<pq::PaymentAuditStoreCheckpoint>& completed_archive,
    bool completed_probation) noexcept
{
    PaymentAuditGCMaintenancePlan plan;
    if (pending_archive) {
        if (pending_probation || !pending_archive->IsStructurallyValid()) {
            plan.phase = PaymentAuditGCMaintenancePhase::INVALID;
            return plan;
        }
        plan.phase = PaymentAuditGCMaintenancePhase::ARCHIVE;
        plan.checkpoint = *pending_archive;
        return plan;
    }
    if (pending_probation) {
        if (!pending_probation->IsStructurallyValid() ||
            !completed_archive ||
            !HasSamePaymentAuditCheckpointBoundary(
                *pending_probation, *completed_archive)) {
            plan.phase = PaymentAuditGCMaintenancePhase::INVALID;
            return plan;
        }
        plan.phase = PaymentAuditGCMaintenancePhase::PROBATION;
        plan.checkpoint = *pending_probation;
        plan.retained_probation_roots.assign(
            pending_probation_roots.begin(),
            pending_probation_roots.end());
        return plan;
    }
    if (completed_archive && !completed_probation) {
        if (!completed_archive->IsStructurallyValid()) {
            plan.phase = PaymentAuditGCMaintenancePhase::INVALID;
            return plan;
        }
        plan.phase = PaymentAuditGCMaintenancePhase::PROBATION;
        plan.checkpoint = *completed_archive;
        plan.derive_retained_probation_roots = true;
    }
    return plan;
}

BTCCCatchupRangeStatus GetFullyValidatedBTCCCatchupRangeStatus(
    const ChainstateManager& chainman,
    const CBlockIndex& candidate,
    const pq::BTCCReceiptAssumptionAnchor& anchor)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    HistoricalIndexValidationCache cache;
    return GetFullyValidatedBTCCCatchupRangeStatusImpl(
        chainman, candidate, anchor, cache,
        chainman.GetPQProvenanceRevocationRevision(),
        std::numeric_limits<std::size_t>::max());
}

bool ShouldRouteBTCCPresealReceiptToCatchup(
    bool marker_authorized_receipt,
    int32_t receipt_target_height,
    int32_t local_finality_height) noexcept
{
    return marker_authorized_receipt &&
           receipt_target_height > local_finality_height;
}

bool ShouldArchiveRequiredBTCCReceiptCertificate(
    bool exact_receipt_required,
    bool has_local_finality,
    int32_t receipt_target_height,
    int32_t local_finality_height) noexcept
{
    return exact_receipt_required && has_local_finality &&
           receipt_target_height < local_finality_height;
}

const pq::BTCCPresealMarker* SelectBTCCPresealRecomputeMarker(
    const pq::BTCCPresealState& state,
    const CBlockIndex& candidate) noexcept
{
    const pq::BTCCPresealMarker* first_marker{nullptr};
    const auto inspect = [&](const auto& marker) {
        if (!marker || marker->terminal_carrier_height > candidate.nHeight) {
            return;
        }
        const CBlockIndex* earliest{
            candidate.GetAncestor(marker->earliest_carrier_height)};
        const CBlockIndex* terminal{
            candidate.GetAncestor(marker->terminal_carrier_height)};
        if (earliest == nullptr || terminal == nullptr ||
            earliest->GetBlockHash() != marker->earliest_carrier_hash ||
            terminal->GetBlockHash() != marker->terminal_carrier_hash) {
            return;
        }
        if (first_marker == nullptr ||
            marker->earliest_carrier_height <
                first_marker->earliest_carrier_height) {
            first_marker = &*marker;
        }
    };
    inspect(state.active);
    inspect(state.prospective);
    return first_marker;
}

std::string CChainLockSig::ToString() const
{
    const uint256& genesis_hash{Params().GetConsensus().hashGenesisBlock};
    return strprintf(
        "CChainLockSig(PQ height=%d, blockHash=%s, logical=%s, witness=%s)",
        statement.height, statement.block_hash.ToString(),
        GetLogicalId(genesis_hash).ToString(), GetWitnessId(genesis_hash).ToString());
}

static bool IsInitialChainLockRosterSetAvailable(
    const pq::ChainLockScheduleConfig& schedule,
    const pq::BTCCScheduleConfig& btcc_schedule,
    uint32_t roster_snapshot_lag,
    int32_t predecessor_height) noexcept
{
    const auto last_bootstrap_base{
        pq::EpochBaseHeight(schedule, pq::ACTIVE_QUORUMS - 1)};
    if (!last_bootstrap_base || predecessor_height < *last_bootstrap_base ||
        predecessor_height == std::numeric_limits<int32_t>::max()) {
        return false;
    }

    std::optional<int32_t> first_target;
    for (int64_t height{static_cast<int64_t>(predecessor_height) + 1};
         height <= static_cast<int64_t>(predecessor_height) +
                       schedule.chainlock_period &&
         height <= std::numeric_limits<int32_t>::max();
         ++height) {
        if (pq::IsEligibleChainLockTarget(
                schedule, static_cast<int32_t>(height))) {
            first_target = static_cast<int32_t>(height);
            break;
        }
    }
    if (!first_target) return false;

    const auto first_epoch{
        pq::EpochForHeight(schedule, *first_target)};
    const auto canonical_target{first_epoch
        ? pq::CanonicalRosterRecoveryTargetHeight(
              schedule, btcc_schedule, *first_epoch)
        : std::optional<int32_t>{}};
    if (!canonical_target || *canonical_target != *first_target) {
        return false;
    }

    const auto active{pq::ActiveEpochsAtHeight(schedule, *first_target)};
    if (!active) return false;
    for (const auto& identity : *active) {
        const auto authorization_height{
            pq::RegistrationCutoffHeight(
                schedule, identity.epoch, roster_snapshot_lag)};
        if (!authorization_height ||
            *authorization_height > predecessor_height) {
            return false;
        }
    }
    return true;
}

std::optional<pq::ChainLockFinalityStoreConfig>
MakePQChainLockFinalityStoreConfig(const Consensus::Params& consensus)
{
    if (Consensus::CheckPQActivationConfiguration(consensus) !=
        Consensus::PQActivationResult::VALID) {
        return std::nullopt;
    }
    const int32_t predecessor_height{consensus.nPQActivationHeight - 1};
    pq::PQRegistryConfig registry_config;
    if (pq::GetPQRegistryConfig(consensus, registry_config) !=
        pq::PQRegistryDeploymentResult::VALID) {
        return std::nullopt;
    }
    const auto schedule{
        pq::MakeChainLockScheduleConfig(consensus.nPQChainLockEpochOrigin)};
    if (!schedule || *schedule != registry_config.schedule ||
        consensus.nPQRosterSnapshotLag <= 0 ||
        consensus.nPQBTCCCandidateOrigin == std::numeric_limits<int>::max() ||
        consensus.nPQBTCCCandidateOrigin <=
            predecessor_height ||
        consensus.nPQBTCCNEVMInjectionLag != static_cast<int>(pq::PQ_BTCC_NEVM_LAG)) {
        return std::nullopt;
    }

    pq::ChainLockFinalityStoreConfig config;
    config.chainlock_schedule = *schedule;
    config.recovery_refresh = pq::GetRecoveryRefreshConfig(consensus);
    config.btcc_schedule.candidate_origin = consensus.nPQBTCCCandidateOrigin;
    config.btcc_schedule.nevm_injection_lag =
        static_cast<uint32_t>(consensus.nPQBTCCNEVMInjectionLag);
    config.activation_predecessor_height = predecessor_height;
    if (!IsInitialChainLockRosterSetAvailable(
            *schedule, config.btcc_schedule,
            static_cast<uint32_t>(consensus.nPQRosterSnapshotLag),
            predecessor_height)) {
        return std::nullopt;
    }
    const bool receipt_anchor_disabled{
        consensus.nPQBTCCReceiptAnchorHeight ==
            std::numeric_limits<int>::max() &&
        consensus.hashPQBTCCReceiptAnchorBlock.IsNull() &&
        consensus.nPQBTCCReceiptAnchorCursorHeight == -1 &&
        consensus.hashPQBTCCReceiptAnchorCursorSysBlock.IsNull() &&
        consensus.hashPQBTCCReceiptAnchorCursorBTCBlock.IsNull() &&
        consensus.nPQBTCCReceiptAnchorLatestTargetHeight == -1 &&
        consensus.nPQBTCCReceiptAnchorLatestCarrierHeight == -1 &&
        consensus.hashPQBTCCReceiptAnchorState.IsNull()};
    // A deployed carrier schedule can create non-null receipts. Without a
    // release-pinned authenticated prefix, a fresh node can enter historical
    // preseal but can never satisfy CATCHUP after bounded cert retention.
    if (receipt_anchor_disabled ||
        consensus.nPQBTCCReceiptAnchorHeight < 0 ||
        consensus.nPQBTCCReceiptAnchorHeight ==
            std::numeric_limits<int>::max() ||
        (consensus.nDefaultAssumeValidHeight >= 0 &&
         (consensus.nDefaultAssumeValidHeight >=
              consensus.nPQActivationHeight ||
          consensus.nDefaultAssumeValidHeight >=
              consensus.nPQBTCCReceiptAnchorHeight))) {
        return std::nullopt;
    }
    config.btcc_receipt_assumption_anchor.height =
        consensus.nPQBTCCReceiptAnchorHeight;
    config.btcc_receipt_assumption_anchor.block_hash =
        consensus.hashPQBTCCReceiptAnchorBlock;
    config.btcc_receipt_assumption_anchor.receipt_state =
        pq::BTCCReceiptState{
            pq::BTCCursor{
                consensus.nPQBTCCReceiptAnchorCursorHeight,
                consensus.hashPQBTCCReceiptAnchorCursorSysBlock,
                consensus.hashPQBTCCReceiptAnchorCursorBTCBlock},
            consensus.hashPQBTCCReceiptAnchorState,
            consensus.nPQBTCCReceiptAnchorLatestTargetHeight,
            consensus.nPQBTCCReceiptAnchorLatestCarrierHeight};
    if (!config.IsValid()) return std::nullopt;
    return config;
}

std::optional<pq::QuorumBuildConfig>
MakePQQuorumBuildConfig(const Consensus::Params& consensus)
{
    pq::PQRegistryConfig registry_config;
    if (pq::GetPQRegistryConfig(consensus, registry_config) !=
            pq::PQRegistryDeploymentResult::VALID ||
        consensus.nPQRosterSnapshotLag <= 0) {
        return std::nullopt;
    }
    pq::QuorumBuildConfig config{
        registry_config.schedule,
        static_cast<uint32_t>(consensus.nPQRosterSnapshotLag),
        registry_config.registration_cutoff_blocks,
        registry_config.future_horizon_epochs,
        registry_config.recovery_refresh.IsDisabled()
            ? pq::BTCCScheduleConfig{} : pq::GetBTCCScheduleConfig(consensus),
        pq::GetRecoveryRefreshConfig(consensus)};
    if (!config.IsValid()) return std::nullopt;
    if (consensus.nPQBTCCNEVMInjectionLag < 0) return std::nullopt;
    const uint64_t current_catchup_lag{
        static_cast<uint64_t>(config.schedule.sign_lag) +
        config.schedule.chainlock_period - 1};
    const uint64_t historical_admission_lag{std::max<uint64_t>(
        static_cast<uint32_t>(consensus.nPQBTCCNEVMInjectionLag),
        current_catchup_lag)};
    const uint64_t normal_snapshot_window{
        static_cast<uint64_t>(config.schedule.active_epochs) *
            config.schedule.epoch_blocks +
        config.roster_snapshot_lag_blocks +
        historical_admission_lag};
    const uint64_t recovery_snapshot_window{
        static_cast<uint64_t>(config.schedule.active_epochs - 1) *
            config.schedule.epoch_blocks +
        config.registration_cutoff_blocks +
        pq::GetBTCCScheduleConfig(consensus).candidate_period +
        historical_admission_lag};
    // A first missing-certificate marker is created only at its receipt
    // carrier. Both the normal roster snapshots and a RECOVER roster's older
    // operator-key cutoff must still be in the ordinary inclusive DMN window
    // so the durable replay floor can take over.
    if (std::max(normal_snapshot_window, recovery_snapshot_window) >
        static_cast<uint64_t>(CDeterministicMNManager::LIST_CACHE_SIZE)) {
        return std::nullopt;
    }
    return config;
}

std::size_t GetPQChainLockVerifierThreads(unsigned int hardware_threads) noexcept
{
    if (hardware_threads <= 1) return 0;
    return std::min<std::size_t>(hardware_threads - 1,
                                 MAX_PQ_CHAINLOCK_VERIFY_THREADS);
}

bool IsPaymentAuditResponseBlockUsable(
    const CBlockIndex& response, bool require_block_data) noexcept
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    return (!require_block_data ||
            (response.nStatus & BLOCK_HAVE_DATA) != 0) &&
           (response.nStatus & BLOCK_FAILED_MASK) == 0 &&
           !response.IsAssumedValid() &&
           response.IsValid(BLOCK_VALID_SCRIPTS);
}

PaymentAuditContextStatus ClassifyPaymentAuditReceiptCarrierContext(
    const pq::PaymentAuditReceipt& receipt,
    const CBlockIndex& carrier,
    const pq::PaymentAuditScheduleConfig& schedule)
{
    AssertLockHeld(cs_main);
    if (receipt.IsNull()) return PaymentAuditContextStatus::READY;
    if (!receipt.IsStructurallyValid() ||
        carrier.nHeight != receipt.carrier_height) {
        return PaymentAuditContextStatus::INVALID;
    }
    if (!schedule.IsValid()) {
        return PaymentAuditContextStatus::LOCAL_ERROR;
    }
    const auto epoch_schedule{
        pq::BuildPaymentAuditEpochSchedule(schedule, receipt.epoch)};
    if (!epoch_schedule ||
        epoch_schedule->seal_height != receipt.seal_height ||
        receipt.carrier_height < epoch_schedule->carrier_start_height ||
        receipt.carrier_height >=
            epoch_schedule->carrier_end_height_exclusive ||
        carrier.pprev == nullptr) {
        return PaymentAuditContextStatus::INVALID;
    }
    const CBlockIndex* seal{carrier.GetAncestor(receipt.seal_height)};
    if (seal == nullptr) return PaymentAuditContextStatus::LOCAL_ERROR;
    return seal->GetBlockHash() == receipt.seal_block_hash
        ? PaymentAuditContextStatus::READY
        : PaymentAuditContextStatus::INVALID;
}

std::optional<pq::PaymentAuditReceipt>
ExtractDeferredPaymentAuditReceipt(
    const CBlock& carrier_block,
    const uint256& required_witness_id,
    const CBlockIndex& carrier,
    const CBlockIndex& best_candidate)
{
    AssertLockHeld(cs_main);
    if (required_witness_id.IsNull() || carrier.phashBlock == nullptr ||
        carrier.pprev == nullptr ||
        (carrier.nStatus & BLOCK_HAVE_DATA) == 0 ||
        (carrier.nStatus &
         (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) != 0 ||
        carrier.IsAssumedValid() ||
        !carrier.IsValid(BLOCK_VALID_TRANSACTIONS) ||
        best_candidate.nHeight < carrier.nHeight ||
        best_candidate.GetAncestor(carrier.nHeight) != &carrier ||
        (best_candidate.nStatus & BLOCK_HAVE_DATA) == 0 ||
        (best_candidate.nStatus &
         (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) != 0 ||
        best_candidate.IsAssumedValid() ||
        !best_candidate.IsValid(BLOCK_VALID_TRANSACTIONS) ||
        !best_candidate.HaveNumChainTxs() ||
        carrier_block.GetHash() != carrier.GetBlockHash()) {
        return std::nullopt;
    }
    pq::PaymentAuditReceipt receipt;
    if (!ExtractPaymentAuditReceipt(carrier_block, receipt) ||
        receipt.IsNull() || !receipt.IsStructurallyValid() ||
        receipt.carrier_height != carrier.nHeight ||
        receipt.audit_witness_id != required_witness_id) {
        return std::nullopt;
    }
    return receipt;
}

PaymentAuditContextStatus ClassifyPaymentAuditSealContextImpl(
    const CBlockIndex* seal, int32_t expected_height,
    int32_t predecessor_height, const uint256& predecessor_hash,
    PaymentAuditSealValidation validation,
    HistoricalIndexValidationCache& cache,
    uint64_t provenance_revocation_revision,
    std::size_t block_budget =
        HistoricalIndexValidationCache::BLOCK_BUDGET)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    if (seal == nullptr) return PaymentAuditContextStatus::LOCAL_ERROR;
    if (seal->nHeight != expected_height ||
        (seal->nStatus & BLOCK_FAILED_MASK) || predecessor_height < 0 ||
        predecessor_height >= seal->nHeight || predecessor_hash.IsNull()) {
        return PaymentAuditContextStatus::INVALID;
    }
    const CBlockIndex* predecessor{seal->GetAncestor(predecessor_height)};
    if (predecessor == nullptr) {
        return PaymentAuditContextStatus::LOCAL_ERROR;
    }
    if (predecessor->GetBlockHash() != predecessor_hash) {
        return PaymentAuditContextStatus::INVALID;
    }
    if (validation == PaymentAuditSealValidation::LIVE_EXACT) {
        return HasChainLockTargetValidation(
                   *seal, predecessor_height,
                   HistoricalIndexValidationMode::FULL_FINALITY, cache,
                   provenance_revocation_revision, block_budget)
            ? PaymentAuditContextStatus::READY
            : PaymentAuditContextStatus::LOCAL_ERROR;
    }
    const auto predecessor_status{ClassifyHistoricalReceiptIndexRange(
        *predecessor, predecessor_height, cache,
        provenance_revocation_revision, block_budget)};
    if (predecessor_status != PaymentAuditContextStatus::READY) {
        return predecessor_status;
    }
    // The certificate attests governance only after its declared predecessor;
    // scripts and receipt accumulators remain locally reconstructed.
    return ClassifyHistoricalReceiptIndexRange(
        *seal, predecessor_height + 1, cache,
        provenance_revocation_revision, block_budget);
}

PaymentAuditContextStatus ClassifyPaymentAuditSealContext(
    const CBlockIndex* seal, int32_t expected_height,
    int32_t predecessor_height, const uint256& predecessor_hash,
    PaymentAuditSealValidation validation)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    HistoricalIndexValidationCache cache;
    return ClassifyPaymentAuditSealContextImpl(
        seal, expected_height, predecessor_height, predecessor_hash,
        validation, cache,
        /*provenance_revocation_revision=*/0,
        std::numeric_limits<std::size_t>::max());
}

PaymentAuditContextStatus ClassifyPaymentAuditResponseContext(
    const CBlockIndex* response, bool require_block_data) noexcept
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    if (response == nullptr) return PaymentAuditContextStatus::LOCAL_ERROR;
    if (response->nStatus & BLOCK_FAILED_MASK) {
        return PaymentAuditContextStatus::INVALID;
    }
    return IsPaymentAuditResponseBlockUsable(
               *response, require_block_data)
        ? PaymentAuditContextStatus::READY
        : PaymentAuditContextStatus::LOCAL_ERROR;
}

bool IsPaymentAuditCertificateIngressAllowed(
    bool operational, bool local_certificate,
    bool required_remote_response) noexcept
{
    return operational || (!local_certificate && required_remote_response);
}

bool MustRetryPaymentAuditCertificateContext(
    bool historical_required, bool historical_resolved) noexcept
{
    return historical_required && !historical_resolved;
}

bool ShouldRetryLocalChainLockShareRelay(
    bool journal_replayed, pq::ShareCollectionResult result) noexcept
{
    return journal_replayed &&
           result == pq::ShareCollectionResult::DUPLICATE;
}

bool ShouldRelayLocalPaymentAuditShare(
    bool journal_replayed, pq::ShareCollectionResult result,
    bool accepted_duplicate) noexcept
{
    return result == pq::ShareCollectionResult::ACCEPTED ||
           (journal_replayed && accepted_duplicate &&
            result == pq::ShareCollectionResult::DUPLICATE);
}

FinalChainLockVerificationPath SelectFinalChainLockVerificationPath(
    const pq::CollectedChainLockFinalization* collected,
    const pq::FinalChainLock* certificate,
    const uint256& genesis_hash,
    const pq::ChainLockScheduleConfig& schedule,
    const pq::VerifiedRosterSetPtr& roster_set,
    uint8_t authorization_mask,
    bool local_live_admission,
    bool admission_generation_current,
    bool collector_generation_current) noexcept
{
    if (!collected || !certificate || !local_live_admission ||
        !admission_generation_current || !collector_generation_current ||
        certificate != &collected->Certificate()) {
        return FinalChainLockVerificationPath::FULL;
    }
    const auto& context{collected->ContextPtr()};
    if (!context || !roster_set || context->GenesisHash() != genesis_hash ||
        context->Schedule() != schedule ||
        context->Statement() != certificate->statement ||
        context->RosterSetPtr() != roster_set ||
        context->AuthorizationMask() != authorization_mask) {
        return FinalChainLockVerificationPath::FULL;
    }
    return FinalChainLockVerificationPath::COLLECTED;
}

FinalPaymentAuditVerificationPath SelectFinalPaymentAuditVerificationPath(
    const pq::CollectedPaymentAuditFinalization* collected,
    const pq::FinalPaymentAudit* certificate,
    const uint256& genesis_hash,
    const pq::PaymentAuditScheduleConfig& schedule,
    const pq::VerifiedRosterSetPtr& roster_set,
    uint8_t authorization_mask,
    bool local_live_admission,
    bool admission_generation_current,
    bool runtime_generation_current,
    bool roster_source_generation_current) noexcept
{
    if (!collected || !certificate || !local_live_admission ||
        !admission_generation_current || !runtime_generation_current ||
        !roster_source_generation_current ||
        certificate != &collected->Certificate()) {
        return FinalPaymentAuditVerificationPath::FULL;
    }
    const auto& context{collected->ContextPtr()};
    if (!context || !roster_set || context->GenesisHash() != genesis_hash ||
        context->Schedule() != schedule ||
        context->Statement() != certificate->statement ||
        context->RosterSetPtr() != roster_set ||
        context->AuthorizationMask() != authorization_mask) {
        return FinalPaymentAuditVerificationPath::FULL;
    }
    return FinalPaymentAuditVerificationPath::COLLECTED;
}

bool IsPaymentAuditVerificationPathAuthorized(
    bool local_certificate,
    FinalPaymentAuditVerificationPath path) noexcept
{
    return !local_certificate ||
           path == FinalPaymentAuditVerificationPath::COLLECTED;
}

bool IsPaymentAuditFinalizationRetryDue(
    std::chrono::microseconds now,
    std::optional<std::chrono::microseconds> last_attempt) noexcept
{
    return !last_attempt || now < *last_attempt ||
           now - *last_attempt >=
               PAYMENT_AUDIT_FINALIZATION_RETRY_INTERVAL;
}

bool ShouldResetPaymentAuditRuntime(
    bool finalized,
    uint64_t finalization_admission_generation,
    uint64_t current_admission_generation,
    uint64_t runtime_roster_source_generation,
    uint64_t current_roster_source_generation) noexcept
{
    if (runtime_roster_source_generation == 0 ||
        runtime_roster_source_generation !=
            current_roster_source_generation) {
        return true;
    }
    return finalized &&
           (current_admission_generation == 0 ||
            finalization_admission_generation !=
                current_admission_generation);
}

bool IsExactPaymentAuditRuntimeBinding(
    bool runtime_present,
    bool collector_present,
    bool generation_matches,
    bool statement_matches,
    bool prepared_context_matches,
    bool relay_recipients_match) noexcept
{
    return runtime_present && collector_present && generation_matches &&
           statement_matches && prepared_context_matches &&
           relay_recipients_match;
}

bool IsChainLockCollectorOnAcceptedSuccessorView(
    const pq::ChainLockScheduleConfig& schedule,
    const pq::ChainLockStatement& collector,
    const pq::ChainLockStatement& winner) noexcept
{
    const auto successor{
        pq::NextEligibleChainLockTargetHeight(schedule, winner.height)};
    return successor && collector.height == *successor &&
           collector.previous_chainlock_height == winner.height &&
           collector.previous_chainlock_hash == winner.block_hash &&
           collector.previous_btcc_cursor == winner.accepted_btcc_cursor;
}

bool ShouldConsumeChainLockStartupSlot(
    const pq::ChainLockScheduleConfig& schedule,
    int32_t startup_tip_height,
    int32_t target_height) noexcept
{
    const auto latest{pq::LatestEligibleChainLockTargetHeight(
        schedule, startup_tip_height)};
    return latest && target_height <= *latest;
}

bool IsPaymentAuditSigningHeightLive(
    const pq::PaymentAuditScheduleConfig& schedule,
    uint32_t subject_epoch,
    int32_t tip_height) noexcept
{
    const auto audit{pq::BuildPaymentAuditEpochSchedule(schedule,
                                                        subject_epoch)};
    const auto first_signing_height{
        audit ? pq::SigningHeightForTarget(schedule.chainlock,
                                           audit->seal_height)
              : std::nullopt};
    return audit && first_signing_height &&
           tip_height >= *first_signing_height &&
           tip_height < audit->carrier_end_height_exclusive;
}

bool ShouldConsumePaymentAuditStartupSlot(
    const pq::PaymentAuditScheduleConfig& schedule,
    uint32_t subject_epoch,
    int32_t startup_tip_height) noexcept
{
    const auto audit{pq::BuildPaymentAuditEpochSchedule(schedule,
                                                        subject_epoch)};
    const auto first_signing_height{
        audit ? pq::SigningHeightForTarget(schedule.chainlock,
                                           audit->seal_height)
              : std::nullopt};
    return first_signing_height &&
           startup_tip_height >= *first_signing_height;
}

CChainLocksHandler::CChainLocksHandler(CConnman& connman,
                                       PeerManager& peerman,
                                       ChainstateManager& chainman,
                                       bool rebuild_core_chainstate)
    : m_connman{connman},
      m_peerman{peerman},
      m_chainman{chainman},
      m_genesis_hash{chainman.GetConsensus().hashGenesisBlock},
      m_config{MakePQChainLockFinalityStoreConfig(chainman.GetConsensus())},
      m_quorum_build_config{
          MakePQQuorumBuildConfig(chainman.GetConsensus())},
      m_verified_payment_audit_transition_cache{
          std::make_unique<
              VerifiedPaymentAuditReceiptTransitionCache>()},
      m_verifier{GetPQChainLockVerifierThreads(GetNumCores())}
{
    if (m_config) {
        bool full_reindex{false};
        if (m_chainman.m_blockman.m_block_tree_db) {
            m_chainman.m_blockman.m_block_tree_db->ReadReindexing(
                full_reindex);
        }
        const bool reset_payment_audits{
            rebuild_core_chainstate || full_reindex};
        // Core replay cannot rediscover roster-authorization predecessors
        // from block inventory. Preserve fsynced finality and reauthenticate
        // it against the rebuilt branch.
        m_persistence = std::make_unique<pq::PQChainLockPersistence>(
            DBParams{
                .path = chainman.m_options.datadir / "llmq/pq-chainlocks",
                .cache_bytes = 4U << 20,
                .wipe_data = false,
            },
            m_genesis_hash, *m_config);
        m_pending_persisted = m_persistence->LoadBest();
        m_pending_persisted_unsealed_btcc =
            m_persistence->LoadUnsealedBTCC();
        m_pending_persisted_authorization_bases =
            m_persistence->LoadAuthorizationBases();
        m_persisted_best_auth_pending = m_pending_persisted.has_value();
        m_persisted_unsealed_auth_pending =
            m_pending_persisted_unsealed_btcc.has_value();
        m_catchup_used.store(m_persistence->HasCatchupMarker());
        const pq::BTCCPresealState loaded_preseal{
            m_persistence->LoadBTCCPresealState()};
        const pq::PaymentAuditPresealState loaded_payment_audit_preseal{
            m_persistence->LoadPaymentAuditPresealState()};
        uint64_t loaded_revision{0};
        const auto observe_revision = [&](const auto& marker) {
            if (marker) {
                loaded_revision = std::max(loaded_revision,
                                           marker->revision);
            }
        };
        observe_revision(loaded_preseal.active);
        observe_revision(loaded_preseal.prospective);
        uint64_t loaded_payment_audit_revision{0};
        const auto observe_payment_audit_revision = [&](const auto& marker) {
            if (marker) {
                loaded_payment_audit_revision = std::max(
                    loaded_payment_audit_revision, marker->revision);
            }
        };
        observe_payment_audit_revision(loaded_payment_audit_preseal.active);
        observe_payment_audit_revision(
            loaded_payment_audit_preseal.prospective);
        {
            LOCK(m_btcc_preseal_mutex);
            m_btcc_preseal_state = loaded_preseal;
            m_btcc_preseal_revision = loaded_revision;
            m_payment_audit_preseal_state =
                loaded_payment_audit_preseal;
            m_payment_audit_preseal_revision =
                loaded_payment_audit_revision;
        }
        m_store = std::make_unique<pq::ChainLockFinalityStore>(
            m_genesis_hash, *m_config,
            static_cast<const pq::ChainLockFinalityContext&>(*this),
            [this](const pq::FinalChainLock& chainlock,
                   const pq::PreparedChainLockContextPtr& context,
                   const pq::RecoveryUniverseCapsulePtr& recovery_universe) {
                std::optional<pq::PaymentAuditSealContextCapsule>
                    seal_context;
                const bool seal_context_ready{
                    pq::PaymentAuditSealContextCapsule::
                        BuildForVerifiedDurableCandidate(
                            m_genesis_hash, *m_config, chainlock,
                            context, seal_context)};
                const auto publication{seal_context_ready
                    ? BeginChainLockAuxiliarySnapshotPublication()
                    : std::nullopt};
                bool persisted{
                    publication && m_persistence &&
                    (chainlock.statement.roster_transition ==
                             pq::RosterAuthorizationTransitionKind::INITIALIZE
                         ? m_persistence->PersistInitializedBest(
                               chainlock, context, nullptr,
                               /*verified_reset=*/nullptr,
                               std::move(seal_context),
                               std::move(recovery_universe))
                         : m_persistence->PersistBest(
                               chainlock, context, nullptr,
                               std::move(seal_context),
                               std::move(recovery_universe)))};
                if (persisted) {
                    persisted =
                        CompleteChainLockAuxiliarySnapshotPublication(
                            *publication);
                }
                if (!persisted) {
                    // Stop all new signing/admission immediately. A previously
                    // durable winner, if any, remains safe to enforce.
                    m_persistence_failed.store(true);
                    DisableShareAdmission();
                }
                return persisted;
            },
            [this](const pq::FinalChainLock& chainlock,
                   const pq::PreparedChainLockContextPtr& context,
                   const pq::RecoveryUniverseCapsulePtr& recovery_universe) {
                const auto publication{
                    BeginChainLockAuxiliarySnapshotPublication()};
                bool persisted{
                    publication && m_persistence &&
                    m_persistence->PersistUnsealedBTCC(
                        chainlock, context, nullptr,
                        std::move(recovery_universe))};
                if (persisted) {
                    persisted =
                        CompleteChainLockAuxiliarySnapshotPublication(
                            *publication);
                }
                if (!persisted) {
                    m_persistence_failed.store(true);
                    DisableShareAdmission();
                }
                return persisted;
            },
            [this](const pq::FinalChainLock& chainlock,
                   const std::optional<pq::BTCCCursorReconciliationProof>&
                       btcc_cursor_reconciliation,
                   const pq::ReceiptArchiveRosterAuthorization*
                       covering_authorization,
                   const pq::PreparedChainLockContextPtr& context,
                   const pq::RecoveryUniverseCapsulePtr& recovery_universe) {
                pq::ChainLockPersistenceError persistence_error{
                    pq::ChainLockPersistenceError::NONE};
                std::optional<pq::PaymentAuditSealContextCapsule>
                    seal_context;
                const bool seal_context_ready{
                    pq::PaymentAuditSealContextCapsule::
                        BuildForVerifiedDurableCandidate(
                            m_genesis_hash, *m_config, chainlock,
                            context, seal_context)};
                const auto persist = [&] {
                    if (!seal_context_ready) return false;
                    switch (chainlock.statement.roster_transition) {
                    case pq::RosterAuthorizationTransitionKind::INITIALIZE:
                        return m_persistence->PersistInitializedBest(
                            chainlock, context, &persistence_error,
                            /*verified_reset=*/nullptr,
                            seal_context, recovery_universe);
                    case pq::RosterAuthorizationTransitionKind::RECOVER:
                        return m_persistence->PersistRecoveryCatchupBest(
                            chainlock, context, &persistence_error,
                            btcc_cursor_reconciliation,
                            covering_authorization,
                            /*verified_reset=*/nullptr,
                            seal_context, recovery_universe);
                    case pq::RosterAuthorizationTransitionKind::KEEP:
                    case pq::RosterAuthorizationTransitionKind::OBSERVE:
                    case pq::RosterAuthorizationTransitionKind::REVEAL:
                    case pq::RosterAuthorizationTransitionKind::ROTATE:
                        return m_persistence->PersistCatchupBest(
                            chainlock, context, &persistence_error,
                            btcc_cursor_reconciliation,
                            covering_authorization,
                            seal_context, recovery_universe);
                    }
                    return false;
                };
                const auto publication{
                    BeginChainLockAuxiliarySnapshotPublication()};
                bool persisted{
                    publication && m_persistence &&
                    persist()};
                if (!persisted) {
                    // A stale semantic CAS is a rejected candidate, not a
                    // failed database. Only an actual durability failure may
                    // permanently close admission until restart.
                    bool durability_failure{
                        !publication || !m_persistence ||
                        persistence_error ==
                            pq::ChainLockPersistenceError::IO_FAILURE};
                    if (!durability_failure &&
                        !CompleteChainLockAuxiliarySnapshotPublication(
                            *publication)) {
                        durability_failure = true;
                    }
                    if (durability_failure) {
                        m_persistence_failed.store(true);
                        DisableShareAdmission();
                    }
                } else {
                    m_catchup_used.store(true);
                    persisted =
                        CompleteChainLockAuxiliarySnapshotPublication(
                            *publication);
                    if (!persisted) {
                        m_persistence_failed.store(true);
                        DisableShareAdmission();
                    }
                }
                return persisted;
            },
            [this](
                const pq::FinalChainLock& chainlock,
                const pq::ReceiptArchiveRosterAuthorization& authorization,
                const pq::PreparedChainLockContextPtr& context,
                const pq::RecoveryUniverseCapsulePtr& recovery_universe) {
                const auto publication{
                    BeginChainLockAuxiliarySnapshotPublication()};
                bool persisted{
                    publication && m_persistence &&
                    m_persistence->PersistAuthorizedUnsealedBTCC(
                        chainlock, context, authorization, nullptr,
                        std::move(recovery_universe))};
                if (persisted) {
                    persisted =
                        CompleteChainLockAuxiliarySnapshotPublication(
                            *publication);
                }
                if (!persisted) {
                    m_persistence_failed.store(true);
                    DisableShareAdmission();
                }
                return persisted;
            },
            [this](
                const pq::FinalChainLock& chainlock,
                const pq::ReceiptArchiveRosterAuthorization& authorization,
                const pq::PreparedChainLockContextPtr& context,
                const pq::RecoveryUniverseCapsulePtr& recovery_universe) {
                std::optional<pq::PaymentAuditSealContextCapsule>
                    seal_context;
                const bool seal_context_ready{
                    pq::PaymentAuditSealContextCapsule::
                        BuildForVerifiedDurableCandidate(
                            m_genesis_hash, *m_config, chainlock,
                            context, seal_context)};
                const auto publication{seal_context_ready
                    ? BeginChainLockAuxiliarySnapshotPublication()
                    : std::nullopt};
                bool persisted{
                    publication && m_persistence &&
                    m_persistence->PersistBestCoveringReceiptArchive(
                        chainlock, context, authorization, nullptr,
                        std::move(seal_context),
                        std::move(recovery_universe))};
                if (persisted) {
                    persisted =
                        CompleteChainLockAuxiliarySnapshotPublication(
                            *publication);
                }
                if (!persisted) {
                    m_persistence_failed.store(true);
                    DisableShareAdmission();
                }
                return persisted;
            },
            [this](
                const pq::FinalChainLock& chainlock,
                const std::optional<pq::BTCCCursorReconciliationProof>&
                    btcc_cursor_reconciliation,
                const pq::ReceiptArchiveRosterAuthorization*
                    covering_authorization,
                const pq::PreparedChainLockContextPtr& context,
                const pq::RecoveryUniverseCapsulePtr& recovery_universe,
                const pq::VerifiedRecoveryResetPersistenceCapability&
                    verified_reset) {
                pq::ChainLockPersistenceError persistence_error{
                    pq::ChainLockPersistenceError::NONE};
                std::optional<pq::PaymentAuditSealContextCapsule>
                    seal_context;
                const bool seal_context_ready{
                    pq::PaymentAuditSealContextCapsule::
                        BuildForVerifiedDurableCandidate(
                            m_genesis_hash, *m_config, chainlock,
                            context, seal_context)};
                const auto publication{seal_context_ready
                    ? BeginChainLockAuxiliarySnapshotPublication()
                    : std::nullopt};
                bool persisted{false};
                if (publication && m_persistence) {
                    switch (chainlock.statement.roster_transition) {
                    case pq::RosterAuthorizationTransitionKind::INITIALIZE:
                        persisted = m_persistence->PersistInitializedBest(
                            chainlock, context, &persistence_error,
                            &verified_reset, seal_context,
                            recovery_universe);
                        break;
                    case pq::RosterAuthorizationTransitionKind::RECOVER:
                        persisted =
                            m_persistence->PersistRecoveryCatchupBest(
                                chainlock, context, &persistence_error,
                                btcc_cursor_reconciliation,
                                covering_authorization,
                                &verified_reset, seal_context,
                                recovery_universe);
                        break;
                    case pq::RosterAuthorizationTransitionKind::KEEP:
                    case pq::RosterAuthorizationTransitionKind::OBSERVE:
                    case pq::RosterAuthorizationTransitionKind::REVEAL:
                    case pq::RosterAuthorizationTransitionKind::ROTATE:
                        break;
                    }
                }
                if (!persisted) {
                    bool durability_failure{
                        !publication || !m_persistence ||
                        persistence_error ==
                            pq::ChainLockPersistenceError::IO_FAILURE};
                    if (!durability_failure &&
                        !CompleteChainLockAuxiliarySnapshotPublication(
                            *publication)) {
                        durability_failure = true;
                    }
                    if (durability_failure) {
                        m_persistence_failed.store(true);
                        DisableShareAdmission();
                    }
                } else {
                    if (chainlock.statement.roster_transition ==
                        pq::RosterAuthorizationTransitionKind::RECOVER) {
                        m_catchup_used.store(true);
                    }
                    persisted =
                        CompleteChainLockAuxiliarySnapshotPublication(
                            *publication);
                    if (!persisted) {
                        m_persistence_failed.store(true);
                        DisableShareAdmission();
                    }
                }
                return persisted;
            },
            [this](const pq::FinalChainLock& chainlock,
                   const pq::PreparedChainLockContextPtr& context,
                   const pq::RecoveryUniverseCapsulePtr& recovery_universe) {
                const auto publication{
                    BeginChainLockAuxiliarySnapshotPublication()};
                bool persisted{
                    publication && m_persistence &&
                    m_persistence->PersistVerifiedAuthorizationBase(
                        chainlock, context, nullptr,
                        std::move(recovery_universe))};
                if (persisted) {
                    persisted =
                        CompleteChainLockAuxiliarySnapshotPublication(
                            *publication);
                }
                if (!persisted) {
                    m_persistence_failed.store(true);
                    DisableShareAdmission();
                }
                return persisted;
            },
            [this](
                const pq::FinalChainLock& chainlock,
                const std::optional<pq::BTCCCursorReconciliationProof>&
                    btcc_cursor_reconciliation,
                const pq::ReceiptArchiveRosterAuthorization* covering_authorization,
                const pq::PreparedChainLockContextPtr& context,
                const pq::RecoveryUniverseCapsulePtr& recovery_universe,
                const pq::VerifiedRecoveryResetPersistenceCapability* verified_reset,
                const pq::VerifiedHistoricalSyncSuccessor& historical_successor,
                bool catchup) {
                pq::ChainLockPersistenceError error{pq::ChainLockPersistenceError::NONE};
                std::optional<pq::PaymentAuditSealContextCapsule> seal_context;
                if (!pq::PaymentAuditSealContextCapsule::BuildForVerifiedDurableCandidate(
                        m_genesis_hash, *m_config, chainlock, context, seal_context)) return false;
                const auto publication{BeginChainLockAuxiliarySnapshotPublication()};
                const bool persisted{publication && m_persistence &&
                    m_persistence->PersistBestAfterHistoricalSync(
                        chainlock, context, historical_successor, &error,
                        std::move(seal_context), recovery_universe,
                        btcc_cursor_reconciliation,
                        covering_authorization
                            ? std::optional<pq::ReceiptArchiveRosterAuthorization>{*covering_authorization}
                            : std::nullopt,
                        verified_reset, catchup)};
                // A stale role snapshot rejects C without making the database
                // permanently unavailable. Always close the publication epoch.
                const bool completed{publication &&
                    CompleteChainLockAuxiliarySnapshotPublication(*publication)};
                if (!completed || !m_persistence ||
                    error == pq::ChainLockPersistenceError::IO_FAILURE) {
                    m_persistence_failed.store(true);
                    DisableShareAdmission();
                }
                if (persisted && completed && catchup) m_catchup_used.store(true);
                return persisted && completed;
            });
        try {
            // Reset the archive checkpoint with Core state. Replay may fetch
            // exact witnesses or reauthenticate compact receipt history;
            // missing local staging evidence requires abstention.
            m_payment_audit_store =
                std::make_unique<pq::PaymentAuditStore>(
                    chainman.m_options.datadir /
                        "llmq/pq-payment-audits",
                    m_genesis_hash, 8U << 20, reset_payment_audits);
            // Raw recovery bytes carry no persisted replay authority. Keep
            // them across reindex so the only local proof is not discarded.
            m_payment_audit_recovery_store =
                std::make_unique<pq::PaymentAuditRecoveryStore>(
                    chainman.m_options.datadir /
                        "llmq/pq-payment-audit-recovery",
                    m_genesis_hash);
            m_payment_audit_staging_store =
                std::make_unique<pq::PaymentAuditStagingStore>(
                    chainman.m_options.datadir /
                        "llmq/pq-payment-audit-staging",
                    m_genesis_hash, 8U << 20, reset_payment_audits);
            if (!m_payment_audit_store->IsHealthy() ||
                !m_payment_audit_recovery_store->IsHealthy() ||
                !m_payment_audit_staging_store->IsHealthy()) {
                throw std::runtime_error{
                    "payment-audit database failed schema/health check"};
            }
        } catch (const std::exception& exception) {
            LogPrintf("CChainLocksHandler::%s -- unable to open the exact "
                      "payment-audit archive: %s\n",
                      __func__, exception.what());
            m_payment_audit_store.reset();
            m_payment_audit_recovery_store.reset();
            m_payment_audit_staging_store.reset();
            m_persistence_failed.store(true);
            DisableShareAdmission();
        }
    }
    // SYSCOIN: InitLLMQSystem runs under cs_main before startup pruning, and it
    // can run twice during chainstate recreation. Always restore/lower or
    // erase the named retention state so a prior handler cannot leave stale
    // floors and a live marker cannot lose rollback history.
    AssertLockHeld(cs_main);
    UpdateBTCCPresealPruneLock(m_btcc_preseal_state);
    UpdatePaymentAuditPresealPruneLock(
        m_payment_audit_preseal_state);
    UpdatePresealAuxiliaryRetention(
        m_btcc_preseal_state, m_payment_audit_preseal_state);
    UpdateDurableChainLockAuxiliaryRetention();
    if (deterministicMNManager) {
        // SYSCOIN: A recreated handler must both restore a pending durable
        // publication before startup pruning and revoke any process-local GC
        // authority until this handler reproves the exact active winner or
        // authenticated historical receipt boundary.
        m_auxiliary_history_gc_auth_gate.Stop([this] {
            return RevokeAuxiliaryHistoryGCAuthorization();
        });
        deterministicMNManager->UpdateFinalitySnapshotPublicationRetention(
            IsPersistedChainLockPending());
    }

    bool loaded_preseal{false};
    {
        LOCK(m_btcc_preseal_mutex);
        loaded_preseal = !m_btcc_preseal_state.IsEmpty() ||
                         !m_payment_audit_preseal_state.IsEmpty();
    }
    const bool loaded_payment_audit_checkpoint{
        m_payment_audit_store &&
        (m_payment_audit_store->GetPendingPruneCheckpoint().has_value() ||
         m_payment_audit_store->GetPruneCheckpoint().has_value() ||
         (deterministicMNManager &&
          deterministicMNManager
              ->GetPendingPaymentProbationGCRequest().has_value()))};
    bool loaded_persisted{false};
    {
        LOCK(m_persisted_mutex);
        loaded_persisted = m_pending_persisted.has_value() ||
                           m_pending_persisted_unsealed_btcc.has_value() ||
                           !m_pending_persisted_authorization_bases.empty() ||
                           m_persisted_best_auth_pending ||
                           m_persisted_unsealed_auth_pending ||
                           m_persisted_invalid;
    }
    const bool configured_unavailable{
        m_config &&
        (!m_persistence || !m_store || !m_payment_audit_store ||
         !m_payment_audit_staging_store || m_persistence_failed.load())};
    const bool authentication_pending{
        loaded_preseal || loaded_payment_audit_checkpoint || loaded_persisted ||
        configured_unavailable};
    const PQHistoryAuthState initial_auth_state{
        !m_config
            ? PQHistoryAuthState::READY
            : (authentication_pending ? PQHistoryAuthState::PENDING
                                      : PQHistoryAuthState::READY)};
    if (!m_chainman.PublishPQHistoryAuthState(initial_auth_state)) {
        throw std::runtime_error(
            "persisted PQ history appeared after public IBD completed");
    }
}

CChainLocksHandler::~CChainLocksHandler()
{
    Stop();
}

void CChainLocksHandler::Start()
{
    {
        LOCK(m_lifecycle_mutex);
        if (m_started || m_signer_journal_failed.load()) return;
        m_share_admission_gate.SetReady(false);
        (void)m_auxiliary_history_gc_auth_gate.Start([this] {
            return RevokeAuxiliaryHistoryGCAuthorization();
        });
        {
            LOCK(m_share_signing_mutex);
            m_signer_startup_pro_tx_hash.SetNull();
            m_signer_startup_tip_height.reset();
        }
        if (fMasternodeMode && m_config && m_quorum_build_config) {
            LOCK(m_signer_reconcile_mutex);
            const fs::path path{gArgs.GetDataDirNet() / "llmq/pq-signer-journal"};
            try {
                m_signer_journal = std::make_unique<CPQSignerJournal>(
                    path, 1 << 20, [this, path](const std::string& reason) {
                        FailSignerJournal(path, reason);
                    });
            } catch (const std::exception& exception) {
                FailSignerJournal(path, std::string{"open failed: "} + exception.what());
                m_signer_journal.reset();
                return;
            }
            if (!m_signer_journal->IsHealthy()) return;
        }
        m_started = true;
        CheckActiveState();
        while (TryImportPersistedRosterAuthorizationBase() ==
               PersistedChainLockImport::ACCEPTED) {
        }
        (void)TryImportPersistedChainLock();
        (void)TryImportPersistedUnsealedBTCC();
        MaintainHistoricalSyncRetention();
        // A successful import clears the pending gate after the first state
        // check. Enforce it before publishing authentication readiness.
        CheckActiveState();
        EnforceBestChainLock();
        MaintainPaymentAuditCheckpointGC();
        m_scheduler = std::make_unique<CScheduler>();
        CScheduler* const scheduler{m_scheduler.get()};
        m_scheduler_thread = std::make_unique<std::thread>(
            &util::TraceThread, "pqcl-schdlr",
            [scheduler] { scheduler->serviceQueue(); });
        scheduler->scheduleEvery([this]() EXCLUSIVE_LOCKS_REQUIRED(
            !cs_main, !m_chainlock_admission_mutex,
            !m_share_lifecycle_mutex, !m_pending_btcc_receipt_mutex,
            !m_pending_payment_audit_receipt_mutex,
            !m_needed_btcc_certificate_mutex, !m_btcc_preseal_mutex,
            !m_verification_mutex, !m_collector_mutex, !m_lookup_mutex,
            !m_persisted_mutex, !m_signer_reconcile_mutex) {
            while (TryImportPersistedRosterAuthorizationBase() ==
                   PersistedChainLockImport::ACCEPTED) {
            }
            (void)TryImportPersistedChainLock();
            (void)TryImportPersistedUnsealedBTCC();
            MaintainHistoricalSyncRetention();
            CheckActiveState();
            ContinueVerifiedHistoricalChainLock();
            EnforceBestChainLock();
            MaintainPaymentAuditCheckpointGC();
            const bool historical_dependency{RefreshPoWHistoricalSyncBoundary()};
            MaybeReplayBTCCPreseal();
            const bool payment_dependency{WITH_LOCK(
                m_needed_btcc_certificate_mutex,
                return m_needed_btcc_certificate &&
                    m_needed_btcc_certificate->source ==
                        NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL)};
            if (!historical_dependency || payment_dependency) {
                RequestNeededBTCCCertificate();
            }
            RequestNeededPaymentAuditCertificate();
            RetryPendingBTCCBlock();
            RequestCatchupChainLock();
            RefreshPQHistoryAuthState();
            // This private scheduler can wait for activation and validation
            // callbacks. The main validation-callback scheduler cannot.
            std::string recovery_error;
            if (!m_chainman.MaybeRecoverNEVMBlockProduction(recovery_error)) {
                LogPrint(BCLog::CHAINLOCKS, "NEVM block production recovery deferred: %s\n", recovery_error);
            } else {
                MaybePublishNEVMFinality();
            }
            MaybeRelayPaymentAuditHave();
            MaybeRetryChainLockFinalization();
            const uint64_t admission_generation{
                GetShareAdmissionGeneration()};
            if (admission_generation != 0) {
                (void)RefreshCurrentSigningContexts(
                    admission_generation);
            }
            MaybeRelayLocalChainLockShares();
            MaybeCreateAndSignChainLock();
            MaybeCreateAndSignPaymentAudit();
        }, std::chrono::seconds{5});
        {
            LOCK(m_share_lifecycle_mutex);
            m_share_admission_gate.SetReady(true);
        }
    }
    RefreshPQHistoryAuthState();
}

void CChainLocksHandler::Stop()
{
    std::unique_ptr<std::thread> thread;
    std::unique_ptr<CScheduler> scheduler;
    {
        LOCK(m_lifecycle_mutex);
        {
            LOCK(m_share_lifecycle_mutex);
            m_share_admission_gate.SetReady(false);
        }
        m_auxiliary_history_gc_auth_gate.Stop([this] {
            return RevokeAuxiliaryHistoryGCAuthorization();
        });
        m_payment_audit_candidate_metadata_cache.Clear();
        m_payment_audit_receipt_cache.Clear();
        m_verified_payment_audit_transition_cache->Clear();
        if (!m_started) return;
        m_started = false;
        scheduler = std::move(m_scheduler);
        thread = std::move(m_scheduler_thread);
        // Keep lifecycle serialization through cleanup. Otherwise a
        // concurrent Start could publish a new scheduler and journal before
        // this Stop resets the old generation's state.
        if (scheduler) scheduler->stop();
        if (thread && thread->joinable()) thread->join();
        m_chainlock_relay_cache.SetRosters(nullptr);
        {
            LOCK(m_context_build_mutex);
            m_live_signing_validation_frontier = {};
            m_live_signing_validation_examined_blocks = 0;
        }
        {
            LOCK(m_collector_mutex);
            ResetCollectors();
        }
        if (pqQuorumConnectionOverlay) pqQuorumConnectionOverlay->ClearChainLockFallback();
        {
            LOCK(m_payment_audit_mutex);
            ResetPaymentAuditRuntime();
            m_payment_audit_network_context.reset();
        }
        {
            LOCK(m_signer_reconcile_mutex);
            m_signer_journal.reset();
        }
        {
            LOCK(m_pending_btcc_receipt_mutex);
            m_pending_btcc_receipt.reset();
            m_pending_btcc_last_request = std::chrono::microseconds{0};
        }
        ClearPendingPaymentAuditDependenciesForStop();
        m_pending_verified_historical.store({});
        m_retry_pending_btcc_block.store(false);
        {
            LOCK(cs_main);
            m_historical_sync.reset();
            m_historical_sync_revalidation_input.store({});
            m_historical_sync_servable = {};
            m_historical_sync_bootstrap_servable.reset();
            m_historical_sync_requested.SetNull();
            m_catchup_candidate_hint.reset();
            m_catchup_retry_requested = false;
            m_historical_sync_last_request = std::chrono::microseconds{0};
        }
    }
}

std::optional<CChainLocksHandler::CurrentSigningContext>
CChainLocksHandler::CurrentSigningContexts::Find(
    const pq::ChainLockStatement& statement) const
{
    if (!roster_set) return std::nullopt;
    for (std::size_t i{0}; i < count; ++i) {
        if (statements[i] == statement && prepared_contexts[i] &&
            prepared_contexts[i]->Statement() == statement &&
            prepared_contexts[i]->RosterSetPtr() == roster_set) {
            return CurrentSigningContext{
                static_cast<uint8_t>(i), statement,
                roster_set->RostersPtr(),
                prepared_contexts[i]->AuthorizationMask()};
        }
    }
    return std::nullopt;
}

std::optional<CChainLocksHandler::CurrentSigningContext>
CChainLocksHandler::CurrentSigningContexts::Find(
    const uint256& statement_logical_id) const
{
    if (!roster_set) return std::nullopt;
    for (std::size_t i{0}; i < count; ++i) {
        if (prepared_contexts[i] &&
            prepared_contexts[i]->StatementLogicalId() ==
                statement_logical_id &&
            prepared_contexts[i]->Statement() == statements[i] &&
            prepared_contexts[i]->RosterSetPtr() == roster_set) {
            return CurrentSigningContext{
                static_cast<uint8_t>(i), statements[i],
                roster_set->RostersPtr(),
                prepared_contexts[i]->AuthorizationMask()};
        }
    }
    return std::nullopt;
}

void CChainLocksHandler::SetQuorumRosterCache(
    pq::FrozenQuorumRosterCachePtr cache)
{
    if (cache &&
        (!m_quorum_build_config || cache->GenesisHash() != m_genesis_hash ||
         cache->Config() != *m_quorum_build_config)) {
        throw std::invalid_argument{"mismatched PQ quorum roster cache"};
    }
    {
        LOCK(m_lookup_mutex);
        if (m_quorum_roster_source_generation ==
            std::numeric_limits<uint64_t>::max()) {
            throw std::overflow_error{
                "PQ quorum roster source generation exhausted"};
        }
        m_quorum_roster_cache = std::move(cache);
        ++m_quorum_roster_source_generation;
    }
    m_chainlock_relay_cache.SetRosters(nullptr);
    m_payment_audit_receipt_cache.Clear();
    m_verified_payment_audit_transition_cache->Clear();
}

pq::RecoveryUniverseLookup
CChainLocksHandler::GetRecoveryUniversePersistenceLookup() const
{
    if (!m_persistence) return {};
    return [this](const uint256& source_id) {
        const auto persisted{m_persistence
            ? m_persistence->LoadRecoveryUniverse(source_id)
            : nullptr};
        if (persisted) return persisted;
        const auto input{m_historical_sync_revalidation_input.load()};
        return input && input->recovery_universe &&
                input->recovery_universe->GenesisHash() == m_genesis_hash &&
                input->recovery_universe->SourceId() == source_id
            ? input->recovery_universe : nullptr;
    };
}

void CChainLocksHandler::RetainHistoricalSyncRevalidationInput(
    const HistoricalSyncAuthorization& imported)
{
    AssertLockHeld(cs_main);
    const auto& certificate{imported.base.certificate};
    const auto& boundary{imported.boundary};
    const CBlockIndex* target{certificate
        ? m_chainman.ActiveChain()[certificate->statement.height] : nullptr};
    const CBlockIndex* carrier{
        m_chainman.ActiveChain()[boundary.carrier_height]};
    if (!m_persistence || !certificate || !target || !carrier ||
        !boundary.IsStructurallyValid() ||
        certificate->statement.height != boundary.receipt.chainlock_target_height ||
        certificate->statement.block_hash != boundary.receipt.chainlock_target_hash ||
        target->GetBlockHash() != certificate->statement.block_hash ||
        certificate->GetLogicalId(m_genesis_hash) != boundary.receipt.chainlock_logical_id ||
        carrier->GetBlockHash() != boundary.carrier_hash ||
        carrier->pqBTCCReceiptLogicalId != boundary.receipt.chainlock_logical_id ||
        (target->nStatus & BLOCK_FAILED_MASK) || (carrier->nStatus & BLOCK_FAILED_MASK)) {
        m_historical_sync_revalidation_input.store({});
        UpdateDurableChainLockAuxiliaryRetention();
        return;
    }
    pq::RecoveryUniverseCapsulePtr recovery_universe;
    const auto& source{
        certificate->statement.roster_beacons.active.recovery_authority_source};
    if (!source.IsNull()) {
        // The bootstrap may own the last persisted capsule; retain its bytes
        // before revocation removes that reachability root.
        recovery_universe = GetRecoveryUniversePersistenceLookup()(
            pq::GetRecoveryUniverseSourceId(m_genesis_hash, source));
        const CBlockIndex* source_snapshot{recovery_universe
            ? target->GetAncestor(recovery_universe->SourceSnapshotHeight()) : nullptr};
        if (!source_snapshot ||
            !recovery_universe->Matches(m_genesis_hash, source, *source_snapshot)) {
            m_historical_sync_revalidation_input.store({});
            UpdateDurableChainLockAuxiliaryRetention();
            return;
        }
    }
    m_historical_sync_revalidation_input.store(
        std::make_shared<const HistoricalSyncRevalidationInput>(
            HistoricalSyncRevalidationInput{certificate, std::move(recovery_universe)}));
    UpdateDurableChainLockAuxiliaryRetention();
}

pq::FrozenQuorumRosterCachePtr
CChainLocksHandler::GetQuorumRosterCache(uint64_t* generation) const
{
    LOCK(m_lookup_mutex);
    if (generation != nullptr) {
        *generation = m_quorum_roster_source_generation;
    }
    return m_quorum_roster_cache;
}

bool CChainLocksHandler::IsQuorumRosterSourceGenerationCurrent(
    uint64_t generation) const
{
    LOCK(m_lookup_mutex);
    return generation != 0 &&
           generation == m_quorum_roster_source_generation &&
           static_cast<bool>(m_quorum_roster_cache);
}

bool CChainLocksHandler::RevokeAuxiliaryHistoryGCAuthorization()
{
    return deterministicMNManager == nullptr ||
           deterministicMNManager->UpdateAuxiliaryHistoryGCAuthorization(
               std::nullopt);
}

void CChainLocksHandler::DisableShareAdmission() noexcept
{
    m_share_admission_gate.Fail();
    m_auxiliary_history_gc_auth_gate.Fail([this] {
        return RevokeAuxiliaryHistoryGCAuthorization();
    });
}

uint64_t CChainLocksHandler::GetShareAdmissionGeneration() const noexcept
{
    return m_share_admission_gate.Acquire();
}

bool CChainLocksHandler::IsShareAdmissionGenerationCurrent(
    uint64_t generation) const noexcept
{
    return m_share_admission_gate.IsCurrent(generation);
}

bool CChainLocksHandler::IsConfiguredForVerification() const
{
    if (!m_store || !m_config || !m_quorum_build_config) return false;
    return static_cast<bool>(GetQuorumRosterCache());
}

bool CChainLocksHandler::IsChainLockVerificationAvailable() const
{
    if (!m_chainman.IsPQParticipationAllowed()) return false;
    const bool configured_and_healthy{
        m_persistence != nullptr && m_store != nullptr &&
        m_payment_audit_store != nullptr &&
        m_payment_audit_staging_store != nullptr &&
        m_payment_audit_store->IsHealthy() &&
        m_payment_audit_staging_store->IsHealthy() &&
        IsConfiguredForVerification()};
    return ShouldVerifyChainLockCertificate(
        configured_and_healthy, IsPersistedChainLockPending(),
        m_persistence_failed.load());
}

void CChainLocksHandler::FailSignerJournal(const fs::path& path, const std::string& reason)
{
    // The journal invokes this outside its own mutex, but callers can still
    // hold lifecycle/signing locks. Request shutdown without joining workers
    // or acquiring another handler lock. Never erase or recreate this state.
    if (m_signer_journal_failed.exchange(true)) return;
    m_share_admission_gate.Fail();
    const std::string message{strprintf(
        "PQ signer journal failure at %s: %s. Signing has stopped and the node "
        "must shut down. Preserve this journal; do not delete or restore it "
        "behind its signing history.", fs::PathToString(path), reason)};
    m_chainman.GetNotifications().fatalError(message, Untranslated(message));
}

bool CChainLocksHandler::ReconcileSignerJournal(const uint256& pro_tx_hash)
{
    LOCK(m_signer_reconcile_mutex);
    if (!m_signer_journal || !m_store) return true;
    // Choose the durable winner and journal owner in one lifetime scope. A
    // call after restart reconciles current accepted state into the new owner.
    const auto chainlock{m_store->GetBestRecord()};
    if (!chainlock) return true;
    return ReconcileSignerJournalLocked(pro_tx_hash, chainlock->metadata);
}

bool CChainLocksHandler::ReconcileSignerJournal(
    const uint256& pro_tx_hash,
    const pq::FinalChainLockRecordMetadata& chainlock)
{
    LOCK(m_signer_reconcile_mutex);
    return ReconcileSignerJournalLocked(pro_tx_hash, chainlock);
}

bool CChainLocksHandler::ReconcileSignerJournalLocked(
    const uint256& pro_tx_hash,
    const pq::FinalChainLockRecordMetadata& chainlock)
{
    AssertLockHeld(m_signer_reconcile_mutex);
    if (!m_signer_journal) return true;
    const PQSignerJournalResult result{
        m_signer_journal->ReconcileDurableAcceptedChainLock(
            m_genesis_hash, pro_tx_hash, chainlock)};
    switch (result.outcome) {
    case PQSignerJournalOutcome::CERTIFICATE_REPLAY:
    case PQSignerJournalOutcome::CERTIFICATE_RECORDED:
        return true;
    default:
        LogPrintf("CChainLocksHandler::%s -- durable PQ ChainLock could not "
                  "reconcile the signer journal, outcome=%u\n",
                  __func__, static_cast<uint8_t>(result.outcome));
        return false;
    }
}

bool CChainLocksHandler::InitializeSignerStartupTip(
    const uint256& local_pro_tx_hash)
{
    AssertLockHeld(m_share_signing_mutex);
    if (local_pro_tx_hash.IsNull()) return false;
    if (m_signer_startup_pro_tx_hash == local_pro_tx_hash &&
        m_signer_startup_tip_height) {
        return true;
    }
    LOCK(cs_main);
    const CBlockIndex* tip{m_chainman.ActiveTip()};
    if (tip == nullptr) return false;
    // Under the supported sequential-signer model, a target that first becomes
    // signable after this synchronized snapshot cannot have been used by the
    // prior process. Chasing later tips would burn fresh leaves indefinitely;
    // concurrent clones and rollback behind a stale/eclipsed tip still require
    // an external single-active fence.
    m_signer_startup_pro_tx_hash = local_pro_tx_hash;
    m_signer_startup_tip_height = tip->nHeight;
    LogPrint(BCLog::CHAINLOCKS,
             "CChainLocksHandler::%s -- captured PQ signer startup tip height=%d proTxHash=%s\n",
             __func__, tip->nHeight, local_pro_tx_hash.ToString());
    return true;
}

bool CChainLocksHandler::ConsumeStartupChainLockSlots(
    const pq::PreparedChainLockContext& context,
    const CurrentSigningSource& source,
    const uint256& local_pro_tx_hash)
{
    AssertLockHeld(m_share_signing_mutex);
    if (!m_signer_journal || !m_signer_startup_tip_height || !m_config ||
        !m_persistence || !m_payment_audit_store ||
        context.GenesisHash() != m_genesis_hash ||
        context.Schedule() != m_config->chainlock_schedule) {
        return false;
    }
    const auto& statement{context.Statement()};
    const auto& rosters{context.Rosters()};
    if (source.staged_recovery) {
        const auto staged{m_persistence
            ? m_persistence->LoadRosterRecoveryPrecommit()
            : std::optional<pq::RosterRecoveryPrecommit>{}};
        const auto checkpoint{m_payment_audit_store
            ? m_payment_audit_store->GetPruneCheckpoint()
            : std::optional<pq::PaymentAuditStoreCheckpoint>{}};
        const uint256 recovery_token{staged
            ? RosterRecoveryPrecommitToken(m_genesis_hash, *staged)
            : uint256{}};
        if (!staged ||
            !m_payment_audit_store ||
            !m_payment_audit_store->IsHealthy() ||
            MutableSigningContextToken(
                PaymentAuditCheckpointToken(checkpoint),
                recovery_token) !=
                source.mutable_signing_context_token ||
            statement.height !=
                staged->pending_seed.anchor_cursor.sys_height ||
            statement.block_hash !=
                staged->pending_seed.anchor_cursor.sys_hash ||
            statement.accepted_btcc_cursor !=
                staged->pending_seed.anchor_cursor ||
            statement.btcc_advance != pq::BTCCAdvance::ADVANCE ||
            !staged->pending_seed.IsReady() ||
            staged->pending_seed !=
                statement.roster_beacons.active.seeds.back() ||
            statement.roster_transition !=
                pq::RosterAuthorizationTransitionKind::INITIALIZE) {
            return false;
        }
        return true;
    }
    if (!ShouldConsumeChainLockStartupSlot(
            m_config->chainlock_schedule, *m_signer_startup_tip_height,
            statement.height)) {
        return true;
    }

    std::vector<PQSignerJournalKey> keys;
    keys.reserve(rosters.size());
    for (std::size_t slot{0}; slot < rosters.size(); ++slot) {
        if ((context.AuthorizationMask() & (uint8_t{1} << slot)) == 0) {
            continue;
        }
        const auto& roster{rosters[slot]};
        const auto leaf_index{pq::ChainLockLeafIndex(
            context.Schedule(), roster.descriptor.epoch,
            statement.height)};
        if (!leaf_index) return false;
        for (size_t member_index{0}; member_index < roster.members.size(); ++member_index) {
            const auto& member{roster.members[member_index]};
            if (member.pro_tx_hash != local_pro_tx_hash || !member.eligible ||
                !member.child_root) {
                continue;
            }
            const auto authority{pq::hidden_slot::FrozenAuthority::FromRoster(m_genesis_hash, roster, member_index)};
            if (!authority) return false;
            keys.push_back(pq::hidden_slot::JournalKey(*authority, *leaf_index, statement.height));
        }
    }
    if (!m_signer_journal->ConsumeIfAbsent(keys)) return false;
    // Repeat this for every startup-eligible context. A same-height reorg can
    // introduce a different local roster key after an earlier context had no
    // key to consume. Idempotent consumption closes that gap while allowing an
    // intact SIGNED record to replay in this scheduler pass.
    return true;
}

bool CChainLocksHandler::ConsumeStartupPaymentAuditSlots(
    const pq::PreparedPaymentAuditContext& context,
    const uint256& local_pro_tx_hash)
{
    AssertLockHeld(m_share_signing_mutex);
    if (!m_signer_journal || !m_signer_startup_tip_height || !m_config) {
        return false;
    }

    const pq::PaymentAuditScheduleConfig expected_config{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    if (context.GenesisHash() != m_genesis_hash ||
        context.Schedule() != expected_config) {
        return false;
    }
    const auto& config{context.Schedule()};
    const auto& statement{context.Statement()};
    const auto& rosters{context.Rosters()};
    const auto schedule{pq::BuildPaymentAuditEpochSchedule(
        config, statement.commitment.subject_epoch)};
    if (!schedule) return false;
    if (!ShouldConsumePaymentAuditStartupSlot(
            config, statement.commitment.subject_epoch,
            *m_signer_startup_tip_height)) {
        return true;
    }

    std::vector<PQSignerJournalKey> keys;
    keys.reserve(rosters.size());
    for (std::size_t slot{0}; slot < rosters.size(); ++slot) {
        if ((context.AuthorizationMask() & (uint8_t{1} << slot)) == 0) {
            continue;
        }
        const auto& roster{rosters[slot]};
        const auto leaf_index{context.LeafIndex(slot)};
        if (!leaf_index) return false;
        for (size_t member_index{0}; member_index < roster.members.size(); ++member_index) {
            const auto& member{roster.members[member_index]};
            if (member.pro_tx_hash != local_pro_tx_hash || !member.eligible ||
                !member.child_root) {
                continue;
            }
            const auto authority{pq::hidden_slot::FrozenAuthority::FromRoster(m_genesis_hash, roster, member_index)};
            if (!authority) return false;
            keys.push_back(pq::hidden_slot::JournalKey(*authority, *leaf_index, statement.commitment.seal_height));
        }
    }
    if (!m_signer_journal->ConsumeIfAbsent(keys)) return false;
    // Audit roster context can likewise change without advancing the schedule;
    // do not cache successful consumption across signing candidates.
    return true;
}

bool CChainLocksHandler::IsPersistedChainLockPending() const
{
    LOCK(m_persisted_mutex);
    return m_pending_persisted.has_value() ||
           m_pending_persisted_unsealed_btcc.has_value() ||
           !m_pending_persisted_authorization_bases.empty() ||
           m_persisted_invalid;
}

bool CChainLocksHandler::HasPendingPQHistoryAuthentication(bool allow_historical_prefix) const
{
    AssertLockHeld(cs_main);
    if (!m_config) return false;
    if (!m_persistence || !m_store || !m_payment_audit_store ||
        !m_payment_audit_staging_store || m_persistence_failed.load() ||
        !m_payment_audit_store->IsHealthy() ||
        !m_payment_audit_staging_store->IsHealthy()) {
        return true;
    }
    if (m_chainman.IsSnapshotActive() &&
        !m_chainman.IsSnapshotValidated()) {
        return true;
    }
    {
        LOCK(m_persisted_mutex);
        if (m_pending_persisted || m_pending_persisted_unsealed_btcc ||
            !m_pending_persisted_authorization_bases.empty() ||
            m_persisted_best_auth_pending ||
            m_persisted_unsealed_auth_pending || m_persisted_invalid) {
            return true;
        }
    }

    // Durable acceptance alone is not public authentication readiness. The
    // installed winner must connect to the current active history; a valid
    // nonconnecting certificate stays pending and is never used here to
    // authorize a side-branch transition.
    const auto accepted_best{m_store->GetBestRecord()};
    const CBlockIndex* active_tip{m_chainman.ActiveTip()};
    if (accepted_best) {
        const CBlockIndex* target{m_chainman.m_blockman.LookupBlockIndex(
            accepted_best->metadata.statement.block_hash)};
        if (target == nullptr ||
            target->nHeight != accepted_best->metadata.statement.height ||
            active_tip == nullptr || active_tip->nHeight < target->nHeight ||
            active_tip->GetAncestor(target->nHeight) != target) {
            return true;
        }
    }

    const auto pending_archive{
        m_payment_audit_store->GetPendingPruneCheckpoint()};
    const auto pending_probation{
        deterministicMNManager
            ? deterministicMNManager
                  ->GetPendingPaymentProbationGCRequest()
            : std::nullopt};
    const auto completed_archive{
        m_payment_audit_store->GetPruneCheckpoint()};
    const std::optional<pq::PaymentAuditStoreCheckpoint> checkpoint{
        pending_archive
            ? pending_archive
            : pending_probation
                  ? std::optional<pq::PaymentAuditStoreCheckpoint>{
                        pending_probation->checkpoint}
                  : completed_archive};
    if (checkpoint) {
        // The compact archive boundary is not self-authenticating. Keep IBD
        // recoverable until a still-durable active descendant certificate
        // authenticates the exact authorizer which permitted witness pruning.
        const CBlockIndex* authorizer{
            m_chainman.m_blockman.LookupBlockIndex(
                checkpoint->authorizing_target_hash)};
        if (!checkpoint->IsStructurallyValid() || authorizer == nullptr ||
            authorizer->nHeight != checkpoint->authorizing_target_height ||
            !IsPaymentAuditCheckpointAuthenticated(
                *checkpoint, *authorizer)) {
            return true;
        }
    }

    pq::BTCCPresealState btcc;
    pq::PaymentAuditPresealState payment;
    {
        LOCK(m_btcc_preseal_mutex);
        btcc = m_btcc_preseal_state;
        payment = m_payment_audit_preseal_state;
    }
    const auto terminal_on_active = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) -> const CBlockIndex* {
        if (!marker || !marker->IsStructurallyValid() ||
            active_tip == nullptr) {
            return nullptr;
        }
        const CBlockIndex* terminal{
            m_chainman.m_blockman.LookupBlockIndex(
                marker->terminal_carrier_hash)};
        return terminal != nullptr &&
                       terminal->nHeight == marker->terminal_carrier_height &&
                       active_tip->nHeight >= terminal->nHeight &&
                       active_tip->GetAncestor(terminal->nHeight) == terminal
                   ? terminal
                   : nullptr;
    };
    const auto btcc_unresolved = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!marker) return false;
        const CBlockIndex* terminal{terminal_on_active(marker)};
        if (terminal == nullptr) return true;
        if (allow_historical_prefix && IsPoWHistoricalPrefixCovered(*terminal)) return false;
        return !IsBTCCPrefixAuthenticated(*terminal) &&
               CheckBTCCReceiptCertificate(marker->terminal_receipt,
                                           *terminal) !=
                   BTCCReceiptCertificateStatus::VERIFIED;
    };
    const auto payment_unresolved = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!marker) return false;
        const CBlockIndex* terminal{terminal_on_active(marker)};
        return terminal == nullptr ||
               (!(allow_historical_prefix && IsPoWHistoricalPrefixCovered(*terminal)) &&
                !IsPaymentAuditPrefixAuthenticated(*terminal));
    };
    return btcc_unresolved(btcc.active) ||
           btcc_unresolved(btcc.prospective) ||
           payment_unresolved(payment.active) ||
           payment_unresolved(payment.prospective);
}

void CChainLocksHandler::RefreshPQHistoryAuthState()
{
    bool pending{true};
    bool resume_participation{false};
    {
        LOCK(cs_main);
        // Scheduler and validation callbacks may observe revocation in either order.
        RevokeReorgedHistoricalSyncAuthorizationLocked();
        if (!RepairReorgedBTCCPresealTerminals()) {
            // Preserve the durable boundary while its local reconstruction
            // inputs are unavailable. A retry must not reopen the IBD latch
            // or turn a recoverable marker repair into a terminal failure.
            m_btcc_preseal_repair_pending.store(true);
            while (!m_share_admission_gate.TryPublishEnabled(
                m_share_admission_gate.Observe(), false)) {}
            (void)m_auxiliary_history_gc_auth_gate.SetHealthy(false, [this] {
                return RevokeAuxiliaryHistoryGCAuthorization();
            });
            return;
        }
        resume_participation = m_btcc_preseal_repair_pending.exchange(false);
        pending = HasPendingPQHistoryAuthentication();
        if (!m_chainman.PublishPQHistoryAuthState(
                pending ? PQHistoryAuthState::PENDING
                        : PQHistoryAuthState::READY)) {
            DisableShareAdmission();
            m_enforced.store(false);
            m_chainman.GetNotifications().fatalError(
                "PQ history authentication appeared after public IBD "
                "completed");
            return;
        }
        if (!pending) {
            resume_participation =
                m_historical_sync_reauthentication_pending.exchange(false) ||
                resume_participation;
        }
    }
    if (resume_participation) CheckActiveState();
    if (!pending) {
        const bool completed_before{
            m_chainman.HasCompletedInitialBlockDownload()};
        m_chainman.MaybeCompleteInitialBlockDownload();
        if (completed_before) {
            (void)m_chainman.MaybeStartNEVMNetwork();
        }
    }
}

void CChainLocksHandler::QuarantineInvalidPersistedChainLock(
    const std::string& reason)
{
    bool notify{false};
    {
        LOCK(m_persisted_mutex);
        if (!m_persisted_invalid) {
            m_persisted_invalid = true;
            notify = true;
        }
    }
    DisableShareAdmission();
    m_enforced.store(false);
    if (!notify) return;

    const std::string message{strprintf(
        "Persisted PQ ChainLock is definitively invalid (%s); the node is "
        "quarantined and must not continue without resolving its durable "
        "finality state",
        reason)};
    LogPrintf("CChainLocksHandler::%s -- %s\n", __func__, message);
    m_chainman.GetNotifications().fatalError(message);
}

void CChainLocksHandler::RefreshHistoricalSyncServableRecords()
{
    AssertLockHeld(cs_main);
    m_historical_sync_servable = {};
    m_historical_sync_bootstrap_servable.reset();
    if (!m_persistence) return;
    const auto serving{m_persistence->LoadHistoricalSyncBoundaries()};
    for (std::size_t i{0}; i < serving.size(); ++i) {
        m_historical_sync_servable[i] = pq::ServableChainLock::FromCertificate(
            m_genesis_hash, std::make_shared<const pq::FinalChainLock>(serving[i].record.ChainLock()));
    }
    if (const auto bootstrap{m_persistence->LoadHistoricalSyncBootstrap()}) {
        m_historical_sync_bootstrap_servable = pq::ServableChainLock::FromCertificate(
            m_genesis_hash, std::make_shared<const pq::FinalChainLock>(bootstrap->record.ChainLock()));
    }
}

std::optional<pq::ServableChainLock> CChainLocksHandler::FindServableChainLock(
    const uint256& logical_id, const uint256& witness_id) const
{
    if (!m_store || logical_id.IsNull()) return std::nullopt;
    if (auto record{m_store->GetServableRecord(logical_id, witness_id)}) return record;
    const auto matches = [&](const std::optional<pq::ServableChainLock>& record) {
        return record && record->logical_id == logical_id &&
               (witness_id.IsNull() || record->witness_id == witness_id);
    };
    LOCK(cs_main);
    if (matches(m_historical_sync_bootstrap_servable)) return m_historical_sync_bootstrap_servable;
    for (const auto& record : m_historical_sync_servable) {
        if (matches(record)) return record;
    }
    return std::nullopt;
}

bool CChainLocksHandler::AlreadyHave(const uint256& logical_id) const
{
    return FindServableChainLock(logical_id).has_value();
}

bool CChainLocksHandler::GetChainLockByHash(const uint256& logical_id,
                                            CChainLockSig& result) const
{
    const auto found{FindServableChainLock(logical_id)};
    if (!found) return false;
    result = *found->chainlock;
    return true;
}

std::optional<pq::ChainLockAnnouncement> CChainLocksHandler::GetRelayAnnouncement(const uint256& logical_id) const
{
    if (!m_chainman.IsPQParticipationAllowed()) return std::nullopt;
    const auto found{FindServableChainLock(logical_id)};
    if (!found) return std::nullopt;
    return pq::ChainLockAnnouncement::FromFull(*found->chainlock, found->logical_id, found->witness_id);
}

CChainLockSigCPtr CChainLocksHandler::GetServableChainLock(const uint256& logical_id, const uint256& witness_id) const
{
    if (!m_chainman.IsPQParticipationAllowed() || witness_id.IsNull()) return nullptr;
    const auto found{FindServableChainLock(logical_id, witness_id)};
    return found ? found->chainlock : nullptr;
}

CChainLockSigCPtr CChainLocksHandler::GetMostRecentChainLock() const
{
    return GetBestChainLock();
}

CChainLockSigCPtr CChainLocksHandler::GetBestChainLock() const
{
    return m_chainman.IsPQParticipationAllowed() && m_store
        ? m_store->GetBest()
        : nullptr;
}

pq::ChainLockRelayAvailability CChainLocksHandler::GetRelayRosterAvailability(bool for_signing_peer) const
{
    return m_chainlock_relay_cache.Availability(for_signing_peer);
}

std::optional<pq::ChildRelayDescriptor> CChainLocksHandler::GetRelayDescriptor(
    const uint256& roster_id, uint16_t member) const
{
    return m_chainlock_relay_cache.Get(roster_id, member);
}

pq::RelayDescriptorAdmission CChainLocksHandler::AcceptRelayDescriptor(
    const uint256& roster_id, uint16_t member, const pq::ChildRelayDescriptor& descriptor)
{
    return m_chainlock_relay_cache.Accept(roster_id, member, descriptor);
}

std::shared_ptr<const pq::ChainLockRelaySnapshot> CChainLocksHandler::GetRelaySnapshot(const pq::ChainLockAnnouncement* offer) const
{
    return m_chainlock_relay_cache.Snapshot(offer, m_config ? &m_config->chainlock_schedule : nullptr);
}

std::shared_ptr<const pq::PartialChainLockPlan> CChainLocksHandler::GetPartialRelayPlan(
    const pq::ChainLockAnnouncement& offer) const
{
    LOCK(m_collector_mutex);
    for (const auto& collector : m_collectors) {
        if (collector && collector->GetPreparedContext()->StatementLogicalId() == offer.logical_id) {
            return collector->GetPartialRelayPlan(offer);
        }
    }
    return {};
}

bool CChainLocksHandler::ExpandRelayChainLock(
    const pq::ChainLockRelaySnapshot& snapshot, const pq::CompactFinalChainLock& compact, pq::FinalChainLock& full) const
{
    return m_config && snapshot.Expand(m_config->chainlock_schedule, compact, full);
}

pq::VerifiedRosterSetPtr
CChainLocksHandler::GetVerifiedRosterSetForAccepted(
    const pq::FinalChainLock& accepted,
    int32_t target_height,
    const CBlockIndex& target,
    pq::QuorumBuildError* error) const
{
    if (error != nullptr) *error = pq::QuorumBuildError::NONE;
    const auto best{m_store ? m_store->GetBestRecord()
                            : std::nullopt};
    const auto context{best ? best->verification_context
                            : pq::PreparedChainLockContextPtr{}};
    if (!m_config || !best || !best->certificate ||
        *best->certificate != accepted || !context ||
        context->Statement() != accepted.statement ||
        target_height != target.nHeight ||
        target_height < accepted.statement.height) {
        if (error != nullptr) *error = pq::QuorumBuildError::INVALID_ARGUMENT;
        return nullptr;
    }
    const CBlockIndex* accepted_index{
        target.GetAncestor(accepted.statement.height)};
    const auto active_epochs{pq::ActiveEpochsAtHeight(
        m_config->chainlock_schedule, target_height)};
    if (accepted_index == nullptr ||
        accepted_index->GetBlockHash() != accepted.statement.block_hash ||
        !active_epochs ||
        !accepted.statement.roster_beacons.active.IsForNewestEpoch(
            active_epochs->back().epoch)) {
        if (error != nullptr) {
            *error = pq::QuorumBuildError::MISSING_BRANCH_ANCESTOR;
        }
        return nullptr;
    }
    for (std::size_t slot{0}; slot < pq::ACTIVE_QUORUMS; ++slot) {
        const auto& descriptor{context->Rosters()[slot].descriptor};
        const CBlockIndex* base{target.GetAncestor(
            (*active_epochs)[slot].base_height)};
        if (descriptor.epoch != (*active_epochs)[slot].epoch ||
            descriptor.base_height != (*active_epochs)[slot].base_height ||
            base == nullptr || descriptor.base_hash != base->GetBlockHash()) {
            if (error != nullptr) {
                *error = pq::QuorumBuildError::INVALID_FROZEN_ROSTER;
            }
            return nullptr;
        }
    }
    return context->RosterSetPtr();
}

std::size_t CChainLocksHandler::GetPaymentAuditRuntimePinnedBytes() const
{
    LOCK(m_payment_audit_mutex);
    std::size_t bytes{memusage::DynamicUsage(
        m_payment_audit_supplied_to_peer)};
    for (const auto& [peer, supplied] :
         m_payment_audit_supplied_to_peer) {
        (void)peer;
        bytes += memusage::DynamicUsage(supplied);
    }

    std::set<const pq::FrozenQuorumRosters*> counted_rosters;
    std::set<const pq::VerifiedRosterSet*> counted_roster_sets;
    std::set<const pq::PreparedChainLockContext*> counted_chain_contexts;
    std::set<const pq::PreparedPaymentAuditContext*> counted_audit_contexts;
    const auto add_roster = [&](const pq::FrozenQuorumRostersPtr& rosters) {
        if (rosters && counted_rosters.insert(rosters.get()).second) {
            bytes += sizeof(pq::FrozenQuorumRosters);
        }
    };
    const auto add_chain_context = [&](
        const pq::PreparedChainLockContextPtr& context) {
        if (!context ||
            !counted_chain_contexts.insert(context.get()).second) {
            return;
        }
        bytes += sizeof(pq::PreparedChainLockContext);
        if (counted_roster_sets.insert(context->RosterSetPtr().get()).second) {
            bytes += sizeof(pq::VerifiedRosterSet);
        }
        add_roster(context->RostersPtr());
    };
    const auto add_audit_context = [&](
        const pq::PreparedPaymentAuditContextPtr& context) {
        if (!context ||
            !counted_audit_contexts.insert(context.get()).second) {
            return;
        }
        bytes += sizeof(pq::PreparedPaymentAuditContext);
        add_chain_context(context->SealContextPtr());
    };

    if (m_payment_audit_runtime) {
        const auto& runtime{*m_payment_audit_runtime};
        bytes += sizeof(PaymentAuditResponseRuntime);
        add_roster(runtime.signing_rosters);
        if (runtime.relay_plan) {
            bytes += sizeof(PQRelayPlan) +
                     memusage::DynamicUsage(
                         runtime.relay_plan->authorized_recipients) +
                     memusage::DynamicUsage(
                         runtime.relay_plan->relay_members);
        }
        if (runtime.seal_chainlock) {
            bytes += memusage::DynamicUsage(
                runtime.seal_chainlock->signatures);
        }
        if (runtime.collector) {
            bytes += runtime.collector->MemoryUsage();
            add_audit_context(runtime.collector->GetPreparedContext());
        }
        if (runtime.finalized && runtime.finalized->proof) {
            bytes += sizeof(pq::CollectedPaymentAuditFinalization) +
                     memusage::DynamicUsage(
                         runtime.finalized->proof->Certificate()
                             .report_witnesses);
            add_audit_context(runtime.finalized->proof->ContextPtr());
        }
    }

    if (m_payment_audit_network_context) {
        bytes += sizeof(PaymentAuditNetworkContext) +
                 memusage::DynamicUsage(
                     m_payment_audit_network_context->rows);
        for (const auto& row : m_payment_audit_network_context->rows) {
            add_chain_context(row.response_context);
            bytes += memusage::DynamicUsage(row.active_relays);
            if (row.relay_plan) {
                bytes += sizeof(PQRelayPlan) +
                         memusage::DynamicUsage(
                             row.relay_plan->authorized_recipients) +
                         memusage::DynamicUsage(
                             row.relay_plan->relay_members);
            }
        }
    }
    return bytes;
}

const CBlockIndex* CChainLocksHandler::GetBestChainLockIndex() const
{
    if (!m_chainman.IsPQParticipationAllowed()) return nullptr;
    const auto best{m_store ? m_store->GetBestRecord() : std::nullopt};
    if (!best) return nullptr;
    LOCK(cs_main);
    const CBlockIndex* index{
        m_chainman.m_blockman.LookupBlockIndex(
            best->metadata.statement.block_hash)};
    return index != nullptr &&
            index->nHeight == best->metadata.statement.height
        ? index
        : nullptr;
}

std::optional<evo::AuxiliaryHistoryGCBlockIdentity>
CChainLocksHandler::GetDurableFinalityTargetForStartup() const
{
    if (!ShouldExposeDurableFinalityRecoveryMetadata(
            m_config.has_value(), m_persistence != nullptr,
            m_persistence_failed.load())) {
        return std::nullopt;
    }
    try {
        const auto best{m_persistence->GetFinalityState().best};
        if (!best || !best->IsInternallyConsistent(m_genesis_hash)) {
            return std::nullopt;
        }
        return evo::AuxiliaryHistoryGCBlockIdentity{
            best->statement.height, best->statement.block_hash};
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

bool CChainLocksHandler::GetDurableFinalityRecoveryFloor(
    const CBlockIndex*& active_floor,
    const CBlockIndex*& durable_target,
    std::string& error,
    DurableFinalityRecoveryMode mode,
    bool* replay_target_pending) const
{
    AssertLockHeld(cs_main);
    active_floor = nullptr;
    durable_target = nullptr;
    error.clear();
    if (replay_target_pending != nullptr) {
        *replay_target_pending = false;
    }
    try {
        if (m_config &&
            (!m_persistence || !m_payment_audit_store ||
             m_persistence_failed.load())) {
            error = "configured finality persistence is unavailable while "
                    "resolving the durable recovery floor";
            return false;
        }
        if (m_payment_audit_store &&
            !m_payment_audit_store->IsHealthy()) {
            error = "payment-audit archive is unhealthy while resolving the "
                    "durable finality recovery floor";
            return false;
        }
        const auto durable{m_persistence
                               ? m_persistence->GetFinalityState().best
                               : std::nullopt};
        const auto checkpoint{m_payment_audit_store
                                  ? m_payment_audit_store->GetPruneCheckpoint()
                                  : std::nullopt};
        if (m_payment_audit_store &&
            !m_payment_audit_store->IsHealthy()) {
            error = "payment-audit archive failed while reading the durable "
                    "finality recovery floor";
            return false;
        }
        if (!durable) {
            if (checkpoint) {
                error = "payment-audit checkpoint exists without its durable "
                        "authorizing ChainLock";
                return false;
            }
            return true;
        }
        if (!durable->IsInternallyConsistent(m_genesis_hash)) {
            error = "durable ChainLock recovery floor is malformed";
            return false;
        }
        if (checkpoint && !checkpoint->IsStructurallyValid()) {
            error = "durable payment-audit checkpoint is malformed";
            return false;
        }

        const CBlockIndex* target{m_chainman.m_blockman.LookupBlockIndex(
            durable->statement.block_hash)};
        const CBlockIndex* active_tip{m_chainman.ActiveTip()};
        const bool activation_replay{
            mode == DurableFinalityRecoveryMode::ACTIVATION_REPLAY &&
            !checkpoint};
        if (target == nullptr) {
            if (activation_replay && node::fReindex.load() &&
                replay_target_pending != nullptr) {
                *replay_target_pending = true;
                return true;
            }
            error = "durable ChainLock recovery target is unavailable or "
                    "not fully validated";
            return false;
        }
        const bool fully_validated{
            target->IsValid(BLOCK_VALID_SCRIPTS)};
        const bool provisional_replay_target{
            activation_replay &&
            (target->nStatus & BLOCK_HAVE_DATA) &&
            target->IsValid(BLOCK_VALID_TRANSACTIONS) &&
            target->HaveNumChainTxs()};
        if (target->nHeight != durable->statement.height ||
            (target->nStatus & BLOCK_FAILED_MASK) ||
            target->IsAssumedValid() ||
            (!fully_validated && !provisional_replay_target)) {
            error = "durable ChainLock recovery target is unavailable or "
                    "not fully validated";
            return false;
        }
        if (active_tip == nullptr) {
            // Chainstate-only rebuild retains this validated target. Establish
            // only genesis before resolving its active-chain ancestry floor.
            if (!checkpoint && replay_target_pending != nullptr) {
                *replay_target_pending = true;
                return true;
            }
            error = "durable ChainLock recovery target has no active chain";
            return false;
        }
        const CBlockIndex* resolved_active_floor{
            m_chainman.ActiveChain().Contains(target)
                ? target
                : LastCommonAncestor(active_tip, target)};
        if (resolved_active_floor == nullptr ||
            !m_chainman.ActiveChain().Contains(resolved_active_floor)) {
            error = "durable ChainLock recovery target has no active-chain "
                    "fork";
            return false;
        }
        if (checkpoint) {
            const CBlockIndex* authorizer{
                m_chainman.m_blockman.LookupBlockIndex(
                    checkpoint->authorizing_target_hash)};
            const CBlockIndex* covered{
                m_chainman.m_blockman.LookupBlockIndex(
                    checkpoint->covered_through_hash)};
            const auto authorizer_receipt{
                authorizer == nullptr
                    ? std::optional<pq::PaymentAuditReceiptState>{}
                    : IndexedPaymentAuditReceiptState(*authorizer)};
            const bool durable_is_authorizer{
                target == authorizer};
            if (authorizer == nullptr ||
                authorizer->nHeight !=
                    checkpoint->authorizing_target_height ||
                (authorizer->nStatus & BLOCK_FAILED_MASK) ||
                authorizer->IsAssumedValid() ||
                !authorizer->IsValid(BLOCK_VALID_SCRIPTS) ||
                !HasFullReceiptIndexProvenance(*authorizer) ||
                !m_chainman.ActiveChain().Contains(authorizer) ||
                covered == nullptr ||
                covered->nHeight != checkpoint->covered_through_height ||
                authorizer->nHeight < covered->nHeight ||
                authorizer->GetAncestor(covered->nHeight) != covered ||
                !authorizer_receipt ||
                *authorizer_receipt !=
                    checkpoint->authenticated_receipt_state ||
                authorizer->pqPaymentProbationStateHash !=
                    checkpoint->authenticated_probation_state_hash ||
                target->nHeight < authorizer->nHeight ||
                target->GetAncestor(authorizer->nHeight) != authorizer ||
                resolved_active_floor->nHeight < authorizer->nHeight ||
                resolved_active_floor->GetAncestor(authorizer->nHeight) !=
                    authorizer ||
                (durable_is_authorizer &&
                 (durable->logical_id !=
                      checkpoint->authorizing_chainlock_logical_id ||
                  durable->witness_id !=
                      checkpoint->authorizing_chainlock_witness_id))) {
                error = "payment-audit checkpoint is not authorized by the "
                        "durable winner's active-chain ancestry";
                return false;
            }
        }
        active_floor = resolved_active_floor;
        durable_target = target;
        return true;
    } catch (const std::exception& exception) {
        error = strprintf("durable finality recovery floor unavailable: %s",
                          exception.what());
        return false;
    }
}

bool CChainLocksHandler::GetRecentChainLockByHeight(
    int32_t height, CChainLockSig& result) const
{
    if (!m_store) return false;
    const auto found{m_store->GetByHeight(height)};
    if (!found) return false;
    result = *found;
    return true;
}

bool CChainLocksHandler::AlreadyHavePaymentAudit(
    const uint256& witness_id) const
{
    if (witness_id.IsNull()) return false;
    if (m_payment_audit_store && m_payment_audit_store->Has(witness_id)) return true;
    if (!m_payment_audit_recovery_store || !m_payment_audit_recovery_store->Has(witness_id)) {
        return false;
    }
    // Raw bytes are served independently, but cannot suppress an unresolved
    // receipt's ordinary download after a reorg or before base sync completes.
    // The scheduler separately attempts full historical revalidation locally.
    LOCK(m_pending_payment_audit_receipt_mutex);
    return !m_pending_payment_audit_receipt ||
        m_pending_payment_audit_receipt->receipt.audit_witness_id != witness_id;
}

bool CChainLocksHandler::GetPaymentAuditByHash(
    const uint256& witness_id, pq::FinalPaymentAudit& result) const
{
    if (witness_id.IsNull()) return false;
    if (m_payment_audit_store) {
        if (const auto found{m_payment_audit_store->Get(witness_id)}) {
            result = *found;
            return true;
        }
    }
    if (m_payment_audit_recovery_store) {
        if (const auto found{m_payment_audit_recovery_store->GetRaw(witness_id)}) {
            result = found->audit;
            return true;
        }
    }
    return false;
}

CChainLocksHandler::PaymentAuditReceiptCertificateStatus
CChainLocksHandler::ClassifyPaymentAuditArchiveRead(
    bool store_available, bool healthy_before_read,
    bool witness_found, bool healthy_after_read) noexcept
{
    if (!store_available) {
        return PaymentAuditReceiptCertificateStatus::UNAVAILABLE;
    }
    if (!healthy_before_read || !healthy_after_read) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    return witness_found
        ? PaymentAuditReceiptCertificateStatus::VERIFIED
        : PaymentAuditReceiptCertificateStatus::MISSING;
}

CChainLocksHandler::PaymentAuditReceiptCertificateStatus
CChainLocksHandler::ClassifyPaymentAuditArchiveMutation(
    pq::PaymentAuditStoreResult result) noexcept
{
    switch (result) {
    case pq::PaymentAuditStoreResult::ACCEPTED:
    case pq::PaymentAuditStoreResult::DUPLICATE_WITNESS:
        return PaymentAuditReceiptCertificateStatus::VERIFIED;
    case pq::PaymentAuditStoreResult::INVALID:
    case pq::PaymentAuditStoreResult::LIVE_CANDIDATE_SLOT_FULL:
    case pq::PaymentAuditStoreResult::CORRUPT:
    case pq::PaymentAuditStoreResult::DATABASE_ERROR:
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
}

bool CChainLocksHandler::IsPaymentAuditLocalRosterBuildError(
    pq::QuorumBuildError error) noexcept
{
    switch (error) {
    case pq::QuorumBuildError::INVALID_MASTERNODE_STATE:
    case pq::QuorumBuildError::INVALID_OPERATOR_STATE:
    case pq::QuorumBuildError::DUPLICATE_OPERATOR_STATE:
    case pq::QuorumBuildError::OPERATOR_STATE_SNAPSHOT_MISMATCH:
    case pq::QuorumBuildError::SNAPSHOT_LOOKUP_FAILED:
    case pq::QuorumBuildError::SNAPSHOT_MISMATCH:
    case pq::QuorumBuildError::MISSING_BRANCH_ANCESTOR:
    case pq::QuorumBuildError::INVALID_FROZEN_ROSTER:
        return true;
    default:
        return false;
    }
}

CChainLocksHandler::PaymentAuditReceiptCertificateStatus
CChainLocksHandler::PinPaymentAuditReceiptCertificate(
    uint32_t epoch, const uint256& witness_id)
{
    if (!m_chainman.IsPQParticipationAllowed()) {
        return PaymentAuditReceiptCertificateStatus::UNAVAILABLE;
    }
    if (witness_id.IsNull()) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (!m_payment_audit_store) {
        return PaymentAuditReceiptCertificateStatus::UNAVAILABLE;
    }
    if (!m_payment_audit_store->IsHealthy()) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    const auto result{m_payment_audit_store->PinReferencedWitness(
        epoch, witness_id)};
    return ClassifyPaymentAuditArchiveMutation(result);
}

pq::PaymentAuditReceipt
CChainLocksHandler::GetPaymentAuditReceiptForCarrier(
    int32_t carrier_height,
    const CBlockIndex& carrier_parent) const
{
    AssertLockHeld(cs_main);
    pq::PaymentAuditReceipt null_receipt;
    if (IsPaymentAuditPresealActive()) return null_receipt;
    if (!m_payment_audit_store || !m_config || !deterministicMNManager ||
        (carrier_parent.nStatus & BLOCK_FAILED_MASK) ||
        (m_chainman.IsSnapshotActive() && !m_chainman.IsSnapshotValidated()) ||
        carrier_parent.nHeight + 1 != carrier_height) {
        return null_receipt;
    }
    const pq::PaymentAuditScheduleConfig schedule_config{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    const auto epoch{
        pq::PaymentAuditReceiptSlotEpoch(schedule_config, carrier_height)};
    if (!epoch) return null_receipt;
    const auto window{pq::BuildPaymentAuditCarrierWindow(
        schedule_config, *epoch)};
    if (!window || !window->Contains(carrier_height)) {
        return null_receipt;
    }

    const auto observed_revision{
        m_payment_audit_store->ObserveCandidateRevision()};
    if (!observed_revision) return null_receipt;
    uint64_t roster_generation{0};
    if (!GetQuorumRosterCache(&roster_generation)) return null_receipt;
    const auto finality_revision = [&]() -> std::optional<uint64_t> {
        if (!m_store) return std::nullopt;
        return m_store->ObserveState().state_revision;
    };
    PaymentAuditReceiptCache::Key cache_key{
        carrier_parent.GetBlockHash(), carrier_parent.nHeight,
        carrier_parent.pqPaymentProbationStateHash, carrier_height, *epoch,
        *observed_revision, m_chainman.GetPQProvenanceRevocationRevision(),
        roster_generation, deterministicMNManager->PaymentProbationStateViewGeneration(),
        finality_revision()};
    // Index provenance is stable under cs_main. A newly installed winner can
    // also change the seal's predecessor check while these sources are consulted.
    const auto sources_current = [&] {
        return m_payment_audit_store->IsCandidateRevisionCurrent(cache_key.archive_revision) &&
               IsQuorumRosterSourceGenerationCurrent(cache_key.roster_generation) &&
               deterministicMNManager->PaymentProbationStateViewGeneration() == cache_key.probation_generation &&
               finality_revision() == cache_key.finality_revision;
    };
    if (const auto cached{
            m_payment_audit_receipt_cache.Get(cache_key)}) {
        return sources_current() ? *cached : null_receipt;
    }

    const auto candidates{
        m_payment_audit_candidate_metadata_cache.GetOrBuild(
            *m_payment_audit_store, m_genesis_hash, *epoch)};
    if (!candidates || candidates->epoch != *epoch ||
        candidates->candidate_revision == 0) {
        return null_receipt;
    }
    cache_key.archive_revision = candidates->candidate_revision;
    if (const auto cached{
            m_payment_audit_receipt_cache.Get(cache_key)}) {
        return sources_current() ? *cached : null_receipt;
    }

    for (const auto& candidate : candidates->ordered_candidates) {
        const auto stored{
            m_payment_audit_store->GetVerifiedWithCandidateRevision(
                candidate.witness_id)};
        if (!stored ||
            stored->Revision() != candidates->candidate_revision) {
            return null_receipt;
        }
        const auto& audit{stored->Audit()};
        const auto& statement{audit.statement};
        const auto classification{pq::ClassifyPaymentAuditReports(audit)};
        if (!classification || stored->LogicalId() != candidate.logical_id ||
            stored->WitnessId() != candidate.witness_id ||
            statement != candidate.statement ||
            pq::GetPaymentAuditCommitmentHash(
                m_genesis_hash, statement.commitment) !=
                candidate.commitment_hash ||
            pq::GetPaymentAuditResultHash(
                m_genesis_hash, audit, *classification) !=
                candidate.result_hash ||
            classification->online_members != candidate.online_members) {
            return null_receipt;
        }
        if (statement.commitment.seed.epoch != *epoch) continue;
        const CBlockIndex* seal{carrier_parent.GetAncestor(
            statement.commitment.seal_height)};
        if (seal == nullptr ||
            seal->GetBlockHash() !=
                statement.seal_statement.block_hash ||
            statement.commitment.previous_probation_state_hash !=
                carrier_parent.pqPaymentProbationStateHash) {
            continue;
        }
        if (candidate.logical_id.IsNull() || candidate.witness_id.IsNull() ||
            candidate.commitment_hash.IsNull() ||
            candidate.result_hash.IsNull()) {
            continue;
        }
        pq::FrozenQuorumRoster subject;
        uint64_t roster_source_generation{0};
        int32_t reconstruction_floor{-1};
        const auto replay_status{BuildStoredVerifiedPaymentAuditSubject(
            *stored, carrier_parent, carrier_height, subject,
            roster_source_generation, reconstruction_floor)};
        if (replay_status ==
            PaymentAuditReceiptCertificateStatus::INVALID) {
            continue;
        }
        if (replay_status !=
            PaymentAuditReceiptCertificateStatus::VERIFIED) {
            return null_receipt;
        }
        const pq::RosterBeaconSeed* subject_beacon{
            pq::FindRosterBeaconSeed(
                statement.seal_statement.roster_beacons.active,
                *epoch)};
        if (subject_beacon == nullptr) continue;
        const auto transition{DerivePaymentAuditProbationTransition(
            statement.commitment, subject, carrier_parent, carrier_height,
            candidate.result_hash, classification->online_members)};
        if (!transition || transition->ProvenanceGeneration() != cache_key.probation_generation ||
            roster_source_generation != cache_key.roster_generation) {
            continue;
        }
        const pq::PaymentAuditReceipt receipt{
            pq::PAYMENT_AUDIT_RECEIPT_VERSION,
            1,
            *epoch,
            statement.commitment.seal_height,
            statement.seal_statement.block_hash,
            carrier_height,
            candidate.logical_id,
            candidate.witness_id,
            candidate.commitment_hash,
            candidate.result_hash,
            transition->Result().StateHash(),
            *subject_beacon,
            candidate.online_members};
        if (!sources_current()) return null_receipt;
        const auto published{
            m_payment_audit_receipt_cache.Publish(cache_key, receipt)};
        if (!published || !sources_current()) return null_receipt;
        return *published;
    }
    return null_receipt;
}

CChainLocksHandler::PaymentAuditReceiptCertificateStatus
CChainLocksHandler::BuildStoredVerifiedPaymentAuditSubject(
    const pq::StoredVerifiedPaymentAudit& stored,
    const CBlockIndex& carrier_parent,
    int32_t carrier_height,
    pq::FrozenQuorumRoster& subject,
    uint64_t& roster_source_generation,
    int32_t& reconstruction_floor) const
{
    AssertLockHeld(cs_main);
    subject = {};
    roster_source_generation = 0;
    reconstruction_floor = -1;
    if (!m_config || !m_quorum_build_config) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }

    const auto& audit{stored.Audit()};
    const auto& statement{audit.statement};
    if (stored.Revision() == 0 || stored.LogicalId().IsNull() ||
        stored.WitnessId().IsNull() || !audit.IsStructurallyValid() ||
        audit.GetLogicalId(m_genesis_hash) != stored.LogicalId() ||
        audit.GetWitnessId(m_genesis_hash) != stored.WitnessId() ||
        !pq::IsSigningRosterAuthorizationMask(
            stored.AuthorizationMask()) ||
        (audit.selected_quorum_mask &
         static_cast<uint8_t>(~stored.AuthorizationMask())) != 0) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    if (carrier_height < 0 || carrier_parent.nHeight < 0 ||
        static_cast<int64_t>(carrier_parent.nHeight) + 1 !=
            carrier_height ||
        (carrier_parent.nStatus & BLOCK_FAILED_MASK)) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (m_chainman.IsSnapshotActive() &&
        !m_chainman.IsSnapshotValidated()) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }

    const pq::PaymentAuditScheduleConfig schedule_config{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    const auto slot_epoch{pq::PaymentAuditReceiptSlotEpoch(
        schedule_config, carrier_height)};
    const auto carrier_window{pq::BuildPaymentAuditCarrierWindow(
        schedule_config, statement.commitment.seed.epoch)};
    const auto epoch_schedule{pq::BuildPaymentAuditEpochSchedule(
        schedule_config, statement.commitment.seed.epoch)};
    const auto round{
        epoch_schedule
            ? pq::SelectPaymentAuditRound(
                  schedule_config, *epoch_schedule, m_genesis_hash,
                  statement.commitment.subject_descriptor_hash,
                  statement.commitment.seed)
            : std::nullopt};
    const auto expected_seal{pq::NextEligibleChainLockTargetHeight(
        m_config->chainlock_schedule,
        statement.seal_statement.previous_chainlock_height)};
    if (!slot_epoch || *slot_epoch != statement.commitment.seed.epoch ||
        !carrier_window || !carrier_window->Contains(carrier_height) ||
        !round || !expected_seal ||
        statement.commitment.seal_height != *expected_seal ||
        round->selected_row != statement.commitment.selected_row ||
        round->response_height != statement.commitment.response_height ||
        round->deadline_height != statement.commitment.deadline_height ||
        round->seal_height != statement.commitment.seal_height ||
        statement.seal_statement.previous_chainlock_height <
            m_config->activation_predecessor_height ||
        carrier_parent.pqPaymentProbationStateHash !=
            statement.commitment.previous_probation_state_hash) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }

    const CBlockIndex* seal{m_chainman.m_blockman.LookupBlockIndex(
        statement.seal_statement.block_hash)};
    const auto seal_status{ClassifyPaymentAuditSealContextCached(
        seal, round->seal_height,
        statement.seal_statement.previous_chainlock_height,
        statement.seal_statement.previous_chainlock_hash,
        PaymentAuditSealValidation::THRESHOLD_ATTESTED_HISTORY)};
    if (seal_status == PaymentAuditContextStatus::INVALID) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (seal_status != PaymentAuditContextStatus::READY || seal == nullptr) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    if (carrier_parent.GetAncestor(seal->nHeight) != seal) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }

    const CBlockIndex* response{seal->GetAncestor(round->response_height)};
    const auto response_status{ClassifyPaymentAuditResponseContext(
        response, /*require_block_data=*/false)};
    if (response_status == PaymentAuditContextStatus::INVALID) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (response_status != PaymentAuditContextStatus::READY ||
        response == nullptr) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }

    const auto indexed_btcc{IndexedBTCCReceiptState(*seal)};
    const auto indexed_audit{IndexedPaymentAuditReceiptState(*seal)};
    const auto seed_context{GetPaymentAuditSeedReceiptContext(
        m_genesis_hash, schedule_config,
        m_config->activation_predecessor_height, *epoch_schedule, *seal)};
    if (!indexed_btcc || !indexed_audit) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    if (seed_context.status == PaymentAuditContextStatus::INVALID) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (seed_context.status != PaymentAuditContextStatus::READY) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    pq::BTCCValidationError btcc_error{pq::BTCCValidationError::NONE};
    if (*indexed_btcc != statement.seal_statement.btcc_receipt_state ||
        *indexed_audit !=
            statement.seal_statement.payment_audit_receipt_state ||
        seal->pqPaymentProbationStateHash !=
            statement.seal_statement.payment_probation_state_hash ||
        !seed_context.seed_point ||
        *seed_context.seed_point != statement.commitment.seed.anchor ||
        !pq::ValidateBTCCursorTransition(
            m_config->btcc_schedule, *seal,
            statement.seal_statement.previous_btcc_cursor,
            statement.seal_statement.accepted_btcc_cursor,
            statement.seal_statement.btcc_advance, &btcc_error)) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (m_store) {
        const auto predecessor{m_store->GetByHeight(
            statement.seal_statement.previous_chainlock_height)};
        if (predecessor &&
            (predecessor->statement.block_hash !=
                 statement.seal_statement.previous_chainlock_hash ||
             predecessor->statement.accepted_btcc_cursor !=
                 statement.seal_statement.previous_btcc_cursor)) {
            return PaymentAuditReceiptCertificateStatus::INVALID;
        }
    }

    const pq::RosterBeaconSeed* subject_beacon{
        pq::FindRosterBeaconSeed(
            statement.seal_statement.roster_beacons.active,
            statement.commitment.subject_epoch)};
    if (subject_beacon == nullptr ||
        subject_beacon->anchor_kind !=
            pq::RosterBeaconAnchorKind::NORMAL) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    const auto roster_cache{GetQuorumRosterCache(
        &roster_source_generation)};
    if (!roster_cache) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    pq::QuorumBuildError build_error{pq::QuorumBuildError::NONE};
    std::unique_ptr<pq::FrozenQuorumRoster> rebuilt;
    try {
        rebuilt = BuildHistoricalFrozenRoster(
            m_genesis_hash, *m_quorum_build_config, *roster_cache,
            statement.commitment.subject_epoch, *response,
            *subject_beacon, &build_error);
    } catch (const std::exception&) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    if (!rebuilt) {
        return IsPaymentAuditLocalRosterBuildError(build_error)
            ? PaymentAuditReceiptCertificateStatus::LOCAL_ERROR
            : PaymentAuditReceiptCertificateStatus::INVALID;
    }
    const auto& descriptor{rebuilt->descriptor};
    if (descriptor.epoch != statement.commitment.subject_epoch ||
        descriptor.base_hash !=
            statement.commitment.subject_quorum_base_hash ||
        descriptor.valid_members !=
            statement.commitment.subject_valid_members ||
        pq::GetPaymentAuditDescriptorHash(m_genesis_hash, descriptor) !=
            statement.commitment.subject_descriptor_hash) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }

    reconstruction_floor = std::min(
        statement.seal_statement.previous_chainlock_height,
        descriptor.snapshot_height);
    const auto provenance_status{ClassifyHistoricalReceiptIndexRangeCached(
        carrier_parent, reconstruction_floor)};
    if (provenance_status == PaymentAuditContextStatus::INVALID) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (provenance_status != PaymentAuditContextStatus::READY) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    subject = std::move(*rebuilt);
    return PaymentAuditReceiptCertificateStatus::VERIFIED;
}

CChainLocksHandler::PaymentAuditReceiptCertificateStatus
CChainLocksHandler::RecheckVerifiedPaymentAuditReceiptTransition(
    const VerifiedPaymentAuditReceiptTransition& verified,
    const pq::PaymentAuditReceipt& receipt,
    const CBlockIndex& carrier) const
{
    AssertLockHeld(cs_main);
    if (receipt.IsNull() || receipt != verified.m_receipt ||
        !receipt.IsStructurallyValid() ||
        !verified.m_statement.IsStructurallyValid() ||
        carrier.nHeight != receipt.carrier_height ||
        carrier.pprev == nullptr ||
        carrier.pprev->nHeight != verified.m_carrier_parent_height ||
        carrier.pprev->GetBlockHash() !=
            verified.m_carrier_parent_hash ||
        carrier.pprev->pqPaymentProbationStateHash !=
            verified.m_parent_probation_state_hash) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (!m_config || !m_quorum_build_config ||
        !m_payment_audit_store || deterministicMNManager == nullptr) {
        return PaymentAuditReceiptCertificateStatus::UNAVAILABLE;
    }
    if (!m_payment_audit_store->IsHealthy() ||
        !m_payment_audit_store->IsCandidateRevisionCurrent(
            verified.m_archive_revision) ||
        !IsQuorumRosterSourceGenerationCurrent(
            verified.m_roster_source_generation) ||
        deterministicMNManager->PaymentProbationStateViewGeneration() !=
            verified.m_probation_state_view_generation) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }

    const pq::PaymentAuditScheduleConfig schedule_config{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    const auto carrier_status{ClassifyPaymentAuditReceiptCarrierContext(
        receipt, carrier, schedule_config)};
    if (carrier_status == PaymentAuditContextStatus::INVALID) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (carrier_status != PaymentAuditContextStatus::READY ||
        (m_chainman.IsSnapshotActive() &&
         !m_chainman.IsSnapshotValidated())) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }

    const auto& statement{verified.m_statement};
    const auto expected_seal{pq::NextEligibleChainLockTargetHeight(
        m_config->chainlock_schedule,
        statement.seal_statement.previous_chainlock_height)};
    const auto epoch_schedule{pq::BuildPaymentAuditEpochSchedule(
        schedule_config, statement.commitment.seed.epoch)};
    const auto round{
        epoch_schedule
            ? pq::SelectPaymentAuditRound(
                  schedule_config, *epoch_schedule, m_genesis_hash,
                  statement.commitment.subject_descriptor_hash,
                  statement.commitment.seed)
            : std::nullopt};
    const pq::RosterBeaconSeed* receipt_subject_beacon{
        pq::FindRosterBeaconSeed(
            statement.seal_statement.roster_beacons.active,
            receipt.epoch)};
    if (!expected_seal || !round ||
        statement.commitment.seal_height != *expected_seal ||
        round->selected_row != statement.commitment.selected_row ||
        round->response_height != statement.commitment.response_height ||
        round->deadline_height != statement.commitment.deadline_height ||
        round->seal_height != statement.commitment.seal_height ||
        receipt.epoch != statement.commitment.seed.epoch ||
        receipt.seal_height != statement.commitment.seal_height ||
        receipt.seal_block_hash != statement.seal_statement.block_hash ||
        receipt.audit_logical_id != pq::GetPaymentAuditLogicalId(
            m_genesis_hash, statement) ||
        receipt.commitment_hash != pq::GetPaymentAuditCommitmentHash(
            m_genesis_hash, statement.commitment) ||
        receipt_subject_beacon == nullptr ||
        *receipt_subject_beacon != receipt.subject_roster_beacon ||
        verified.m_reconstruction_floor < 0 ||
        !pq::IsSigningRosterAuthorizationMask(
            verified.m_authorization_mask)) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }

    if (carrier.nStatus & BLOCK_FAILED_MASK) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    const CBlockIndex* seal{m_chainman.m_blockman.LookupBlockIndex(
        statement.seal_statement.block_hash)};
    const auto seal_status{ClassifyPaymentAuditSealContextCached(
        seal, round->seal_height,
        statement.seal_statement.previous_chainlock_height,
        statement.seal_statement.previous_chainlock_hash,
        PaymentAuditSealValidation::THRESHOLD_ATTESTED_HISTORY)};
    if (seal_status == PaymentAuditContextStatus::INVALID) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (seal_status != PaymentAuditContextStatus::READY || seal == nullptr) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    if (carrier.GetAncestor(seal->nHeight) != seal) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }

    const CBlockIndex* response{seal->GetAncestor(round->response_height)};
    const auto response_status{ClassifyPaymentAuditResponseContext(
        response, /*require_block_data=*/false)};
    if (response_status == PaymentAuditContextStatus::INVALID) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (response_status != PaymentAuditContextStatus::READY) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    const auto provenance_status{ClassifyHistoricalReceiptIndexRangeCached(
        *carrier.pprev, verified.m_reconstruction_floor)};
    if (provenance_status == PaymentAuditContextStatus::INVALID) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (provenance_status != PaymentAuditContextStatus::READY) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }

    const auto indexed_btcc{IndexedBTCCReceiptState(*seal)};
    const auto indexed_audit{IndexedPaymentAuditReceiptState(*seal)};
    const auto seed_context{GetPaymentAuditSeedReceiptContext(
        m_genesis_hash, schedule_config,
        m_config->activation_predecessor_height, *epoch_schedule, *seal)};
    if (!indexed_btcc || !indexed_audit) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    if (seed_context.status == PaymentAuditContextStatus::INVALID) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (seed_context.status != PaymentAuditContextStatus::READY) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    pq::BTCCValidationError btcc_error{pq::BTCCValidationError::NONE};
    if (*indexed_btcc != statement.seal_statement.btcc_receipt_state ||
        *indexed_audit !=
            statement.seal_statement.payment_audit_receipt_state ||
        seal->pqPaymentProbationStateHash !=
            statement.seal_statement.payment_probation_state_hash ||
        !seed_context.seed_point ||
        *seed_context.seed_point != statement.commitment.seed.anchor ||
        !pq::ValidateBTCCursorTransition(
            m_config->btcc_schedule, *seal,
            statement.seal_statement.previous_btcc_cursor,
            statement.seal_statement.accepted_btcc_cursor,
            statement.seal_statement.btcc_advance, &btcc_error) ||
        carrier.pprev->pqPaymentProbationStateHash !=
            statement.commitment.previous_probation_state_hash) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (m_store) {
        const auto predecessor{m_store->GetByHeight(
            statement.seal_statement.previous_chainlock_height)};
        if (predecessor &&
            (predecessor->statement.block_hash !=
                 statement.seal_statement.previous_chainlock_hash ||
             predecessor->statement.accepted_btcc_cursor !=
                 statement.seal_statement.previous_btcc_cursor)) {
            return PaymentAuditReceiptCertificateStatus::INVALID;
        }
    }

    const pq::PQPaymentAuditReceiptIdentity expected_transition_receipt{
        receipt.epoch, receipt.carrier_height, receipt.result_hash};
    const auto& transition{verified.m_transition};
    if (deterministicMNManager == nullptr ||
        deterministicMNManager->PaymentProbationStateViewGeneration() !=
            verified.m_probation_state_view_generation ||
        transition.ProvenanceGeneration() !=
            verified.m_probation_state_view_generation ||
        transition.PreviousStateHash() !=
            verified.m_parent_probation_state_hash ||
        transition.AppliedReceipt() != expected_transition_receipt ||
        transition.Result().StateHash() !=
            receipt.next_probation_state_hash) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    return PaymentAuditReceiptCertificateStatus::VERIFIED;
}

CChainLocksHandler::PaymentAuditReceiptCertificateStatus
CChainLocksHandler::CheckPaymentAuditReceiptCertificate(
    const pq::PaymentAuditReceipt& receipt,
    const CBlockIndex& carrier,
    VerifiedPaymentAuditReceiptTransitionPtr& transition_out) const
{
    AssertLockHeld(cs_main);
    transition_out.reset();
    if (receipt.IsNull()) {
        return PaymentAuditReceiptCertificateStatus::VERIFIED;
    }
    if (!m_chainman.IsPQParticipationAllowed()) {
        return PaymentAuditReceiptCertificateStatus::MISSING;
    }
    if (!receipt.IsStructurallyValid() ||
        carrier.nHeight != receipt.carrier_height) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (!m_config || !m_quorum_build_config) {
        return PaymentAuditReceiptCertificateStatus::UNAVAILABLE;
    }
    const pq::PaymentAuditScheduleConfig schedule_config{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    const auto carrier_status{ClassifyPaymentAuditReceiptCarrierContext(
        receipt, carrier, schedule_config)};
    if (carrier_status == PaymentAuditContextStatus::INVALID) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (carrier_status == PaymentAuditContextStatus::LOCAL_ERROR) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    if (!m_payment_audit_store) {
        return PaymentAuditReceiptCertificateStatus::UNAVAILABLE;
    }
    if (carrier.pprev == nullptr) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    const auto make_cache_key = [&](uint64_t archive_revision,
                                    uint64_t roster_source_generation,
                                    uint64_t probation_view_generation) {
        return VerifiedPaymentAuditReceiptTransitionCache::Key{
            carrier.pprev->GetBlockHash(), carrier.pprev->nHeight,
            carrier.pprev->pqPaymentProbationStateHash,
            carrier.nHeight, receipt, archive_revision,
            roster_source_generation, probation_view_generation};
    };
    const auto try_cached = [&](uint64_t archive_revision,
                                uint64_t roster_source_generation,
                                uint64_t probation_view_generation)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main)
        -> std::optional<PaymentAuditReceiptCertificateStatus> {
        const auto cached{m_verified_payment_audit_transition_cache->Get(
            make_cache_key(archive_revision,
                           roster_source_generation,
                           probation_view_generation))};
        if (!cached) return std::nullopt;
        const auto status{RecheckVerifiedPaymentAuditReceiptTransition(
            *cached, receipt, carrier)};
        if (status != PaymentAuditReceiptCertificateStatus::VERIFIED) {
            return status;
        }
        if (!m_payment_audit_store->IsCandidateRevisionCurrent(
                archive_revision) ||
            !IsQuorumRosterSourceGenerationCurrent(
                roster_source_generation) ||
            deterministicMNManager == nullptr ||
            deterministicMNManager->PaymentProbationStateViewGeneration() !=
                probation_view_generation) {
            return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
        }
        LogPrint(BCLog::CHAINLOCKS,
                 "reused verified PQ payment-audit receipt transition "
                 "for carrier %d\n",
                 carrier.nHeight);
        transition_out = cached;
        return PaymentAuditReceiptCertificateStatus::VERIFIED;
    };
    const auto initial_revision{
        m_payment_audit_store->ObserveCandidateRevision()};
    if (deterministicMNManager == nullptr) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    const uint64_t initial_probation_generation{
        deterministicMNManager->PaymentProbationStateViewGeneration()};
    uint64_t initial_roster_generation{0};
    const auto initial_roster_cache{
        GetQuorumRosterCache(&initial_roster_generation)};
    if (!initial_revision) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    if (initial_roster_cache) {
        if (const auto cached_status{try_cached(
                *initial_revision, initial_roster_generation,
                initial_probation_generation)}) {
            return *cached_status;
        }
    }

    const bool healthy_before_read{m_payment_audit_store->IsHealthy()};
    if (!healthy_before_read) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    const auto stored{
        m_payment_audit_store->GetVerifiedWithCandidateRevision(
            receipt.audit_witness_id)};
    const auto archive_status{ClassifyPaymentAuditArchiveRead(
        true, healthy_before_read, stored.has_value(),
        m_payment_audit_store->IsHealthy())};
    if (archive_status !=
        PaymentAuditReceiptCertificateStatus::VERIFIED) {
        return archive_status;
    }
    // The store captures this only after the exact capability read has
    // completed any presence repair under the same lock.
    const uint64_t archive_revision{stored->Revision()};
    const uint64_t probation_generation_after_read{
        deterministicMNManager->PaymentProbationStateViewGeneration()};
    uint64_t roster_generation_after_read{0};
    const auto roster_cache_after_read{
        GetQuorumRosterCache(&roster_generation_after_read)};
    if (archive_revision == 0 || !roster_cache_after_read) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    if (const auto cached_status{try_cached(
            archive_revision, roster_generation_after_read,
            probation_generation_after_read)}) {
        return *cached_status;
    }
    const auto& audit{stored->Audit()};
    const auto classification{pq::ClassifyPaymentAuditReports(audit)};
    const pq::RosterBeaconSeed* receipt_subject_beacon{
        pq::FindRosterBeaconSeed(
            audit.statement.seal_statement.roster_beacons.active,
            receipt.epoch)};
    if (stored->LogicalId() != receipt.audit_logical_id ||
        stored->WitnessId() != receipt.audit_witness_id ||
        audit.statement.commitment.seed.epoch != receipt.epoch ||
        audit.statement.commitment.seal_height != receipt.seal_height ||
        audit.statement.seal_statement.block_hash !=
            receipt.seal_block_hash ||
        !classification ||
        pq::GetPaymentAuditCommitmentHash(
            m_genesis_hash, audit.statement.commitment) !=
            receipt.commitment_hash ||
        pq::GetPaymentAuditResultHash(
            m_genesis_hash, audit, *classification) !=
            receipt.result_hash ||
        classification->online_members != receipt.online_members ||
        receipt_subject_beacon == nullptr ||
        *receipt_subject_beacon != receipt.subject_roster_beacon) {
        return PaymentAuditReceiptCertificateStatus::INVALID;
    }
    pq::FrozenQuorumRoster subject;
    uint64_t verified_roster_generation{0};
    int32_t reconstruction_floor{-1};
    const auto replay_status{BuildStoredVerifiedPaymentAuditSubject(
        *stored, *carrier.pprev, receipt.carrier_height, subject,
        verified_roster_generation, reconstruction_floor)};
    if (replay_status !=
        PaymentAuditReceiptCertificateStatus::VERIFIED) {
        return replay_status;
    }
    bool transition_local_error{false};
    auto transition{DerivePaymentAuditProbationTransition(
        audit.statement.commitment, subject, *carrier.pprev,
        receipt.carrier_height, receipt.result_hash,
        receipt.online_members, &transition_local_error)};
    if (!transition || transition->Result().StateHash() !=
                           receipt.next_probation_state_hash) {
        return transition_local_error
            ? PaymentAuditReceiptCertificateStatus::LOCAL_ERROR
            : PaymentAuditReceiptCertificateStatus::INVALID;
    }
    if (!m_payment_audit_store->IsHealthy() ||
        !m_payment_audit_store->IsCandidateRevisionCurrent(
            archive_revision) ||
        !IsQuorumRosterSourceGenerationCurrent(
            verified_roster_generation)) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    const uint64_t verified_probation_generation{
        transition->ProvenanceGeneration()};
    const uint8_t authorization_mask{stored->AuthorizationMask()};

    VerifiedPaymentAuditReceiptTransitionPtr verified{
        new VerifiedPaymentAuditReceiptTransition{
            receipt, audit.statement, carrier.pprev->GetBlockHash(),
            carrier.pprev->nHeight,
            carrier.pprev->pqPaymentProbationStateHash,
            archive_revision, verified_roster_generation,
            verified_probation_generation,
            reconstruction_floor, authorization_mask,
            std::move(*transition)}};
    const auto published{
        m_verified_payment_audit_transition_cache->Publish(
            make_cache_key(archive_revision,
                           verified_roster_generation,
                           verified_probation_generation),
            std::move(verified))};
    if (!published ||
        !m_payment_audit_store->IsCandidateRevisionCurrent(
            archive_revision) ||
        !IsQuorumRosterSourceGenerationCurrent(
            verified_roster_generation) ||
        deterministicMNManager->PaymentProbationStateViewGeneration() !=
            verified_probation_generation) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    const auto recheck_status{
        RecheckVerifiedPaymentAuditReceiptTransition(
            *published, receipt, carrier)};
    if (recheck_status !=
        PaymentAuditReceiptCertificateStatus::VERIFIED) {
        return recheck_status;
    }
    if (!m_payment_audit_store->IsCandidateRevisionCurrent(
            archive_revision) ||
        !IsQuorumRosterSourceGenerationCurrent(
            verified_roster_generation)) {
        return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
    }
    transition_out = published;
    return PaymentAuditReceiptCertificateStatus::VERIFIED;
}

pq::BTCCReceipt CChainLocksHandler::GetBTCCReceiptForCarrier(
    int32_t carrier_height,
    const CBlockIndex& carrier_parent) const
{
    AssertLockHeld(cs_main);
    pq::BTCCReceipt null_receipt;
    if (!m_store || !m_config ||
        carrier_parent.nHeight + 1 != carrier_height ||
        !pq::IsBTCCReceiptCarrierHeight(m_config->btcc_schedule,
                                        carrier_height)) {
        return null_receipt;
    }
    const auto previous_state{IndexedBTCCReceiptState(carrier_parent)};
    if (!previous_state) return null_receipt;

    const auto source_height{pq::BTCCSourceHeightForNEVMInjection(
        m_config->btcc_schedule, carrier_height)};
    if (!source_height) return null_receipt;
    const bool needs_initial_receipt{*previous_state == pq::BTCCReceiptState{}};
    const auto initial_certificate{needs_initial_receipt
        ? m_store->GetUnsealedBTCC()
        : std::shared_ptr<const pq::FinalChainLock>{}};
    if (needs_initial_receipt &&
        (!initial_certificate || initial_certificate->statement.roster_transition !=
             pq::RosterAuthorizationTransitionKind::INITIALIZE)) {
        return null_receipt;
    }
    const int32_t receipt_target_height{needs_initial_receipt
        ? initial_certificate->statement.height : *source_height};
    if (!pq::IsBTCCReceiptTargetForCarrier(
            m_config->chainlock_schedule, m_config->btcc_schedule,
            m_config->activation_predecessor_height, *previous_state,
            carrier_height, receipt_target_height)) {
        return null_receipt;
    }
    const auto chainlock{m_store->GetByHeight(receipt_target_height)};
    if (!chainlock) return null_receipt;

    const auto& statement{chainlock->statement};
    const bool keep{
        statement.btcc_advance == pq::BTCCAdvance::KEEP &&
        statement.accepted_btcc_cursor == previous_state->cursor};
    const bool advance{
        statement.btcc_advance == pq::BTCCAdvance::ADVANCE &&
        statement.accepted_btcc_cursor.sys_height ==
            receipt_target_height &&
        !statement.accepted_btcc_cursor.IsNull() &&
        (previous_state->cursor.IsNull() ||
         statement.accepted_btcc_cursor.sys_height >
             previous_state->cursor.sys_height)};
    if (statement.height != receipt_target_height ||
        statement.btcc_receipt_state != *previous_state ||
        (needs_initial_receipt &&
         statement.roster_transition !=
             pq::RosterAuthorizationTransitionKind::INITIALIZE) ||
        (!keep && !advance)) {
        return null_receipt;
    }
    const CBlockIndex* target{
        carrier_parent.GetAncestor(statement.height)};
    const CBlockIndex* cursor_source{carrier_parent.GetAncestor(
        statement.accepted_btcc_cursor.sys_height)};
    if (target == nullptr || target->GetBlockHash() != statement.block_hash ||
        cursor_source == nullptr ||
        cursor_source->GetBlockHash() !=
            statement.accepted_btcc_cursor.sys_hash ||
        cursor_source->btcpPrevCommitment !=
            statement.accepted_btcc_cursor.btc_hash) {
        return null_receipt;
    }
    pq::BTCCReceipt receipt;
    receipt.chainlock_target_height = statement.height;
    receipt.chainlock_target_hash = statement.block_hash;
    receipt.chainlock_logical_id = chainlock->GetLogicalId(m_genesis_hash);
    receipt.accepted_cursor = statement.accepted_btcc_cursor;
    return receipt.IsStructurallyValid() ? receipt : null_receipt;
}

CChainLocksHandler::BTCCReceiptCertificateStatus
CChainLocksHandler::CheckBTCCReceiptCertificate(
    const pq::BTCCReceipt& receipt,
    const CBlockIndex& carrier) const
{
    AssertLockHeld(cs_main);
    if (receipt.IsNull()) return BTCCReceiptCertificateStatus::VERIFIED;
    if (!m_chainman.IsPQParticipationAllowed()) {
        return BTCCReceiptCertificateStatus::MISSING;
    }
    if (!receipt.IsStructurallyValid() || !m_store || !m_config ||
        !pq::IsBTCCReceiptCarrierHeight(m_config->btcc_schedule,
                                        carrier.nHeight)) {
        return BTCCReceiptCertificateStatus::INVALID;
    }
    auto chainlock{
        m_store->GetByLogicalId(receipt.chainlock_logical_id)};
    if (!chainlock) {
        const auto imported{GetPoWHistoricalSyncAuthorization()};
        if (imported && imported->boundary.receipt == receipt &&
            imported->boundary.carrier_height == carrier.nHeight &&
            imported->boundary.carrier_hash == carrier.GetBlockHash()) {
            chainlock = imported->base.certificate;
        }
    }
    if (!chainlock) return BTCCReceiptCertificateStatus::MISSING;
    if (carrier.pprev == nullptr) {
        return BTCCReceiptCertificateStatus::INVALID;
    }
    const auto previous_state{IndexedBTCCReceiptState(*carrier.pprev)};
    if (!previous_state) {
        return BTCCReceiptCertificateStatus::INVALID;
    }
    if (!pq::ValidateBTCCReceiptOnBranch(
            m_config->chainlock_schedule, m_config->btcc_schedule,
            m_config->activation_predecessor_height, carrier,
            *previous_state, receipt)) {
        return BTCCReceiptCertificateStatus::INVALID;
    }
    const auto& statement{chainlock->statement};
    const bool keep{
        statement.btcc_advance == pq::BTCCAdvance::KEEP &&
        statement.accepted_btcc_cursor == previous_state->cursor};
    const bool advance{
        statement.btcc_advance == pq::BTCCAdvance::ADVANCE &&
        statement.accepted_btcc_cursor.sys_height == statement.height &&
        !statement.accepted_btcc_cursor.IsNull() &&
        (previous_state->cursor.IsNull() ||
         statement.accepted_btcc_cursor.sys_height >
             previous_state->cursor.sys_height)};
    if (chainlock->GetLogicalId(m_genesis_hash) !=
            receipt.chainlock_logical_id ||
        statement.height != receipt.chainlock_target_height ||
        statement.block_hash != receipt.chainlock_target_hash ||
        statement.accepted_btcc_cursor != receipt.accepted_cursor ||
        statement.btcc_receipt_state != *previous_state ||
        (*previous_state == pq::BTCCReceiptState{} &&
         statement.roster_transition !=
             pq::RosterAuthorizationTransitionKind::INITIALIZE) ||
        (!keep && !advance)) {
        return BTCCReceiptCertificateStatus::INVALID;
    }
    const CBlockIndex* target{carrier.GetAncestor(statement.height)};
    const CBlockIndex* cursor_source{
        carrier.GetAncestor(receipt.accepted_cursor.sys_height)};
    if (target == nullptr || target->GetBlockHash() != statement.block_hash ||
        cursor_source == nullptr ||
        cursor_source->GetBlockHash() != receipt.accepted_cursor.sys_hash ||
        cursor_source->btcpPrevCommitment != receipt.accepted_cursor.btc_hash) {
        return BTCCReceiptCertificateStatus::INVALID;
    }
    return BTCCReceiptCertificateStatus::VERIFIED;
}

void CChainLocksHandler::NotePendingBTCCReceiptCertificate(
    const uint256& logical_id,
    const CBlockIndex& carrier)
{
    AssertLockHeld(cs_main);
    LOCK(m_pending_btcc_receipt_mutex);
    if (m_pending_btcc_receipt &&
        m_pending_btcc_receipt->logical_id == logical_id &&
        m_pending_btcc_receipt->carrier_hash == carrier.GetBlockHash()) {
        return;
    }

    // ActivateBestChain reaches this path only for its current best-work
    // candidate. Keeping one dependency prevents fake inventory from growing
    // an unbounded queue while allowing a better branch to replace stale work.
    m_pending_btcc_receipt = PendingBTCCReceiptDependency{
        logical_id, carrier.GetBlockHash()};
    m_pending_btcc_last_request = std::chrono::microseconds{0};
    LogPrint(BCLog::CHAINLOCKS,
             "CChainLocksHandler::%s -- carrier %s waits for CLSIG %s\n",
             __func__, carrier.GetBlockHash().ToString(),
             logical_id.ToString());
}

bool CChainLocksHandler::IsPendingBTCCReceiptCertificate(
    const uint256& logical_id) const
{
    if (logical_id.IsNull()) return false;
    LOCK(m_pending_btcc_receipt_mutex);
    return m_pending_btcc_receipt &&
           m_pending_btcc_receipt->logical_id == logical_id;
}

bool CChainLocksHandler::IsRequiredBTCCReceiptCertificate(
    const uint256& logical_id) const
{
    if (logical_id.IsNull()) return false;
    const auto pending_verified{
        GetPendingVerifiedHistoricalChainLock()};
    LOCK2(m_pending_btcc_receipt_mutex,
          m_needed_btcc_certificate_mutex);
    std::optional<uint256> pending;
    if (m_pending_btcc_receipt &&
        (!pending_verified ||
         pending_verified->logical_id !=
             m_pending_btcc_receipt->logical_id)) {
        pending = m_pending_btcc_receipt->logical_id;
    }
    return SelectRequiredBTCCCertificate(
               pending, m_needed_btcc_certificate) == logical_id;
}

bool CChainLocksHandler::IsRequiredChainLockCatchupCertificate(
    const uint256& logical_id) const
{
    AssertLockHeld(cs_main);
    if (logical_id.IsNull() || !m_config || !m_store) return false;
    const CBlockIndex* tip{m_chainman.ActiveTip()};
    const auto latest{tip ? pq::LatestEligibleChainLockTargetHeight(
        m_config->chainlock_schedule, tip->nHeight) : std::nullopt};
    const auto best{m_store->GetBestRecord()};
    if (!latest) return false;
    const auto imported{GetPoWHistoricalSyncAuthorization()};
    const auto now{GetTime<std::chrono::microseconds>()};
    if (logical_id == m_historical_sync_requested &&
        (!imported || imported->base.metadata.logical_id != logical_id) &&
        m_historical_sync_last_request.count() && now >= m_historical_sync_last_request &&
        now - m_historical_sync_last_request <= std::chrono::seconds{120} &&
        m_chainman.IsBaseBlockSyncComplete() &&
        (!m_chainman.IsSnapshotActive() || m_chainman.IsSnapshotValidated()) &&
        *latest >= static_cast<int32_t>(m_config->chainlock_schedule.sign_lag)) {
        // B may also have arrived before its history was replayed. Use only
        // indexed lookups here; download permission never mints its proof.
        const CBlockIndex* anchor{tip->GetAncestor(
            *latest - m_config->chainlock_schedule.sign_lag)};
        const auto receipt{anchor ? IndexedBTCCReceiptState(*anchor) : std::nullopt};
        const CBlockIndex* carrier{receipt
            ? anchor->GetAncestor(receipt->latest_receipt_carrier_height) : nullptr};
        if (carrier && carrier->pqBTCCReceiptLogicalId == logical_id &&
            receipt->latest_chainlock_target_height > m_config->activation_predecessor_height &&
            anchor->nHeight >
                (best ? best->metadata.statement.height : m_config->activation_predecessor_height)) {
            return true;
        }
    }
    return m_catchup_retry_requested && m_catchup_candidate_hint && imported &&
        m_catchup_candidate_hint->logical_id == logical_id &&
        m_catchup_candidate_hint->height == *latest &&
        (!best || best->metadata.statement.height < *latest) &&
        tip->GetAncestor(*latest)->GetBlockHash() == m_catchup_candidate_hint->block_hash;
}

bool CChainLocksHandler::IsNeededBTCCReceiptCertificate(
    const uint256& logical_id) const
{
    if (logical_id.IsNull()) return false;
    LOCK2(m_pending_btcc_receipt_mutex,
          m_needed_btcc_certificate_mutex);
    return (m_pending_btcc_receipt &&
            m_pending_btcc_receipt->logical_id == logical_id) ||
           (m_needed_btcc_certificate &&
            m_needed_btcc_certificate->source !=
                NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL &&
            m_needed_btcc_certificate->logical_id == logical_id);
}

std::optional<CChainLocksHandler::BTCCReceiptArchiveCapability>
CChainLocksHandler::GetBTCCReceiptArchiveCapability(
    const uint256& logical_id) const
{
    if (logical_id.IsNull() || !m_persistence) return std::nullopt;
    const auto durable{m_persistence->GetFinalityState()};
    if (!durable.best || !durable.receipt_archive_authorization ||
        !durable.receipt_archive_authorization->IsInternallyConsistent(
            m_genesis_hash) ||
        durable.receipt_archive_authorization->covering_logical_id !=
            durable.best->logical_id ||
        durable.receipt_archive_authorization->covering_witness_id !=
            durable.best->witness_id ||
        durable.best->statement.height <
            durable.receipt_archive_authorization->owner.statement.height ||
        (durable.best->statement.height ==
             durable.receipt_archive_authorization->owner.statement.height &&
         (durable.receipt_archive_authorization->owner.logical_id !=
              durable.best->logical_id ||
          durable.receipt_archive_authorization->owner.witness_id !=
              durable.best->witness_id ||
          durable.receipt_archive_authorization->owner.statement.block_hash !=
              durable.best->statement.block_hash))) {
        return std::nullopt;
    }

    LOCK2(m_pending_btcc_receipt_mutex,
          m_needed_btcc_certificate_mutex);
    BTCCReceiptArchiveCapability capability;
    if (m_pending_btcc_receipt &&
        m_pending_btcc_receipt->logical_id == logical_id) {
        capability.source = BTCCReceiptArchiveSource::PENDING_CARRIER;
        capability.source_token = m_pending_btcc_receipt->carrier_hash;
    } else if (m_needed_btcc_certificate &&
               m_needed_btcc_certificate->logical_id == logical_id) {
        switch (m_needed_btcc_certificate->source) {
        case NeededBTCCCertificateSource::LIVE_FRONTIER:
            capability.source = BTCCReceiptArchiveSource::LIVE_FRONTIER;
            break;
        case NeededBTCCCertificateSource::PRESEAL_REPLAY:
            capability.source = BTCCReceiptArchiveSource::PRESEAL_REPLAY;
            break;
        case NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL:
            return std::nullopt;
        }
        capability.source_token =
            m_needed_btcc_certificate->source_token;
    } else {
        return std::nullopt;
    }
    if (capability.source_token.IsNull()) return std::nullopt;
    capability.logical_id = logical_id;
    capability.persistence_certificate_revision =
        durable.certificate_revision;
    capability.authorization =
        *durable.receipt_archive_authorization;
    return capability;
}

bool CChainLocksHandler::IsBTCCReceiptArchiveCapabilityCurrent(
    const BTCCReceiptArchiveCapability& capability) const
{
    const auto current{
        GetBTCCReceiptArchiveCapability(capability.logical_id)};
    return current && *current == capability;
}

bool CChainLocksHandler::DoesBTCCReceiptArchiveSourceMatch(
    const BTCCReceiptArchiveCapability& capability,
    const std::optional<PendingBTCCReceiptDependency>& pending,
    const std::optional<NeededBTCCCertificate>& needed) noexcept
{
    switch (capability.source) {
    case BTCCReceiptArchiveSource::PENDING_CARRIER:
        return pending && pending->logical_id == capability.logical_id &&
            pending->carrier_hash == capability.source_token;
    case BTCCReceiptArchiveSource::LIVE_FRONTIER:
    case BTCCReceiptArchiveSource::PRESEAL_REPLAY: {
        const auto expected_source{
            capability.source == BTCCReceiptArchiveSource::LIVE_FRONTIER
                ? NeededBTCCCertificateSource::LIVE_FRONTIER
                : NeededBTCCCertificateSource::PRESEAL_REPLAY};
        return needed && needed->source == expected_source &&
            needed->logical_id == capability.logical_id &&
            needed->source_token == capability.source_token;
    }
    }
    return false;
}

bool CChainLocksHandler::AuthorizeBTCCReceiptArchivePersistence(
    const BTCCReceiptArchiveCapability& capability,
    const std::function<bool()>& persist_record,
    pq::ChainLockFinalityError* error) const
{
    if (!persist_record || !m_persistence ||
        capability.logical_id.IsNull() ||
        capability.source_token.IsNull()) {
        if (error != nullptr) {
            *error = pq::ChainLockFinalityError::CONTEXT_CHANGED;
        }
        return false;
    }

    LOCK2(m_pending_btcc_receipt_mutex,
          m_needed_btcc_certificate_mutex);
    const bool source_current{DoesBTCCReceiptArchiveSourceMatch(
        capability, m_pending_btcc_receipt,
        m_needed_btcc_certificate)};

    const auto durable{m_persistence->GetFinalityState()};
    const bool authority_current{
        durable.certificate_revision ==
                capability.persistence_certificate_revision &&
        durable.best && durable.receipt_archive_authorization &&
        durable.best->logical_id ==
            capability.authorization.covering_logical_id &&
        durable.best->witness_id ==
            capability.authorization.covering_witness_id &&
        durable.best->statement.height >=
            capability.authorization.owner.statement.height &&
        *durable.receipt_archive_authorization ==
            capability.authorization};
    if (!source_current || !authority_current) {
        if (error != nullptr) {
            *error = pq::ChainLockFinalityError::CONTEXT_CHANGED;
        }
        return false;
    }
    return persist_record();
}

std::optional<pq::ReceiptArchiveRosterAuthorization>
CChainLocksHandler::GetReceiptArchiveCoverageAuthorization(
    const pq::PreparedFinalChainLockCandidate& prepared) const
{
    if (!m_config || !m_persistence || !m_store ||
        (prepared.admission != pq::ChainLockCandidateAdmission::LIVE &&
         prepared.admission != pq::ChainLockCandidateAdmission::CATCHUP)) {
        return std::nullopt;
    }
    const auto durable{m_persistence->GetFinalityState()};
    if (!durable.best || !durable.receipt_archive_authorization ||
        !durable.receipt_archive_authorization->IsInternallyConsistent(
            m_genesis_hash) ||
        durable.best->logical_id !=
            durable.receipt_archive_authorization->covering_logical_id ||
        durable.best->witness_id !=
            durable.receipt_archive_authorization->covering_witness_id ||
        prepared.predecessor.height != durable.best->statement.height ||
        prepared.predecessor.block_hash !=
            durable.best->statement.block_hash) {
        return std::nullopt;
    }
    const auto store_best{m_store->GetBestRecord()};
    if (!store_best || store_best->metadata != *durable.best) {
        return std::nullopt;
    }

    const auto& authorization{*durable.receipt_archive_authorization};
    const int64_t coverage_height{
        static_cast<int64_t>(
            authorization.owner.statement.previous_chainlock_height) +
        m_config->btcc_schedule.nevm_injection_lag};
    if (prepared.statement.height < coverage_height) return std::nullopt;

    LOCK(cs_main);
    const CBlockIndex* candidate{
        m_chainman.m_blockman.LookupBlockIndex(
            prepared.statement.block_hash)};
    const CBlockIndex* active{
        candidate != nullptr
            ? m_chainman.ActiveChain()[prepared.statement.height]
            : nullptr};
    const CBlockIndex* owner{
        candidate != nullptr
            ? candidate->GetAncestor(authorization.owner.statement.height)
            : nullptr};
    const auto indexed_receipt{
        candidate != nullptr ? IndexedBTCCReceiptState(*candidate)
                             : std::optional<pq::BTCCReceiptState>{}};
    if (candidate == nullptr || active != candidate ||
        candidate->nHeight != prepared.statement.height ||
        owner == nullptr ||
        owner->GetBlockHash() != authorization.owner.statement.block_hash ||
        !HasChainLockTargetValidationCached(
            *candidate, authorization.owner.statement.height,
            HistoricalIndexValidationMode::FULL_FINALITY) ||
        !indexed_receipt ||
        *indexed_receipt != prepared.statement.btcc_receipt_state) {
        return std::nullopt;
    }
    return authorization;
}

bool CChainLocksHandler::PublishNeededBTCCCertificate(
    std::optional<NeededBTCCCertificate>& current,
    NeededBTCCCertificateSource source,
    const uint256& logical_id,
    const uint256& source_token)
{
    if (logical_id.IsNull() || source_token.IsNull()) return false;
    if (current) {
        if (static_cast<uint8_t>(current->source) >
            static_cast<uint8_t>(source)) {
            return false;
        }
        if (current->source == source &&
            current->logical_id == logical_id &&
            current->source_token == source_token) {
            return false;
        }
    }
    current = NeededBTCCCertificate{
        source, logical_id, source_token,
        std::chrono::microseconds{0}};
    return true;
}

bool CChainLocksHandler::EraseNeededBTCCCertificate(
    std::optional<NeededBTCCCertificate>& current,
    NeededBTCCCertificateSource source,
    const std::optional<uint256>& source_token)
{
    if (!current || current->source != source ||
        (source_token && current->source_token != *source_token)) {
        return false;
    }
    current.reset();
    return true;
}

bool CChainLocksHandler::EraseNeededBTCCCertificateByLogicalId(
    std::optional<NeededBTCCCertificate>& current,
    const uint256& logical_id)
{
    if (!current || logical_id.IsNull() ||
        current->logical_id != logical_id ||
        current->source ==
            NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL) {
        return false;
    }
    current.reset();
    return true;
}

std::optional<uint256>
CChainLocksHandler::SelectRequiredBTCCCertificate(
    const std::optional<uint256>& pending,
    const std::optional<NeededBTCCCertificate>& needed)
{
    if (needed && needed->source ==
                      NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL &&
        !needed->logical_id.IsNull()) {
        return needed->logical_id;
    }
    if (pending && !pending->IsNull()) return pending;
    return needed && !needed->logical_id.IsNull()
        ? std::optional<uint256>{needed->logical_id}
        : std::nullopt;
}

void CChainLocksHandler::NoteNeededBTCCCertificate(
    NeededBTCCCertificateSource source,
    const uint256& logical_id,
    const uint256& source_token)
{
    LOCK(m_needed_btcc_certificate_mutex);
    (void)PublishNeededBTCCCertificate(
        m_needed_btcc_certificate, source, logical_id, source_token);
}

void CChainLocksHandler::ClearNeededBTCCCertificate(
    NeededBTCCCertificateSource source,
    const std::optional<uint256>& source_token)
{
    LOCK(m_needed_btcc_certificate_mutex);
    (void)EraseNeededBTCCCertificate(
        m_needed_btcc_certificate, source, source_token);
}

void CChainLocksHandler::ClearNeededBTCCCertificate(
    const uint256& logical_id)
{
    LOCK(m_needed_btcc_certificate_mutex);
    (void)EraseNeededBTCCCertificateByLogicalId(
        m_needed_btcc_certificate, logical_id);
}

void CChainLocksHandler::NotePendingPaymentAuditReceiptCertificate(
    const pq::PaymentAuditReceipt& receipt,
    const CBlockIndex& carrier)
{
    AssertLockHeld(cs_main);
    if (receipt.IsNull() || !receipt.IsStructurallyValid() ||
        receipt.audit_witness_id.IsNull() ||
        receipt.carrier_height != carrier.nHeight ||
        carrier.pprev == nullptr) {
        return;
    }
    // Resolve the active replay dependency first: a later deferred branch
    // must not displace the proof needed to release this node's preseal.
    const PendingPaymentAuditReceiptDependency dependency{
        GetPaymentAuditReplayDependency().value_or(
            PendingPaymentAuditReceiptDependency{
                receipt, carrier.GetBlockHash(),
                carrier.pprev->GetBlockHash()})};
    LOCK(m_pending_payment_audit_receipt_mutex);
    if (m_pending_payment_audit_receipt == dependency) {
        return;
    }
    if (m_pending_payment_audit_seal) {
        LOCK(m_needed_btcc_certificate_mutex);
        (void)EraseNeededBTCCCertificate(
            m_needed_btcc_certificate,
            NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL,
            m_pending_payment_audit_seal->source_token);
        m_pending_payment_audit_seal.reset();
    }
    m_pending_payment_audit_receipt = dependency;
    m_pending_payment_audit_last_request = std::chrono::microseconds{0};
    LogPrint(BCLog::CHAINLOCKS,
             "CChainLocksHandler::%s -- carrier %s waits for payment "
             "audit %s\n",
             __func__, dependency.carrier_hash.ToString(),
             dependency.receipt.audit_witness_id.ToString());
}

bool CChainLocksHandler::IsPendingPaymentAuditReceiptCertificate(
    const uint256& witness_id) const
{
    if (witness_id.IsNull()) return false;
    LOCK(m_pending_payment_audit_receipt_mutex);
    return m_pending_payment_audit_receipt &&
           m_pending_payment_audit_receipt->receipt.audit_witness_id ==
               witness_id;
}

std::optional<CChainLocksHandler::PaymentAuditHistoricalContext>
CChainLocksHandler::ResolvePendingPaymentAuditContext(
    const uint256& witness_id) const
{
    AssertLockHeld(cs_main);
    if (witness_id.IsNull()) return std::nullopt;

    std::optional<PendingPaymentAuditReceiptDependency> dependency;
    {
        LOCK(m_pending_payment_audit_receipt_mutex);
        dependency = m_pending_payment_audit_receipt;
    }
    if (!dependency ||
        dependency->receipt.audit_witness_id != witness_id) {
        return std::nullopt;
    }

    if (dependency->source ==
        PaymentAuditReceiptDependencySource::PRESEAL_REPLAY) {
        if (dependency->source_token.IsNull() ||
            GetPaymentAuditReplayDependency() != dependency) {
            return std::nullopt;
        }
        const CBlockIndex* carrier{
            m_chainman.m_blockman.LookupBlockIndex(
                dependency->carrier_hash)};
        if (carrier == nullptr || carrier->pprev == nullptr ||
            carrier->nHeight != dependency->receipt.carrier_height ||
            carrier->pprev->GetBlockHash() !=
                dependency->carrier_parent_hash ||
            m_chainman.ActiveChain()[carrier->nHeight] != carrier ||
            !carrier->IsValid(BLOCK_VALID_SCRIPTS) ||
            !HasFullReceiptIndexProvenance(*carrier)) {
            return std::nullopt;
        }
        CBlock carrier_block;
        if (!m_chainman.m_blockman.ReadBlockFromDisk(
                carrier_block, *carrier)) {
            return std::nullopt;
        }
        const auto decoded{ExtractDeferredPaymentAuditReceipt(
            carrier_block, witness_id, *carrier, *carrier)};
        if (!decoded || *decoded != dependency->receipt) {
            return std::nullopt;
        }
        // The carrier and source token bind this capability across a null
        // tail advancing the tip; any marker revision invalidates it.
        return PaymentAuditHistoricalContext{
            *dependency, carrier->GetBlockHash(), carrier->nHeight};
    }
    if (dependency->source !=
            PaymentAuditReceiptDependencySource::DEFERRED_CANDIDATE ||
        !dependency->source_token.IsNull()) {
        return std::nullopt;
    }

    std::optional<DeferredBTCCReceiptCandidate> best_deferred;
    node::CBlockIndexWorkComparator compare;
    for (Chainstate* chainstate : m_chainman.GetAll()) {
        const auto candidate{
            chainstate->GetBestDeferredPaymentAuditReceiptCandidate()};
        if (candidate &&
            (!best_deferred ||
             compare(best_deferred->best_candidate,
                     candidate->best_candidate))) {
            best_deferred = candidate;
        }
    }
    if (!best_deferred || best_deferred->logical_id != witness_id ||
        best_deferred->carrier == nullptr ||
        best_deferred->best_candidate == nullptr ||
        best_deferred->carrier->GetBlockHash() !=
            dependency->carrier_hash ||
        best_deferred->carrier->pprev == nullptr ||
        best_deferred->carrier->pprev->GetBlockHash() !=
            dependency->carrier_parent_hash ||
        best_deferred->best_candidate->nHeight <
            best_deferred->carrier->nHeight ||
        best_deferred->best_candidate->GetAncestor(
            best_deferred->carrier->nHeight) != best_deferred->carrier ||
        (best_deferred->carrier->nStatus &
         (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) != 0 ||
        (best_deferred->carrier->nStatus & BLOCK_HAVE_DATA) == 0) {
        return std::nullopt;
    }

    CBlock carrier_block;
    if (!m_chainman.m_blockman.ReadBlockFromDisk(
            carrier_block, *best_deferred->carrier)) {
        return std::nullopt;
    }
    const auto decoded{ExtractDeferredPaymentAuditReceipt(
        carrier_block, witness_id, *best_deferred->carrier,
        *best_deferred->best_candidate)};
    if (!decoded || *decoded != dependency->receipt) {
        return std::nullopt;
    }
    return PaymentAuditHistoricalContext{
        *dependency,
        best_deferred->best_candidate->GetBlockHash(),
        best_deferred->best_candidate->nHeight};
}

bool CChainLocksHandler::RetireInvalidPendingPaymentAuditReceipt(
    const PaymentAuditHistoricalContext& expected)
{
    if (expected.dependency.source !=
        PaymentAuditReceiptDependencySource::DEFERRED_CANDIDATE) {
        // An active compact carrier owns a durable replay obligation, not a
        // deferred candidate to retire. Reject the response and retain that
        // obligation; peer-supplied evidence cannot poison local persistence
        // or remove an already connected block through this request path.
        return false;
    }
    const bool retired{m_chainman.ActiveChainstate()
                           .RunWithStableActiveChain([&] {
        LOCK(cs_main);
        CBlockIndex* carrier{m_chainman.m_blockman.LookupBlockIndex(
            expected.dependency.carrier_hash)};
        if (carrier == nullptr || carrier->pprev == nullptr ||
            carrier->pprev->GetBlockHash() !=
                expected.dependency.carrier_parent_hash ||
            carrier->nHeight !=
                expected.dependency.receipt.carrier_height ||
            (carrier->nStatus & BLOCK_HAVE_DATA) == 0 ||
            (carrier->nStatus &
             (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) != 0 ||
            carrier->IsAssumedValid() ||
            !carrier->IsValid(BLOCK_VALID_TRANSACTIONS)) {
            return false;
        }

        CBlock carrier_block;
        pq::PaymentAuditReceipt decoded;
        if (!m_chainman.m_blockman.ReadBlockFromDisk(carrier_block, *carrier) ||
            carrier_block.GetHash() != carrier->GetBlockHash() ||
            !ExtractPaymentAuditReceipt(carrier_block, decoded) ||
            decoded != expected.dependency.receipt ||
            !m_chainman.RetireDeferredPaymentAuditReceiptCarrier(
                decoded.audit_witness_id, *carrier)) {
            return false;
        }

        // Retirement and selection of the next highest-work exact carrier are
        // one stable-chain transition across every live chainstate.
        (void)RevalidatePendingPaymentAuditReceiptDependencyLocked();
        bool witness_survives{false};
        for (Chainstate* chainstate : m_chainman.GetAll()) {
            witness_survives =
                chainstate->HasDeferredPaymentAuditReceiptCandidates(
                    decoded.audit_witness_id) ||
                witness_survives;
        }
        if (!witness_survives) {
            m_peerman.ForgetPaymentAudit(decoded.audit_witness_id);
        }
        return true;
    })};
    if (retired) m_retry_pending_btcc_block.store(true);
    return retired;
}

PaymentAuditContextStatus
CChainLocksHandler::BuildCompactPaymentAuditTransitionContext(
    const pq::PaymentAuditReceipt& receipt,
    const CBlockIndex& carrier,
    pq::PQPaymentProbationTransitionContext& context) const
{
    AssertLockHeld(cs_main);
    context = {};
    if (receipt.IsNull() || !receipt.IsStructurallyValid()) {
        return PaymentAuditContextStatus::INVALID;
    }
    if (!m_config || !m_quorum_build_config) {
        return PaymentAuditContextStatus::LOCAL_ERROR;
    }
    const pq::PaymentAuditScheduleConfig audit_schedule{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    const auto carrier_status{ClassifyPaymentAuditReceiptCarrierContext(
        receipt, carrier, audit_schedule)};
    if (carrier_status != PaymentAuditContextStatus::READY) {
        return carrier_status;
    }
    const auto slot_epoch{pq::PaymentAuditReceiptSlotEpoch(
        audit_schedule, carrier.nHeight)};
    if (!slot_epoch || *slot_epoch != receipt.epoch ||
        carrier.pprev == nullptr) {
        return PaymentAuditContextStatus::INVALID;
    }

    const auto roster_cache{GetQuorumRosterCache()};
    if (!roster_cache) return PaymentAuditContextStatus::LOCAL_ERROR;
    pq::QuorumBuildError build_error{pq::QuorumBuildError::NONE};
    std::unique_ptr<pq::FrozenQuorumRoster> subject;
    try {
        subject = BuildHistoricalFrozenRoster(
            m_genesis_hash, *m_quorum_build_config, *roster_cache,
            receipt.epoch, carrier, receipt.subject_roster_beacon,
            &build_error);
    } catch (const std::exception&) {
        return PaymentAuditContextStatus::LOCAL_ERROR;
    }
    if (!subject || subject->descriptor.epoch != receipt.epoch) {
        return PaymentAuditContextStatus::LOCAL_ERROR;
    }

    context.receipt = {
        receipt.epoch, receipt.carrier_height, receipt.result_hash};
    context.roster_valid_members = subject->descriptor.valid_members;
    context.observed_members = receipt.online_members;
    if (!pq::IsQuorumBitmapSubset(context.observed_members,
                                  context.roster_valid_members)) {
        context = {};
        return PaymentAuditContextStatus::INVALID;
    }
    for (std::size_t member{0}; member < pq::QUORUM_SIZE; ++member) {
        context.frozen_roster[member] =
            subject->members[member].pro_tx_hash;
    }
    if (!context.IsStructurallyValid()) {
        context = {};
        return PaymentAuditContextStatus::LOCAL_ERROR;
    }
    return PaymentAuditContextStatus::READY;
}

bool CChainLocksHandler::CanBeginBTCCPreseal(
    const CBlockIndex& carrier,
    const pq::BTCCReceipt& missing_receipt) const
{
    AssertLockHeld(cs_main);
    if (!m_config) return false;
    const auto serve_until{
        BTCCCertificateServeUntilHeight(*m_config, missing_receipt)};
    return serve_until &&
        m_chainman.CanBeginPQHistoryAuthentication(
            carrier, *serve_until);
}

bool CChainLocksHandler::BeginBTCCPreseal(
    const CBlockIndex& carrier,
    const pq::BTCCReceipt& missing_receipt)
{
    AssertLockHeld(cs_main);
    const auto predecessor_state{
        carrier.pprev == nullptr
            ? std::optional<pq::BTCCReceiptState>{}
            : IndexedBTCCReceiptState(*carrier.pprev)};
    const auto serve_until{
        m_config
            ? BTCCCertificateServeUntilHeight(*m_config, missing_receipt)
            : std::nullopt};
    if (!serve_until ||
        !m_chainman.CanBeginPQHistoryAuthentication(
            carrier, *serve_until) ||
        !m_persistence || m_persistence_failed.load() ||
        carrier.nHeight <=
            m_config->btcc_receipt_assumption_anchor.height ||
        missing_receipt.IsNull() ||
        !missing_receipt.IsStructurallyValid() ||
        missing_receipt.chainlock_target_height <= m_config->activation_predecessor_height ||
        !predecessor_state ||
        !pq::ValidateBTCCReceiptOnBranch(
            m_config->chainlock_schedule, m_config->btcc_schedule,
            m_config->activation_predecessor_height, carrier,
            *predecessor_state, missing_receipt) ||
        !pq::IsBTCCReceiptCarrierHeight(m_config->btcc_schedule,
                                        carrier.nHeight)) {
        return false;
    }

    LOCK(m_btcc_preseal_mutex);
    pq::BTCCPresealState next{m_btcc_preseal_state};
    const auto persist_pending = [&](const pq::BTCCPresealState& state)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_btcc_preseal_mutex) {
        return m_chainman.TryEnterPendingPQHistoryAuthentication(
                   carrier, *serve_until) &&
               PersistBTCCPresealStateLocked(state);
    };
    const auto fresh_marker = [&] {
        return pq::BTCCPresealMarker{
            carrier.nHeight,
            carrier.GetBlockHash(),
            *predecessor_state,
            carrier.nHeight,
            carrier.GetBlockHash(),
            *predecessor_state,
            missing_receipt,
            uint64_t{1}};
    };
    const auto advance_marker = [&](pq::BTCCPresealMarker& marker) {
        if (carrier.nHeight < marker.terminal_carrier_height) return true;
        if (carrier.nHeight == marker.terminal_carrier_height) {
            return carrier.GetBlockHash() == marker.terminal_carrier_hash &&
                   *predecessor_state ==
                       marker.terminal_parent_receipt_state &&
                   missing_receipt == marker.terminal_receipt;
        }
        const CBlockIndex* earliest{
            carrier.GetAncestor(marker.earliest_carrier_height)};
        if (earliest == nullptr ||
            earliest->GetBlockHash() != marker.earliest_carrier_hash) {
            return false;
        }
        marker.terminal_carrier_height = carrier.nHeight;
        marker.terminal_carrier_hash = carrier.GetBlockHash();
        marker.terminal_parent_receipt_state = *predecessor_state;
        marker.terminal_receipt = missing_receipt;
        return true;
    };
    const CBlockIndex* active_tip{m_chainman.ActiveTip()};
    const auto marker_index = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) -> const CBlockIndex* {
        if (!marker) return nullptr;
        const CBlockIndex* index{
            m_chainman.m_blockman.LookupBlockIndex(
                marker->earliest_carrier_hash)};
        return index != nullptr &&
                       index->nHeight == marker->earliest_carrier_height
                   ? index
                   : nullptr;
    };
    const auto marker_on_active = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        const CBlockIndex* index{marker_index(marker)};
        return active_tip != nullptr && index != nullptr &&
               active_tip->GetAncestor(index->nHeight) == index;
    };
    const auto candidate_descends = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        const CBlockIndex* index{marker_index(marker)};
        return index != nullptr && index->nHeight <= carrier.nHeight &&
               carrier.GetAncestor(index->nHeight) == index;
    };

    // A crash can leave the prospective slot pointing at the branch which is
    // now active. Promote it atomically before considering another candidate;
    // the old active marker remains durable until this branch transition is
    // known from ActiveChain.
    if (marker_on_active(next.prospective)) {
        if (!marker_on_active(next.active) ||
            next.prospective->earliest_carrier_height <
                next.active->earliest_carrier_height) {
            next.active = next.prospective;
        }
        next.prospective.reset();
    }

    // Rollforward/VerifyDB may revisit a descendant of either crash-durable
    // boundary. Persist any promotion above, then reuse it idempotently.
    if (candidate_descends(next.active)) {
        if (!advance_marker(*next.active)) return false;
        return persist_pending(next);
    }
    if (candidate_descends(next.prospective)) {
        if (!advance_marker(*next.prospective)) return false;
        return persist_pending(next);
    }

    const bool candidate_on_active{
        active_tip != nullptr &&
        active_tip->GetAncestor(carrier.nHeight) == &carrier};
    if (candidate_on_active) {
        // Recovery may move the active boundary earlier or replace a stale
        // branch marker, but it never destroys the separate prospective slot.
        next.active = fresh_marker();
    } else {
        // Only the prospective most-work branch may occupy the second slot.
        // An arbitrary side branch cannot overwrite either durable replay
        // obligation.
        if (!m_chainman.ActiveChainstate().IsCurrentMostWorkBranch(carrier)) {
            return false;
        }
        next.prospective = fresh_marker();
    }
    if (!persist_pending(next)) {
        return false;
    }
    LogPrintf("CChainLocksHandler::%s -- deferring NEVM from carrier %d:%s "
              "until a fully verified catch-up seal authenticates its "
              "receipt prefix\n",
              __func__, carrier.nHeight,
              carrier.GetBlockHash().ToString());
    return true;
}

bool CChainLocksHandler::CanBeginPaymentAuditPreseal(
    const CBlockIndex& carrier,
    const pq::PaymentAuditReceipt& missing_receipt) const
{
    AssertLockHeld(cs_main);
    if (!m_config) return false;
    const auto serve_until{
        PaymentAuditCertificateServeUntilHeight(
            *m_config, missing_receipt)};
    return serve_until &&
        m_chainman.CanBeginPQHistoryAuthentication(
            carrier, *serve_until);
}

bool CChainLocksHandler::BeginPaymentAuditPreseal(
    const CBlockIndex& carrier,
    const pq::PaymentAuditReceipt& missing_receipt,
    const pq::PaymentAuditReceiptState& predecessor_receipt_state,
    const uint256& predecessor_probation_state_hash)
{
    AssertLockHeld(cs_main);
    const auto serve_until{
        m_config
            ? PaymentAuditCertificateServeUntilHeight(
                  *m_config, missing_receipt)
            : std::nullopt};
    if (!serve_until ||
        !m_chainman.CanBeginPQHistoryAuthentication(
            carrier, *serve_until) ||
        !m_quorum_build_config || !m_persistence ||
        m_persistence_failed.load() || deterministicMNManager == nullptr ||
        carrier.pprev == nullptr || missing_receipt.IsNull() ||
        !missing_receipt.IsStructurallyValid() ||
        predecessor_probation_state_hash.IsNull() ||
        carrier.pprev->pqPaymentProbationStateHash !=
            predecessor_probation_state_hash) {
        return false;
    }
    const pq::PaymentAuditScheduleConfig schedule{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    if (ClassifyPaymentAuditReceiptCarrierContext(
            missing_receipt, carrier, schedule) !=
            PaymentAuditContextStatus::READY) {
        return false;
    }
    const auto indexed_predecessor{
        IndexedPaymentAuditReceiptState(*carrier.pprev)};
    if (!indexed_predecessor ||
        *indexed_predecessor != predecessor_receipt_state ||
        !pq::ApplyPaymentAuditReceipt(
            m_genesis_hash, predecessor_receipt_state,
            missing_receipt)) {
        return false;
    }

    LOCK(m_btcc_preseal_mutex);
    pq::PaymentAuditPresealState next{
        m_payment_audit_preseal_state};
    const auto persist_pending = [&] (
        const pq::PaymentAuditPresealState& state)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_btcc_preseal_mutex) {
        return m_chainman.TryEnterPendingPQHistoryAuthentication(
                   carrier, *serve_until) &&
               PersistPaymentAuditPresealStateLocked(state);
    };
    const auto marker_index = [&](const auto& marker, bool terminal)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) -> const CBlockIndex* {
        if (!marker) return nullptr;
        const uint256& hash{terminal ? marker->terminal_carrier_hash
                                     : marker->earliest_carrier_hash};
        const int32_t height{terminal ? marker->terminal_carrier_height
                                      : marker->earliest_carrier_height};
        const CBlockIndex* index{
            m_chainman.m_blockman.LookupBlockIndex(hash)};
        return index != nullptr && index->nHeight == height ? index
                                                            : nullptr;
    };
    const CBlockIndex* active_tip{m_chainman.ActiveTip()};
    const auto terminal_on_active = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        const CBlockIndex* terminal{marker_index(marker, true)};
        return active_tip != nullptr && terminal != nullptr &&
               active_tip->GetAncestor(terminal->nHeight) == terminal;
    };
    const auto candidate_continues = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        const CBlockIndex* terminal{marker_index(marker, true)};
        return terminal != nullptr && terminal->nHeight <= carrier.nHeight &&
               carrier.GetAncestor(terminal->nHeight) == terminal;
    };
    const auto candidate_already_bounded = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        const CBlockIndex* earliest{marker_index(marker, false)};
        const CBlockIndex* terminal{marker_index(marker, true)};
        return earliest != nullptr && terminal != nullptr &&
               carrier.nHeight >= earliest->nHeight &&
               carrier.nHeight <= terminal->nHeight &&
               terminal->GetAncestor(carrier.nHeight) == &carrier;
    };
    const auto candidate_descends_earliest = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        const CBlockIndex* earliest{marker_index(marker, false)};
        return earliest != nullptr && earliest->nHeight <= carrier.nHeight &&
               carrier.GetAncestor(earliest->nHeight) == earliest;
    };
    const auto make_marker = [&] (
        const pq::PaymentAuditPresealMarker* shared) {
        pq::PaymentAuditPresealMarker marker;
        if (shared != nullptr) {
            marker.earliest_carrier_height =
                shared->earliest_carrier_height;
            marker.earliest_carrier_hash =
                shared->earliest_carrier_hash;
            marker.predecessor_receipt_state =
                shared->predecessor_receipt_state;
            marker.predecessor_probation_state_hash =
                shared->predecessor_probation_state_hash;
        } else {
            marker.earliest_carrier_height = carrier.nHeight;
            marker.earliest_carrier_hash = carrier.GetBlockHash();
            marker.predecessor_receipt_state =
                predecessor_receipt_state;
            marker.predecessor_probation_state_hash =
                predecessor_probation_state_hash;
        }
        marker.terminal_carrier_height = carrier.nHeight;
        marker.terminal_carrier_hash = carrier.GetBlockHash();
        marker.terminal_receipt = missing_receipt;
        marker.revision = 1;
        return marker;
    };
    const auto advance_marker = [&](pq::PaymentAuditPresealMarker& marker) {
        if (carrier.nHeight == marker.terminal_carrier_height) {
            return carrier.GetBlockHash() == marker.terminal_carrier_hash &&
                   missing_receipt == marker.terminal_receipt;
        }
        if (carrier.nHeight < marker.terminal_carrier_height) return true;
        marker.terminal_carrier_height = carrier.nHeight;
        marker.terminal_carrier_hash = carrier.GetBlockHash();
        marker.terminal_receipt = missing_receipt;
        return true;
    };
    const auto shared_prefix = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main)
        -> const pq::PaymentAuditPresealMarker* {
        const pq::PaymentAuditPresealMarker* selected{nullptr};
        const auto inspect = [&](const auto& marker)
            EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            if (!marker || !candidate_descends_earliest(marker)) return;
            if (selected == nullptr ||
                marker->earliest_carrier_height <
                    selected->earliest_carrier_height) {
                selected = &*marker;
            }
        };
        inspect(next.active);
        inspect(next.prospective);
        return selected;
    };

    if (terminal_on_active(next.prospective)) {
        // Both slots can share a compact-replay prefix. When the prospective
        // branch wins, retain the earliest common predecessor but the
        // farthest terminal on the winning branch; choosing by earliest alone
        // would discard a later prospective terminal at the same boundary.
        const pq::PaymentAuditPresealMarker* terminal_source{
            &*next.prospective};
        if (terminal_on_active(next.active)) {
            if (next.active->terminal_carrier_height >
                terminal_source->terminal_carrier_height) {
                terminal_source = &*next.active;
            } else if (next.active->terminal_carrier_height ==
                           terminal_source->terminal_carrier_height &&
                       (next.active->terminal_carrier_hash !=
                            terminal_source->terminal_carrier_hash ||
                        next.active->terminal_receipt !=
                            terminal_source->terminal_receipt)) {
                return false;
            }
        }
        const CBlockIndex* winning_terminal{
            m_chainman.m_blockman.LookupBlockIndex(
                terminal_source->terminal_carrier_hash)};
        if (winning_terminal == nullptr ||
            winning_terminal->nHeight !=
                terminal_source->terminal_carrier_height) {
            return false;
        }

        const pq::PaymentAuditPresealMarker* boundary_source{nullptr};
        const auto consider_boundary = [&](const auto& marker)
            EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            if (!marker) return true;
            const CBlockIndex* earliest{marker_index(marker, false)};
            if (earliest == nullptr ||
                earliest->nHeight > winning_terminal->nHeight ||
                winning_terminal->GetAncestor(earliest->nHeight) !=
                    earliest) {
                return true;
            }
            if (boundary_source == nullptr ||
                marker->earliest_carrier_height <
                    boundary_source->earliest_carrier_height) {
                boundary_source = &*marker;
                return true;
            }
            if (marker->earliest_carrier_height ==
                    boundary_source->earliest_carrier_height &&
                (marker->earliest_carrier_hash !=
                     boundary_source->earliest_carrier_hash ||
                 marker->predecessor_receipt_state !=
                     boundary_source->predecessor_receipt_state ||
                 marker->predecessor_probation_state_hash !=
                     boundary_source->predecessor_probation_state_hash)) {
                return false;
            }
            return true;
        };
        if (!consider_boundary(next.active) ||
            !consider_boundary(next.prospective) ||
            boundary_source == nullptr) {
            return false;
        }
        pq::PaymentAuditPresealMarker promoted{*boundary_source};
        promoted.terminal_carrier_height =
            terminal_source->terminal_carrier_height;
        promoted.terminal_carrier_hash =
            terminal_source->terminal_carrier_hash;
        promoted.terminal_receipt = terminal_source->terminal_receipt;
        next.active = std::move(promoted);
        next.prospective.reset();
    }
    if (candidate_already_bounded(next.active) ||
        candidate_already_bounded(next.prospective)) {
        return persist_pending(next);
    }
    if (candidate_continues(next.active)) {
        if (!advance_marker(*next.active)) return false;
        return persist_pending(next);
    }
    if (candidate_continues(next.prospective)) {
        if (!advance_marker(*next.prospective)) return false;
        return persist_pending(next);
    }

    const bool candidate_on_active{
        active_tip != nullptr && active_tip->nHeight >= carrier.nHeight &&
        active_tip->GetAncestor(carrier.nHeight) == &carrier};
    const pq::PaymentAuditPresealMarker* shared{shared_prefix()};
    if (candidate_on_active) {
        next.active = make_marker(shared);
    } else {
        if (!m_chainman.ActiveChainstate().IsCurrentMostWorkBranch(carrier)) {
            return false;
        }
        next.prospective = make_marker(shared);
    }
    if (!persist_pending(next)) return false;
    LogPrintf("CChainLocksHandler::%s -- compact payment-audit replay "
              "started at carrier %d:%s; live finality and audit "
              "production remain paused until a descendant CLSIG "
              "authenticates both reconstructed roots\n",
              __func__, carrier.nHeight,
              carrier.GetBlockHash().ToString());
    return true;
}

bool CChainLocksHandler::IsBTCCPresealActive() const
{
    AssertLockHeld(cs_main);
    pq::BTCCPresealState durable;
    {
        LOCK(m_btcc_preseal_mutex);
        durable = m_btcc_preseal_state;
    }
    const CBlockIndex* active_tip{m_chainman.ActiveTip()};
    if (active_tip == nullptr || !m_store) {
        return !durable.IsEmpty();
    }
    const auto best{m_store->GetBestRecord()};
    const CBlockIndex* winner{
        best ? m_chainman.m_blockman.LookupBlockIndex(
                   best->metadata.statement.block_hash)
             : nullptr};
    const auto unsealed_on_active = [&](const auto& durable)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!durable) return false;
        const CBlockIndex* marker{
            m_chainman.m_blockman.LookupBlockIndex(
                durable->earliest_carrier_hash)};
        const CBlockIndex* terminal{
            m_chainman.m_blockman.LookupBlockIndex(
                durable->terminal_carrier_hash)};
        if (marker == nullptr || terminal == nullptr ||
            marker->nHeight != durable->earliest_carrier_height ||
            terminal->nHeight != durable->terminal_carrier_height ||
            active_tip->GetAncestor(marker->nHeight) != marker) {
            return false;
        }
        const bool winner_descends{
            winner != nullptr && best &&
            winner->nHeight == best->metadata.statement.height &&
            winner->nHeight >= terminal->nHeight &&
            active_tip->GetAncestor(winner->nHeight) == winner &&
            winner->GetAncestor(terminal->nHeight) == terminal};
        const bool winner_covers{IsBTCCPresealCoveredByDurableWinner(
            terminal->nHeight, winner == nullptr ? -1 : winner->nHeight,
            winner_descends)};
        const bool exact_receipt_verified{
            CheckBTCCReceiptCertificate(durable->terminal_receipt,
                                        *terminal) ==
            BTCCReceiptCertificateStatus::VERIFIED};
        return !winner_covers && !exact_receipt_verified &&
               !IsPoWHistoricalPrefixCovered(*terminal);
    };
    return unsealed_on_active(durable.active) ||
           unsealed_on_active(durable.prospective);
}

bool CChainLocksHandler::HasNEVMReplayObligation() const
{
    if (!m_chainman.IsPQParticipationAllowed()) return false;
    LOCK(m_btcc_preseal_mutex);
    return !m_btcc_preseal_state.IsEmpty() ||
           !m_payment_audit_preseal_state.IsEmpty();
}

bool CChainLocksHandler::ShouldDeferBTCCNEVM(
    const CBlockIndex& index) const
{
    AssertLockHeld(cs_main);
    if (!m_chainman.IsPQParticipationAllowed()) return false;
    pq::BTCCPresealState btcc_state;
    pq::PaymentAuditPresealState payment_audit_state;
    {
        LOCK(m_btcc_preseal_mutex);
        btcc_state = m_btcc_preseal_state;
        payment_audit_state = m_payment_audit_preseal_state;
    }
    const auto descends = [&](const auto& durable)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!durable ||
            index.nHeight < durable->earliest_carrier_height) return false;
        const CBlockIndex* marker{
            m_chainman.m_blockman.LookupBlockIndex(
                durable->earliest_carrier_hash)};
        return marker != nullptr &&
               marker->nHeight == durable->earliest_carrier_height &&
               index.GetAncestor(marker->nHeight) == marker;
    };
    const bool btcc_deferred{
        descends(btcc_state.active) ||
        descends(btcc_state.prospective)};
    const bool payment_audit_deferred{
        descends(payment_audit_state.active) ||
        descends(payment_audit_state.prospective)};
    return btcc_deferred || payment_audit_deferred;
}

bool CChainLocksHandler::IsBTCCPrefixAuthenticated(
    const CBlockIndex& index) const
{
    AssertLockHeld(cs_main);
    // A fully verified, durably accepted descendant authenticates the exact
    // cumulative receipt state it signs. Catch-up is only an admission mode;
    // it is not a separate cryptographic property of the accepted winner.
    if (!m_store) return false;
    const auto best{m_store->GetBestRecord()};
    if (!best || index.nHeight > best->metadata.statement.height) return false;
    const CBlockIndex* target{
        m_chainman.m_blockman.LookupBlockIndex(
            best->metadata.statement.block_hash)};
    return target != nullptr &&
           target->nHeight == best->metadata.statement.height &&
           target->GetAncestor(index.nHeight) == &index;
}

bool CChainLocksHandler::IsPaymentAuditPrefixAuthenticated(
    const CBlockIndex& index) const
{
    AssertLockHeld(cs_main);
    if (!m_store || !m_persistence || !m_payment_audit_store ||
        m_persistence_failed.load()) {
        return false;
    }
    const auto checkpoint{m_payment_audit_store->GetPruneCheckpoint()};
    return checkpoint &&
           IsPaymentAuditCheckpointAuthenticated(*checkpoint, index);
}

bool CChainLocksHandler::IsPaymentAuditCheckpointAuthenticated(
    const pq::PaymentAuditStoreCheckpoint& checkpoint,
    const CBlockIndex& index) const
{
    AssertLockHeld(cs_main);
    if (!m_store || !m_persistence ||
        !checkpoint.IsStructurallyValid() ||
        m_persistence_failed.load()) {
        return false;
    }
    std::optional<pq::FinalChainLockRecordMetadata> durable;
    const auto accepted{m_store->GetBestRecordWithDurableSnapshot([&] {
        durable = m_persistence->GetFinalityState().best;
    })};
    if (!accepted || !durable || accepted->metadata != *durable) {
        return false;
    }
    const CBlockIndex* authorizer{m_chainman.m_blockman.LookupBlockIndex(
        checkpoint.authorizing_target_hash)};
    const CBlockIndex* target{m_chainman.m_blockman.LookupBlockIndex(
        accepted->metadata.statement.block_hash)};
    if (authorizer == nullptr || target == nullptr ||
        authorizer->nHeight != checkpoint.authorizing_target_height ||
        target->nHeight != accepted->metadata.statement.height ||
        target->nHeight < authorizer->nHeight ||
        target->GetAncestor(authorizer->nHeight) != authorizer ||
        (authorizer->nStatus & BLOCK_FAILED_MASK) ||
        (target->nStatus & BLOCK_FAILED_MASK)) {
        return false;
    }
    const CBlockIndex* covered{m_chainman.m_blockman.LookupBlockIndex(
        checkpoint.covered_through_hash)};
    if (covered == nullptr ||
        covered->nHeight != checkpoint.covered_through_height ||
        authorizer->nHeight < covered->nHeight ||
        authorizer->GetAncestor(covered->nHeight) != covered ||
        target->nHeight < index.nHeight ||
        target->GetAncestor(index.nHeight) != &index) {
        return false;
    }
    const CBlockIndex* active_tip{m_chainman.ActiveTip()};
    if (active_tip == nullptr ||
        (active_tip->nHeight >= target->nHeight
             ? active_tip->GetAncestor(target->nHeight) != target
             : target->GetAncestor(active_tip->nHeight) != active_tip)) {
        return false;
    }
    const auto indexed_authorizer{
        IndexedPaymentAuditReceiptState(*authorizer)};
    const auto indexed_target{IndexedPaymentAuditReceiptState(*target)};
    if (!indexed_authorizer ||
        *indexed_authorizer != checkpoint.authenticated_receipt_state ||
        authorizer->pqPaymentProbationStateHash !=
            checkpoint.authenticated_probation_state_hash ||
        !indexed_target ||
        *indexed_target !=
            accepted->metadata.statement.payment_audit_receipt_state ||
        target->pqPaymentProbationStateHash !=
            accepted->metadata.statement.payment_probation_state_hash) {
        return false;
    }
    const bool same_authorizer_target{
        accepted->metadata.statement.height ==
            checkpoint.authorizing_target_height &&
        accepted->metadata.statement.block_hash ==
            checkpoint.authorizing_target_hash};
    const bool exact_authorizer{
        same_authorizer_target &&
        accepted->metadata.logical_id ==
            checkpoint.authorizing_chainlock_logical_id &&
        accepted->metadata.witness_id ==
            checkpoint.authorizing_chainlock_witness_id};
    if (same_authorizer_target && !exact_authorizer) return false;
    if (!exact_authorizer) {
        const auto& previous{
            checkpoint.authenticated_receipt_state.cursor};
        const auto& current{
            accepted->metadata.statement.payment_audit_receipt_state.cursor};
        if ((!previous.IsNull() && current.IsNull()) ||
            (!previous.IsNull() &&
             (current.epoch < previous.epoch ||
              current.carrier_height < previous.carrier_height)) ||
            (target->nHeight > authorizer->nHeight &&
             ClassifyHistoricalReceiptIndexRangeCached(
                 *target, authorizer->nHeight + 1) !=
                 PaymentAuditContextStatus::READY)) {
            return false;
        }
        if (current == previous &&
            (accepted->metadata.statement.payment_audit_receipt_state !=
                 checkpoint.authenticated_receipt_state ||
             accepted->metadata.statement.payment_probation_state_hash !=
                 checkpoint.authenticated_probation_state_hash)) {
            return false;
        }
    }
    const auto indexed{IndexedPaymentAuditReceiptState(index)};
    if (!indexed) return false;
    if (indexed->cursor.IsNull()) return true;
    return indexed->cursor.epoch <= checkpoint.prune_through_epoch;
}

bool CChainLocksHandler::IsPaymentAuditPresealActive() const
{
    AssertLockHeld(cs_main);
    pq::PaymentAuditPresealState durable;
    {
        LOCK(m_btcc_preseal_mutex);
        durable = m_payment_audit_preseal_state;
    }
    if (durable.IsEmpty()) return false;
    const auto unauthenticated = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!marker) return false;
        const CBlockIndex* terminal{
            m_chainman.m_blockman.LookupBlockIndex(
                marker->terminal_carrier_hash)};
        if (terminal == nullptr ||
            terminal->nHeight != marker->terminal_carrier_height) {
            return true;
        }
        return !IsPoWHistoricalPrefixCovered(*terminal) &&
               !IsPaymentAuditPrefixAuthenticated(*terminal);
    };
    return unauthenticated(durable.active) ||
           unauthenticated(durable.prospective);
}

bool CChainLocksHandler::ClearBTCCPreseal(
    const pq::BTCCPresealMarker& expected)
{
    LOCK(cs_main);
    LOCK(m_btcc_preseal_mutex);
    pq::BTCCPresealState next{m_btcc_preseal_state};
    if (next.active == expected) {
        next.active.reset();
    } else if (next.prospective == expected) {
        next.prospective.reset();
    } else {
        return m_btcc_preseal_state.IsEmpty();
    }
    if (!PersistBTCCPresealStateLocked(next)) {
        return false;
    }
    LogPrintf("CChainLocksHandler::%s -- authenticated deferred BTCC prefix "
              "has been replayed to NEVM\n", __func__);
    return true;
}

bool CChainLocksHandler::ClearPaymentAuditPreseal(
    const pq::PaymentAuditPresealMarker& expected)
{
    LOCK(cs_main);
    LOCK(m_btcc_preseal_mutex);
    pq::PaymentAuditPresealState next{
        m_payment_audit_preseal_state};
    if (next.active == expected) {
        next.active.reset();
    } else if (next.prospective == expected) {
        next.prospective.reset();
    } else {
        return m_payment_audit_preseal_state.IsEmpty();
    }
    if (!PersistPaymentAuditPresealStateLocked(next)) return false;
    LogPrintf("CChainLocksHandler::%s -- authenticated payment-audit "
              "prefix has been replayed to NEVM\n",
              __func__);
    return true;
}

bool CChainLocksHandler::PersistBTCCPresealStateLocked(
    const pq::BTCCPresealState& state)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_btcc_preseal_mutex);
    pq::BTCCPresealState durable{state};
    const bool changed{durable != m_btcc_preseal_state};
    uint64_t next_revision{m_btcc_preseal_revision};
    if (changed && !durable.IsEmpty()) {
        if (next_revision == std::numeric_limits<uint64_t>::max()) {
            m_persistence_failed.store(true);
            DisableShareAdmission();
            return false;
        }
        ++next_revision;
        if (durable.active) durable.active->revision = next_revision;
        if (durable.prospective) {
            durable.prospective->revision = next_revision;
        }
    }
    if (!m_persistence || !durable.IsStructurallyValid()) {
        m_persistence_failed.store(true);
        DisableShareAdmission();
        return false;
    }
    if (!durable.IsEmpty()) {
        const auto auxiliary_floor{
            m_quorum_build_config && m_config
                ? GetBTCCPresealAuxiliaryRetentionFloor(
                      durable, *m_quorum_build_config, *m_config)
                : std::nullopt};
        if (!deterministicMNManager || !m_quorum_build_config || !m_config ||
            !auxiliary_floor ||
            !FlushPresealEvidenceForDurability()) {
            m_persistence_failed.store(true);
            DisableShareAdmission();
            return false;
        }
    }
    if (!m_persistence->PersistBTCCPresealState(durable)) {
        m_persistence_failed.store(true);
        DisableShareAdmission();
        return false;
    }
    if (changed) {
        ClearNeededBTCCCertificate(
            NeededBTCCCertificateSource::PRESEAL_REPLAY);
    }
    m_btcc_preseal_state = durable;
    m_btcc_preseal_revision = next_revision;
    UpdateBTCCPresealPruneLock(durable);
    UpdatePresealAuxiliaryRetention(
        durable, m_payment_audit_preseal_state);
    return true;
}

bool CChainLocksHandler::PersistPaymentAuditPresealStateLocked(
    const pq::PaymentAuditPresealState& state)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_btcc_preseal_mutex);
    pq::PaymentAuditPresealState durable{state};
    uint64_t next_revision{m_payment_audit_preseal_revision};
    if (durable != m_payment_audit_preseal_state && !durable.IsEmpty()) {
        if (next_revision == std::numeric_limits<uint64_t>::max()) {
            m_persistence_failed.store(true);
            DisableShareAdmission();
            return false;
        }
        ++next_revision;
        if (durable.active) durable.active->revision = next_revision;
        if (durable.prospective) {
            durable.prospective->revision = next_revision;
        }
    }
    if (!m_persistence || !durable.IsStructurallyValid()) {
        m_persistence_failed.store(true);
        DisableShareAdmission();
        return false;
    }
    if (!durable.IsEmpty()) {
        std::optional<int32_t> auxiliary_floor;
        if (!deterministicMNManager || !m_config ||
            !m_quorum_build_config ||
            !PaymentAuditPresealAuxiliaryRetentionFloor(
                durable, *m_config, *m_quorum_build_config,
                auxiliary_floor) ||
            !auxiliary_floor ||
            !FlushPresealEvidenceForDurability()) {
            m_persistence_failed.store(true);
            DisableShareAdmission();
            return false;
        }
    }
    if (!m_persistence->PersistPaymentAuditPresealState(durable)) {
        m_persistence_failed.store(true);
        DisableShareAdmission();
        return false;
    }
    m_payment_audit_preseal_state = durable;
    m_payment_audit_preseal_revision = next_revision;
    UpdatePaymentAuditPresealPruneLock(durable);
    UpdatePresealAuxiliaryRetention(m_btcc_preseal_state, durable);
    return true;
}

bool CChainLocksHandler::FlushPresealEvidenceForDurability() const
{
    AssertLockHeld(cs_main);
    // SYSCOIN: Begin may advance an active or prospective terminal before
    // ConnectBlock has committed the carrier. Persist snapshots, then block
    // and undo streams, then indexes before either kind of preseal marker.
    // This is an unresolved-receipt boundary, never a healthy-forward flush.
    try {
        return deterministicMNManager->FlushPendingSnapshotsToDisk(/*fSync=*/true) &&
               m_chainman.m_blockman.FlushBlockFilesForDurability() &&
               m_chainman.m_blockman.WriteBlockIndexDB();
    } catch (const dbwrapper_error& e) {
        LogPrintf("CChainLocksHandler::%s -- preseal evidence persistence failed: %s\n",
                  __func__, e.what());
        // The caller latches failure and retains the previous marker,
        // revision and retention floors; no new reference was published.
        return false;
    }
}

void CChainLocksHandler::UpdateBTCCPresealPruneLock(
    const pq::BTCCPresealState& state)
{
    AssertLockHeld(cs_main);
    int32_t earliest{std::numeric_limits<int32_t>::max()};
    const auto inspect = [&](const auto& marker) {
        if (marker) {
            earliest = std::min(earliest,
                                marker->earliest_carrier_height);
        }
    };
    inspect(state.active);
    inspect(state.prospective);
    if (earliest == std::numeric_limits<int32_t>::max()) {
        m_chainman.m_blockman.RemovePruneLock(
            std::string{BTCC_NEVM_REPLAY_PRUNE_LOCK});
        return;
    }
    m_chainman.m_blockman.UpdatePruneLockLowerOnly(
        std::string{BTCC_NEVM_REPLAY_PRUNE_LOCK},
        node::PruneLockInfo{earliest});
    // SYSCOIN: A prolonged ChainLock/Geth outage intentionally permits
    // unbounded block-file growth. Retaining exact replay bodies is required
    // to keep Syscoin and the paired execution chain convergent after recovery.
    LogPrint(BCLog::PRUNE,
             "BTCC/NEVM replay locks block pruning from height %d; disk usage "
             "may grow without bound while replay remains deferred\n",
             earliest);
}

void CChainLocksHandler::UpdatePaymentAuditPresealPruneLock(
    const pq::PaymentAuditPresealState& state)
{
    AssertLockHeld(cs_main);
    int32_t earliest{std::numeric_limits<int32_t>::max()};
    const auto inspect = [&](const auto& marker) {
        if (marker) {
            earliest = std::min(earliest,
                                marker->earliest_carrier_height);
        }
    };
    inspect(state.active);
    inspect(state.prospective);
    if (earliest == std::numeric_limits<int32_t>::max()) {
        m_chainman.m_blockman.RemovePruneLock(
            std::string{PAYMENT_AUDIT_REPLAY_PRUNE_LOCK});
        return;
    }
    m_chainman.m_blockman.UpdatePruneLockLowerOnly(
        std::string{PAYMENT_AUDIT_REPLAY_PRUNE_LOCK},
        node::PruneLockInfo{earliest});
    LogPrint(BCLog::PRUNE,
             "payment-audit replay locks block pruning from height %d "
             "through exact NEVM replay and durable marker clearing\n",
             earliest);
}

void CChainLocksHandler::UpdatePresealAuxiliaryRetention(
    const pq::BTCCPresealState& btcc_state,
    const pq::PaymentAuditPresealState& payment_audit_state)
{
    AssertLockHeld(cs_main);
    if (!deterministicMNManager) {
        if (!btcc_state.IsEmpty() || !payment_audit_state.IsEmpty()) {
            m_persistence_failed.store(true);
            DisableShareAdmission();
        }
        return;
    }

    const std::optional<int32_t> btcc_floor{
        m_quorum_build_config && m_config
            ? GetBTCCPresealAuxiliaryRetentionFloor(
                  btcc_state, *m_quorum_build_config, *m_config)
            : std::nullopt};
    std::optional<int32_t> payment_audit_floor;
    const bool valid{
        m_quorum_build_config && m_config &&
        (btcc_state.IsEmpty() || btcc_floor.has_value()) &&
        PaymentAuditPresealAuxiliaryRetentionFloor(
            payment_audit_state, *m_config, *m_quorum_build_config,
            payment_audit_floor)};
    std::optional<int32_t> floor;
    if (btcc_floor) floor = btcc_floor;
    if (payment_audit_floor) {
        floor = floor ? std::min(*floor, *payment_audit_floor)
                      : payment_audit_floor;
    }
    if ((!btcc_state.IsEmpty() || !payment_audit_state.IsEmpty()) &&
        (!valid || !floor)) {
        // A loaded marker is already durable. Retain every persisted snapshot
        // fail-closed if its configured roster floor cannot be reconstructed;
        // verification remains disabled until the profile is repaired.
        floor = 0;
        m_persistence_failed.store(true);
        DisableShareAdmission();
    }
    const int effective{
        deterministicMNManager->UpdateReplaySnapshotRetentionFloor(floor)};
    if (floor) {
        LogPrint(BCLog::SYS,
                 "deferred finality replay retains all DMN/PQ branch "
                 "snapshots from "
                 "logical floor %d (effective lower-only floor %d); disk "
                 "usage may grow without bound until replay clears\n",
                 *floor, effective);
    }
}

void CChainLocksHandler::UpdateDurableChainLockAuxiliaryRetention()
{
    if (!deterministicMNManager) return;

    std::optional<int32_t> floor;
    bool valid{true};
    bool found_durable{false};
    const auto inspect_height = [&](int32_t height) {
        found_durable = true;
        if (!m_quorum_build_config) {
            valid = false;
            return;
        }
        const auto candidate_floor{OldestRosterSnapshotHeight(
            *m_quorum_build_config, height)};
        if (!candidate_floor) {
            valid = false;
            return;
        }
        floor = floor ? std::min(*floor, *candidate_floor)
                      : *candidate_floor;
    };
    const auto inspect_recovery_roster =
        [&](const pq::RecoveryRosterRetentionDependency& dependency) {
            if (!valid) return;
            if (!m_quorum_build_config || !floor ||
                dependency.target_height < 0) {
                valid = false;
                return;
            }
            const auto key_floor{dependency.key_snapshot_height >= 0
                ? std::optional<int32_t>{dependency.key_snapshot_height}
                : pq::RegistrationCutoffHeight(m_quorum_build_config->schedule,
                      dependency.first_epoch,
                      m_quorum_build_config->registration_cutoff_blocks)};
            if (!key_floor) {
                valid = false;
                return;
            }
            // The capsule replaces the source snapshot only. Recovery still
            // resolves child keys at R and liveness at the signed target; a
            // lower-only floor through R retains both snapshots.
            floor = std::min(*floor, *key_floor);
        };
    const auto inspect = [&](const auto& chainlock) {
        if (!chainlock || !valid) return;
        inspect_height(chainlock->statement.height);
        if (!valid) return;
        std::optional<pq::RecoveryRosterRetentionDependency> dependency;
        if (!pq::GetRecoveryRosterRetentionDependency(
                chainlock->statement, dependency)) {
            valid = false;
            return;
        }
        if (dependency) inspect_recovery_roster(*dependency);
    };
    bool retain_bootstrap{true};
    if (m_persistence) {
        const auto durable{m_persistence->GetFinalityState()};
        retain_bootstrap = !durable.best ||
            (durable.best->statement.roster_transition ==
                 pq::RosterAuthorizationTransitionKind::INITIALIZE &&
             durable.best->statement.btcc_receipt_state == pq::BTCCReceiptState{});
        inspect(durable.best);
        inspect(durable.unsealed_btcc);
        if (durable.receipt_archive_authorization) {
            inspect(std::optional<pq::FinalChainLockRecordMetadata>{
                durable.receipt_archive_authorization->predecessor});
        }
        if (const auto authorization_base_height{
                m_persistence->OldestAuthorizationBaseHeight()}) {
            inspect_height(*authorization_base_height);
        }
        const auto dependencies{
            m_persistence
                ->LoadRecoveryRosterRetentionDependencies()};
        if (!dependencies) {
            valid = false;
        } else {
            for (const auto& dependency : *dependencies) {
                inspect_recovery_roster(dependency);
            }
        }
    }
    if ((!found_durable || retain_bootstrap) && m_config) {
        // SYSCOIN: Retain every potential first-receipt roster until a durable
        // successor authenticates the chain's chosen initialization receipt.
        // An unreceipted later INITIALIZE may coexist with an older certificate
        // whose receipt has not yet reached the chain.
        const auto first_target{m_quorum_build_config
            ? pq::NextEligibleChainLockTargetHeight(
                  m_quorum_build_config->schedule,
                  m_config->activation_predecessor_height)
            : std::nullopt};
        const auto first_roster_floor{first_target && m_quorum_build_config
            ? OldestRosterSnapshotHeight(
                  *m_quorum_build_config, *first_target)
            : std::nullopt};
        if (!first_roster_floor) {
            valid = false;
        } else {
            const int32_t bootstrap_floor{std::min(
                m_config->activation_predecessor_height, *first_roster_floor)};
            floor = floor ? std::min(*floor, bootstrap_floor) : bootstrap_floor;
        }
    }
    if (const auto input{m_historical_sync_revalidation_input.load()}) {
        // A volatile candidate can only lower the durable retention floor;
        // its bytes cannot replace the no-finality activation floor.
        inspect(input->certificate);
    }
    if (!valid) {
        // A durable certificate without reconstructible roster coordinates
        // cannot be safely imported. Preserve all snapshots and disable new
        // finality until the configured profile is repaired.
        floor = 0;
        m_persistence_failed.store(true);
        DisableShareAdmission();
    }
    deterministicMNManager->UpdateFinalitySnapshotRetentionFloor(floor);
}

std::optional<AuxiliaryHistoryGCAuthorizationGate::Token>
CChainLocksHandler::BeginChainLockAuxiliarySnapshotPublication()
{
    if (!deterministicMNManager) return std::nullopt;
    // SYSCOIN: This callback is reached only after context construction and
    // all 801 signatures (or while importing that same fsynced certificate).
    // Advance the publication generation while arming retain-all so an older
    // enforcement proof cannot release a newer certificate's barrier.
    const auto token{
        m_auxiliary_history_gc_auth_gate.ArmPublication([] {
            deterministicMNManager
                ->UpdateFinalitySnapshotPublicationRetention(true);
            return true;
        })};
    if (!token) return std::nullopt;
    if (!deterministicMNManager->FlushPendingSnapshotsToDisk(
            /*fSync=*/true)) {
        m_auxiliary_history_gc_auth_gate.Fail([this] {
            return RevokeAuxiliaryHistoryGCAuthorization();
        });
        return std::nullopt;
    }
    return token;
}

bool CChainLocksHandler::CaptureRecoveryUniverseForDurableCandidate(
    const pq::FinalChainLock& chainlock,
    pq::RecoveryUniverseCapsulePtr& capsule) const
{
    capsule.reset();
    const auto& source{
        chainlock.statement.roster_beacons.active
            .recovery_authority_source};
    if (source.IsNull()) return true;
    if (!source.IsStructurallyValid()) return false;

    const auto roster_cache{GetQuorumRosterCache()};
    if (!roster_cache) return false;
    LOCK(cs_main);
    const CBlockIndex* target{m_chainman.m_blockman.LookupBlockIndex(
        chainlock.statement.block_hash)};
    if (target == nullptr ||
        target->nHeight != chainlock.statement.height) {
        return false;
    }
    pq::QuorumBuildError error{pq::QuorumBuildError::NONE};
    capsule = roster_cache->GetOrCaptureRecoveryUniverse(
        source, *target, &error);
    return static_cast<bool>(capsule);
}

bool CChainLocksHandler::CompleteChainLockAuxiliarySnapshotPublication(
    AuxiliaryHistoryGCAuthorizationGate::Token token)
{
    UpdateDurableChainLockAuxiliaryRetention();
    if (m_auxiliary_history_gc_auth_gate.CompletePublication(token) ==
        AuxiliaryHistoryGCAuthorizationGate::MutationResult::APPLIED) {
        return true;
    }
    m_persistence_failed.store(true);
    DisableShareAdmission();
    return false;
}

void CChainLocksHandler::MaybeReleaseFinalitySnapshotPublicationRetention()
{
    const auto authorization_token{
        m_auxiliary_history_gc_auth_gate.ObserveReady()};
    if (!authorization_token) return;
    const auto revoke = [&] {
        const auto result{m_auxiliary_history_gc_auth_gate.Revoke([this] {
            return RevokeAuxiliaryHistoryGCAuthorization();
        })};
        if (result == AuxiliaryHistoryGCAuthorizationGate::
                          MutationResult::FAILED) {
            m_persistence_failed.store(true);
            DisableShareAdmission();
        }
    };
    const bool persisted_pending{WITH_LOCK(m_persisted_mutex, return
        m_pending_persisted.has_value() ||
        m_pending_persisted_unsealed_btcc.has_value() ||
        !m_pending_persisted_authorization_bases.empty() ||
        m_persisted_best_auth_pending ||
        m_persisted_unsealed_auth_pending ||
        m_persisted_invalid;)};
    const bool healthy{
        deterministicMNManager && m_config && m_quorum_build_config &&
        m_persistence && m_store && m_payment_audit_store &&
        m_payment_audit_staging_store &&
        m_payment_audit_store->IsHealthy() &&
        m_payment_audit_staging_store->IsHealthy() &&
        !m_persistence_failed.load() && m_enforced.load() &&
        !persisted_pending};
    if (!healthy) {
        revoke();
        return;
    }

    const auto durable_state{m_persistence->GetFinalityState()};
    const auto& durable_best{durable_state.best};
    const auto accepted_best{m_store->GetBestRecord()};
    CDeterministicMNManager::AuxiliaryHistoryGCAuthorization authorization;
    if (durable_best) {
        if (!accepted_best ||
            *durable_best != accepted_best->metadata ||
            !durable_best->IsInternallyConsistent(m_genesis_hash)) {
            revoke();
            return;
        }
        authorization.source = CDeterministicMNManager::
            AuxiliaryHistoryGCAuthorizationSource::
                ENFORCED_DURABLE_CHAINLOCK;
        authorization.block = {
            durable_best->statement.height,
            durable_best->statement.block_hash};
    } else {
        // A height-only activation boundary is not finality and cannot
        // authorize destructive pruning. Wait for an enforced durable winner.
        revoke();
        return;
    }

    const bool authorizer_active{WITH_LOCK(cs_main, {
        const CBlockIndex* active{
            m_chainman.ActiveChain()[authorization.block.height]};
        return active != nullptr &&
               active->GetBlockHash() == authorization.block.block_hash;
    })};
    if (!authorizer_active) {
        revoke();
        return;
    }

    // SYSCOIN: The same barrier publishes exact finality authority and releases
    // the all-branch hold, so maintenance cannot observe one without the other.
    const auto result{m_auxiliary_history_gc_auth_gate.TryPublish(
        *authorization_token, [&authorization] {
            return deterministicMNManager
                ->UpdateAuxiliaryHistoryGCAuthorization(
                    authorization, /*release_publication=*/true);
        })};
    if (result == AuxiliaryHistoryGCAuthorizationGate::MutationResult::FAILED) {
        m_persistence_failed.store(true);
        DisableShareAdmission();
    }
}

bool CChainLocksHandler::RevalidatePendingBTCCReceiptDependency()
{
    LOCK(cs_main);
    std::optional<DeferredBTCCReceiptCandidate> best_deferred;
    node::CBlockIndexWorkComparator compare;
    for (Chainstate* chainstate : m_chainman.GetAll()) {
        const auto candidate{
            chainstate->GetBestDeferredBTCCReceiptCandidate()};
        if (candidate &&
            (!best_deferred ||
             compare(best_deferred->best_candidate,
                     candidate->best_candidate))) {
            best_deferred = candidate;
        }
    }

    LOCK(m_pending_btcc_receipt_mutex);
    if (best_deferred) {
        const PendingBTCCReceiptDependency replacement{
            best_deferred->logical_id,
            best_deferred->carrier->GetBlockHash()};
        if (!m_pending_btcc_receipt ||
            replacement.logical_id !=
                m_pending_btcc_receipt->logical_id ||
            replacement.carrier_hash !=
                m_pending_btcc_receipt->carrier_hash) {
            if (m_pending_btcc_receipt) {
                LogPrint(BCLog::CHAINLOCKS,
                         "CChainLocksHandler::%s -- replacing stale "
                         "dependency %s with highest-work ADVANCE %s\n",
                         __func__,
                         m_pending_btcc_receipt->logical_id.ToString(),
                         replacement.logical_id.ToString());
            } else {
                LogPrint(BCLog::CHAINLOCKS,
                         "CChainLocksHandler::%s -- promoting highest-work "
                         "ADVANCE %s into the empty request lane\n",
                         __func__, replacement.logical_id.ToString());
            }
            m_pending_btcc_receipt = replacement;
            m_pending_btcc_last_request = std::chrono::microseconds{0};
        }
        return true;
    }

    if (m_pending_btcc_receipt) {
        LogPrint(BCLog::CHAINLOCKS,
                 "CChainLocksHandler::%s -- dropping stale carrier %s "
                 "dependency %s\n",
                 __func__,
                 m_pending_btcc_receipt->carrier_hash.ToString(),
                 m_pending_btcc_receipt->logical_id.ToString());
        m_pending_btcc_receipt.reset();
        m_pending_btcc_last_request = std::chrono::microseconds{0};
    }
    return false;
}

bool CChainLocksHandler::RevalidatePendingPaymentAuditReceiptDependency()
{
    LOCK(cs_main);
    return RevalidatePendingPaymentAuditReceiptDependencyLocked();
}

bool CChainLocksHandler::RevalidatePendingPaymentAuditReceiptDependencyLocked()
{
    AssertLockHeld(cs_main);
    // A connected replay boundary must make progress before a later branch
    // can use the same bounded request lane. The getter authenticates the
    // exact active marker, frontier carrier, and current provenance token.
    std::optional<PendingPaymentAuditReceiptDependency> replacement{
        GetPaymentAuditReplayDependency()};
    std::optional<DeferredBTCCReceiptCandidate> best_deferred;
    node::CBlockIndexWorkComparator compare;
    if (!replacement) {
        for (Chainstate* chainstate : m_chainman.GetAll()) {
            const auto candidate{
                chainstate->GetBestDeferredPaymentAuditReceiptCandidate()};
            if (candidate &&
                (!best_deferred ||
                 compare(best_deferred->best_candidate,
                         candidate->best_candidate))) {
                best_deferred = candidate;
            }
        }
    }

    if (best_deferred && best_deferred->carrier != nullptr &&
        best_deferred->best_candidate != nullptr) {
        CBlock carrier_block;
        if (m_chainman.m_blockman.ReadBlockFromDisk(
                carrier_block, *best_deferred->carrier)) {
            const auto receipt{ExtractDeferredPaymentAuditReceipt(
                carrier_block, best_deferred->logical_id,
                *best_deferred->carrier,
                *best_deferred->best_candidate)};
            if (receipt && best_deferred->carrier->pprev != nullptr) {
                replacement = PendingPaymentAuditReceiptDependency{
                    *receipt, best_deferred->carrier->GetBlockHash(),
                    best_deferred->carrier->pprev->GetBlockHash()};
            }
        }
    }

    LOCK(m_pending_payment_audit_receipt_mutex);
    if (replacement) {
        if (m_pending_payment_audit_receipt == replacement) {
            return true;
        }
        LogPrint(BCLog::CHAINLOCKS,
                 "CChainLocksHandler::%s -- reconstructing required "
                 "payment-audit carrier %s witness %s\n",
                 __func__, replacement->carrier_hash.ToString(),
                 replacement->receipt.audit_witness_id.ToString());
        if (m_pending_payment_audit_seal) {
            LOCK(m_needed_btcc_certificate_mutex);
            (void)EraseNeededBTCCCertificate(
                m_needed_btcc_certificate,
                NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL,
                m_pending_payment_audit_seal->source_token);
            m_pending_payment_audit_seal.reset();
        }
        m_pending_payment_audit_receipt = std::move(replacement);
        m_pending_payment_audit_last_request =
            std::chrono::microseconds{0};
        return true;
    }
    if (best_deferred) {
        // Disk or index readiness is a local retry condition. Preserve the
        // previously authorized exact dependency until its replacement has
        // been reconstructed completely.
        if (m_pending_payment_audit_receipt &&
            m_pending_payment_audit_receipt->source ==
                PaymentAuditReceiptDependencySource::DEFERRED_CANDIDATE) {
            for (Chainstate* chainstate : m_chainman.GetAll()) {
                const auto dependency{
                    chainstate->m_deferred_btcc_receipt_candidates.find(
                        m_pending_payment_audit_receipt->receipt
                            .audit_witness_id)};
                if (dependency ==
                        chainstate->m_deferred_btcc_receipt_candidates.end() ||
                    dependency->second.kind !=
                        DeferredReceiptCertificateKind::PAYMENT_AUDIT) {
                    continue;
                }
                for (const auto& [carrier, candidates] :
                     dependency->second.branches) {
                    if (carrier != nullptr && carrier->pprev != nullptr &&
                        carrier->GetBlockHash() ==
                            m_pending_payment_audit_receipt->carrier_hash &&
                        carrier->pprev->GetBlockHash() ==
                            m_pending_payment_audit_receipt
                                ->carrier_parent_hash &&
                        (carrier->nStatus &
                         (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) == 0 &&
                        (carrier->nStatus & BLOCK_HAVE_DATA) != 0 &&
                        !carrier->IsAssumedValid() &&
                        carrier->IsValid(BLOCK_VALID_TRANSACTIONS)) {
                        for (const CBlockIndex* candidate : candidates) {
                            if (candidate != nullptr &&
                                (candidate->nStatus &
                                 (BLOCK_FAILED_MASK |
                                  BLOCK_CONFLICT_CHAINLOCK)) == 0 &&
                                (candidate->nStatus & BLOCK_HAVE_DATA) != 0 &&
                                !candidate->IsAssumedValid() &&
                                candidate->IsValid(
                                    BLOCK_VALID_TRANSACTIONS) &&
                                candidate->HaveNumChainTxs() &&
                                (chainstate->m_chain.Tip() == nullptr ||
                                 candidate->nChainWork >
                                     chainstate->m_chain.Tip()->nChainWork)) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        if (m_pending_payment_audit_seal) {
            LOCK(m_needed_btcc_certificate_mutex);
            (void)EraseNeededBTCCCertificate(
                m_needed_btcc_certificate,
                NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL,
                m_pending_payment_audit_seal->source_token);
            m_pending_payment_audit_seal.reset();
        }
        m_pending_payment_audit_receipt.reset();
        m_pending_payment_audit_last_request =
            std::chrono::microseconds{0};
        return false;
    }
    // Neither an active replay source nor a deferred carrier still owns the
    // old singleton. Never synthesize authority from an orphaned map key.
    if (m_pending_payment_audit_seal) {
        LOCK(m_needed_btcc_certificate_mutex);
        (void)EraseNeededBTCCCertificate(
            m_needed_btcc_certificate,
            NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL,
            m_pending_payment_audit_seal->source_token);
        m_pending_payment_audit_seal.reset();
    }
    m_pending_payment_audit_receipt.reset();
    m_pending_payment_audit_last_request = std::chrono::microseconds{0};
    return false;
}

std::optional<CChainLocksHandler::PendingPaymentAuditSealDependency>
CChainLocksHandler::MakePendingPaymentAuditSealDependency(
    const uint256& genesis_hash,
    const PendingPaymentAuditReceiptDependency& owner,
    const pq::ChainLockStatement& statement,
    const std::optional<pq::RosterAuthorizationBaseIdentity>& objective_base,
    const std::optional<pq::RosterAuthorizationBaseIdentity>& requested_base,
    uint64_t request_revision)
{
    const bool valid_source{
        owner.source == PaymentAuditReceiptDependencySource::PRESEAL_REPLAY
            ? !owner.source_token.IsNull()
            : owner.source ==
                      PaymentAuditReceiptDependencySource::DEFERRED_CANDIDATE &&
                  owner.source_token.IsNull()};
    if (genesis_hash.IsNull() || !owner.receipt.IsStructurallyValid() ||
        owner.receipt.IsNull() || owner.carrier_hash.IsNull() ||
        owner.carrier_parent_hash.IsNull() || !valid_source ||
        !statement.IsStructurallyValid() ||
        owner.receipt.seal_height != statement.height ||
        owner.receipt.seal_block_hash != statement.block_hash) {
        return std::nullopt;
    }
    const bool initializes{
        statement.roster_transition ==
        pq::RosterAuthorizationTransitionKind::INITIALIZE};
    if ((initializes &&
         (objective_base || !statement.roster_authorization_base.IsNull())) ||
        (!initializes &&
         (!objective_base || objective_base->IsNull() ||
          *objective_base != statement.roster_authorization_base)) ||
        (requested_base &&
         (!objective_base || requested_base->IsNull() ||
          !requested_base->IsStructurallyValid() ||
          requested_base->height > objective_base->height ||
          requested_base->height >= statement.height ||
          (requested_base->height == objective_base->height &&
           *requested_base != *objective_base)))) {
        return std::nullopt;
    }
    const uint256 logical_id{
        pq::GetLogicalChainLockId(genesis_hash, statement)};
    if (logical_id.IsNull()) return std::nullopt;

    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_PAYMENT_AUDIT_SEAL_FETCH_V1"}
           << owner.receipt << owner.carrier_hash
           << owner.carrier_parent_hash
           << static_cast<uint8_t>(owner.source) << owner.source_token
           << statement
           << (objective_base ? *objective_base
                              : pq::RosterAuthorizationBaseIdentity{})
           << logical_id << requested_base.has_value()
           << requested_base.value_or(pq::RosterAuthorizationBaseIdentity{})
           << request_revision;
    const uint256 source_token{writer.GetHash()};
    if (source_token.IsNull()) return std::nullopt;
    return PendingPaymentAuditSealDependency{
        owner, statement,
        objective_base.value_or(
            pq::RosterAuthorizationBaseIdentity{}),
        logical_id, source_token, requested_base, request_revision};
}

bool CChainLocksHandler::PublishPendingPaymentAuditSealDependency(
    std::optional<PendingPaymentAuditSealDependency>& current,
    const PendingPaymentAuditSealDependency& dependency)
{
    if (dependency.logical_id.IsNull() || dependency.source_token.IsNull()) {
        return false;
    }
    if (current == dependency) return false;
    current = dependency;
    return true;
}

bool CChainLocksHandler::DoesPaymentAuditSealSourceMatch(
    const PaymentAuditSealFetchCapability& capability,
    const std::optional<PendingPaymentAuditReceiptDependency>& pending,
    const std::optional<PendingPaymentAuditSealDependency>& seal,
    const std::optional<NeededBTCCCertificate>& needed) noexcept
{
    const auto& dependency{capability.dependency};
    // This is download ownership, not ordinary verification authority. A
    // parent lost to retention must leave the request consumable so the
    // full verifier below can descend and recover that parent again.
    const bool exact_base{
        !capability.objective_base ||
            (!dependency.objective_base.IsNull() &&
                capability.objective_base->certificate &&
                capability.objective_base->verification_context &&
                capability.objective_base->metadata.AuthorizationBase() ==
                    dependency.objective_base &&
                capability.objective_base->metadata.IsInternallyConsistent(
                    capability.objective_base->verification_context
                        ->GenesisHash()) &&
                capability.objective_base->certificate->statement ==
                    capability.objective_base->metadata.statement &&
                capability.objective_base->verification_context
                        ->Statement() ==
                    capability.objective_base->metadata.statement)};
    return exact_base && pending && *pending == dependency.owner && seal &&
        *seal == dependency && needed &&
        needed->source ==
            NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL &&
        needed->logical_id == dependency.RequestedIdentity().logical_id &&
        needed->source_token == dependency.source_token;
}

bool CChainLocksHandler::StagePendingPaymentAuditSealDependency(
    const PendingPaymentAuditSealDependency& dependency)
{
    if (!m_store) return false;
    const auto already_servable{
        m_store->GetServableByLogicalId(dependency.logical_id)};
    if (already_servable &&
        already_servable->statement != dependency.statement) {
        return false;
    }
    std::optional<pq::VerifiedRosterAuthorizationBaseView> objective_base;
    if (!already_servable && !dependency.objective_base.IsNull()) {
        objective_base = m_store->GetVerifiedRosterAuthorizationBase(
            dependency.objective_base);
    }
    auto staged{dependency};
    if (!already_servable && !objective_base &&
        !dependency.objective_base.IsNull() && !dependency.requested_base) {
        const auto requested{MakePendingPaymentAuditSealDependency(
            m_genesis_hash, dependency.owner, dependency.statement,
            dependency.objective_base, dependency.objective_base,
            dependency.request_revision)};
        if (!requested) return false;
        staged = *requested;
    }
    LOCK(m_pending_payment_audit_receipt_mutex);
    if (!m_pending_payment_audit_receipt ||
        *m_pending_payment_audit_receipt != dependency.owner) {
        return false;
    }
    LOCK(m_needed_btcc_certificate_mutex);
    if (already_servable) {
        if (m_pending_payment_audit_seal) {
            (void)EraseNeededBTCCCertificate(
                m_needed_btcc_certificate,
                NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL,
                m_pending_payment_audit_seal->source_token);
            m_pending_payment_audit_seal.reset();
        }
        m_pending_payment_audit_last_request =
            std::chrono::microseconds{0};
        return true;
    }
    if (m_pending_payment_audit_seal &&
        m_pending_payment_audit_seal->owner == dependency.owner &&
        m_pending_payment_audit_seal->statement == dependency.statement &&
        m_pending_payment_audit_seal->objective_base ==
            dependency.objective_base) {
        // A duplicate audit cannot restart an in-flight descent or revive
        // the source token from an earlier request of the same identity.
        return true;
    }
    if (m_pending_payment_audit_seal &&
        m_pending_payment_audit_seal->source_token !=
            staged.source_token) {
        (void)EraseNeededBTCCCertificate(
            m_needed_btcc_certificate,
            NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL,
            m_pending_payment_audit_seal->source_token);
    }
    (void)PublishPendingPaymentAuditSealDependency(
        m_pending_payment_audit_seal, staged);
    (void)PublishNeededBTCCCertificate(
        m_needed_btcc_certificate,
        NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL,
        staged.RequestedIdentity().logical_id, staged.source_token);
    return DoesPaymentAuditSealSourceMatch(
        PaymentAuditSealFetchCapability{
            staged, std::move(objective_base)},
        m_pending_payment_audit_receipt,
        m_pending_payment_audit_seal,
        m_needed_btcc_certificate);
}

bool CChainLocksHandler::AdvancePaymentAuditSealDependency(
    const PaymentAuditSealFetchCapability& capability,
    const pq::RosterAuthorizationBaseIdentity& missing_base)
{
    const auto& previous{capability.dependency};
    if (missing_base.IsNull() || !missing_base.IsStructurallyValid() ||
        missing_base.height >= previous.RequestedIdentity().height ||
        previous.request_revision == std::numeric_limits<uint64_t>::max()) {
        return false;
    }
    const auto next{MakePendingPaymentAuditSealDependency(
        m_genesis_hash, previous.owner, previous.statement,
        previous.objective_base, missing_base,
        previous.request_revision + 1)};
    if (!next) return false;

    LOCK(cs_main);
    const auto owner{ResolvePendingPaymentAuditContext(
        previous.owner.receipt.audit_witness_id)};
    if (!owner || owner->dependency != previous.owner) return false;
    const CBlockIndex* carrier{m_chainman.m_blockman.LookupBlockIndex(
        previous.owner.carrier_hash)};
    const auto requested{previous.RequestedIdentity()};
    const CBlockIndex* current{carrier
        ? carrier->GetAncestor(requested.height) : nullptr};
    const CBlockIndex* target{carrier
        ? carrier->GetAncestor(missing_base.height) : nullptr};
    if (!current || current->GetBlockHash() != requested.block_hash ||
        !target || target->GetBlockHash() != missing_base.block_hash) {
        return false;
    }
    std::optional<pq::RosterAuthorizationBaseIdentity> selected;
    (void)ResolveObjectiveRosterAuthorizationContext(
        *current, nullptr, &selected);
    if (!selected || *selected != missing_base) return false;
    LOCK(m_pending_payment_audit_receipt_mutex);
    LOCK(m_needed_btcc_certificate_mutex);
    if (!DoesPaymentAuditSealSourceMatch(
            capability, m_pending_payment_audit_receipt,
            m_pending_payment_audit_seal, m_needed_btcc_certificate)) {
        return false;
    }
    m_pending_payment_audit_seal = *next;
    (void)PublishNeededBTCCCertificate(
        m_needed_btcc_certificate,
        NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL,
        next->RequestedIdentity().logical_id, next->source_token);
    return true;
}

void CChainLocksHandler::ClearPendingPaymentAuditDependenciesForStop()
{
    LOCK(m_pending_payment_audit_receipt_mutex);
    LOCK(m_needed_btcc_certificate_mutex);
    const std::optional<uint256> seal_token{
        m_pending_payment_audit_seal
            ? std::optional<uint256>{
                  m_pending_payment_audit_seal->source_token}
            : std::nullopt};
    (void)EraseNeededBTCCCertificate(
        m_needed_btcc_certificate,
        NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL,
        seal_token);
    m_pending_payment_audit_seal.reset();
    m_pending_payment_audit_receipt.reset();
    m_pending_payment_audit_last_request =
        std::chrono::microseconds{0};
}

std::optional<CChainLocksHandler::PaymentAuditSealFetchCapability>
CChainLocksHandler::GetPaymentAuditSealFetchCapability(
    const uint256& logical_id) const
{
    if (!m_store || logical_id.IsNull()) return std::nullopt;
    std::optional<PendingPaymentAuditSealDependency> dependency;
    {
        LOCK(m_pending_payment_audit_receipt_mutex);
        LOCK(m_needed_btcc_certificate_mutex);
        if (!m_pending_payment_audit_seal ||
            m_pending_payment_audit_seal->RequestedIdentity().logical_id !=
                logical_id) {
            return std::nullopt;
        }
        dependency = m_pending_payment_audit_seal;
    }
    std::optional<pq::VerifiedRosterAuthorizationBaseView> objective_base;
    if (!dependency->objective_base.IsNull()) {
        objective_base = m_store->GetVerifiedRosterAuthorizationBase(
            dependency->objective_base);
    }
    PaymentAuditSealFetchCapability capability{
        *dependency, std::move(objective_base)};
    LOCK(m_pending_payment_audit_receipt_mutex);
    LOCK(m_needed_btcc_certificate_mutex);
    if (!DoesPaymentAuditSealSourceMatch(
            capability, m_pending_payment_audit_receipt,
            m_pending_payment_audit_seal,
            m_needed_btcc_certificate)) {
        return std::nullopt;
    }
    return capability;
}

bool CChainLocksHandler::IsPaymentAuditSealFetchCapabilityCurrent(
    const PaymentAuditSealFetchCapability& capability) const
{
    const auto current{GetPaymentAuditSealFetchCapability(
        capability.dependency.RequestedIdentity().logical_id)};
    if (!current || current->dependency != capability.dependency ||
        current->objective_base.has_value() !=
            capability.objective_base.has_value()) {
        return false;
    }
    return !current->objective_base ||
        current->objective_base->metadata ==
            capability.objective_base->metadata;
}

bool CChainLocksHandler::AuthorizePaymentAuditSealPersistence(
    const PaymentAuditSealFetchCapability& capability,
    const std::function<bool()>& persist_record,
    pq::ChainLockFinalityError* error) const
{
    if (!persist_record || !m_store) {
        if (error != nullptr) {
            *error = pq::ChainLockFinalityError::CONTEXT_CHANGED;
        }
        return false;
    }
    // Marker recovery can precede its engine replay's chainstate lock. Keep
    // the actual owner revision stable through the certificate fsync, rather
    // than relying only on the still-published request tuple.
    LOCK(cs_main);
    const auto owner{ResolvePendingPaymentAuditContext(
        capability.dependency.owner.receipt.audit_witness_id)};
    if (!owner || owner->dependency != capability.dependency.owner) {
        if (error != nullptr) {
            *error = pq::ChainLockFinalityError::CONTEXT_CHANGED;
        }
        return false;
    }
    LOCK(m_pending_payment_audit_receipt_mutex);
    LOCK(m_needed_btcc_certificate_mutex);
    const bool source_current{DoesPaymentAuditSealSourceMatch(
        capability, m_pending_payment_audit_receipt,
        m_pending_payment_audit_seal,
        m_needed_btcc_certificate)};
    if (!source_current) {
        if (error != nullptr) {
            *error = pq::ChainLockFinalityError::CONTEXT_CHANGED;
        }
        return false;
    }
    return persist_record();
}

void CChainLocksHandler::CompletePaymentAuditSealFetch(
    const PaymentAuditSealFetchCapability& capability)
{
    std::optional<PendingPaymentAuditSealDependency> next;
    if (capability.dependency.requested_base) {
        const auto& previous{capability.dependency};
        if (!m_store || previous.request_revision ==
                            std::numeric_limits<uint64_t>::max()) {
            return;
        }
        const auto base{m_store->GetVerifiedRosterAuthorizationBase(
            previous.objective_base)};
        next = MakePendingPaymentAuditSealDependency(
            m_genesis_hash, previous.owner, previous.statement,
            previous.objective_base,
            base ? std::optional<pq::RosterAuthorizationBaseIdentity>{}
                 : std::optional<pq::RosterAuthorizationBaseIdentity>{
                       previous.objective_base},
            previous.request_revision + 1);
        if (!next) return;
    }
    LOCK(m_pending_payment_audit_receipt_mutex);
    LOCK(m_needed_btcc_certificate_mutex);
    if (!DoesPaymentAuditSealSourceMatch(
            capability, m_pending_payment_audit_receipt,
            m_pending_payment_audit_seal,
            m_needed_btcc_certificate)) {
        return;
    }
    (void)EraseNeededBTCCCertificate(
        m_needed_btcc_certificate,
        NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL,
        capability.dependency.source_token);
    m_pending_payment_audit_seal = next;
    if (next) {
        (void)PublishNeededBTCCCertificate(
            m_needed_btcc_certificate,
            NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL,
            next->RequestedIdentity().logical_id, next->source_token);
    }
    m_pending_payment_audit_last_request =
        std::chrono::microseconds{0};
}

std::optional<CChainLocksHandler::RuntimeVerificationContext>
CChainLocksHandler::BuildPaymentAuditSealVerificationContext(
    const PaymentAuditSealFetchCapability& capability,
    const pq::ChainLockStatement& statement,
    bool publish_roster,
    std::optional<pq::RosterAuthorizationBaseIdentity>* missing_base) const
{
    if (missing_base != nullptr) missing_base->reset();
    if (!m_config || !m_quorum_build_config || !m_store) {
        return std::nullopt;
    }
    const auto& dependency{capability.dependency};
    const auto rebuilt{MakePendingPaymentAuditSealDependency(
        m_genesis_hash, dependency.owner, dependency.statement,
        dependency.objective_base.IsNull()
            ? std::optional<pq::RosterAuthorizationBaseIdentity>{}
            : std::optional<pq::RosterAuthorizationBaseIdentity>{
                  dependency.objective_base},
        dependency.requested_base, dependency.request_revision)};
    if (!rebuilt || *rebuilt != dependency) return std::nullopt;
    const pq::RosterAuthorizationBaseIdentity received{
        statement.height, statement.block_hash,
        pq::GetLogicalChainLockId(m_genesis_hash, statement)};
    if (!statement.IsStructurallyValid() ||
        received != dependency.RequestedIdentity() ||
        (!dependency.requested_base && statement != dependency.statement) ||
        (dependency.requested_base &&
         !pq::IsBTCCCandidateHeight(m_config->btcc_schedule,
                                   statement.height))) {
        return std::nullopt;
    }

    uint64_t roster_source_generation{0};
    const auto roster_cache{
        GetQuorumRosterCache(&roster_source_generation)};
    if (!roster_cache) return std::nullopt;

    const CBlockIndex* seal{nullptr};
    std::optional<ObjectiveRosterAuthorizationContext> objective;
    std::optional<pq::RosterAuthorizationVerificationContext>
        authorization;
    {
        LOCK(cs_main);
        const auto historical{ResolvePendingPaymentAuditContext(
            dependency.owner.receipt.audit_witness_id)};
        if (!historical || historical->dependency != dependency.owner) {
            return std::nullopt;
        }
        const pq::PaymentAuditScheduleConfig audit_config{
            m_config->chainlock_schedule, m_config->btcc_schedule};
        const auto audit_schedule{pq::BuildPaymentAuditEpochSchedule(
            audit_config, dependency.owner.receipt.epoch)};
        seal = m_chainman.m_blockman.LookupBlockIndex(
            statement.block_hash);
        const CBlockIndex* carrier{
            m_chainman.m_blockman.LookupBlockIndex(
                dependency.owner.carrier_hash)};
        if (!audit_schedule ||
            audit_schedule->seal_height != dependency.statement.height ||
            !pq::PaymentAuditCarrierWindow{
                 dependency.owner.receipt.epoch,
                 audit_schedule->carrier_start_height,
                 audit_schedule->carrier_end_height_exclusive}
                 .Contains(dependency.owner.receipt.carrier_height) ||
            carrier == nullptr || carrier->pprev == nullptr ||
            carrier->nHeight != dependency.owner.receipt.carrier_height ||
            carrier->pprev->GetBlockHash() !=
                dependency.owner.carrier_parent_hash ||
            statement.previous_chainlock_height <
                m_config->activation_predecessor_height ||
            carrier->GetAncestor(statement.height) != seal ||
            ClassifyPaymentAuditSealContextCached(
                seal, statement.height,
                statement.previous_chainlock_height,
                statement.previous_chainlock_hash,
                PaymentAuditSealValidation::THRESHOLD_ATTESTED_HISTORY) !=
                PaymentAuditContextStatus::READY) {
            return std::nullopt;
        }
        const auto indexed_btcc{IndexedBTCCReceiptState(*seal)};
        const auto indexed_audit{IndexedPaymentAuditReceiptState(*seal)};
        pq::BTCCValidationError btcc_error{pq::BTCCValidationError::NONE};
        if (!indexed_btcc || !indexed_audit ||
            *indexed_btcc != statement.btcc_receipt_state ||
            *indexed_audit !=
                statement.payment_audit_receipt_state ||
            seal->pqPaymentProbationStateHash !=
                statement.payment_probation_state_hash ||
            !pq::ValidateBTCCursorTransition(
                m_config->btcc_schedule, *seal,
                statement.previous_btcc_cursor,
                statement.accepted_btcc_cursor,
                statement.btcc_advance, &btcc_error)) {
            return std::nullopt;
        }

        if (statement.roster_transition !=
            pq::RosterAuthorizationTransitionKind::INITIALIZE) {
            const auto ordinary_base{
                m_store->GetVerifiedRosterAuthorizationBase(
                    statement.roster_authorization_base)};
            std::optional<pq::RosterAuthorizationBaseIdentity> selected;
            objective = ResolveObjectiveRosterAuthorizationContext(
                *seal, ordinary_base ? &*ordinary_base : nullptr, &selected);
            if (!selected || *selected != statement.roster_authorization_base ||
                selected->height >= statement.height) {
                return std::nullopt;
            }
            if (!ordinary_base) {
                if (missing_base != nullptr) *missing_base = *selected;
                return std::nullopt;
            }
            if (!objective || !objective->base ||
                objective->base->metadata.AuthorizationBase() !=
                    statement.roster_authorization_base) {
                return std::nullopt;
            }
        } else if (!statement.roster_authorization_base.IsNull()) {
            return std::nullopt;
        }
    }
    // The ordinary authorization builder samples chain state internally and
    // may perform roster work; it must run without cs_main held.
    authorization = BuildNetworkRosterAuthorizationContext(
        statement, *seal, objective ? &*objective : nullptr);
    if (!authorization || seal == nullptr) return std::nullopt;

    pq::QuorumBuildError build_error{pq::QuorumBuildError::NONE};
    const auto roster_set{publish_roster
        ? roster_cache->GetVerifiedActive(
              statement.height, *seal,
              statement.roster_beacons.active,
              &build_error)
        : roster_cache->GetVerifiedActiveNoPublish(
              statement.height, *seal,
              statement.roster_beacons.active,
              &build_error)};
    if (!roster_set) return std::nullopt;
    pq::ChainLockVerificationError verification_error{
        pq::ChainLockVerificationError::NONE};
    auto prepared{pq::PreparedChainLockContext::Create(
        m_config->chainlock_schedule, statement,
        roster_set, *authorization, &verification_error)};
    if (!prepared) return std::nullopt;
    return RuntimeVerificationContext{
        std::move(prepared), HistoricalAdmissionContext{},
        roster_source_generation};
}

CChainLocksHandler::HistoricalAdmissionContext
CChainLocksHandler::GetHistoricalAdmission(
    const pq::ChainLockStatement& statement,
    const uint256& logical_id) const
{
    LOCK(cs_main);
    return GetHistoricalAdmissionLocked(statement, logical_id);
}

bool CChainLocksHandler::IsExactHistoricalResetCandidate(
    const pq::ChainLockStatement& statement,
    const pq::ChainLockScheduleConfig& chainlock,
    const pq::BTCCScheduleConfig& btcc,
    int32_t activation_predecessor_height,
    const uint256& activation_predecessor_hash,
    bool has_durable_best,
    bool target_is_active,
    const uint256& target_btcp_prev,
    bool has_verified_historical_recovery) noexcept
{
    if (!target_is_active || !statement.IsStructurallyValid()) return false;
    const auto target_epoch{
        pq::EpochForHeight(chainlock, statement.height)};
    const auto reset_transition{
        pq::CanonicalRosterResetTransitionForTarget(
            chainlock, btcc, activation_predecessor_height,
            statement.height,
            statement.roster_transition !=
                pq::RosterAuthorizationTransitionKind::INITIALIZE)};
    if (!target_epoch || !reset_transition ||
        *reset_transition != statement.roster_transition) {
        return false;
    }
    const auto& newest{statement.roster_beacons.active.seeds.back()};
    if (!newest.IsReady() || newest.epoch != *target_epoch) return false;

    if (*reset_transition ==
        pq::RosterAuthorizationTransitionKind::INITIALIZE) {
        return !has_durable_best &&
               statement.btcc_receipt_state == pq::BTCCReceiptState{} &&
               pq::IsInitialNormalRosterBeaconWindow(
                   statement.roster_beacons) &&
               statement.previous_chainlock_height ==
                   activation_predecessor_height &&
               statement.previous_chainlock_hash ==
                   activation_predecessor_hash &&
               statement.previous_btcc_cursor.IsNull() &&
               newest.anchor_cursor.sys_height == statement.height &&
               newest.anchor_cursor.sys_hash == statement.block_hash &&
               target_btcp_prev == newest.anchor_cursor.btc_hash &&
               statement.accepted_btcc_cursor == newest.anchor_cursor &&
               statement.btcc_advance == pq::BTCCAdvance::ADVANCE;
    }
    return (has_durable_best || has_verified_historical_recovery) &&
           *reset_transition ==
               pq::RosterAuthorizationTransitionKind::RECOVER &&
           pq::IsRecoveryRosterBeaconWindow(statement.roster_beacons) &&
           statement.btcc_advance == pq::BTCCAdvance::KEEP;
}

CChainLocksHandler::HistoricalAdmissionContext
CChainLocksHandler::GetHistoricalAdmissionLocked(
    const pq::ChainLockStatement& statement,
    const uint256& logical_id) const
{
    AssertLockHeld(cs_main);
    if (!statement.IsStructurallyValid() || logical_id.IsNull() ||
        !m_config || !m_store ||
        m_persistence_failed.load() || IsPersistedChainLockPending()) {
        return {};
    }
    const auto expected_target{pq::NextEligibleChainLockTargetHeight(
        m_config->chainlock_schedule,
        statement.previous_chainlock_height)};
    const bool initializes{statement.roster_transition ==
        pq::RosterAuthorizationTransitionKind::INITIALIZE};
    if (initializes
            ? statement.previous_chainlock_height !=
                  m_config->activation_predecessor_height ||
                  !pq::IsCanonicalRosterInitializationTarget(
                      m_config->chainlock_schedule, m_config->btcc_schedule,
                      m_config->activation_predecessor_height, statement.height)
            : !expected_target || statement.height != *expected_target) {
        return {};
    }

    const auto best{m_store->GetBestRecord()};
    if (!m_chainman.IsBaseBlockSyncComplete() ||
        (m_chainman.IsSnapshotActive() &&
         !m_chainman.IsSnapshotValidated())) {
        return {};
    }
    const CBlockIndex* tip{m_chainman.ActiveTip()};
    const CBlockIndex* target{m_chainman.m_blockman.LookupBlockIndex(
        statement.block_hash)};
    const CBlockIndex* active_target{
        tip == nullptr || tip->nHeight < statement.height
            ? nullptr
            : tip->GetAncestor(statement.height)};
    if (tip == nullptr || target == nullptr ||
        target->nHeight != statement.height) {
        return {};
    }
    const CBlockIndex* activation_predecessor{
        !best && tip->nHeight >= m_config->activation_predecessor_height
            ? tip->GetAncestor(m_config->activation_predecessor_height)
            : nullptr};
    if (!best && activation_predecessor == nullptr) return {};
    const pq::ChainLockPredecessor local{
        best ? pq::ChainLockPredecessor{
                   best->metadata.statement.height,
                   best->metadata.statement.block_hash,
                   best->metadata.statement.accepted_btcc_cursor}
             : pq::ChainLockPredecessor{
                   m_config->activation_predecessor_height,
                   activation_predecessor->GetBlockHash(), {}}};
    const bool target_is_active{target == active_target};

    pq::BTCCPresealState preseal;
    pq::PaymentAuditPresealState payment_audit_preseal;
    {
        LOCK(m_btcc_preseal_mutex);
        preseal = m_btcc_preseal_state;
        payment_audit_preseal = m_payment_audit_preseal_state;
    }
    // A side-branch current certificate may adjudicate only the ordinary
    // signing round. Durable BTCC/payment replay obligations stay bound to
    // their active/prospective marker branch and revision.
    if (!target_is_active &&
        (!preseal.IsEmpty() || !payment_audit_preseal.IsEmpty())) {
        return {};
    }
    const auto imported{GetPoWHistoricalSyncAuthorization()};
    if (!initializes && !imported &&
        m_config->btcc_receipt_assumption_anchor.IsDisabled() &&
        (payment_audit_preseal.IsEmpty() ||
         !IsPaymentAuditPresealActive())) {
        return {};
    }
    const uint256 marker_token{PresealAdmissionToken(
        preseal, payment_audit_preseal)};
    bool exact_preseal_receipt{false};
    bool has_uncovered_active_marker{false};
    bool candidate_covers_active_markers{true};
    const auto inspect_marker = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!marker || !marker->IsStructurallyValid()) return;
        const CBlockIndex* earliest{
            m_chainman.m_blockman.LookupBlockIndex(
                marker->earliest_carrier_hash)};
        const CBlockIndex* terminal{
            m_chainman.m_blockman.LookupBlockIndex(
                marker->terminal_carrier_hash)};
        if (earliest == nullptr || terminal == nullptr ||
            earliest->nHeight != marker->earliest_carrier_height ||
            terminal->nHeight != marker->terminal_carrier_height ||
            tip->GetAncestor(terminal->nHeight) != terminal ||
            terminal->GetAncestor(earliest->nHeight) != earliest) {
            return;
        }

        const bool winner_covers{
            best && best->metadata.statement.height >= terminal->nHeight &&
            tip->GetAncestor(best->metadata.statement.height) != nullptr &&
            tip->GetAncestor(best->metadata.statement.height)->GetBlockHash() ==
                best->metadata.statement.block_hash &&
            tip->GetAncestor(best->metadata.statement.height)
                    ->GetAncestor(terminal->nHeight) == terminal};
        const auto& receipt{marker->terminal_receipt};
        const bool exact_receipt_verified{
            CheckBTCCReceiptCertificate(receipt, *terminal) ==
            BTCCReceiptCertificateStatus::VERIFIED};
        const auto terminal_parent_state{
            terminal->pprev == nullptr
                ? std::optional<pq::BTCCReceiptState>{}
                : IndexedBTCCReceiptState(*terminal->pprev)};
        if (!terminal_parent_state ||
            *terminal_parent_state !=
                marker->terminal_parent_receipt_state) {
            has_uncovered_active_marker = true;
            candidate_covers_active_markers = false;
            return;
        }
        if (!winner_covers && !exact_receipt_verified &&
            !IsPoWHistoricalPrefixCovered(*terminal)) {
            has_uncovered_active_marker = true;
            candidate_covers_active_markers =
                candidate_covers_active_markers &&
                target->nHeight >= terminal->nHeight &&
                target->GetAncestor(terminal->nHeight) == terminal;
        }

        exact_preseal_receipt =
            exact_preseal_receipt ||
            (!winner_covers && !exact_receipt_verified &&
             logical_id == receipt.chainlock_logical_id &&
             statement.height > m_config->activation_predecessor_height &&
             statement.height == receipt.chainlock_target_height &&
             statement.block_hash == receipt.chainlock_target_hash &&
             statement.accepted_btcc_cursor == receipt.accepted_cursor &&
             statement.previous_btcc_cursor ==
                 terminal_parent_state->cursor &&
             pq::IsExactBTCCReceiptTransition(
                 *terminal_parent_state, receipt,
                 statement.btcc_advance) &&
             target->GetAncestor(terminal->nHeight) == nullptr);
    };
    inspect_marker(preseal.active);
    inspect_marker(preseal.prospective);

    const auto inspect_payment_audit_marker = [&](const auto& marker,
                                                  bool active_slot)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!marker || !marker->IsStructurallyValid()) return;
        const CBlockIndex* earliest{
            m_chainman.m_blockman.LookupBlockIndex(
                marker->earliest_carrier_hash)};
        const CBlockIndex* terminal{
            m_chainman.m_blockman.LookupBlockIndex(
                marker->terminal_carrier_hash)};
        if (earliest == nullptr || terminal == nullptr ||
            earliest->pprev == nullptr ||
            earliest->nHeight != marker->earliest_carrier_height ||
            terminal->nHeight != marker->terminal_carrier_height) {
            if (active_slot) {
                has_uncovered_active_marker = true;
                candidate_covers_active_markers = false;
            }
            return;
        }
        if (tip->nHeight < terminal->nHeight ||
            tip->GetAncestor(terminal->nHeight) != terminal) {
            return;
        }
        const auto predecessor_state{
            IndexedPaymentAuditReceiptState(*earliest->pprev)};
        const auto terminal_state{
            IndexedPaymentAuditReceiptState(*terminal)};
        if (terminal->GetAncestor(earliest->nHeight) != earliest ||
            (terminal->nStatus & BLOCK_FAILED_MASK) ||
            terminal->IsAssumedValid() ||
            !terminal->IsValid(BLOCK_VALID_SCRIPTS) ||
            !HasFullReceiptIndexProvenance(*terminal) ||
            !predecessor_state ||
            *predecessor_state != marker->predecessor_receipt_state ||
            earliest->pprev->pqPaymentProbationStateHash !=
                marker->predecessor_probation_state_hash ||
            !terminal_state ||
            terminal_state->cursor.carrier_height !=
                marker->terminal_carrier_height ||
            terminal_state->cursor.epoch !=
                marker->terminal_receipt.epoch ||
            terminal_state->cursor.seal_block_hash !=
                marker->terminal_receipt.seal_block_hash ||
            terminal_state->cursor.audit_logical_id !=
                marker->terminal_receipt.audit_logical_id ||
            terminal_state->cursor.audit_witness_id !=
                marker->terminal_receipt.audit_witness_id ||
            terminal->pqPaymentProbationStateHash !=
                marker->terminal_receipt.next_probation_state_hash) {
            has_uncovered_active_marker = true;
            candidate_covers_active_markers = false;
            return;
        }

        const auto signed_target_covers = [&] (
            const CBlockIndex* signed_target,
            const pq::PaymentAuditReceiptState& signed_receipt_state,
            const uint256& signed_probation_state_hash)
            EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            if (signed_target == nullptr ||
                signed_target->nHeight < terminal->nHeight ||
                signed_target->GetAncestor(terminal->nHeight) != terminal) {
                return false;
            }
            const auto indexed_target_state{
                IndexedPaymentAuditReceiptState(*signed_target)};
            if (!indexed_target_state ||
                *indexed_target_state != signed_receipt_state ||
                signed_target->pqPaymentProbationStateHash !=
                    signed_probation_state_hash) {
                return false;
            }
            const auto& terminal_cursor{terminal_state->cursor};
            const auto& target_cursor{indexed_target_state->cursor};
            if (terminal_cursor.IsNull() || target_cursor.IsNull() ||
                target_cursor.epoch < terminal_cursor.epoch ||
                target_cursor.carrier_height <
                    terminal_cursor.carrier_height) {
                return false;
            }
            if (signed_target->nHeight > terminal->nHeight &&
                ClassifyHistoricalReceiptIndexRangeCached(
                    *signed_target, terminal->nHeight + 1) !=
                    PaymentAuditContextStatus::READY) {
                return false;
            }
            return target_cursor != terminal_cursor ||
                   (*indexed_target_state == *terminal_state &&
                    signed_probation_state_hash ==
                        terminal->pqPaymentProbationStateHash);
        };

        const CBlockIndex* winner_target{
            best ? tip->GetAncestor(best->metadata.statement.height) : nullptr};
        const bool winner_covers{
            best && winner_target != nullptr &&
            winner_target->GetBlockHash() ==
                best->metadata.statement.block_hash &&
            signed_target_covers(
                winner_target,
                best->metadata.statement.payment_audit_receipt_state,
                best->metadata.statement.payment_probation_state_hash)};
        if (winner_covers || IsPoWHistoricalPrefixCovered(*terminal)) return;

        const bool candidate_covers{
            signed_target_covers(
                target, statement.payment_audit_receipt_state,
                statement.payment_probation_state_hash)};
        has_uncovered_active_marker = true;
        candidate_covers_active_markers =
            candidate_covers_active_markers && candidate_covers;
    };
    inspect_payment_audit_marker(payment_audit_preseal.active,
                                 /*active_slot=*/true);
    inspect_payment_audit_marker(payment_audit_preseal.prospective,
                                 /*active_slot=*/false);

    // SYSCOIN: The terminal T=C-10 certificate is an exact dependency of the
    // durable carrier marker. ProcessNewChainLock archives it below the local
    // winner, or installs it as marker-authorized catch-up when it is newer.
    if (target_is_active && exact_preseal_receipt) {
        return {HistoricalAdmission::PRESEAL_RECEIPT, marker_token};
    }

    if (statement.height <= local.height ||
        statement.previous_chainlock_height < local.height) {
        return {};
    }
    const bool exact_local_successor{
        statement.previous_chainlock_height == local.height &&
        statement.previous_chainlock_hash == local.block_hash &&
        statement.previous_btcc_cursor == local.btcc_cursor};
    const CBlockIndex* local_index{
        local.height >= 0 ? target->GetAncestor(local.height) : nullptr};
    if ((local.height >= 0 &&
         (local_index == nullptr ||
          local_index->GetBlockHash() != local.block_hash)) ||
        (local.height < 0 && !local.block_hash.IsNull())) {
        return {};
    }
    const CBlockIndex* declared_predecessor{
        statement.previous_chainlock_height >= 0
            ? target->GetAncestor(statement.previous_chainlock_height)
            : nullptr};
    if (statement.previous_chainlock_height < 0 ||
        declared_predecessor == nullptr ||
        declared_predecessor->GetBlockHash() !=
            statement.previous_chainlock_hash) {
        return {};
    }
    if (target_is_active && has_uncovered_active_marker &&
        candidate_covers_active_markers) {
        return {HistoricalAdmission::PRESEAL_CATCHUP, marker_token};
    }
    if (has_uncovered_active_marker) return {};

    bool has_verified_historical_recovery{false};
    if (!best && target_is_active &&
        statement.roster_transition ==
            pq::RosterAuthorizationTransitionKind::RECOVER) {
        const auto recovery_authority{GetPoWHistoricalSyncAuthorization()};
        const CBlockIndex* covered{recovery_authority &&
                target->nHeight > recovery_authority->boundary.coverage_height
            ? target->GetAncestor(recovery_authority->boundary.coverage_height)
            : nullptr};
        if (covered != nullptr &&
            covered->GetBlockHash() == recovery_authority->boundary.coverage_hash &&
            statement.roster_authorization_base ==
                recovery_authority->base.metadata.AuthorizationBase()) {
            // B authorizes the first recovery edge; it does not become D or
            // move the activation-predecessor floor before that edge verifies.
            AssertLockNotHeld(m_lookup_mutex);
            const auto objective{ResolveObjectiveRosterAuthorizationContext(*target)};
            has_verified_historical_recovery = objective &&
                objective->mode == pq::ObjectiveRosterAuthorizationMode::RECOVER &&
                objective->base &&
                objective->base->metadata == recovery_authority->base.metadata &&
                objective->base->verification_context ==
                    recovery_authority->base.verification_context;
        }
    }
    // An unreceipted initializer is live only in its objective round. Exact
    // receipts above remain verifiable after that round, including at startup.
    const auto current_initial{initializes
        ? pq::CurrentRosterInitializationTargetHeight(
              m_config->chainlock_schedule, m_config->btcc_schedule,
              m_config->activation_predecessor_height, tip->nHeight)
        : std::optional<int32_t>{}};
    if ((!initializes || (current_initial && *current_initial == statement.height)) &&
        IsExactHistoricalResetCandidate(
            statement, m_config->chainlock_schedule,
            m_config->btcc_schedule,
            m_config->activation_predecessor_height,
            activation_predecessor != nullptr ? activation_predecessor->GetBlockHash() : uint256{},
            best.has_value(), target_is_active,
            target->btcpPrevCommitment, has_verified_historical_recovery)) {
        return {HistoricalAdmission::RECOVERY, {}};
    }
    // Retaining an authorization verified in an earlier bootstrap round does
    // not extend that round's live admission lifetime. Its exact mined receipt
    // can still authorize historical verification through the paths above.
    if (initializes) return {};
    if (exact_local_successor) {
        // A certificate retained after authorization-only verification may
        // later become the exact next durable state edge after its live round
        // has passed. Its local immutable capability, not peer input, permits
        // catch-up admission; the current branch/context is still rebuilt.
        const auto retained{
            m_store->GetVerifiedRosterAuthorizationBaseByLogicalId(
                logical_id)};
        if (target_is_active && retained && retained->certificate &&
            retained->metadata.statement == statement) {
            return {HistoricalAdmission::RETAINED_SUCCESSOR, {}};
        }
        return {};
    }
    if ((imported || !m_config->btcc_receipt_assumption_anchor.IsDisabled()) &&
        IsCurrentChainLockCatchupCandidateAdmissible(
            m_config->chainlock_schedule, *tip, *target)) {
        return {HistoricalAdmission::CURRENT_CATCHUP, {}};
    }
    return {};
}

const CBlockIndex* CChainLocksHandler::ResolvePoWHistoricalSelectionTip(
    const CBlockIndex& active_tip,
    const pq::ChainLockScheduleConfig& schedule,
    std::optional<int32_t> coverage_height)
{
    if (!schedule.IsValid()) return nullptr;
    if (!coverage_height) return &active_tip;
    const int64_t selection_height{
        int64_t{*coverage_height} + 2 * int64_t{schedule.sign_lag}};
    if (*coverage_height < 0 || selection_height > active_tip.nHeight) {
        return nullptr;
    }
    const auto target{pq::LatestEligibleChainLockTargetHeight(
        schedule, static_cast<int32_t>(selection_height))};
    if (!target || int64_t{*target} - schedule.sign_lag != *coverage_height) {
        return nullptr;
    }
    return active_tip.GetAncestor(static_cast<int32_t>(selection_height));
}

void CChainLocksHandler::RevokeReorgedHistoricalSyncAuthorization()
{
    LOCK(cs_main);
    RevokeReorgedHistoricalSyncAuthorizationLocked();
}

bool CChainLocksHandler::TryReenterHistoricalSyncAuthentication(
    const HistoricalSyncAuthorization& imported)
{
    AssertLockHeld(cs_main);
    if (!m_config || !m_store || !m_persistence || m_persistence_failed.load() ||
        !m_payment_audit_store || !m_payment_audit_staging_store ||
        !m_payment_audit_store->IsHealthy() || !m_payment_audit_staging_store->IsHealthy() ||
        (m_chainman.IsSnapshotActive() && !m_chainman.IsSnapshotValidated())) return false;
    {
        LOCK(m_persisted_mutex);
        if (m_pending_persisted || m_pending_persisted_unsealed_btcc ||
            !m_pending_persisted_authorization_bases.empty() || m_persisted_invalid ||
            m_persisted_best_auth_pending || m_persisted_unsealed_auth_pending) return false;
    }
    const auto& boundary{imported.boundary};
    const auto& base{imported.base};
    if (!boundary.IsStructurallyValid() || !base.certificate || !base.verification_context ||
        base.certificate->statement != base.metadata.statement ||
        base.verification_context->Statement() != base.metadata.statement ||
        base.verification_context->StatementLogicalId() != base.metadata.logical_id ||
        base.metadata.logical_id != boundary.receipt.chainlock_logical_id ||
        base.certificate->GetLogicalId(m_genesis_hash) != base.metadata.logical_id ||
        base.metadata.statement.height != boundary.receipt.chainlock_target_height ||
        base.metadata.statement.block_hash != boundary.receipt.chainlock_target_hash) return false;
    std::optional<pq::FinalChainLockRecordMetadata> durable;
    const auto accepted{m_store->GetBestRecordWithDurableSnapshot([&] {
        durable = m_persistence->GetFinalityState().best;
    })};
    if (!IsHistoricalSyncRetentionMutationReady(
            accepted ? &accepted->metadata : nullptr,
            durable ? &*durable : nullptr, m_chainman.ActiveChain())) return false;
    const CBlockIndex* old_end{m_chainman.m_blockman.LookupBlockIndex(boundary.coverage_hash)};
    const CBlockIndex* tip{m_chainman.ActiveTip()};
    const CBlockIndex* previous_floor{boundary.durable_prior.IsNull() ? nullptr
        : m_chainman.m_blockman.LookupBlockIndex(boundary.durable_prior.block_hash)};
    const CBlockIndex* current_floor{durable
        ? m_chainman.ActiveChain()[durable->statement.height] : nullptr};
    if (!old_end || old_end->nHeight != boundary.coverage_height || !tip ||
        (!boundary.durable_prior.IsNull() &&
         (!previous_floor || previous_floor->nHeight != boundary.durable_prior.height)) ||
        (durable && (!current_floor || current_floor->GetBlockHash() != durable->statement.block_hash)) ||
        (durable && durable->statement.height == boundary.durable_prior.height &&
         durable->AuthorizationBase() != boundary.durable_prior)) return false;

    const auto pending_archive{m_payment_audit_store->GetPendingPruneCheckpoint()};
    const auto pending_probation{deterministicMNManager
        ? deterministicMNManager->GetPendingPaymentProbationGCRequest() : std::nullopt};
    const auto completed_archive{m_payment_audit_store->GetPruneCheckpoint()};
    const std::optional<pq::PaymentAuditStoreCheckpoint> checkpoint{pending_archive
        ? pending_archive : pending_probation
            ? std::optional<pq::PaymentAuditStoreCheckpoint>{pending_probation->checkpoint}
            : completed_archive};
    if (checkpoint) {
        const CBlockIndex* authorizer{m_chainman.m_blockman.LookupBlockIndex(
            checkpoint->authorizing_target_hash)};
        if (!checkpoint->IsStructurallyValid() || !authorizer ||
            authorizer->nHeight != checkpoint->authorizing_target_height ||
            !IsPaymentAuditCheckpointAuthenticated(*checkpoint, *authorizer)) return false;
    }

    pq::BTCCPresealState btcc;
    pq::PaymentAuditPresealState payment;
    {
        LOCK(m_btcc_preseal_mutex);
        btcc = m_btcc_preseal_state;
        payment = m_payment_audit_preseal_state;
    }
    const auto previously_covered = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) -> const CBlockIndex* {
        if (!marker || !marker->IsStructurallyValid() ||
            marker->terminal_carrier_height <= m_config->activation_predecessor_height ||
            marker->terminal_carrier_height > old_end->nHeight) return nullptr;
        const CBlockIndex* terminal{old_end->GetAncestor(marker->terminal_carrier_height)};
        return terminal && terminal->GetBlockHash() == marker->terminal_carrier_hash
            ? terminal : nullptr;
    };
    const auto active_terminal = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) -> const CBlockIndex* {
        if (!marker || !marker->IsStructurallyValid()) return nullptr;
        const CBlockIndex* terminal{m_chainman.ActiveChain()[marker->terminal_carrier_height]};
        return terminal && terminal->GetBlockHash() == marker->terminal_carrier_hash
            ? terminal : nullptr;
    };
    bool revoked_dependency{false};
    const auto recognize_unresolved = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!previously_covered(marker)) return false;
        revoked_dependency = true;
        return true;
    };
    const auto inspect_btcc = [&](const auto& marker) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!marker) return true;
        const CBlockIndex* terminal{active_terminal(marker)};
        if (terminal && (IsBTCCPrefixAuthenticated(*terminal) ||
            CheckBTCCReceiptCertificate(marker->terminal_receipt, *terminal) ==
                BTCCReceiptCertificateStatus::VERIFIED)) return true;
        if (!terminal && marker->IsStructurallyValid()) {
            const CBlockIndex* old_carrier{m_chainman.m_blockman.LookupBlockIndex(
                marker->terminal_carrier_hash)};
            // A receipt just beyond E can have been authenticated by D=C-10
            // without finalizing C. Its old-branch witness remains independent
            // evidence when both C and E disconnect, but cannot trigger reentry.
            if (old_carrier && old_carrier->nHeight == marker->terminal_carrier_height &&
                old_carrier->nHeight > old_end->nHeight &&
                old_carrier->GetAncestor(old_end->nHeight) == old_end &&
                old_carrier->pqBTCCReceiptLogicalId == marker->terminal_receipt.chainlock_logical_id &&
                CheckBTCCReceiptCertificate(marker->terminal_receipt, *old_carrier) ==
                    BTCCReceiptCertificateStatus::VERIFIED) return true;
        }
        return recognize_unresolved(marker);
    };
    const auto inspect_payment = [&](const auto& marker) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!marker) return true;
        const CBlockIndex* terminal{active_terminal(marker)};
        if (terminal && IsPaymentAuditPrefixAuthenticated(*terminal)) return true;
        return recognize_unresolved(marker);
    };
    // Explain every unresolved marker, not just one coincident revoked dependency.
    if (!inspect_btcc(btcc.active) || !inspect_btcc(btcc.prospective) ||
        !inspect_payment(payment.active) || !inspect_payment(payment.prospective) ||
        !revoked_dependency) return false;
    return m_chainman.TryReenterPendingPQHistoryAuthentication(PQHistoryReauthentication{
        m_chainman, *old_end, *tip, previous_floor, current_floor,
        PresealAdmissionToken(btcc, payment), imported.provenance_revision});
}

void CChainLocksHandler::RevokeReorgedHistoricalSyncAuthorizationLocked()
{
    AssertLockHeld(cs_main);
    if (m_historical_sync && !GetPoWHistoricalSyncAuthorization()) {
        RetainHistoricalSyncRevalidationInput(*m_historical_sync);
        if (TryReenterHistoricalSyncAuthentication(*m_historical_sync)) {
            m_historical_sync_reauthentication_pending.store(true);
            // Close without the terminal-failure latch; old signing tokens stay revoked.
            while (!m_share_admission_gate.TryPublishEnabled(
                m_share_admission_gate.Observe(), false)) {}
            (void)m_auxiliary_history_gc_auth_gate.SetHealthy(false, [this] {
                return RevokeAuxiliaryHistoryGCAuthorization();
            });
        }
        m_historical_sync.reset();
        m_historical_sync_requested.SetNull();
        m_historical_sync_last_request = std::chrono::microseconds{0};
    }
}

bool CChainLocksHandler::IsHistoricalSyncRetentionMutationReady(
    const pq::FinalChainLockRecordMetadata* accepted,
    const pq::FinalChainLockRecordMetadata* durable, const CChain& active_chain)
{
    AssertLockHeld(cs_main);
    if ((accepted == nullptr) != (durable == nullptr) ||
        (accepted && *accepted != *durable)) return false;
    if (!durable) return true;
    const CBlockIndex* winner{active_chain[durable->statement.height]};
    return winner && winner->GetBlockHash() == durable->statement.block_hash &&
        !(winner->nStatus & BLOCK_FAILED_MASK);
}

bool CChainLocksHandler::IsHistoricalSyncBootstrapCovered(
    const pq::HistoricalSyncBoundary& boundary,
    const pq::FinalChainLockRecordMetadata* accepted,
    const pq::FinalChainLockRecordMetadata* durable, const CChain& active_chain)
{
    AssertLockHeld(cs_main);
    if (!boundary.IsStructurallyValid() || !durable ||
        durable->statement.height < boundary.coverage_height ||
        !IsHistoricalSyncRetentionMutationReady(accepted, durable, active_chain)) return false;
    const auto& statement{durable->statement};
    const CBlockIndex* winner{active_chain[statement.height]};
    const CBlockIndex* carrier{active_chain[boundary.carrier_height]};
    const CBlockIndex* end{active_chain[boundary.coverage_height]};
    const CBlockIndex* base{active_chain[boundary.receipt.chainlock_target_height]};
    const auto fully_valid = [](const CBlockIndex* index)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        return index && !index->IsAssumedValid() && index->IsValid(BLOCK_VALID_SCRIPTS) &&
            !(index->nStatus & BLOCK_CONFLICT_CHAINLOCK) && HasFullReceiptIndexProvenance(*index);
    };
    if (!fully_valid(winner) || !fully_valid(carrier) || !fully_valid(end) ||
        !fully_valid(base) || base->GetBlockHash() != boundary.receipt.chainlock_target_hash ||
        carrier->GetBlockHash() != boundary.carrier_hash ||
        carrier->pqBTCCReceiptLogicalId != boundary.receipt.chainlock_logical_id ||
        end->GetBlockHash() != boundary.coverage_hash) return false;
    if (!boundary.durable_prior.IsNull()) {
        const CBlockIndex* prior{active_chain[boundary.durable_prior.height]};
        if (!prior || prior->nHeight > winner->nHeight ||
            prior->GetBlockHash() != boundary.durable_prior.block_hash) return false;
    }
    const auto end_receipts{IndexedBTCCReceiptState(*end)};
    const auto end_audit{IndexedPaymentAuditReceiptState(*end)};
    const auto winner_receipts{IndexedBTCCReceiptState(*winner)};
    const auto winner_audit{IndexedPaymentAuditReceiptState(*winner)};
    return end_receipts && *end_receipts == boundary.receipt_state &&
        end_audit && *end_audit == boundary.payment_audit_state &&
        end->pqPaymentProbationStateHash == boundary.probation_state_hash &&
        winner_receipts && *winner_receipts == statement.btcc_receipt_state &&
        winner_audit && *winner_audit == statement.payment_audit_receipt_state &&
        winner->pqPaymentProbationStateHash == statement.payment_probation_state_hash;
}

void CChainLocksHandler::MaintainHistoricalSyncRetention()
{
    if (!m_config || !m_store || !m_persistence ||
        m_persistence_failed.load()) return;
    TRY_LOCK(m_chainlock_admission_mutex, admission_lock);
    if (!admission_lock) return;
    (void)m_chainman.ActiveChainstate().RunWithStableActiveChain([&] {
        LOCK(cs_main);
        RevokeReorgedHistoricalSyncAuthorizationLocked();
        uint64_t revision{0};
        auto retained{m_persistence->LoadHistoricalSyncBoundaries(&revision)};
        const bool replayed{m_chainman.IsBaseBlockSyncComplete() &&
            (!m_chainman.IsSnapshotActive() || m_chainman.IsSnapshotValidated())};
        const CBlockIndex* tip{m_chainman.ActiveTip()};
        const auto cache_records = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            RefreshHistoricalSyncServableRecords();
        };
        cache_records();
        if (!replayed || !tip) return true;
        const auto accepted{m_store->GetBestRecord()};
        const auto durable{m_persistence->GetFinalityState().best};
        // Pending startup finality may not yet be enforced on this active
        // branch. Preserve its exact B dependency until restoration converges.
        if (!IsHistoricalSyncRetentionMutationReady(
                accepted ? &accepted->metadata : nullptr,
                durable ? &*durable : nullptr, m_chainman.ActiveChain())) return true;
        // Restart records are bytes, not authority. A changed supporting
        // branch removes the serving slot until ordinary revalidation.
        for (std::size_t i{0}; i < retained.size(); ++i) {
            const auto& stored{retained[i]};
            const auto& boundary{stored.boundary};
            const CBlockIndex* carrier{tip->GetAncestor(boundary.carrier_height)};
            const CBlockIndex* end{tip->GetAncestor(boundary.coverage_height)};
            const bool carrier_matches{carrier &&
                carrier->GetBlockHash() == boundary.carrier_hash &&
                carrier->pqBTCCReceiptLogicalId == boundary.receipt.chainlock_logical_id};
            const bool end_matches{end &&
                end->GetBlockHash() == boundary.coverage_hash};
            if (carrier_matches && end_matches) continue;
            m_historical_sync_servable[i].reset();
            pq::ChainLockPersistenceError error{pq::ChainLockPersistenceError::NONE};
            if (!m_persistence->InvalidateHistoricalSyncBoundary(
                    stored.record.RecordIdentity(), revision, &error)) {
                if (error == pq::ChainLockPersistenceError::IO_FAILURE) {
                    m_persistence_failed.store(true);
                    DisableShareAdmission();
                }
                return false;
            }
            (void)m_persistence->LoadHistoricalSyncBoundaries(&revision);
            UpdateDurableChainLockAuxiliaryRetention();
        }
        retained = m_persistence->LoadHistoricalSyncBoundaries(&revision);
        if (const auto bootstrap{m_persistence->LoadHistoricalSyncBootstrap()}) {
            const auto& boundary{bootstrap->boundary};
            const auto base_is_independent = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
                if (durable && durable->statement.btcc_receipt_state.latest_chainlock_target_height >
                        boundary.receipt.chainlock_target_height) return true;
                const auto ordinary{m_store->GetVerifiedRosterAuthorizationBaseByLogicalId(
                    boundary.receipt.chainlock_logical_id)};
                if (ordinary && ordinary->verification_context &&
                    ordinary->verification_context->Authorization().admission != pq::RosterAuthorizationAdmission::POW_HISTORY &&
                    ordinary->metadata.statement == bootstrap->record.ChainLock().statement) return true;
                return std::any_of(retained.begin(), retained.end(), [&](const auto& serving) {
                    return serving.record.ChainLock().statement == bootstrap->record.ChainLock().statement;
                });
            };
            const CBlockIndex* carrier{tip->GetAncestor(boundary.carrier_height)};
            const CBlockIndex* end{tip->GetAncestor(boundary.coverage_height)};
            if (!carrier || !end || carrier->GetBlockHash() != boundary.carrier_hash ||
                carrier->pqBTCCReceiptLogicalId != boundary.receipt.chainlock_logical_id ||
                end->GetBlockHash() != boundary.coverage_hash) {
                if (m_historical_sync && m_historical_sync->record_identity ==
                        bootstrap->record.RecordIdentity()) m_historical_sync.reset();
                m_historical_sync_bootstrap_servable.reset();
                pq::ChainLockPersistenceError error{pq::ChainLockPersistenceError::NONE};
                if (!m_persistence->InvalidateHistoricalSyncBootstrap(
                        bootstrap->record.RecordIdentity(), revision, &error)) {
                    if (error == pq::ChainLockPersistenceError::IO_FAILURE) {
                        m_persistence_failed.store(true);
                        DisableShareAdmission();
                    }
                    return false;
                }
                (void)m_persistence->LoadHistoricalSyncBoundaries(&revision);
                UpdateDurableChainLockAuxiliaryRetention();
            } else if (IsHistoricalSyncBootstrapCovered(boundary,
                           accepted ? &accepted->metadata : nullptr,
                           durable ? &*durable : nullptr, m_chainman.ActiveChain()) &&
                       base_is_independent() &&
                       !HasPendingPQHistoryAuthentication(/*allow_historical_prefix=*/false)) {
                // C may advance normally when B was already durable. Keep E
                // until asynchronous payment checkpoint publication makes
                // every remaining replay marker independent of this prefix.
                const auto publication{BeginChainLockAuxiliarySnapshotPublication()};
                if (!publication) return false;
                pq::ChainLockPersistenceError error{pq::ChainLockPersistenceError::NONE};
                const bool retired{m_persistence->RetireCoveredHistoricalSyncBootstrap(
                    bootstrap->record.RecordIdentity(), revision, *durable, &error)};
                if (!CompleteChainLockAuxiliarySnapshotPublication(*publication)) return false;
                if (error == pq::ChainLockPersistenceError::IO_FAILURE) {
                    m_persistence_failed.store(true);
                    DisableShareAdmission();
                    return false;
                }
                if (retired) {
                    if (m_historical_sync && m_historical_sync->record_identity ==
                            bootstrap->record.RecordIdentity()) {
                        m_historical_sync.reset();
                    }
                    if (m_historical_sync_requested == boundary.receipt.chainlock_logical_id) {
                        m_historical_sync_requested.SetNull();
                        m_historical_sync_last_request = std::chrono::microseconds{0};
                    }
                    retained = m_persistence->LoadHistoricalSyncBoundaries(&revision);
                    cache_records();
                    LogPrint(BCLog::CHAINLOCKS,
                             "CChainLocksHandler::%s retired covered historical bootstrap "
                             "B=%d E=%d with durable D=%d\n", __func__,
                             boundary.receipt.chainlock_target_height, boundary.coverage_height,
                             durable->statement.height);
                }
            }
        }
        if (!accepted || !durable || accepted->metadata != *durable) return true;
        const CBlockIndex* best{tip->GetAncestor(durable->statement.height)};
        const auto height{pq::LatestEligibleChainLockTargetHeight(
            m_config->chainlock_schedule, tip->nHeight)};
        const CBlockIndex* lookup{height && *height >=
                static_cast<int32_t>(m_config->chainlock_schedule.sign_lag)
            ? tip->GetAncestor(*height - m_config->chainlock_schedule.sign_lag)
            : nullptr};
        if (!best || best->GetBlockHash() != durable->statement.block_hash ||
            !lookup || !HasFullReceiptIndexProvenance(*lookup)) return true;
        const auto receipt_state{IndexedBTCCReceiptState(*lookup)};
        const CBlockIndex* carrier{receipt_state
            ? lookup->GetAncestor(receipt_state->latest_receipt_carrier_height)
            : nullptr};
        if (!carrier || !carrier->pprev || carrier->pqBTCCReceiptLogicalId.IsNull()) return true;
        if (!retained.empty() && retained.front().boundary.carrier_height == carrier->nHeight &&
            retained.front().boundary.carrier_hash == carrier->GetBlockHash()) return true;
        const auto before{IndexedBTCCReceiptState(*carrier->pprev)};
        const auto after{IndexedBTCCReceiptState(*carrier)};
        const auto audit{IndexedPaymentAuditReceiptState(*carrier)};
        if (!before || !after || !audit || *after != *receipt_state ||
            !HasFullReceiptIndexProvenance(*carrier)) return true;
        const auto receipt{pq::ReconstructBTCCReceipt(
            m_genesis_hash, m_config->chainlock_schedule, m_config->btcc_schedule,
            m_config->activation_predecessor_height, *carrier, *before, *after,
            carrier->pqBTCCReceiptLogicalId)};
        const auto base{receipt ? m_store->GetVerifiedRosterAuthorizationBaseByLogicalId(
            receipt->chainlock_logical_id) : std::nullopt};
        if (!receipt || !base || !base->certificate || !base->verification_context ||
            base->verification_context->Authorization().admission ==
                pq::RosterAuthorizationAdmission::POW_HISTORY ||
            base->metadata.statement.height > best->nHeight ||
            best->GetAncestor(base->metadata.statement.height)->GetBlockHash() !=
                base->metadata.statement.block_hash) return true;
        // This retains an already durable, fully verified certificate. It
        // never constructs a PoW authorization capability or changes best.
        pq::HistoricalSyncBoundary boundary;
        boundary.durable_prior = durable->AuthorizationBase();
        boundary.carrier_height = carrier->nHeight;
        boundary.carrier_hash = carrier->GetBlockHash();
        boundary.receipt = *receipt;
        boundary.coverage_height = carrier->nHeight;
        boundary.coverage_hash = carrier->GetBlockHash();
        boundary.receipt_state = *after;
        boundary.payment_audit_state = *audit;
        boundary.probation_state_hash = carrier->pqPaymentProbationStateHash;
        pq::RecoveryUniverseCapsulePtr universe;
        if (!boundary.IsStructurallyValid() ||
            !CaptureRecoveryUniverseForDurableCandidate(*base->certificate, universe)) return true;
        const auto publication{BeginChainLockAuxiliarySnapshotPublication()};
        if (!publication) return false;
        std::optional<pq::FinalChainLockRecordMetadata> covering;
        if (!retained.empty()) {
            const auto& current{retained.front().boundary};
            const CBlockIndex* covered{best->GetAncestor(current.carrier_height)};
            if (covered && covered->GetBlockHash() == current.carrier_hash) covering = durable;
        }
        pq::ChainLockPersistenceError error{pq::ChainLockPersistenceError::NONE};
        const bool flushed{m_chainman.m_blockman.FlushChainstateBlockFile(carrier->nHeight) &&
            FlushBTCCIndexStateForDurableAcceptanceLocked(*base->certificate)};
        const bool saved{flushed && m_persistence->PersistHistoricalSyncBoundary(
            *base->certificate, base->verification_context, boundary, revision,
            covering, universe, &error)};
        if (!CompleteChainLockAuxiliarySnapshotPublication(*publication)) return false;
        if (!flushed || error == pq::ChainLockPersistenceError::IO_FAILURE) {
            m_persistence_failed.store(true);
            DisableShareAdmission();
            return false;
        }
        if (saved) {
            retained = m_persistence->LoadHistoricalSyncBoundaries();
            cache_records();
        }
        return true;
    });
}

std::optional<pq::HistoricalSyncBoundary>
CChainLocksHandler::SelectPoWHistoricalSyncBoundary(
    std::optional<int32_t> coverage_height) const
{
    AssertLockHeld(cs_main);
    if (!m_config || !m_store || !m_persistence ||
        m_persistence_failed.load() ||
        !m_chainman.IsBaseBlockSyncComplete() ||
        (m_chainman.IsSnapshotActive() &&
         !m_chainman.IsSnapshotValidated())) {
        return std::nullopt;
    }
    const CBlockIndex* active_tip{m_chainman.ActiveTip()};
    const CBlockIndex* tip{active_tip
        ? ResolvePoWHistoricalSelectionTip(
              *active_tip, m_config->chainlock_schedule, coverage_height)
        : nullptr};
    const auto height{tip ? pq::LatestEligibleChainLockTargetHeight(
        m_config->chainlock_schedule, tip->nHeight) : std::nullopt};
    if (!height || *height <
            static_cast<int32_t>(m_config->chainlock_schedule.sign_lag)) {
        return std::nullopt;
    }
    const CBlockIndex* authority{tip->GetAncestor(
        *height - m_config->chainlock_schedule.sign_lag)};
    const CBlockIndex* coverage{authority};
    if (!coverage || !authority) return std::nullopt;
    const auto accepted{m_store->GetBestRecord()};
    const auto durable{m_persistence->GetFinalityState().best};
    if (accepted.has_value() != durable.has_value() ||
        (accepted && accepted->metadata != *durable)) {
        return std::nullopt;
    }
    const int32_t floor{durable ? durable->statement.height
        : m_config->activation_predecessor_height};
    const CBlockIndex* predecessor{tip->GetAncestor(floor)};
    if (!predecessor || (durable &&
        predecessor->GetBlockHash() != durable->statement.block_hash)) {
        return std::nullopt;
    }
    // This is a historical import selector, not a fallback for a failed
    // live certificate. The local chain chooses the receipt before any
    // certificate supplied by a peer is considered.
    if (coverage->nHeight <= floor ||
        ClassifyHistoricalReceiptIndexRangeCached(*coverage, floor + 1) !=
            PaymentAuditContextStatus::READY) {
        return std::nullopt;
    }
    const auto selected{IndexedBTCCReceiptState(*authority)};
    const auto covered_btcc{IndexedBTCCReceiptState(*coverage)};
    const auto covered_audit{IndexedPaymentAuditReceiptState(*coverage)};
    if (!selected || selected->latest_receipt_carrier_height < 0 ||
        !covered_btcc || !covered_audit ||
        coverage->pqPaymentProbationStateHash.IsNull()) {
        return std::nullopt;
    }
    const CBlockIndex* carrier{authority->GetAncestor(
        selected->latest_receipt_carrier_height)};
    if (!carrier || !carrier->pprev ||
        carrier->pqBTCCReceiptLogicalId.IsNull() ||
        (carrier->nStatus & BLOCK_FAILED_MASK) || carrier->IsAssumedValid() ||
        !carrier->IsValid(BLOCK_VALID_SCRIPTS) || !HasFullReceiptIndexProvenance(*carrier) ||
        (carrier->pprev->nStatus & BLOCK_FAILED_MASK) || carrier->pprev->IsAssumedValid() ||
        !carrier->pprev->IsValid(BLOCK_VALID_SCRIPTS) ||
        !HasFullReceiptIndexProvenance(*carrier->pprev)) {
        return std::nullopt;
    }
    const auto before{IndexedBTCCReceiptState(*carrier->pprev)};
    const auto after{IndexedBTCCReceiptState(*carrier)};
    if (!before || !after || *after != *selected) return std::nullopt;
    const auto receipt{pq::ReconstructBTCCReceipt(
        m_genesis_hash, m_config->chainlock_schedule,
        m_config->btcc_schedule, m_config->activation_predecessor_height,
        *carrier, *before, *after, carrier->pqBTCCReceiptLogicalId)};
    if (!receipt || receipt->IsNull() ||
        receipt->chainlock_target_height <= m_config->activation_predecessor_height ||
        (durable && receipt->chainlock_target_height == floor &&
         (receipt->chainlock_logical_id != durable->logical_id ||
          receipt->chainlock_target_hash != durable->statement.block_hash ||
          receipt->accepted_cursor != durable->statement.accepted_btcc_cursor))) {
        return std::nullopt;
    }
    // The prefix can contain deferred checks after D even when B is already
    // authenticated. Only state-advancing admission may grant the D < B exception.
    const CBlockIndex* base{carrier->GetAncestor(receipt->chainlock_target_height)};
    if (!base || base->GetBlockHash() != receipt->chainlock_target_hash ||
        (base->nStatus & BLOCK_FAILED_MASK) || base->IsAssumedValid() ||
        !base->IsValid(BLOCK_VALID_SCRIPTS) || !HasFullReceiptIndexProvenance(*base)) {
        return std::nullopt;
    }
    pq::HistoricalSyncBoundary result;
    if (durable) result.durable_prior = durable->AuthorizationBase();
    result.carrier_height = carrier->nHeight;
    result.carrier_hash = carrier->GetBlockHash();
    result.receipt = *receipt;
    result.coverage_height = coverage->nHeight;
    result.coverage_hash = coverage->GetBlockHash();
    result.receipt_state = *covered_btcc;
    result.payment_audit_state = *covered_audit;
    result.probation_state_hash = coverage->pqPaymentProbationStateHash;
    if (!result.IsStructurallyValid()) return std::nullopt;
    if (!coverage_height) {
        const auto bootstrap{m_persistence->LoadHistoricalSyncBootstrap()};
        const pq::HistoricalSyncBoundary* established{m_historical_sync
            ? &m_historical_sync->boundary : (bootstrap ? &bootstrap->boundary : nullptr)};
        if (established) {
            const auto frozen_height{FrozenHistoricalCoverageForDurableRebind(*established, result)};
            if (frozen_height) {
                auto frozen{SelectPoWHistoricalSyncBoundary(*frozen_height)};
                auto rebound{*established};
                rebound.durable_prior = result.durable_prior;
                if (frozen && *frozen == rebound) return frozen;
                return std::nullopt;
            }
        }
    }
    return result;
}

std::optional<int32_t> CChainLocksHandler::FrozenHistoricalCoverageForDurableRebind(
    const pq::HistoricalSyncBoundary& established,
    const pq::HistoricalSyncBoundary& selected)
{
    // Updating the real finality floor does not itself authorize a larger
    // historical interval. Reselect and verify the old E against the new D.
    if (!established.IsStructurallyValid() || !selected.IsStructurallyValid() ||
        selected.durable_prior.IsNull() ||
        selected.durable_prior.height <= established.durable_prior.height ||
        selected.durable_prior.height >= established.coverage_height ||
        established.coverage_height >= selected.coverage_height ||
        established.receipt != selected.receipt ||
        established.carrier_height != selected.carrier_height ||
        established.carrier_hash != selected.carrier_hash) return std::nullopt;
    return established.coverage_height;
}

std::optional<pq::DurableHistoricalSyncBoundary>
CChainLocksHandler::SelectDurablyCoveredHistoricalSyncBoundary() const
{
    AssertLockHeld(cs_main);
    if (!m_config || !m_store || !m_persistence || m_persistence_failed.load() ||
        !m_chainman.IsBaseBlockSyncComplete() ||
        (m_chainman.IsSnapshotActive() && !m_chainman.IsSnapshotValidated())) {
        return std::nullopt;
    }
    const auto accepted{m_store->GetBestRecord()};
    const auto durable{m_persistence->GetFinalityState().best};
    if (!accepted || !durable || accepted->metadata != *durable ||
        !accepted->certificate || !accepted->verification_context ||
        accepted->verification_context->Authorization().admission ==
            pq::RosterAuthorizationAdmission::POW_HISTORY ||
        accepted->verification_context->Statement() != durable->statement ||
        accepted->certificate->statement != durable->statement ||
        accepted->verification_context->StatementLogicalId() != durable->logical_id ||
        durable->statement.roster_authorization_base.IsNull()) {
        return std::nullopt;
    }
    const CBlockIndex* tip{m_chainman.ActiveTip()};
    const CBlockIndex* winner{tip ? tip->GetAncestor(durable->statement.height) : nullptr};
    const auto winner_btcc{winner ? IndexedBTCCReceiptState(*winner) : std::nullopt};
    const auto winner_payment{winner ? IndexedPaymentAuditReceiptState(*winner) : std::nullopt};
    if (!winner || winner->GetBlockHash() != durable->statement.block_hash ||
        (winner->nStatus & BLOCK_FAILED_MASK) || winner->IsAssumedValid() ||
        !winner->IsValid(BLOCK_VALID_SCRIPTS) || !HasFullReceiptIndexProvenance(*winner) ||
        !winner_btcc || *winner_btcc != durable->statement.btcc_receipt_state ||
        !winner_payment || *winner_payment != durable->statement.payment_audit_receipt_state ||
        winner->pqPaymentProbationStateHash != durable->statement.payment_probation_state_hash) {
        return std::nullopt;
    }
    // Only an independently installed and fsynced successor can restore this
    // exact local record. B's own signatures never establish its old state edge.
    for (const auto& stored : m_persistence->LoadHistoricalSyncBoundaries()) {
        const auto& boundary{stored.boundary};
        const auto& certificate{stored.record.ChainLock()};
        const pq::RosterAuthorizationBaseIdentity identity{
            certificate.statement.height, certificate.statement.block_hash,
            certificate.GetLogicalId(m_genesis_hash)};
        if (!boundary.IsStructurallyValid() ||
            identity != durable->statement.roster_authorization_base ||
            boundary.receipt.chainlock_logical_id != identity.logical_id ||
            boundary.receipt.chainlock_target_height != identity.height ||
            boundary.receipt.chainlock_target_hash != identity.block_hash ||
            boundary.receipt.accepted_cursor != certificate.statement.accepted_btcc_cursor ||
            !pq::IsDurableBTCCReceiptStateMonotonic(boundary.receipt_state, *winner_btcc) ||
            !pq::IsDurablePaymentAuditStateMonotonic(
                boundary.payment_audit_state, boundary.probation_state_hash,
                *winner_payment, durable->statement.payment_probation_state_hash) ||
            boundary.coverage_height > winner->nHeight) {
            continue;
        }
        const CBlockIndex* end{winner->GetAncestor(boundary.coverage_height)};
        const CBlockIndex* carrier{winner->GetAncestor(boundary.carrier_height)};
        const auto btcc{end ? IndexedBTCCReceiptState(*end) : std::nullopt};
        const auto payment{end ? IndexedPaymentAuditReceiptState(*end) : std::nullopt};
        const auto before{carrier && carrier->pprev
            ? IndexedBTCCReceiptState(*carrier->pprev) : std::nullopt};
        const auto after{carrier ? IndexedBTCCReceiptState(*carrier) : std::nullopt};
        const auto receipt{carrier && before && after
            ? pq::ReconstructBTCCReceipt(
                  m_genesis_hash, m_config->chainlock_schedule, m_config->btcc_schedule,
                  m_config->activation_predecessor_height, *carrier,
                  *before, *after, carrier->pqBTCCReceiptLogicalId)
            : std::nullopt};
        if (!end || !carrier || end->GetBlockHash() != boundary.coverage_hash ||
            carrier->GetBlockHash() != boundary.carrier_hash ||
            carrier->pqBTCCReceiptLogicalId != identity.logical_id ||
            (end->nStatus & BLOCK_FAILED_MASK) || end->IsAssumedValid() ||
            !end->IsValid(BLOCK_VALID_SCRIPTS) || !HasFullReceiptIndexProvenance(*end) ||
            !btcc || *btcc != boundary.receipt_state ||
            !receipt || *receipt != boundary.receipt ||
            !payment || *payment != boundary.payment_audit_state ||
            end->pqPaymentProbationStateHash != boundary.probation_state_hash) {
            continue;
        }
        // C may already include a newer receipt than B. Its signed base still
        // names B exactly; fully replayed successors connect E's roots to C's.
        if (winner->nHeight > end->nHeight &&
            ClassifyHistoricalReceiptIndexRangeCached(*winner, end->nHeight + 1) !=
                PaymentAuditContextStatus::READY) {
            continue;
        }
        return stored;
    }
    return std::nullopt;
}

std::optional<pq::VerifiedPoWHistoricalBoundary>
CChainLocksHandler::ValidatePoWHistoricalSyncBoundary(
    const pq::HistoricalSyncBoundary& boundary,
    const pq::FinalChainLock& certificate) const
{
    AssertLockHeld(cs_main);
    // Re-run every original selection/provenance check at the frozen active
    // ancestor. Descendant tips do not invalidate E, but a changed supporting
    // branch, receipt, state commitment, or durable predecessor still does.
    auto selected{SelectPoWHistoricalSyncBoundary(boundary.coverage_height)};
    if (!selected) {
        const auto covered{SelectDurablyCoveredHistoricalSyncBoundary()};
        if (covered && covered->boundary == boundary &&
            covered->record.ChainLock() == certificate) {
            selected = boundary;
        }
    }
    if (!selected || *selected != boundary ||
        !certificate.IsStructurallyValid() ||
        certificate.GetLogicalId(m_genesis_hash) !=
            boundary.receipt.chainlock_logical_id) {
        return std::nullopt;
    }
    const auto& statement{certificate.statement};
    const CBlockIndex* tip{m_chainman.ActiveTip()};
    const CBlockIndex* target{tip->GetAncestor(statement.height)};
    const CBlockIndex* previous{target
        ? target->GetAncestor(statement.previous_chainlock_height)
        : nullptr};
    if (!target || !previous ||
        target->GetBlockHash() != statement.block_hash ||
        statement.block_hash != boundary.receipt.chainlock_target_hash ||
        previous->GetBlockHash() != statement.previous_chainlock_hash ||
        statement.height != boundary.receipt.chainlock_target_height ||
        statement.accepted_btcc_cursor != boundary.receipt.accepted_cursor ||
        target->IsAssumedValid() || !target->IsValid(BLOCK_VALID_SCRIPTS) ||
        !HasFullReceiptIndexProvenance(*target)) {
        return std::nullopt;
    }
    const auto btcc{IndexedBTCCReceiptState(*target)};
    const auto audit{IndexedPaymentAuditReceiptState(*target)};
    if (!btcc || !audit || *btcc != statement.btcc_receipt_state ||
        *audit != statement.payment_audit_receipt_state ||
        target->pqPaymentProbationStateHash !=
            statement.payment_probation_state_hash) {
        return std::nullopt;
    }
    // The receipt fixes the complete signed statement. This capability
    // substitutes PoW-history trust only for its missing authorization edge;
    // canonical roster reconstruction and all signatures remain mandatory.
    return pq::VerifiedPoWHistoricalBoundary{
        m_genesis_hash, m_config->chainlock_schedule,
        certificate.GetLogicalId(m_genesis_hash),
        pq::GetHistoricalSyncBoundaryHash(m_genesis_hash, *m_config, boundary)};
}

std::shared_ptr<const CChainLocksHandler::HistoricalSyncAuthorization>
CChainLocksHandler::GetPoWHistoricalSyncAuthorization() const
{
    AssertLockHeld(cs_main);
    const auto& imported{m_historical_sync};
    if (!imported || !m_config || !m_store || !m_persistence ||
        m_persistence_failed.load() ||
        imported->provenance_revision !=
            m_chainman.GetPQProvenanceRevocationRevision()) {
        return {};
    }
    if (!imported->record_identity.IsNull() &&
        !m_persistence->IsHistoricalSyncRecordCurrent(
            imported->boundary, imported->record_identity)) return {};
    const auto& boundary{imported->boundary};
    const CBlockIndex* tip{m_chainman.ActiveTip()};
    const CBlockIndex* end{tip && tip->nHeight >= boundary.coverage_height
        ? tip->GetAncestor(boundary.coverage_height) : nullptr};
    const CBlockIndex* carrier{end
        ? end->GetAncestor(boundary.carrier_height) : nullptr};
    if (!end || !carrier ||
        end->GetBlockHash() != boundary.coverage_hash ||
        carrier->GetBlockHash() != boundary.carrier_hash ||
        carrier->pqBTCCReceiptLogicalId !=
            boundary.receipt.chainlock_logical_id ||
        (end->nStatus & BLOCK_FAILED_MASK) ||
        !HasFullReceiptIndexProvenance(*end)) {
        return {};
    }
    const auto btcc{IndexedBTCCReceiptState(*end)};
    const auto payment{IndexedPaymentAuditReceiptState(*end)};
    if (!btcc || !payment || *btcc != boundary.receipt_state ||
        *payment != boundary.payment_audit_state ||
        end->pqPaymentProbationStateHash != boundary.probation_state_hash) {
        return {};
    }
    std::optional<pq::FinalChainLockRecordMetadata> durable;
    const auto accepted{m_store->GetBestRecordWithDurableSnapshot([&] {
        durable = m_persistence->GetFinalityState().best;
    })};
    if (accepted.has_value() != durable.has_value() ||
        (accepted && accepted->metadata != *durable)) return {};
    if (boundary.coverage_height > (durable ? durable->statement.height
                                          : m_config->activation_predecessor_height) &&
        boundary.durable_prior != (durable ? durable->AuthorizationBase()
                                          : pq::RosterAuthorizationBaseIdentity{})) return {};
    if (!boundary.durable_prior.IsNull()) {
        const CBlockIndex* prior{tip->GetAncestor(
            boundary.durable_prior.height)};
        if (!durable || !prior || prior->GetBlockHash() !=
                boundary.durable_prior.block_hash ||
            durable->statement.height < boundary.durable_prior.height ||
            (durable->statement.height == boundary.durable_prior.height &&
             durable->AuthorizationBase() != boundary.durable_prior)) {
            return {};
        }
    }
    if (durable) {
        const CBlockIndex* best{tip->GetAncestor(durable->statement.height)};
        if (!best || best->GetBlockHash() != durable->statement.block_hash) {
            return {};
        }
    }
    return imported;
}

std::shared_ptr<const CChainLocksHandler::HistoricalSyncAuthorization>
CChainLocksHandler::GetVerifiedInitializationReceiptAuthority(
    const CBlockIndex& candidate,
    const pq::FinalChainLockRecordMetadata& durable) const
{
    AssertLockHeld(cs_main);
    if (!m_config || !durable.IsInternallyConsistent(m_genesis_hash) ||
        durable.statement.roster_transition != pq::RosterAuthorizationTransitionKind::INITIALIZE ||
        durable.statement.btcc_receipt_state != pq::BTCCReceiptState{}) return {};
    // The immutable import exists only after exact roster/signature verification.
    // Its getter rechecks persistence identity, durable predecessor and ancestry.
    const auto imported{GetPoWHistoricalSyncAuthorization()};
    if (!imported || imported->boundary.durable_prior != durable.AuthorizationBase() ||
        imported->base.metadata.statement.roster_transition !=
            pq::RosterAuthorizationTransitionKind::INITIALIZE ||
        imported->base.metadata.statement.btcc_receipt_state != pq::BTCCReceiptState{} ||
        imported->base.metadata.AuthorizationBase() == durable.AuthorizationBase() ||
        candidate.nHeight <= imported->boundary.coverage_height ||
        candidate.nHeight <= durable.statement.height ||
        candidate.nHeight < static_cast<int32_t>(m_config->chainlock_schedule.sign_lag)) return {};
    const auto& boundary{imported->boundary};
    const auto& base{imported->base.metadata.statement};
    const CBlockIndex* local{candidate.GetAncestor(durable.statement.height)};
    const CBlockIndex* source{candidate.GetAncestor(base.height)};
    const CBlockIndex* carrier{candidate.GetAncestor(boundary.carrier_height)};
    const CBlockIndex* covered{candidate.GetAncestor(boundary.coverage_height)};
    const CBlockIndex* anchor{candidate.GetAncestor(candidate.nHeight -
        static_cast<int32_t>(m_config->chainlock_schedule.sign_lag))};
    const auto validated = [](const CBlockIndex* index) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        return index && !(index->nStatus & BLOCK_FAILED_MASK) &&
            !index->IsAssumedValid() && index->IsValid(BLOCK_VALID_SCRIPTS) &&
            HasFullReceiptIndexProvenance(*index);
    };
    if (!validated(&candidate) || !validated(local) || !validated(source) || !validated(carrier) ||
        !validated(carrier->pprev) || !validated(covered) || !validated(anchor) ||
        local->GetBlockHash() != durable.statement.block_hash ||
        source->GetBlockHash() != base.block_hash ||
        carrier->GetBlockHash() != boundary.carrier_hash ||
        covered->GetBlockHash() != boundary.coverage_hash ||
        boundary.carrier_height <= durable.statement.height ||
        boundary.receipt.chainlock_logical_id != imported->base.metadata.logical_id ||
        boundary.receipt.accepted_cursor != base.accepted_btcc_cursor ||
        base.previous_chainlock_height != m_config->activation_predecessor_height ||
        base.previous_chainlock_hash != durable.statement.previous_chainlock_hash ||
        !pq::IsCanonicalRosterInitializationTarget(m_config->chainlock_schedule,
            m_config->btcc_schedule, m_config->activation_predecessor_height, base.height)) return {};
    const auto before{IndexedBTCCReceiptState(*carrier->pprev)};
    const auto after{IndexedBTCCReceiptState(*carrier)};
    const auto anchor_state{IndexedBTCCReceiptState(*anchor)};
    const auto target_state{IndexedBTCCReceiptState(candidate)};
    if (!before || *before != pq::BTCCReceiptState{} || !after ||
        *after != boundary.receipt_state || !anchor_state || *anchor_state != *after ||
        !target_state || *target_state != *after) return {};
    const auto receipt{pq::ReconstructBTCCReceipt(m_genesis_hash,
        m_config->chainlock_schedule, m_config->btcc_schedule,
        m_config->activation_predecessor_height, *carrier, *before, *after,
        carrier->pqBTCCReceiptLogicalId)};
    return receipt && *receipt == boundary.receipt ? imported : nullptr;
}

std::optional<CurrentChainLockBTCCSelection>
CChainLocksHandler::SelectCurrentBTCCWithVerifiedInitializationReceipt(
    const CBlockIndex& candidate,
    const pq::FinalChainLockRecordMetadata* durable) const
{
    AssertLockHeld(cs_main);
    if (!m_config) return std::nullopt;
    const auto ordinary{SelectCurrentChainLockBTCC(m_genesis_hash, *m_config, candidate, durable)};
    if (ordinary || durable == nullptr) return ordinary;
    const auto authority{GetVerifiedInitializationReceiptAuthority(candidate, *durable)};
    if (!authority || authority->boundary.receipt.accepted_cursor.sys_height >=
            durable->statement.accepted_btcc_cursor.sys_height) return std::nullopt;
    const auto& boundary{authority->boundary};
    const CBlockIndex* carrier{candidate.GetAncestor(boundary.carrier_height)};
    const auto selection{pq::SelectBTCCForChainLock(
        m_config->btcc_schedule, candidate, boundary.receipt.accepted_cursor)};
    if (!selection || !carrier || !carrier->pprev) return std::nullopt;
    pq::BTCCCursorReconciliationProof proof;
    proof.carrier_height = carrier->nHeight;
    proof.carrier_hash = carrier->GetBlockHash();
    proof.carrier_parent_hash = carrier->pprev->GetBlockHash();
    proof.skipped_cursor = durable->statement.accepted_btcc_cursor;
    proof.previous_receipt_state = {};
    proof.current_receipt_state = boundary.receipt_state;
    proof.receipt_logical_id = boundary.receipt.chainlock_logical_id;
    if (!proof.IsStructurallyValid()) return std::nullopt;
    return CurrentChainLockBTCCSelection{boundary.receipt.accepted_cursor, *selection, proof};
}

bool CChainLocksHandler::PrepareHistoricalSyncSuccessor(
    const pq::FinalChainLock& chainlock,
    std::optional<pq::VerifiedHistoricalSyncSuccessor>& proof) const
{
    AssertLockHeld(cs_main);
    proof.reset();
    if (!m_historical_sync ||
        chainlock.statement.roster_authorization_base !=
            m_historical_sync->base.metadata.AuthorizationBase()) return true;
    const auto imported{GetPoWHistoricalSyncAuthorization()};
    if (!imported) return false;
    const auto durable{m_persistence->GetFinalityState().best};
    const CBlockIndex* target{m_chainman.m_blockman.LookupBlockIndex(chainlock.statement.block_hash)};
    const bool initialization_convergence{durable && target &&
        GetVerifiedInitializationReceiptAuthority(*target, *durable) == imported};
    if (durable && imported->base.metadata.statement.height <= durable->statement.height) {
        const auto& base{imported->base.metadata};
        if (base.AuthorizationBase() == durable->AuthorizationBase()) return true;
        const auto ordinary{m_store->GetVerifiedRosterAuthorizationBaseByLogicalId(base.logical_id)};
        if (!initialization_convergence && ordinary && ordinary->metadata.statement == base.statement &&
            ordinary->verification_context &&
            ordinary->verification_context->Authorization().admission !=
                pq::RosterAuthorizationAdmission::POW_HISTORY) {
            // Ordinary B already owns the new edge's dependency. Prefix-only
            // evidence must not rotate protected serving records unnecessarily.
            return true;
        }
    }
    const auto precommit{m_persistence->LoadRosterRecoveryPrecommit()};
    uint64_t revision{0};
    const auto bootstrap{m_persistence->LoadHistoricalSyncBootstrap(&revision)};
    const bool promote_bootstrap{bootstrap &&
        bootstrap->record.RecordIdentity() == imported->record_identity &&
        bootstrap->boundary == imported->boundary};
    // Reconciliation always carries the private exact-import capability into
    // the atomic durable publication; a metadata-only proof is insufficient.
    if (initialization_convergence && !promote_bootstrap) return false;
    if (!promote_bootstrap && (durable || !precommit)) return true;
    const auto& boundary{imported->boundary};
    if (!target || target->nHeight != chainlock.statement.height ||
        (target->nStatus & BLOCK_FAILED_MASK) ||
        (!durable && chainlock.statement.roster_transition ==
            pq::RosterAuthorizationTransitionKind::RECOVER &&
         !m_chainman.ActiveChain().Contains(target)) ||
        target->nHeight <= boundary.coverage_height ||
        target->GetAncestor(boundary.coverage_height)->GetBlockHash() !=
            boundary.coverage_hash ||
        (durable ? durable->AuthorizationBase()
                 : pq::RosterAuthorizationBaseIdentity{}) != boundary.durable_prior ||
        chainlock.statement.roster_transition ==
            pq::RosterAuthorizationTransitionKind::INITIALIZE) return false;
    std::array<uint256, 2> covered_serving_records{};
    uint64_t serving_revision{0};
    const auto serving{m_persistence->LoadHistoricalSyncBoundaries(&serving_revision)};
    if (serving_revision != revision) return false;
    for (std::size_t i{0}; i < serving.size(); ++i) {
        const auto& retained{serving[i].boundary};
        const CBlockIndex* carrier{target->GetAncestor(retained.carrier_height)};
        const CBlockIndex* end{target->GetAncestor(retained.coverage_height)};
        if (!carrier || !end || carrier->GetBlockHash() != retained.carrier_hash ||
            end->GetBlockHash() != retained.coverage_hash) return false;
        covered_serving_records[i] = serving[i].record.RecordIdentity();
    }
    // The store rechecks the winner/context before handing this exact snapshot
    // to persistence; persistence then CAS-checks every role in the same batch.
    proof = pq::VerifiedHistoricalSyncSuccessor{
        boundary, chainlock.GetLogicalId(m_genesis_hash), precommit, revision,
        promote_bootstrap ? imported->record_identity : uint256{},
        covered_serving_records};
    return true;
}

void CChainLocksHandler::CompleteHistoricalSyncSuccessor(
    const pq::VerifiedHistoricalSyncSuccessor& proof,
    const std::shared_ptr<const HistoricalSyncAuthorization>& imported)
{
    AssertLockHeld(cs_main);
    RefreshHistoricalSyncServableRecords();
    if (proof.BootstrapRecordIdentity().IsNull() || !imported ||
        imported->record_identity != proof.BootstrapRecordIdentity() ||
        imported->boundary != proof.Boundary() ||
        (m_historical_sync && m_historical_sync != imported)) return;
    const auto accepted{m_store->GetBestRecord()};
    const auto durable{m_persistence->GetFinalityState().best};
    uint64_t revision{0};
    const auto serving{m_persistence->LoadHistoricalSyncBoundaries(&revision)};
    if (accepted && durable && accepted->metadata == *durable &&
        accepted->metadata.logical_id == proof.CandidateLogicalId() &&
        imported->base.certificate) {
        for (const auto& retained : serving) {
            if (retained.boundary != imported->boundary ||
                retained.record.ChainLock() != *imported->base.certificate) continue;
            // Promotion changes only B's durable role. Preserve its verified
            // PoW-history context and frozen endpoint, never mint live B authority.
            auto rebound{*imported};
            rebound.record_identity = retained.record.RecordIdentity();
            rebound.base.base_revision = revision;
            m_historical_sync = std::make_shared<const HistoricalSyncAuthorization>(std::move(rebound));
            if (GetPoWHistoricalSyncAuthorization()) return;
            break;
        }
    }
    RevokeReorgedHistoricalSyncAuthorizationLocked();
    m_historical_sync.reset();
    m_historical_sync_requested.SetNull();
    m_historical_sync_last_request = std::chrono::microseconds{0};
}

bool CChainLocksHandler::IsPoWHistoricalPrefixCovered(
    const CBlockIndex& index) const
{
    AssertLockHeld(cs_main);
    const auto imported{GetPoWHistoricalSyncAuthorization()};
    if (!imported || index.nHeight > imported->boundary.coverage_height ||
        index.nHeight <= m_config->activation_predecessor_height) {
        return false;
    }
    const CBlockIndex* end{m_chainman.ActiveChain()[
        imported->boundary.coverage_height]};
    return end && end->GetAncestor(index.nHeight) == &index;
}

std::optional<bool> CChainLocksHandler::ProcessPoWHistoricalSyncCertificate(
    NodeId from, const pq::FinalChainLock& certificate,
    BlockValidationState& state, bool* peer_fault)
{
    std::optional<pq::HistoricalSyncBoundary> boundary;
    std::optional<pq::VerifiedPoWHistoricalBoundary> proof;
    const uint256 logical_id{certificate.GetLogicalId(m_genesis_hash)};
    const uint256 witness_id{certificate.GetWitnessId(m_genesis_hash)};
    uint256 restored_record_identity;
    uint64_t revision{0};
    LiveSigningValidationFrontier signing_frontier;
    {
        LOCK(m_context_build_mutex);
        signing_frontier = m_live_signing_validation_frontier;
    }
    {
        LOCK(cs_main);
        RevokeReorgedHistoricalSyncAuthorizationLocked();
        boundary = SelectPoWHistoricalSyncBoundary();
        if (!boundary && from == -1) {
            const auto covered{SelectDurablyCoveredHistoricalSyncBoundary()};
            if (covered && covered->record.ChainLock() == certificate) {
                boundary = covered->boundary;
                restored_record_identity = covered->record.RecordIdentity();
            }
        }
        if (!boundary || boundary->receipt.chainlock_logical_id != logical_id) {
            return std::nullopt;
        }
        const auto previous{GetPoWHistoricalSyncAuthorization()};
        if (previous && previous->boundary.durable_prior == boundary->durable_prior &&
            previous->boundary.receipt == boundary->receipt &&
            previous->boundary.carrier_hash == boundary->carrier_hash &&
            !ShouldExtendPoWHistoricalCoverageForGovernance(
                previous->boundary, *boundary, signing_frontier,
                m_chainman.ActiveChain(), m_chainman.GetPQProvenanceRevocationRevision(),
                m_genesis_hash, *m_config)) {
            // An alternate witness for the same statement cannot replace the
            // verified capability or move its frozen coverage endpoint.
            CompletePeerResponse(from, logical_id);
            return true;
        }
        proof = ValidatePoWHistoricalSyncBoundary(*boundary, certificate);
        if (!proof) {
            CompletePeerResponse(from, logical_id);
            return state.Error("pq-clsig-historical-boundary-unavailable");
        }
        (void)m_persistence->LoadHistoricalSyncBoundaries(&revision);
    }
    ScopedFinalitySnapshotVerificationRetention retention{
        deterministicMNManager.get()};
    const auto cache{GetQuorumRosterCache()};
    if (!cache) return state.Error("pq-clsig-historical-rosters-unavailable");
    pq::VerifiedRosterSetPtr rosters;
    {
        LOCK(cs_main);
        const CBlockIndex* target{m_chainman.ActiveChain()[
            certificate.statement.height]};
        if (!target || !ValidatePoWHistoricalSyncBoundary(*boundary, certificate)) {
            return state.Error("pq-clsig-historical-boundary-changed");
        }
        rosters = cache->GetVerifiedActiveNoPublish(
            certificate.statement.height, *target,
            certificate.statement.roster_beacons.active);
    }
    if (!rosters) return state.Error("pq-clsig-historical-rosters-unavailable");
    const auto context{pq::PreparedChainLockContext::CreateFromPoWHistory(
        m_config->chainlock_schedule, certificate.statement, rosters, *proof)};
    auto checks{context ? pq::PrepareFinalChainLockVerification(certificate, *context)
                        : std::nullopt};
    bool valid{false};
    if (checks) {
        LOCK(m_verification_mutex);
        valid = m_verifier.VerifyChecks(std::move(checks->checks));
    }
    if (!valid) {
        m_store->RejectWitness(certificate);
        if (peer_fault) *peer_fault = true;
        FailPeerResponse(from, logical_id);
        return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK,
                             "pq-clsig-invalid-historical-signatures");
    }
    const bool published{m_chainman.ActiveChainstate().RunWithStableActiveChain([&] {
        LOCK(cs_main);
        if (!ValidatePoWHistoricalSyncBoundary(*boundary, certificate)) return false;
        const bool restoring{!restored_record_identity.IsNull()};
        if (restoring) {
            const auto covered{SelectDurablyCoveredHistoricalSyncBoundary()};
            if (!covered || covered->boundary != *boundary ||
                covered->record.RecordIdentity() != restored_record_identity ||
                covered->record.ChainLock() != certificate) return false;
        }
        pq::RecoveryUniverseCapsulePtr universe;
        if (!CaptureRecoveryUniverseForDurableCandidate(certificate, universe)) return false;
        const auto publication{BeginChainLockAuxiliarySnapshotPublication()};
        if (!publication) return false;
        pq::ChainLockPersistenceError error{pq::ChainLockPersistenceError::NONE};
        const bool flushed{restoring ||
            (m_chainman.m_blockman.FlushChainstateBlockFile(boundary->coverage_height) &&
             FlushBTCCIndexStateForDurableAcceptanceLocked(certificate))};
        // Restoration retains the original fsynced provenance and cannot turn
        // B into an ordinary authorization archive or advance the durable best.
        if (!restoring && flushed) m_historical_sync.reset();
        const bool persisted{flushed && (restoring ||
            m_persistence->PersistHistoricalSyncBootstrap(
                certificate, context, *boundary, revision, universe, &error))};
        if (!CompleteChainLockAuxiliarySnapshotPublication(*publication)) return false;
        if (!flushed || error == pq::ChainLockPersistenceError::IO_FAILURE) {
            m_persistence_failed.store(true);
            DisableShareAdmission();
            return false;
        }
        if (!persisted) return false;
        const auto saved{m_persistence->LoadHistoricalSyncBootstrap(&revision)};
        if (!restoring && (!saved || saved->boundary != *boundary ||
                saved->record.ChainLock() != certificate)) return false;
        const auto shared_certificate{std::make_shared<const pq::FinalChainLock>(certificate)};
        m_historical_sync = std::make_shared<const HistoricalSyncAuthorization>(
            HistoricalSyncAuthorization{*boundary,
                pq::VerifiedRosterAuthorizationBaseView{
                    revision,
                    {logical_id, witness_id, certificate.statement},
                    shared_certificate, context},
                m_chainman.GetPQProvenanceRevocationRevision(),
                restoring ? restored_record_identity : saved->record.RecordIdentity()});
        RefreshHistoricalSyncServableRecords();
        return true;
    })};
    CompletePeerResponse(from, logical_id);
    if (!published) return state.Error("pq-clsig-historical-publication-deferred");
    ForgetAllRequests(logical_id);
    ClearNeededBTCCCertificate(logical_id);
    LogPrint(BCLog::CHAINLOCKS,
             "CChainLocksHandler::%s imported PoW historical authority %s "
             "through %d without advancing finality\n", __func__,
             logical_id.ToString(), boundary->coverage_height);
    return true;
}

bool CChainLocksHandler::RefreshPoWHistoricalSyncBoundary()
{
    if (!IsChainLockVerificationAvailable()) return false;
    std::optional<pq::HistoricalSyncBoundary> boundary;
    std::shared_ptr<const pq::FinalChainLock> local;
    LiveSigningValidationFrontier signing_frontier;
    {
        LOCK(m_context_build_mutex);
        signing_frontier = m_live_signing_validation_frontier;
    }
    {
        LOCK(cs_main);
        boundary = SelectPoWHistoricalSyncBoundary();
        if (!boundary) {
            if (GetPoWHistoricalSyncAuthorization()) return false;
            const auto covered{SelectDurablyCoveredHistoricalSyncBoundary()};
            if (covered) {
                boundary = covered->boundary;
                local = std::make_shared<const pq::FinalChainLock>(covered->record.ChainLock());
            }
        }
        if (!boundary) return false;
        const auto revalidation{m_historical_sync_revalidation_input.load()};
        const bool has_revalidation_input{revalidation && revalidation->certificate &&
            revalidation->certificate->GetLogicalId(m_genesis_hash) ==
                boundary->receipt.chainlock_logical_id};
        if (!local && has_revalidation_input) local = revalidation->certificate;
        const auto imported{GetPoWHistoricalSyncAuthorization()};
        // Descendant blocks do not create a new historical trust decision.
        // Keep E frozen so budgeted validation can finish across scheduler ticks.
        if (imported && imported->boundary.durable_prior == boundary->durable_prior &&
            imported->boundary.receipt == boundary->receipt &&
            imported->boundary.carrier_hash == boundary->carrier_hash &&
            !ShouldExtendPoWHistoricalCoverageForGovernance(
                imported->boundary, *boundary, signing_frontier,
                m_chainman.ActiveChain(), m_chainman.GetPQProvenanceRevocationRevision(),
                m_genesis_hash, *m_config)) {
            if (revalidation) {
                m_historical_sync_revalidation_input.store({});
                UpdateDurableChainLockAuxiliaryRetention();
            }
            return false;
        }
        const auto now{GetTime<std::chrono::microseconds>()};
        if (!has_revalidation_input &&
            m_historical_sync_requested == boundary->receipt.chainlock_logical_id &&
            m_historical_sync_last_request.count() &&
            now - m_historical_sync_last_request < std::chrono::seconds{60}) {
            // Do not reauthorize an upload still inside the network's
            // certificate-response deadline. Its INV can arrive late.
            return true;
        }
        m_historical_sync_requested = boundary->receipt.chainlock_logical_id;
        m_historical_sync_last_request = now;
        if (!local) local = m_store->GetServableByLogicalId(m_historical_sync_requested);
        if (!local) {
            for (const auto& saved : m_historical_sync_servable) {
                if (saved && saved->logical_id == m_historical_sync_requested) {
                    local = saved->chainlock;
                    break;
                }
            }
        }
        if (!local) {
            for (const auto& saved : m_persistence->LoadHistoricalSyncBoundaries()) {
                if (saved.record.ChainLock().GetLogicalId(m_genesis_hash) ==
                    m_historical_sync_requested) {
                    local = std::make_shared<const pq::FinalChainLock>(saved.record.ChainLock());
                    break;
                }
            }
        }
        if (!local) {
            const auto bootstrap{m_persistence->LoadHistoricalSyncBootstrap()};
            if (bootstrap && bootstrap->record.ChainLock().GetLogicalId(m_genesis_hash) ==
                    m_historical_sync_requested) {
                local = std::make_shared<const pq::FinalChainLock>(bootstrap->record.ChainLock());
            }
        }
    }
    if (local) {
        BlockValidationState state;
        (void)ProcessNewChainLock(-1, *local, state);
        LOCK(cs_main);
        if (m_historical_sync_revalidation_input.load() &&
            GetPoWHistoricalSyncAuthorization()) {
            m_historical_sync_revalidation_input.store({});
            UpdateDurableChainLockAuxiliaryRetention();
        }
    } else {
        m_connman.ForEachNode([&](CNode* node) {
            if (!SupportsPQChainLocks(node->GetCommonVersion())) return;
            const CNetMsgMaker maker{node->GetCommonVersion()};
            m_connman.PushMessage(node, maker.Make(NetMsgType::GETCLSIG,
                boundary->receipt.chainlock_logical_id));
        });
    }
    return true;
}

void CChainLocksHandler::RequestCatchupChainLock()
{
    if (!IsChainLockVerificationAvailable()) {
        return;
    }
    if (GetPendingVerifiedHistoricalChainLock()) return;
    if (!m_config) return;
    {
        LOCK(cs_main);
        if (!GetPoWHistoricalSyncAuthorization() &&
            m_config->btcc_receipt_assumption_anchor.IsDisabled() &&
            !IsPaymentAuditPresealActive()) {
            return;
        }
        if (!m_chainman.IsBaseBlockSyncComplete() ||
            (m_chainman.IsSnapshotActive() &&
             !m_chainman.IsSnapshotValidated())) {
            return;
        }
        const CBlockIndex* tip{m_chainman.ActiveTip()};
        const auto latest{tip == nullptr
                              ? std::nullopt
                              : pq::LatestEligibleChainLockTargetHeight(
                                    m_config->chainlock_schedule,
                                    tip->nHeight)};
        const auto best{m_store->GetBestRecord()};
        const int32_t local_height{
            best ? best->metadata.statement.height : m_config->activation_predecessor_height};
        if (!latest || *latest <= local_height) return;
    }
    const auto now{GetTime<std::chrono::microseconds>()};
    {
        LOCK(m_catchup_mutex);
        if (m_catchup_last_request.count() != 0 &&
            now - m_catchup_last_request < std::chrono::seconds{30}) {
            return;
        }
        m_catchup_last_request = now;
    }
    std::vector<std::pair<int32_t, uint256>> retained_candidates;
    std::optional<uint256> exact_retry;
    {
        LOCK(cs_main);
        const CBlockIndex* tip{m_chainman.ActiveTip()};
        const auto latest{tip == nullptr
                              ? std::nullopt
                              : pq::LatestEligibleChainLockTargetHeight(
                                    m_config->chainlock_schedule,
                                    tip->nHeight)};
        const auto best{m_store->GetBestRecord()};
        const int32_t local_height{
            best ? best->metadata.statement.height
                 : m_config->activation_predecessor_height};
        if (!latest || *latest <= local_height) return;
        if (m_catchup_candidate_hint &&
            (m_catchup_candidate_hint->height != *latest ||
             tip->GetAncestor(*latest)->GetBlockHash() != m_catchup_candidate_hint->block_hash)) {
            m_catchup_candidate_hint.reset();
            m_catchup_retry_requested = false;
        }
        if (!m_catchup_retry_requested &&
            GetPoWHistoricalSyncAuthorization() && m_catchup_candidate_hint &&
            m_catchup_candidate_hint->height == *latest &&
            tip->GetAncestor(*latest)->GetBlockHash() == m_catchup_candidate_hint->block_hash) {
            exact_retry = m_catchup_candidate_hint->logical_id;
            m_catchup_retry_requested = true;
        }
        std::set<uint256> selected_ids;
        const auto append = [&](
            const pq::VerifiedRosterAuthorizationBaseView& candidate) {
            if (candidate.certificate &&
                !m_store->GetByLogicalId(
                    candidate.metadata.logical_id) &&
                selected_ids.insert(
                    candidate.metadata.logical_id).second) {
                retained_candidates.emplace_back(
                    candidate.metadata.statement.height,
                    candidate.metadata.logical_id);
            }
        };

        // The first missing durable edge must be installed before a later
        // reset or latest-round certificate. This also recovers the canonical
        // INITIALIZE edge when the active tip has advanced beyond its round.
        const auto next{pq::NextEligibleChainLockTargetHeight(
            m_config->chainlock_schedule, local_height)};
        const CBlockIndex* next_target{
            next && *next <= tip->nHeight
                ? m_chainman.ActiveChain()[*next]
                : nullptr};
        if (next_target != nullptr) {
            for (const auto& candidate :
                 m_store->GetVerifiedRosterAuthorizationBasesForTarget(
                     *next, next_target->GetBlockHash())) {
                append(candidate);
            }
        }

        // INITIALIZE and RECOVER remain objectively admissible after their
        // target stops being the latest round. Try only retained reset rows
        // that are still on the active branch and classify as an exact reset.
        for (const auto& candidate :
             m_store->GetVerifiedRosterResetAuthorizationBasesAbove(
                 local_height)) {
            const auto& statement{candidate.metadata.statement};
            const CBlockIndex* target{
                m_chainman.ActiveChain()[statement.height]};
            if (target == nullptr ||
                target->GetBlockHash() != statement.block_hash ||
                GetHistoricalAdmissionLocked(
                    statement, candidate.metadata.logical_id).admission !=
                    HistoricalAdmission::RECOVERY) {
                continue;
            }
            append(candidate);
        }

        const CBlockIndex* latest_target{
            m_chainman.ActiveChain()[*latest]};
        if (latest_target != nullptr) {
            for (const auto& candidate :
                 m_store->GetVerifiedRosterAuthorizationBasesForTarget(
                     *latest, latest_target->GetBlockHash())) {
                append(candidate);
            }
        }
        std::sort(retained_candidates.begin(), retained_candidates.end());
    }
    for (const auto& [height, logical_id] : retained_candidates) {
        (void)height;
        if (TryPromoteRetainedChainLock(logical_id) ==
            RetainedChainLockPromotion::ACCEPTED) {
            return;
        }
    }
    // Empty latest queries intentionally suppress already announced inventory.
    // After B arrives, use the existing bounded by-ID retry for the earlier C.
    if (exact_retry) {
        m_connman.ForEachNode([&](CNode* node) {
            if (!SupportsPQChainLocks(node->GetCommonVersion())) return;
            const CNetMsgMaker maker{node->GetCommonVersion()};
            m_connman.PushMessage(node, maker.Make(NetMsgType::GETCLSIG, *exact_retry));
        });
    } else {
        (void)GetCLSIGFromPeers();
    }
}

CChainLocksHandler::RetainedChainLockPromotion
CChainLocksHandler::TryPromoteRetainedChainLock(
    const uint256& logical_id)
{
    if (!m_store || logical_id.IsNull() ||
        m_store->GetByLogicalId(logical_id)) {
        return RetainedChainLockPromotion::ABSENT;
    }
    const auto retained{
        m_store->GetVerifiedRosterAuthorizationBaseByLogicalId(logical_id)};
    if (!retained || !retained->certificate ||
        retained->metadata.logical_id != logical_id ||
        retained->metadata.witness_id.IsNull() ||
        retained->certificate->GetLogicalId(m_genesis_hash) != logical_id ||
        retained->certificate->GetWitnessId(m_genesis_hash) !=
            retained->metadata.witness_id) {
        return RetainedChainLockPromotion::ABSENT;
    }

    BlockValidationState state;
    bool peer_fault{false};
    const bool accepted{ProcessNewChainLockInternal(
        /*from=*/-1, *retained->certificate, state, &peer_fault,
        /*local_finalization=*/nullptr, /*continuation=*/nullptr,
        /*retain_continuation=*/nullptr,
        /*retained_local_promotion=*/true)};
    LogPrint(BCLog::CHAINLOCKS,
             "CChainLocksHandler::%s -- local retained CLSIG %s "
             "promotion %s (%s)\n",
             __func__, logical_id.ToString(),
             accepted ? "accepted" : "deferred",
             accepted ? "ok" : state.ToString());
    return accepted && m_store->GetByLogicalId(logical_id)
        ? RetainedChainLockPromotion::ACCEPTED
        : RetainedChainLockPromotion::DEFERRED;
}

std::optional<pq::PaymentAuditPresealMarker>
CChainLocksHandler::RecoverPaymentAuditPresealMarker(
    const CChain& active_chain,
    const CBlockIndex& old_terminal,
    const pq::PaymentAuditPresealMarker& marker,
    const uint256& genesis_hash,
    const pq::PaymentAuditScheduleConfig& schedule,
    const std::function<bool(CBlock&, const CBlockIndex&)>& read_block)
{
    AssertLockHeld(cs_main);
    if (!marker.IsStructurallyValid() || !schedule.IsValid() ||
        genesis_hash.IsNull() || !read_block ||
        old_terminal.nHeight != marker.terminal_carrier_height ||
        old_terminal.GetBlockHash() != marker.terminal_carrier_hash) {
        return std::nullopt;
    }
    const CBlockIndex* earliest{
        active_chain[marker.earliest_carrier_height]};
    const CBlockIndex* shared{active_chain.FindFork(&old_terminal)};
    const auto usable = [](const CBlockIndex* index)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        return index != nullptr && !(index->nStatus & BLOCK_FAILED_MASK) &&
               !index->IsAssumedValid() &&
               index->IsValid(BLOCK_VALID_SCRIPTS) &&
               HasFullReceiptIndexProvenance(*index);
    };
    if (!usable(earliest) || !usable(shared) ||
        earliest->GetBlockHash() != marker.earliest_carrier_hash ||
        shared->nHeight < earliest->nHeight ||
        old_terminal.GetAncestor(earliest->nHeight) != earliest) {
        return std::nullopt;
    }
    const auto shared_state{IndexedPaymentAuditReceiptState(*shared)};
    if (!shared_state || shared_state->cursor.IsNull() ||
        shared_state->cursor.carrier_height < earliest->nHeight ||
        shared_state->cursor.carrier_height > shared->nHeight) {
        return std::nullopt;
    }
    // The common ancestor's cursor skips any null-receipt tail without
    // scanning block bodies, and cannot select a receipt on the losing fork.
    const CBlockIndex* terminal{
        active_chain[shared_state->cursor.carrier_height]};
    if (!usable(terminal)) return std::nullopt;
    const auto terminal_state{IndexedPaymentAuditReceiptState(*terminal)};
    if (!terminal_state || *terminal_state != *shared_state ||
        terminal->pqPaymentProbationStateHash !=
            shared->pqPaymentProbationStateHash) {
        return std::nullopt;
    }
    const auto read_receipt = [&](const CBlockIndex& carrier,
                                  pq::PaymentAuditReceipt& receipt)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!usable(carrier.pprev)) return false;
        const auto previous{IndexedPaymentAuditReceiptState(*carrier.pprev)};
        const auto indexed{IndexedPaymentAuditReceiptState(carrier)};
        CBlock block;
        if (!previous || !indexed || !read_block(block, carrier) ||
            block.GetHash() != carrier.GetBlockHash() ||
            !ExtractPaymentAuditReceipt(block, receipt) || receipt.IsNull() ||
            ClassifyPaymentAuditReceiptCarrierContext(
                receipt, carrier, schedule) != PaymentAuditContextStatus::READY) {
            return false;
        }
        const auto applied{pq::ApplyPaymentAuditReceipt(
            genesis_hash, *previous, receipt)};
        return applied && *applied == *indexed &&
               receipt.next_probation_state_hash ==
                   carrier.pqPaymentProbationStateHash;
    };
    pq::PaymentAuditReceipt receipt;
    if (!read_receipt(*earliest, receipt) ||
        IndexedPaymentAuditReceiptState(*earliest->pprev) !=
            marker.predecessor_receipt_state ||
        earliest->pprev->pqPaymentProbationStateHash !=
            marker.predecessor_probation_state_hash ||
        (terminal != earliest && !read_receipt(*terminal, receipt))) {
        return std::nullopt;
    }
    pq::PaymentAuditPresealMarker recovered{marker};
    recovered.terminal_carrier_height = terminal->nHeight;
    recovered.terminal_carrier_hash = terminal->GetBlockHash();
    recovered.terminal_receipt = std::move(receipt);
    return recovered;
}

uint256 CChainLocksHandler::GetPaymentAuditReplaySourceToken() const
{
    AssertLockHeld(cs_main);
    AssertLockNotHeld(m_lookup_mutex);
    AssertLockNotHeld(m_btcc_preseal_mutex);
    if (!m_chainman.IsPQParticipationAllowed() || !m_config || !m_store ||
        !m_persistence || m_persistence_failed.load() ||
        !m_payment_audit_store || !m_payment_audit_store->IsHealthy() ||
        !m_payment_audit_recovery_store || !m_payment_audit_recovery_store->IsHealthy() ||
        deterministicMNManager == nullptr) return {};
    uint64_t roster_generation{0};
    if (!GetQuorumRosterCache(&roster_generation)) return {};
    const auto durable{m_persistence->GetFinalityState()};
    pq::PaymentAuditPresealState state;
    {
        LOCK(m_btcc_preseal_mutex);
        state = m_payment_audit_preseal_state;
    }
    if (state.IsEmpty()) return {};
    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_PAYMENT_AUDIT_BOUNDED_REPLAY_V1"}
           << PaymentAuditPresealStateToken(state)
           << m_chainman.GetPQProvenanceRevocationRevision()
           << roster_generation
           << deterministicMNManager->PaymentProbationStateViewGeneration()
           << PaymentAuditCheckpointToken(m_payment_audit_store->GetPruneCheckpoint())
           << durable.best.has_value();
    if (durable.best) {
        writer << durable.best->logical_id << durable.best->witness_id
               << durable.best->statement;
    }
    const auto imported{GetPoWHistoricalSyncAuthorization()};
    writer << static_cast<bool>(imported);
    if (imported) {
        writer << imported->record_identity << imported->base.metadata.logical_id
               << imported->base.metadata.witness_id
               << pq::GetHistoricalSyncBoundaryHash(m_genesis_hash, *m_config, imported->boundary);
    }
    return writer.GetHash();
}

bool CChainLocksHandler::IsPaymentAuditReplayFloorStatementValid(
    const pq::ChainLockStatement& statement, const CBlockIndex& index) const
{
    AssertLockHeld(cs_main);
    const auto btcc{IndexedBTCCReceiptState(index)};
    const auto payment{IndexedPaymentAuditReceiptState(index)};
    return statement.height == index.nHeight && statement.block_hash == index.GetBlockHash() &&
           m_chainman.ActiveChain()[index.nHeight] == &index &&
           !index.IsAssumedValid() && index.IsValid(BLOCK_VALID_SCRIPTS) &&
           !(index.nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) &&
           HasFullReceiptIndexProvenance(index) && btcc && payment &&
           *btcc == statement.btcc_receipt_state &&
           *payment == statement.payment_audit_receipt_state &&
           index.pqPaymentProbationStateHash == statement.payment_probation_state_hash;
}

bool CChainLocksHandler::IsPaymentAuditReplaySealFloorValid(
    const pq::VerifiedRosterAuthorizationBaseView& seal,
    const CBlockIndex& index) const
{
    AssertLockHeld(cs_main);
    if (!m_config || !seal.certificate || !seal.verification_context ||
        !seal.metadata.IsInternallyConsistent(m_genesis_hash)) return false;
    const auto& statement{seal.metadata.statement};
    const auto& context{*seal.verification_context};
    // The typed store view already crossed full signature verification.
    // Borrow that immutable fact for replay without promoting finality or GC.
    return seal.certificate->statement == statement &&
           context.GenesisHash() == m_genesis_hash &&
           context.Schedule() == m_config->chainlock_schedule &&
           context.Statement() == statement &&
           context.StatementLogicalId() == seal.metadata.logical_id &&
           context.Authorization().admission != pq::RosterAuthorizationAdmission::POW_HISTORY &&
           pq::IsSigningRosterAuthorizationMask(context.AuthorizationMask()) &&
           (seal.certificate->selected_quorum_mask & context.AuthorizationMask()) ==
               seal.certificate->selected_quorum_mask &&
           IsPaymentAuditReplayFloorStatementValid(statement, index);
}

bool CChainLocksHandler::IsPaymentAuditReplayValidationCurrent() const
{
    AssertLockHeld(cs_main);
    const auto& runtime{m_payment_audit_replay_validation};
    if (runtime.source_token.IsNull() ||
        runtime.source_token != GetPaymentAuditReplaySourceToken()) return false;
    const CChain& chain{m_chainman.ActiveChain()};
    const CBlockIndex* floor{chain[runtime.floor_height]};
    const CBlockIndex* through{chain[runtime.frontier.ValidatedThroughHeight()]};
    if (runtime.historical_receipt) {
        const auto& receipt{runtime.historical_receipt->m_receipt};
        const CBlockIndex* carrier{chain[receipt.carrier_height]};
        if (carrier == nullptr || GetPaymentAuditHistoricalReplayTransition(receipt, *carrier) !=
                runtime.historical_receipt) return false;
    }
    return floor != nullptr && through != nullptr &&
           floor->GetBlockHash() == runtime.floor_hash &&
           runtime.frontier.IsComplete(*through) &&
           (!runtime.checkpoint_floor || IsPaymentAuditPrefixAuthenticated(*floor)) &&
           (!runtime.seal_floor || IsPaymentAuditReplaySealFloorValid(*runtime.seal_floor, *floor)) &&
           (!runtime.historical_floor ||
               (runtime.historical_floor == GetPoWHistoricalSyncAuthorization() &&
                IsPaymentAuditReplayFloorStatementValid(
                    runtime.historical_floor->base.metadata.statement, *floor))) &&
           (!runtime.audit_floor || IsPaymentAuditReplayFloorStatementValid(
               runtime.audit_floor->m_statement.seal_statement, *floor));
}

bool CChainLocksHandler::IsPaymentAuditReplayAuthenticated(
    const CBlockIndex& index) const
{
    AssertLockHeld(cs_main);
    if (IsPaymentAuditPrefixAuthenticated(index)) return true;
    const auto& runtime{m_payment_audit_replay_validation};
    return IsPaymentAuditReplayValidationCurrent() &&
           m_chainman.ActiveChain()[index.nHeight] == &index &&
           (index.nHeight >= runtime.floor_height || runtime.seal_floor ||
            runtime.historical_floor || runtime.audit_floor) &&
           index.nHeight <= runtime.frontier.ValidatedThroughHeight();
}

std::optional<CChainLocksHandler::PendingPaymentAuditReceiptDependency>
CChainLocksHandler::GetPaymentAuditReplayDependency() const
{
    AssertLockHeld(cs_main);
    AssertLockNotHeld(m_btcc_preseal_mutex);
    const auto& runtime{m_payment_audit_replay_validation};
    if (!runtime.dependency || !IsPaymentAuditReplayValidationCurrent()) return std::nullopt;
    const auto& dependency{*runtime.dependency};
    const CBlockIndex* carrier{m_chainman.ActiveChain()[dependency.receipt.carrier_height]};
    bool exact_terminal{false};
    if (runtime.terminal_probe) {
        LOCK(m_btcc_preseal_mutex);
        const auto matches = [&](const auto& marker) {
            return marker && marker->terminal_carrier_hash == dependency.carrier_hash &&
                   marker->terminal_carrier_height == dependency.receipt.carrier_height &&
                   marker->terminal_receipt == dependency.receipt;
        };
        exact_terminal = matches(m_payment_audit_preseal_state.active) ||
                         matches(m_payment_audit_preseal_state.prospective);
    }
    if (dependency.source != PaymentAuditReceiptDependencySource::PRESEAL_REPLAY ||
        dependency.source_token != runtime.source_token || dependency.receipt.IsNull() ||
        carrier == nullptr || carrier->pprev == nullptr ||
        (runtime.terminal_probe ? !exact_terminal :
            carrier->nHeight != runtime.frontier.ValidatedThroughHeight() + 1) ||
        carrier->GetBlockHash() != dependency.carrier_hash ||
        carrier->pprev->GetBlockHash() != dependency.carrier_parent_hash ||
        carrier->IsAssumedValid() || !carrier->IsValid(BLOCK_VALID_SCRIPTS) ||
        (carrier->nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) ||
        !HasFullReceiptIndexProvenance(*carrier)) return std::nullopt;
    return dependency;
}

void CChainLocksHandler::AdvancePaymentAuditPresealReplayValidation(
    const CBlockIndex& active_tip, const pq::PaymentAuditPresealState& state)
{
    AssertLockHeld(cs_main);
    AssertLockNotHeld(m_btcc_preseal_mutex);
    AssertLockNotHeld(m_lookup_mutex);
    AssertLockNotHeld(m_verification_mutex);
    auto& runtime{m_payment_audit_replay_validation};
    runtime.dependency.reset();
    runtime.terminal_probe = false;
    {
        LOCK(m_btcc_preseal_mutex);
        if (state != m_payment_audit_preseal_state) {
            runtime = {};
            return;
        }
    }
    const uint256 source{GetPaymentAuditReplaySourceToken()};
    if (source.IsNull()) {
        runtime = {};
        return;
    }
    const CChain& chain{m_chainman.ActiveChain()};
    if (runtime.historical_receipt) {
        const auto& receipt{runtime.historical_receipt->m_receipt};
        const CBlockIndex* carrier{chain[receipt.carrier_height]};
        if (carrier == nullptr || GetPaymentAuditHistoricalReplayTransition(receipt, *carrier) !=
                runtime.historical_receipt) {
            // Revoking historical proof also revokes all progress that used it.
            runtime.frontier = {};
            runtime.historical_receipt.reset();
        }
    }
    const auto usable = [](const CBlockIndex* index)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        return index != nullptr && !index->IsAssumedValid() &&
               index->IsValid(BLOCK_VALID_SCRIPTS) &&
               !(index->nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) &&
               HasFullReceiptIndexProvenance(*index);
    };
    const CBlockIndex* floor{nullptr};
    const pq::PaymentAuditPresealMarker* latest_marker{nullptr};
    const auto anchor = [&](const auto& candidate)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!candidate) return true;
        const CBlockIndex* terminal{chain[candidate->terminal_carrier_height]};
        if (terminal == nullptr || terminal->GetBlockHash() != candidate->terminal_carrier_hash) {
            return true;
        }
        const CBlockIndex* earliest{chain[candidate->earliest_carrier_height]};
        if (!candidate->IsStructurallyValid() || !usable(earliest) ||
            !usable(earliest->pprev) || !usable(terminal) || !usable(terminal->pprev) ||
            earliest->GetBlockHash() != candidate->earliest_carrier_hash ||
            IndexedPaymentAuditReceiptState(*earliest->pprev) != candidate->predecessor_receipt_state ||
            earliest->pprev->pqPaymentProbationStateHash != candidate->predecessor_probation_state_hash) {
            return false;
        }
        const auto previous{IndexedPaymentAuditReceiptState(*terminal->pprev)};
        const auto applied{previous ? pq::ApplyPaymentAuditReceipt(
            m_genesis_hash, *previous, candidate->terminal_receipt) : std::nullopt};
        if (!applied || applied != IndexedPaymentAuditReceiptState(*terminal) ||
            candidate->terminal_receipt.next_probation_state_hash != terminal->pqPaymentProbationStateHash) {
            return false;
        }
        if (floor == nullptr || earliest->pprev->nHeight < floor->nHeight) floor = earliest->pprev;
        if (latest_marker == nullptr || terminal->nHeight > latest_marker->terminal_carrier_height) {
            latest_marker = &*candidate;
        }
        return true;
    };
    if (!anchor(state.active) || !anchor(state.prospective) || floor == nullptr) {
        runtime = {};
        return;
    }
    // Existing finality covers a pruned prefix. A fully verified ordinary
    // audit seal also authenticates its cumulative state for replay only.
    bool checkpoint_floor{false};
    const auto checkpoint{m_payment_audit_store->GetPruneCheckpoint()};
    if (checkpoint) {
        const CBlockIndex* covered{chain[std::min(active_tip.nHeight, checkpoint->covered_through_height)]};
        if (usable(covered) && covered->nHeight > floor->nHeight &&
            IsPaymentAuditPrefixAuthenticated(*covered)) {
            floor = covered;
            checkpoint_floor = true;
        }
    }
    std::shared_ptr<const HistoricalSyncAuthorization> historical_floor;
    if (const auto imported{GetPoWHistoricalSyncAuthorization()}) {
        const auto& statement{imported->base.metadata.statement};
        const CBlockIndex* covered{chain[statement.height]};
        // B commits this payment prefix even when its full audits were pruned.
        // Authorize replay only through B's signed target, never the later E.
        if (usable(covered) && covered->nHeight > floor->nHeight &&
            IsPaymentAuditReplayFloorStatementValid(statement, *covered)) {
            floor = covered;
            historical_floor = imported;
            checkpoint_floor = false;
        }
    }
    std::optional<pq::VerifiedRosterAuthorizationBaseView> seal_floor;
    VerifiedPaymentAuditReceiptTransitionPtr audit_floor;
    bool audit_floor_historical{false};
    const auto& terminal_receipt{latest_marker->terminal_receipt};
    const CBlockIndex* terminal{chain[latest_marker->terminal_carrier_height]};
    const CBlockIndex* seal_index{chain[terminal_receipt.seal_height]};
    const bool exact_seal{usable(seal_index) &&
        seal_index->GetBlockHash() == terminal_receipt.seal_block_hash &&
        terminal->nHeight >= seal_index->nHeight &&
        terminal->GetAncestor(seal_index->nHeight) == seal_index};
    if (exact_seal && seal_index->nHeight > floor->nHeight) {
        const auto select = [&](const pq::VerifiedRosterAuthorizationBaseView& view)
            EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            if (!IsPaymentAuditReplaySealFloorValid(view, *seal_index)) return false;
            seal_floor = view;
            return true;
        };
        if (!runtime.seal_floor || !select(*runtime.seal_floor)) {
            for (const auto& view : m_store->GetVerifiedRosterAuthorizationBasesForTarget(
                     seal_index->nHeight, seal_index->GetBlockHash())) {
                if (select(view)) break;
            }
        }
        if (seal_floor) {
            floor = seal_index;
            checkpoint_floor = false;
            historical_floor.reset();
        }
    }
    if (exact_seal && seal_index->nHeight > floor->nHeight) {
        VerifiedPaymentAuditReceiptTransitionPtr verified{
            GetPaymentAuditHistoricalReplayTransition(terminal_receipt, *terminal)};
        const bool historical{verified != nullptr};
        if (!verified && runtime.source_token == source && runtime.audit_floor &&
            !runtime.audit_floor_historical &&
            runtime.audit_floor->m_receipt == terminal_receipt &&
            runtime.audit_floor->m_carrier_parent_hash == terminal->pprev->GetBlockHash() &&
            runtime.audit_floor->m_parent_probation_state_hash == terminal->pprev->pqPaymentProbationStateHash) {
            verified = runtime.audit_floor;
        } else if (!verified && CheckPaymentAuditReceiptCertificate(terminal_receipt, *terminal, verified) !=
                       PaymentAuditReceiptCertificateStatus::VERIFIED) {
            verified.reset();
        }
        if (verified &&
            IsPaymentAuditReplayFloorStatementValid(verified->m_statement.seal_statement, *seal_index)) {
            // The verified audit authenticates the embedded seal. Historical
            // proof remains separately scoped and is rechecked before replay.
            audit_floor = std::move(verified);
            audit_floor_historical = historical;
            floor = seal_index;
            checkpoint_floor = false;
            historical_floor.reset();
        }
    }
    runtime.source_token = source;
    runtime.floor_height = floor->nHeight;
    runtime.floor_hash = floor->GetBlockHash();
    runtime.checkpoint_floor = checkpoint_floor;
    runtime.seal_floor = std::move(seal_floor);
    runtime.historical_floor = std::move(historical_floor);
    if (audit_floor_historical) runtime.historical_receipt = audit_floor;
    runtime.audit_floor = std::move(audit_floor);
    runtime.audit_floor_historical = audit_floor_historical;
    static constexpr std::size_t MAX_PAYMENT_AUDIT_REPLAY_VALIDATION_BLOCKS{256};
    const auto plan{runtime.frontier.Plan(chain, active_tip, floor->nHeight,
        floor->GetBlockHash(), source, MAX_PAYMENT_AUDIT_REPLAY_VALIDATION_BLOCKS)};
    if (plan.status == BoundedActiveRangeStatus::INVALID) {
        runtime = {};
        return;
    }
    if (plan.status != BoundedActiveRangeStatus::WORK) return;
    const auto publish_missing = [&](const pq::PaymentAuditReceipt* missing,
                                     const CBlockIndex* missing_carrier)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        // Ask for the last package first: its ordinary seal can cover audit
        // proofs that peers legitimately pruned. Local proofs may still make
        // bounded progress while that exact seal dependency is fetched.
        const bool probe{exact_seal && seal_index->nHeight > floor->nHeight};
        const pq::PaymentAuditReceipt* receipt{probe ? &terminal_receipt : missing};
        const CBlockIndex* carrier{probe ? terminal : missing_carrier};
        if (receipt == nullptr || carrier == nullptr || carrier->pprev == nullptr) return;
        runtime.terminal_probe = probe;
        runtime.dependency = PendingPaymentAuditReceiptDependency{
            *receipt, carrier->GetBlockHash(), carrier->pprev->GetBlockHash(),
            PaymentAuditReceiptDependencySource::PRESEAL_REPLAY, source};
    };
    const pq::PaymentAuditScheduleConfig schedule{m_config->chainlock_schedule, m_config->btcc_schedule};
    for (int32_t height{plan.first_height}; height <= plan.last_height; ++height) {
        const CBlockIndex* index{chain[height]};
        pq::PaymentAuditReceipt receipt;
        const auto verify = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            if (!usable(index) || !usable(index->pprev)) return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
            const auto previous{IndexedPaymentAuditReceiptState(*index->pprev)};
            const auto indexed{IndexedPaymentAuditReceiptState(*index)};
            if (!previous || !indexed) return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
            if (pq::PaymentAuditReceiptSlotEpoch(schedule, height)) {
                CBlock block;
                if (!m_chainman.m_blockman.ReadBlockFromDisk(block, *index) ||
                    block.GetHash() != index->GetBlockHash() || !ExtractPaymentAuditReceipt(block, receipt)) {
                    return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
                }
            }
            if (!receipt.IsNull() && ClassifyPaymentAuditReceiptCarrierContext(receipt, *index, schedule) !=
                    PaymentAuditContextStatus::READY) return PaymentAuditReceiptCertificateStatus::INVALID;
            const auto applied{pq::ApplyPaymentAuditReceipt(m_genesis_hash, *previous, receipt)};
            const uint256& probation_hash{receipt.IsNull() ? index->pprev->pqPaymentProbationStateHash
                                                        : receipt.next_probation_state_hash};
            if (!applied || *applied != *indexed || probation_hash != index->pqPaymentProbationStateHash) {
                return PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
            }
            if (receipt.IsNull()) return PaymentAuditReceiptCertificateStatus::VERIFIED;
            VerifiedPaymentAuditReceiptTransitionPtr verified{
                GetPaymentAuditHistoricalReplayTransition(receipt, *index)};
            if (verified) runtime.historical_receipt = verified;
            const bool held_terminal{!runtime.audit_floor_historical && runtime.audit_floor &&
                runtime.audit_floor->m_receipt == receipt &&
                runtime.audit_floor->m_carrier_parent_hash == index->pprev->GetBlockHash() &&
                runtime.audit_floor->m_parent_probation_state_hash == index->pprev->pqPaymentProbationStateHash};
            if (!verified && held_terminal) verified = runtime.audit_floor;
            const auto status{verified ? PaymentAuditReceiptCertificateStatus::VERIFIED :
                CheckPaymentAuditReceiptCertificate(receipt, *index, verified)};
            if (status != PaymentAuditReceiptCertificateStatus::VERIFIED) return status;
            const auto* transition{GetVerifiedPaymentAuditReceiptTransition(verified)};
            const pq::PQPaymentAuditReceiptIdentity expected{receipt.epoch, receipt.carrier_height, receipt.result_hash};
            return transition != nullptr && transition->PreviousStateHash() == index->pprev->pqPaymentProbationStateHash &&
                   transition->AppliedReceipt() == expected && transition->Result().StateHash() == probation_hash
                ? PaymentAuditReceiptCertificateStatus::VERIFIED : PaymentAuditReceiptCertificateStatus::LOCAL_ERROR;
        };
        const auto status{verify()};
        if (status != PaymentAuditReceiptCertificateStatus::VERIFIED) {
            if (!runtime.frontier.CommitThrough(chain, height - 1)) {
                runtime = {};
                return;
            }
            if (status == PaymentAuditReceiptCertificateStatus::MISSING && !receipt.IsNull() && index->pprev) {
                publish_missing(&receipt, index);
            } else {
                // A later authenticated seal may cover an old roster or
                // probation dependency that is no longer retained locally.
                publish_missing(nullptr, nullptr);
            }
            return;
        }
    }
    if (!runtime.frontier.CommitThrough(chain, plan.last_height) ||
        source != GetPaymentAuditReplaySourceToken()) {
        runtime = {};
    } else if (!runtime.frontier.IsComplete(active_tip)) {
        publish_missing(nullptr, nullptr);
    }
}

void CChainLocksHandler::MaybeReplayPaymentAuditPreseal()
{
    if (!m_chainman.IsPQParticipationAllowed()) return;
    pq::PaymentAuditPresealState durable;
    {
        LOCK(m_btcc_preseal_mutex);
        durable = m_payment_audit_preseal_state;
    }
    if (durable.IsEmpty() || !m_config || !m_store ||
        !m_payment_audit_store) {
        return;
    }

    std::optional<pq::PaymentAuditPresealMarker> marker;
    int32_t replay_through{-1};
    uint256 replay_through_hash;
    uint256 replay_source;
    {
        LOCK(cs_main);
        {
            LOCK(m_btcc_preseal_mutex);
            if (durable != m_payment_audit_preseal_state) return;
        }
        const CBlockIndex* active_tip{m_chainman.ActiveTip()};
        if (active_tip == nullptr) return;
        const auto marker_index = [&](const auto& candidate, bool terminal)
            EXCLUSIVE_LOCKS_REQUIRED(cs_main) -> const CBlockIndex* {
            if (!candidate) return nullptr;
            const uint256& hash{
                terminal ? candidate->terminal_carrier_hash
                         : candidate->earliest_carrier_hash};
            const int32_t height{
                terminal ? candidate->terminal_carrier_height
                         : candidate->earliest_carrier_height};
            const CBlockIndex* index{
                m_chainman.m_blockman.LookupBlockIndex(hash)};
            return index != nullptr && index->nHeight == height
                ? index
                : nullptr;
        };
        const auto terminal_on_active = [&](const auto& candidate)
            EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            const CBlockIndex* terminal{marker_index(candidate, true)};
            return terminal != nullptr &&
                   active_tip->nHeight >= terminal->nHeight &&
                   active_tip->GetAncestor(terminal->nHeight) == terminal;
        };

        pq::PaymentAuditPresealState next{durable};
        if (terminal_on_active(next.prospective)) {
            const pq::PaymentAuditPresealMarker* terminal_source{
                &*next.prospective};
            if (terminal_on_active(next.active) &&
                next.active->terminal_carrier_height >
                    terminal_source->terminal_carrier_height) {
                terminal_source = &*next.active;
            }
            const CBlockIndex* winning_terminal{
                m_chainman.m_blockman.LookupBlockIndex(
                    terminal_source->terminal_carrier_hash)};
            const pq::PaymentAuditPresealMarker* boundary_source{nullptr};
            const auto consider_boundary = [&](const auto& candidate)
                EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
                const CBlockIndex* earliest{
                    marker_index(candidate, false)};
                if (!candidate || earliest == nullptr ||
                    winning_terminal == nullptr ||
                    winning_terminal->nHeight < earliest->nHeight ||
                    winning_terminal->GetAncestor(earliest->nHeight) !=
                        earliest) {
                    return;
                }
                if (boundary_source == nullptr ||
                    candidate->earliest_carrier_height <
                        boundary_source->earliest_carrier_height) {
                    boundary_source = &*candidate;
                }
            };
            consider_boundary(next.active);
            consider_boundary(next.prospective);
            if (boundary_source == nullptr || winning_terminal == nullptr) {
                return;
            }
            pq::PaymentAuditPresealMarker promoted{*boundary_source};
            promoted.terminal_carrier_height =
                terminal_source->terminal_carrier_height;
            promoted.terminal_carrier_hash =
                terminal_source->terminal_carrier_hash;
            promoted.terminal_receipt = terminal_source->terminal_receipt;
            next.active = std::move(promoted);
            next.prospective.reset();
        }

        if (next.prospective && !terminal_on_active(next.prospective)) {
            const CBlockIndex* prospective{
                marker_index(next.prospective, true)};
            if (prospective != nullptr &&
                ((prospective->nStatus & BLOCK_FAILED_MASK) ||
                 !m_chainman.ActiveChainstate().IsCurrentMostWorkBranch(
                     *prospective))) {
                next.prospective.reset();
            }
        }

        if (next.active && !terminal_on_active(next.active)) {
            const CBlockIndex* earliest{marker_index(next.active, false)};
            if (earliest != nullptr &&
                ((earliest->nStatus & BLOCK_FAILED_MASK) ||
                 active_tip->nHeight < earliest->nHeight ||
                 active_tip->GetAncestor(earliest->nHeight) != earliest)) {
                next.active.reset();
            } else if (earliest != nullptr) {
                const CBlockIndex* old_terminal{marker_index(next.active, true)};
                if (old_terminal == nullptr) return;
                const auto recovered{RecoverPaymentAuditPresealMarker(
                    m_chainman.ActiveChain(), *old_terminal, *next.active,
                    m_genesis_hash,
                    pq::PaymentAuditScheduleConfig{
                        m_config->chainlock_schedule, m_config->btcc_schedule},
                    [this](CBlock& block, const CBlockIndex& index)
                        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
                        return m_chainman.m_blockman.ReadBlockFromDisk(block, index);
                    })};
                if (!recovered) return;
                next.active = *recovered;
            }
        }

        if (next != durable) {
            LOCK(m_btcc_preseal_mutex);
            if (m_payment_audit_preseal_state != durable ||
                !PersistPaymentAuditPresealStateLocked(next)) {
                return;
            }
            durable = next;
        }
        if (durable.IsEmpty()) return;
        // Make bounded proof progress even when a BTCC obligation also holds
        // the engine. Its replay path consumes the same verified frontier.
        AdvancePaymentAuditPresealReplayValidation(*active_tip, durable);
        {
            LOCK(m_btcc_preseal_mutex);
            if (!m_btcc_preseal_state.IsEmpty()) return;
        }

        bool needs_full_proof{false};
        const auto inspect = [&](const auto& candidate)
            EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            if (!candidate || !candidate->IsStructurallyValid()) return true;
            const CBlockIndex* earliest{
                m_chainman.m_blockman.LookupBlockIndex(
                    candidate->earliest_carrier_hash)};
            const CBlockIndex* terminal{
                m_chainman.m_blockman.LookupBlockIndex(
                    candidate->terminal_carrier_hash)};
            if (earliest == nullptr || terminal == nullptr ||
                earliest->nHeight != candidate->earliest_carrier_height ||
                terminal->nHeight != candidate->terminal_carrier_height) {
                return false;
            }
            if (active_tip->nHeight < terminal->nHeight ||
                active_tip->GetAncestor(terminal->nHeight) != terminal) {
                return true;
            }
            if (terminal->GetAncestor(earliest->nHeight) != earliest) {
                return false;
            }
            needs_full_proof |= !IsPaymentAuditPrefixAuthenticated(*terminal);
            if (!marker || candidate->earliest_carrier_height <
                               marker->earliest_carrier_height) {
                marker = *candidate;
            }
            return true;
        };
        // Every active compact boundary through the replay target must first
        // be authenticated. Off-branch prospective markers are retained only
        // while FindMostWorkChain can still activate them.
        if (!inspect(durable.active) || !inspect(durable.prospective) ||
            !marker) {
            return;
        }
        if (needs_full_proof) {
            // Checking only the marker terminal could skip a later receipt
            // in the active tail. Authenticate the exact selected endpoint.
            if (!IsPaymentAuditReplayAuthenticated(*active_tip)) return;
            replay_source = GetPaymentAuditReplaySourceToken();
            if (replay_source.IsNull()) return;
        }
        replay_through = active_tip->nHeight;
        replay_through_hash = active_tip->GetBlockHash();
    }
    if (!marker || replay_through < marker->earliest_carrier_height ||
        replay_through_hash.IsNull() || !fNEVMConnection) {
        return;
    }

    bool complete{false};
    std::string error;
    std::function<bool()> revalidate;
    if (!replay_source.IsNull()) {
        revalidate = [this, replay_source, replay_through, replay_through_hash]()
            EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            const CBlockIndex* target{m_chainman.ActiveChain()[replay_through]};
            return target != nullptr && target->GetBlockHash() == replay_through_hash &&
                   replay_source == GetPaymentAuditReplaySourceToken() &&
                   IsPaymentAuditReplayAuthenticated(*target);
        };
    }
    if (!m_chainman.ActiveChainstate().ReplayDeferredBTCCNEVM(
            replay_through, replay_through_hash,
            [this, expected = *marker] {
                return ClearPaymentAuditPreseal(expected);
            },
            complete, error, revalidate)) {
        LogPrintf("CChainLocksHandler::%s -- deferred payment-audit NEVM "
                  "replay paused: %s\n",
                  __func__, error);
        return;
    }
}

std::optional<pq::BTCCPresealMarker>
CChainLocksHandler::RecoverBTCCPresealMarker(
    const CChain& active_chain, const CBlockIndex& old_terminal,
    const pq::BTCCPresealMarker& marker, const uint256& genesis_hash,
    const pq::ChainLockFinalityStoreConfig& config)
{
    AssertLockHeld(cs_main);
    if (!marker.IsStructurallyValid() ||
        old_terminal.nHeight != marker.terminal_carrier_height ||
        old_terminal.GetBlockHash() != marker.terminal_carrier_hash) {
        return std::nullopt;
    }
    const CBlockIndex* earliest{active_chain[marker.earliest_carrier_height]};
    const CBlockIndex* common{active_chain.FindFork(&old_terminal)};
    if (earliest == nullptr || earliest->pprev == nullptr ||
        earliest->GetBlockHash() != marker.earliest_carrier_hash ||
        common == nullptr || common->nHeight < earliest->nHeight) {
        return std::nullopt;
    }
    const auto fully_indexed = [](const CBlockIndex& index)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        return !index.IsAssumedValid() && index.IsValid(BLOCK_VALID_SCRIPTS) &&
               !(index.nStatus & BLOCK_CONFLICT_CHAINLOCK) &&
               HasFullReceiptIndexProvenance(index);
    };
    const auto common_state{IndexedBTCCReceiptState(*common)};
    const auto earliest_parent{IndexedBTCCReceiptState(*earliest->pprev)};
    if (!fully_indexed(*common) || !fully_indexed(*earliest) ||
        !fully_indexed(*earliest->pprev) || !common_state || !earliest_parent ||
        *earliest_parent != marker.predecessor_receipt_state ||
        common_state->latest_receipt_carrier_height < earliest->nHeight ||
        common_state->latest_receipt_carrier_height > common->nHeight) {
        return std::nullopt;
    }
    const CBlockIndex* terminal{common->GetAncestor(
        common_state->latest_receipt_carrier_height)};
    if (terminal == nullptr || terminal->pprev == nullptr ||
        !fully_indexed(*terminal) || !fully_indexed(*terminal->pprev)) {
        return std::nullopt;
    }
    const auto before{IndexedBTCCReceiptState(*terminal->pprev)};
    const auto after{IndexedBTCCReceiptState(*terminal)};
    if (!before || !after || *after != *common_state) return std::nullopt;
    const auto receipt{pq::ReconstructBTCCReceipt(
        genesis_hash, config.chainlock_schedule, config.btcc_schedule,
        config.activation_predecessor_height, *terminal, *before, *after,
        terminal->pqBTCCReceiptLogicalId)};
    if (!receipt || receipt->IsNull()) return std::nullopt;

    // Even an authenticated common prefix remains owed to Geth. Move only
    // the receipt dependency; keep its earliest replay and retention boundary.
    auto repaired{marker};
    repaired.terminal_carrier_height = terminal->nHeight;
    repaired.terminal_carrier_hash = terminal->GetBlockHash();
    repaired.terminal_parent_receipt_state = *before;
    repaired.terminal_receipt = *receipt;
    return repaired.IsStructurallyValid()
        ? std::optional<pq::BTCCPresealMarker>{std::move(repaired)}
        : std::nullopt;
}

bool CChainLocksHandler::RepairReorgedBTCCPresealTerminals()
{
    AssertLockHeld(cs_main);
    pq::BTCCPresealState durable;
    {
        LOCK(m_btcc_preseal_mutex);
        durable = m_btcc_preseal_state;
    }
    if (durable.IsEmpty()) return true;
    if (!m_config) return false;
    const CChain& active_chain{m_chainman.ActiveChain()};
    auto next{durable};
    const auto repair = [&](auto& marker, bool prospective)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!marker) return true;
        const CBlockIndex* earliest{active_chain[marker->earliest_carrier_height]};
        // Entirely displaced boundaries use the existing bounded branch
        // recovery, which also accounts for the prospective slot.
        if (earliest == nullptr ||
            earliest->GetBlockHash() != marker->earliest_carrier_hash) return true;
        const CBlockIndex* terminal{m_chainman.m_blockman.LookupBlockIndex(
            marker->terminal_carrier_hash)};
        if (terminal == nullptr ||
            terminal->nHeight != marker->terminal_carrier_height) return false;
        if (active_chain.Contains(terminal) ||
            (prospective && m_chainman.ActiveChainstate()
                .IsCurrentMostWorkBranch(*terminal))) return true;
        auto repaired{RecoverBTCCPresealMarker(
            active_chain, *terminal, *marker, m_genesis_hash, *m_config)};
        if (!repaired) return false;
        marker = std::move(*repaired);
        return true;
    };
    if (!repair(next.active, false) || !repair(next.prospective, true)) return false;
    const auto on_active = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!marker) return false;
        const CBlockIndex* earliest{active_chain[marker->earliest_carrier_height]};
        const CBlockIndex* terminal{active_chain[marker->terminal_carrier_height]};
        return earliest != nullptr && terminal != nullptr &&
               earliest->GetBlockHash() == marker->earliest_carrier_hash &&
               terminal->GetBlockHash() == marker->terminal_carrier_hash;
    };
    if (on_active(next.active) && on_active(next.prospective)) {
        // Repaired slots can converge on the active prefix. Keep the earliest
        // replay floor and the farthest receipt dependency as one obligation.
        if ((next.active->terminal_carrier_height ==
                 next.prospective->terminal_carrier_height &&
             (next.active->terminal_parent_receipt_state !=
                  next.prospective->terminal_parent_receipt_state ||
              next.active->terminal_receipt != next.prospective->terminal_receipt)) ||
            (next.active->earliest_carrier_height ==
                 next.prospective->earliest_carrier_height &&
             (next.active->earliest_carrier_hash !=
                  next.prospective->earliest_carrier_hash ||
              next.active->predecessor_receipt_state !=
                  next.prospective->predecessor_receipt_state))) {
            return false;
        }
        auto merged{next.prospective->earliest_carrier_height <
                            next.active->earliest_carrier_height
                        ? *next.prospective : *next.active};
        const auto& terminal{next.prospective->terminal_carrier_height >
                                     next.active->terminal_carrier_height
                                 ? *next.prospective : *next.active};
        merged.terminal_carrier_height = terminal.terminal_carrier_height;
        merged.terminal_carrier_hash = terminal.terminal_carrier_hash;
        merged.terminal_parent_receipt_state = terminal.terminal_parent_receipt_state;
        merged.terminal_receipt = terminal.terminal_receipt;
        next.active = std::move(merged);
        next.prospective.reset();
    }
    if (next == durable) return true;
    LOCK(m_btcc_preseal_mutex);
    return m_btcc_preseal_state == durable && PersistBTCCPresealStateLocked(next);
}

bool CChainLocksHandler::RecoverActiveBTCCPresealBounded(
    const CBlockIndex& active_tip,
    pq::BTCCPresealState& state)
{
    AssertLockHeld(cs_main);
    if (!m_config) return false;
    int32_t scan_from{std::numeric_limits<int32_t>::max()};
    if (state.active) {
        scan_from = std::min(
            scan_from, state.active->earliest_carrier_height);
    }
    if (state.prospective) {
        scan_from = std::min(
            scan_from, state.prospective->earliest_carrier_height);
    }
    if (scan_from == std::numeric_limits<int32_t>::max() ||
        scan_from > active_tip.nHeight) {
        m_btcc_preseal_recovery_runtime = {};
        state.active.reset();
        return true;
    }

    const CChain& active_chain{m_chainman.ActiveChain()};
    const int32_t floor_height{scan_from - 1};
    const CBlockIndex* floor{
        floor_height < 0 ? nullptr : active_chain[floor_height]};
    if (floor_height >= 0 && floor == nullptr) return false;
    const uint256 floor_hash{
        floor == nullptr ? uint256{} : floor->GetBlockHash()};
    const auto plan{
        m_btcc_preseal_recovery_runtime.frontier.Plan(
            active_chain, active_tip, floor_height, floor_hash,
            BoundedBTCCPresealSourceToken(
                state,
                m_chainman.GetPQProvenanceRevocationRevision()),
            HistoricalIndexValidationCache::BLOCK_BUDGET)};
    if (plan.reset) {
        m_btcc_preseal_recovery_runtime.recovered.reset();
    }
    if (plan.status == BoundedActiveRangeStatus::INVALID) return false;

    if (plan.status == BoundedActiveRangeStatus::WORK) {
        for (int32_t height{plan.first_height};
             height <= plan.last_height; ++height) {
            if (!pq::IsBTCCReceiptCarrierHeight(
                    m_config->btcc_schedule, height)) {
                continue;
            }
            const CBlockIndex* carrier{active_chain[height]};
            CBlock block;
            pq::BTCCReceipt receipt;
            const auto predecessor_state{
                carrier == nullptr || carrier->pprev == nullptr
                    ? std::optional<pq::BTCCReceiptState>{}
                    : IndexedBTCCReceiptState(*carrier->pprev)};
            // Keep the durable branch obligations unchanged until every
            // carrier in the exact active prefix has been inspected.
            if (carrier == nullptr ||
                !predecessor_state ||
                !m_chainman.m_blockman.ReadBlockFromDisk(block, *carrier) ||
                !ExtractBTCCReceipt(block, receipt) ||
                !pq::ValidateBTCCReceiptOnBranch(
                    m_config->chainlock_schedule,
                    m_config->btcc_schedule,
                    m_config->activation_predecessor_height, *carrier,
                    *predecessor_state, receipt)) {
                (void)m_btcc_preseal_recovery_runtime.frontier.CommitThrough(
                    active_chain, height - 1);
                return false;
            }
            if (receipt.IsNull() ||
                IsBTCCPrefixAuthenticated(*carrier) ||
                CheckBTCCReceiptCertificate(receipt, *carrier) ==
                    BTCCReceiptCertificateStatus::VERIFIED) {
                continue;
            }
            auto& recovered{m_btcc_preseal_recovery_runtime.recovered};
            if (!recovered) {
                recovered = pq::BTCCPresealMarker{
                    carrier->nHeight,
                    carrier->GetBlockHash(),
                    *predecessor_state,
                    carrier->nHeight,
                    carrier->GetBlockHash(),
                    *predecessor_state,
                    receipt,
                    uint64_t{1}};
            } else {
                recovered->terminal_carrier_height = carrier->nHeight;
                recovered->terminal_carrier_hash = carrier->GetBlockHash();
                recovered->terminal_parent_receipt_state =
                    *predecessor_state;
                recovered->terminal_receipt = receipt;
            }
        }
        if (!m_btcc_preseal_recovery_runtime.frontier.CommitThrough(
                active_chain, plan.last_height)) {
            return false;
        }
    }
    if (!m_btcc_preseal_recovery_runtime.frontier.IsComplete(active_tip)) {
        return false;
    }
    if (m_btcc_preseal_recovery_runtime.recovered) {
        const auto& recovered{*m_btcc_preseal_recovery_runtime.recovered};
        const CBlockIndex* terminal{
            active_chain[recovered.terminal_carrier_height]};
        if (terminal == nullptr ||
            terminal->GetBlockHash() !=
                recovered.terminal_carrier_hash) {
            m_btcc_preseal_recovery_runtime = {};
            return false;
        }
        // Accepted winners and archived certificates only add authority.
        // Recheck the compressed terminal before publication so progress is
        // not reset by each newer winner, yet an obligation which became
        // fully authenticated during a long scan is never persisted.
        if (IsBTCCPrefixAuthenticated(*terminal) ||
            CheckBTCCReceiptCertificate(
                recovered.terminal_receipt, *terminal) ==
                BTCCReceiptCertificateStatus::VERIFIED) {
            m_btcc_preseal_recovery_runtime.recovered.reset();
        }
    }
    state.active = m_btcc_preseal_recovery_runtime.recovered;
    m_btcc_preseal_recovery_runtime = {};
    return true;
}

std::optional<int32_t>
CChainLocksHandler::AdvanceBTCCReplayValidationBounded(
    const CBlockIndex& active_tip,
    const pq::BTCCPresealState& state,
    int32_t authenticated_through)
{
    AssertLockHeld(cs_main);
    if (!m_config || authenticated_through < 0 ||
        authenticated_through > active_tip.nHeight) {
        return std::nullopt;
    }
    const CChain& active_chain{m_chainman.ActiveChain()};
    const CBlockIndex* floor{active_chain[authenticated_through]};
    if (floor == nullptr) return std::nullopt;
    const auto check = [&](const CBlockIndex& carrier)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        CBlock block;
        pq::BTCCReceipt receipt;
        if (!m_chainman.m_blockman.ReadBlockFromDisk(block, carrier) ||
            !ExtractBTCCReceipt(block, receipt)) {
            return BTCCReplayCarrierCheck{
                BTCCReplayCarrierStatus::LOCAL_ERROR, {}};
        }
        if (receipt.IsNull()) {
            return BTCCReplayCarrierCheck{
                BTCCReplayCarrierStatus::VERIFIED, {}};
        }
        switch (CheckBTCCReceiptCertificate(receipt, carrier)) {
        case BTCCReceiptCertificateStatus::VERIFIED:
            return BTCCReplayCarrierCheck{
                BTCCReplayCarrierStatus::VERIFIED, {}};
        case BTCCReceiptCertificateStatus::MISSING:
            return BTCCReplayCarrierCheck{
                BTCCReplayCarrierStatus::MISSING,
                receipt.chainlock_logical_id};
        case BTCCReceiptCertificateStatus::INVALID:
            return BTCCReplayCarrierCheck{
                BTCCReplayCarrierStatus::INVALID,
                receipt.chainlock_logical_id};
        }
        return BTCCReplayCarrierCheck{
            BTCCReplayCarrierStatus::LOCAL_ERROR, {}};
    };
    const uint256 source_token{BoundedBTCCPresealSourceToken(
        state, m_chainman.GetPQProvenanceRevocationRevision())};
    const auto step{AdvanceBTCCReplayValidationFrontier(
        m_btcc_replay_validation_frontier, active_chain, active_tip,
        authenticated_through, floor->GetBlockHash(),
        source_token,
        m_config->btcc_schedule, check)};
    if (step.missing_logical_id) {
        NoteNeededBTCCCertificate(
            NeededBTCCCertificateSource::PRESEAL_REPLAY,
            *step.missing_logical_id, source_token);
    } else if (step.validated_through &&
               step.terminal_status !=
                   BTCCReplayCarrierStatus::LOCAL_ERROR) {
        ClearNeededBTCCCertificate(
            NeededBTCCCertificateSource::PRESEAL_REPLAY,
            source_token);
    }
    if (step.terminal_status == BTCCReplayCarrierStatus::INVALID) {
        if (!m_persistence_failed.exchange(true)) {
            LogPrintf("CChainLocksHandler::%s -- invalid archived BTCC "
                      "authority %s for active replay carrier %s at %d; "
                      "disabling ChainLock share admission\n",
                      __func__, step.blocked_logical_id.ToString(),
                      step.blocked_carrier_hash.ToString(),
                      step.blocked_carrier_height);
        }
        DisableShareAdmission();
    }
    return step.validated_through;
}

CChainLocksHandler::BTCCReplayValidationStep
CChainLocksHandler::AdvanceBTCCReplayValidationFrontier(
    BoundedActiveRangeFrontier& frontier,
    const CChain& active_chain,
    const CBlockIndex& active_tip,
    int32_t authenticated_through,
    const uint256& authenticated_hash,
    const uint256& source_token,
    const pq::BTCCScheduleConfig& schedule,
    const std::function<BTCCReplayCarrierCheck(
        const CBlockIndex&)>& check,
    std::size_t block_budget)
{
    AssertLockHeld(cs_main);
    if (authenticated_through < 0 ||
        authenticated_through > active_tip.nHeight ||
        authenticated_hash.IsNull() || source_token.IsNull() ||
        !check || block_budget == 0) {
        return {};
    }
    const auto plan{frontier.Plan(
        active_chain, active_tip, authenticated_through,
        authenticated_hash, source_token, block_budget)};
    if (plan.status == BoundedActiveRangeStatus::INVALID) {
        return {};
    }
    if (plan.status == BoundedActiveRangeStatus::WORK) {
        for (int32_t height{plan.first_height};
             height <= plan.last_height; ++height) {
            if (!pq::IsBTCCReceiptCarrierHeight(
                    schedule, height)) {
                continue;
            }
            const CBlockIndex* carrier{active_chain[height]};
            const BTCCReplayCarrierCheck result{
                carrier == nullptr
                    ? BTCCReplayCarrierCheck{}
                    : check(*carrier)};
            if (result.status !=
                BTCCReplayCarrierStatus::VERIFIED) {
                if (!frontier.CommitThrough(
                        active_chain, height - 1)) {
                    return {};
                }
                BTCCReplayValidationStep step;
                step.validated_through = height - 1;
                step.terminal_status = result.status;
                step.blocked_carrier_height = height;
                step.blocked_carrier_hash =
                    carrier == nullptr ? uint256{}
                                       : carrier->GetBlockHash();
                step.blocked_logical_id = result.logical_id;
                if (result.status ==
                        BTCCReplayCarrierStatus::MISSING &&
                    !result.logical_id.IsNull()) {
                    step.missing_logical_id = result.logical_id;
                }
                return step;
            }
        }
        if (!frontier.CommitThrough(
                active_chain, plan.last_height)) {
            return {};
        }
    }
    return BTCCReplayValidationStep{
        frontier.ValidatedThroughHeight(), std::nullopt,
        BTCCReplayCarrierStatus::VERIFIED, -1, {}, {}};
}

void CChainLocksHandler::MaybeReplayBTCCPreseal()
{
    if (!m_chainman.IsPQParticipationAllowed()) return;
    {
        LOCK(cs_main);
        if (!RepairReorgedBTCCPresealTerminals()) return;
    }
    pq::BTCCPresealState durable;
    pq::PaymentAuditPresealState payment_audit_durable;
    {
        LOCK(m_btcc_preseal_mutex);
        durable = m_btcc_preseal_state;
        payment_audit_durable = m_payment_audit_preseal_state;
    }
    if (durable.IsEmpty()) {
        ClearNeededBTCCCertificate(
            NeededBTCCCertificateSource::PRESEAL_REPLAY);
        MaybeReplayPaymentAuditPreseal();
        return;
    }
    // Payment marker maintenance is independent of Geth progress. In
    // particular, discard a failed prospective block promptly even while a
    // separate BTCC replay obligation remains durable.
    MaybeReplayPaymentAuditPreseal();
    {
        LOCK(m_btcc_preseal_mutex);
        payment_audit_durable = m_payment_audit_preseal_state;
    }
    if (!m_config || !m_store) return;

    std::optional<pq::BTCCPresealMarker> marker;
    int32_t replay_through{-1};
    uint256 replay_through_hash;
    uint256 payment_replay_source;
    {
        LOCK(cs_main);
        {
            LOCK(m_btcc_preseal_mutex);
            payment_audit_durable = m_payment_audit_preseal_state;
        }
        const CBlockIndex* active_tip{m_chainman.ActiveTip()};
        if (active_tip == nullptr) return;

        const auto marker_index = [&](const auto& candidate)
            EXCLUSIVE_LOCKS_REQUIRED(cs_main) -> const CBlockIndex* {
            if (!candidate) return nullptr;
            const CBlockIndex* index{
                m_chainman.m_blockman.LookupBlockIndex(
                    candidate->earliest_carrier_hash)};
            return index != nullptr &&
                           index->nHeight ==
                               candidate->earliest_carrier_height
                       ? index
                       : nullptr;
        };
        const auto marker_on_active = [&](const auto& candidate)
            EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            const CBlockIndex* index{marker_index(candidate)};
            return index != nullptr &&
                   active_tip->GetAncestor(index->nHeight) == index;
        };

        pq::BTCCPresealState next{durable};
        // Promotion happens only after ActiveChain proves that the prospective
        // branch won. Until this fsynced transition, the prior active boundary
        // remains alongside it and survives every crash cut.
        const auto terminal_on_active = [&](const auto& candidate)
            EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            if (!candidate) return false;
            const CBlockIndex* terminal{m_chainman.ActiveChain()[
                candidate->terminal_carrier_height]};
            return terminal != nullptr && terminal->GetBlockHash() ==
                candidate->terminal_carrier_hash && marker_on_active(candidate);
        };
        if (terminal_on_active(next.prospective)) {
            if (!marker_on_active(next.active) ||
                next.prospective->earliest_carrier_height <
                    next.active->earliest_carrier_height) {
                next.active = next.prospective;
            }
            next.prospective.reset();
        }

        if (!marker_on_active(next.active)) {
            // A marker can become stale only after a branch transition. Scan
            // from the earliest still-durable boundary before retiring it, so
            // an earlier active B@1100 is never lost to prospective A@1110.
            if (!RecoverActiveBTCCPresealBounded(*active_tip, next)) return;
        }

        // A losing prospective branch is no longer a replay obligation once
        // the active branch has been recovered. A still-current most-work
        // candidate remains durable until activation or replacement.
        if (next.prospective && !marker_on_active(next.prospective)) {
            const CBlockIndex* prospective{marker_index(next.prospective)};
            if (prospective == nullptr ||
                !m_chainman.ActiveChainstate().IsCurrentMostWorkBranch(
                    *prospective)) {
                next.prospective.reset();
            }
        }

        if (next != durable) {
            LOCK(m_btcc_preseal_mutex);
            if (m_btcc_preseal_state != durable ||
                !PersistBTCCPresealStateLocked(next)) {
                return;
            }
            durable = next;
        }
        marker = durable.active;
        if (!marker || !marker_on_active(marker)) {
            ClearNeededBTCCCertificate(
                NeededBTCCCertificateSource::PRESEAL_REPLAY);
            return;
        }

        const auto best{m_store->GetBestRecord()};
        const CBlockIndex* authenticated{
            best ? m_chainman.m_blockman.LookupBlockIndex(
                   best->metadata.statement.block_hash)
                 : nullptr};
        int32_t authenticated_through{-1};
        if (authenticated != nullptr &&
            authenticated->nHeight == best->metadata.statement.height &&
            authenticated->nHeight >= marker->terminal_carrier_height &&
            active_tip->GetAncestor(authenticated->nHeight) ==
                authenticated &&
            authenticated->GetAncestor(marker->terminal_carrier_height)
                    ->GetBlockHash() == marker->terminal_carrier_hash) {
            authenticated_through = authenticated->nHeight;
        } else {
            const CBlockIndex* terminal{active_tip->GetAncestor(
                marker->terminal_carrier_height)};
            if (terminal != nullptr &&
                terminal->GetBlockHash() == marker->terminal_carrier_hash &&
                CheckBTCCReceiptCertificate(marker->terminal_receipt,
                                            *terminal) ==
                    BTCCReceiptCertificateStatus::VERIFIED) {
                // SYSCOIN: The T=C-10 certificate verifies its exact carrier
                // receipt whether it was archived below the prior winner or
                // installed as the newer marker-authorized catch-up winner.
                authenticated_through = terminal->nHeight;
            }
        }
        if (authenticated_through >= marker->terminal_carrier_height) {
            const auto validated_through{
                AdvanceBTCCReplayValidationBounded(
                    *active_tip, durable, authenticated_through)};
            if (!validated_through) return;
            replay_through = *validated_through;
            const CBlockIndex* replay_index{
                active_tip->GetAncestor(replay_through)};
            if (replay_index != nullptr) {
                replay_through_hash = replay_index->GetBlockHash();
            }
        } else {
            NoteNeededBTCCCertificate(
                NeededBTCCCertificateSource::PRESEAL_REPLAY,
                marker->terminal_receipt.chainlock_logical_id,
                BoundedBTCCPresealSourceToken(
                    durable,
                    m_chainman.GetPQProvenanceRevocationRevision()));
        }

        // A BTCC-authenticated prefix must not replay across an intersecting
        // compact payment-audit boundary that has not yet been authenticated.
        // Geth's cursor still permits safe progress up to the block before
        // that boundary; both durable markers remain until replay reaches the
        // active tip.
        const auto cap_at_unauthenticated_payment =
            [&](const auto& payment_marker)
                EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
                if (!payment_marker || replay_through < 0) return;
                const CBlockIndex* earliest{
                    m_chainman.m_blockman.LookupBlockIndex(
                        payment_marker->earliest_carrier_hash)};
                const CBlockIndex* terminal{
                    m_chainman.m_blockman.LookupBlockIndex(
                        payment_marker->terminal_carrier_hash)};
                if (earliest == nullptr || terminal == nullptr ||
                    earliest->nHeight !=
                        payment_marker->earliest_carrier_height ||
                    terminal->nHeight !=
                        payment_marker->terminal_carrier_height ||
                    active_tip->nHeight < earliest->nHeight ||
                    active_tip->GetAncestor(earliest->nHeight) != earliest ||
                    replay_through < earliest->nHeight) {
                    return;
                }
                const bool terminal_authenticated{
                    active_tip->nHeight >= terminal->nHeight &&
                    active_tip->GetAncestor(terminal->nHeight) == terminal &&
                    terminal->GetAncestor(earliest->nHeight) == earliest &&
                    IsPaymentAuditPrefixAuthenticated(*terminal)};
                if (terminal_authenticated) return;
                int32_t payment_limit{earliest->nHeight - 1};
                if (IsPaymentAuditReplayValidationCurrent()) {
                    const int32_t verified_through{
                        m_payment_audit_replay_validation.frontier.ValidatedThroughHeight()};
                    if (verified_through >= earliest->nHeight) {
                        payment_limit = verified_through;
                        payment_replay_source = GetPaymentAuditReplaySourceToken();
                    }
                }
                replay_through = std::min(replay_through, payment_limit);
                const CBlockIndex* capped{
                    active_tip->GetAncestor(replay_through)};
                replay_through_hash = capped == nullptr
                    ? uint256{}
                    : capped->GetBlockHash();
            };
        cap_at_unauthenticated_payment(payment_audit_durable.active);
        cap_at_unauthenticated_payment(
            payment_audit_durable.prospective);
    }

    if (!marker || replay_through < marker->earliest_carrier_height ||
        replay_through_hash.IsNull()) {
        return;
    }

    // The replay obligation is durable even while Geth is unavailable. This
    // prevents a later reconnect from exposing a history that skipped the
    // authenticated Bitcoin checkpoints.
    if (!fNEVMConnection) return;

    bool complete{false};
    std::string error;
    std::function<bool()> revalidate;
    if (!payment_replay_source.IsNull()) {
        revalidate = [this, payment_replay_source, replay_through, replay_through_hash]()
            EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            const CBlockIndex* target{m_chainman.ActiveChain()[replay_through]};
            return target != nullptr && target->GetBlockHash() == replay_through_hash &&
                   payment_replay_source == GetPaymentAuditReplaySourceToken() &&
                   IsPaymentAuditReplayAuthenticated(*target);
        };
    }
    if (!m_chainman.ActiveChainstate().ReplayDeferredBTCCNEVM(
            replay_through, replay_through_hash,
            [this, expected = *marker] {
                return ClearBTCCPreseal(expected);
            },
            complete, error, revalidate)) {
        LogPrintf("CChainLocksHandler::%s -- deferred NEVM replay paused: %s\n",
                  __func__, error);
        return;
    }
}

void CChainLocksHandler::RequestNeededBTCCCertificate()
{
    if (!m_chainman.IsPQParticipationAllowed()) return;
    (void)RevalidatePendingBTCCReceiptDependency();
    (void)RevalidatePendingPaymentAuditReceiptDependency();
    const auto pending_verified{
        GetPendingVerifiedHistoricalChainLock()};
    std::optional<uint256> logical_id;
    bool payment_dependency{false};
    bool pending_blocks_lower_priority{false};
    const auto now{GetTime<std::chrono::microseconds>()};
    {
        LOCK(m_needed_btcc_certificate_mutex);
        if (m_needed_btcc_certificate &&
            m_needed_btcc_certificate->source ==
                NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL) {
            if (m_needed_btcc_certificate->last_request.count() != 0 &&
                now - m_needed_btcc_certificate->last_request <
                    std::chrono::seconds{30}) {
                return;
            }
            logical_id = m_needed_btcc_certificate->logical_id;
            m_needed_btcc_certificate->last_request = now;
            payment_dependency = true;
        }
    }
    {
        LOCK(m_pending_btcc_receipt_mutex);
        if (!payment_dependency && m_pending_btcc_receipt &&
            (!pending_verified ||
             pending_verified->logical_id !=
                 m_pending_btcc_receipt->logical_id)) {
            pending_blocks_lower_priority = true;
            if (m_pending_btcc_last_request.count() == 0 ||
                now - m_pending_btcc_last_request >=
                    std::chrono::seconds{5}) {
                logical_id = m_pending_btcc_receipt->logical_id;
                m_pending_btcc_last_request = now;
            }
        }
    }
    // A best-work block dependency outranks signing/readiness lookups. It is
    // still a single deduplicated ID and therefore cannot expand the ordinary
    // CLSIG download lanes.
    if (pending_blocks_lower_priority && !logical_id) return;
    if (!logical_id) {
        LOCK(m_needed_btcc_certificate_mutex);
        if (!m_needed_btcc_certificate ||
            (pending_verified &&
             pending_verified->logical_id ==
                 m_needed_btcc_certificate->logical_id) ||
            (m_needed_btcc_certificate->last_request.count() != 0 &&
             now - m_needed_btcc_certificate->last_request <
                 std::chrono::seconds{30})) {
            return;
        }
        logical_id = m_needed_btcc_certificate->logical_id;
        m_needed_btcc_certificate->last_request = now;
    }
    if (payment_dependency) {
        const auto capability{GetPaymentAuditSealFetchCapability(*logical_id)};
        if (!capability) return;
        if (m_store && m_store->GetVerifiedRosterAuthorizationBase(
                capability->dependency.RequestedIdentity())) {
            CompletePaymentAuditSealFetch(*capability);
            return;
        }
        if (const auto retained{FindServableChainLock(*logical_id)}) {
            // Historical B is a byte source only. Never pass this request to
            // retained-finality promotion, even if ownership changes here.
            TRY_LOCK(m_chainlock_admission_mutex, admission_lock);
            if (!admission_lock ||
                !IsPaymentAuditSealFetchCapabilityCurrent(*capability)) {
                return;
            }
            BlockValidationState state;
            (void)ProcessPaymentAuditSealCertificate(
                /*from=*/-1, *retained->chainlock, retained->logical_id,
                retained->witness_id, state, /*peer_fault=*/nullptr);
            return;
        }
    }
    // The requested ID is exact. If its fully verified bytes are already
    // retained locally, a second download cannot repair a transient current
    // context; retry local admission at this lane's bounded cadence instead.
    if (!payment_dependency && TryPromoteRetainedChainLock(*logical_id) !=
        RetainedChainLockPromotion::ABSENT) {
        return;
    }
    m_connman.ForEachNode([&](CNode* node) {
        if (!SupportsPQChainLocks(node->GetCommonVersion())) return;
        CNetMsgMaker maker{node->GetCommonVersion()};
        m_connman.PushMessage(
            node, maker.Make(NetMsgType::GETCLSIG, *logical_id));
    });
    LogPrint(BCLog::CHAINLOCKS,
             "CChainLocksHandler::%s -- requesting receipt CLSIG %s\n",
             __func__, logical_id->ToString());
}

void CChainLocksHandler::RequestNeededPaymentAuditCertificate()
{
    AssertLockNotHeld(cs_main);
    AssertLockNotHeld(m_verification_mutex);
    if (!m_chainman.IsPQParticipationAllowed()) return;
    {
        LOCK(cs_main);
        (void)RevalidatePendingPaymentAuditReceiptDependencyLocked();
        RetirePaymentAuditRecoveryThroughCheckpoint();
        if (IsPaymentAuditPresealActive()) {
            LOCK(m_pending_payment_audit_receipt_mutex);
            if (!m_pending_payment_audit_receipt ||
                m_pending_payment_audit_receipt->source !=
                    PaymentAuditReceiptDependencySource::PRESEAL_REPLAY) {
                return;
            }
        }
        std::optional<PendingPaymentAuditSealDependency> stalled_seal;
        {
            LOCK(m_pending_payment_audit_receipt_mutex);
            stalled_seal = m_pending_payment_audit_seal;
        }
        if (stalled_seal && SelectPaymentAuditHistoricalReplayBoundary(stalled_seal->owner)) {
            LOCK(m_pending_payment_audit_receipt_mutex);
            LOCK(m_needed_btcc_certificate_mutex);
            if (m_pending_payment_audit_seal == stalled_seal &&
                m_pending_payment_audit_receipt == stalled_seal->owner &&
                m_needed_btcc_certificate &&
                m_needed_btcc_certificate->source == NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL &&
                m_needed_btcc_certificate->source_token == stalled_seal->source_token &&
                m_needed_btcc_certificate->logical_id == stalled_seal->RequestedIdentity().logical_id) {
                // This terminal was too recent when its ordinary dependency
                // was requested. Its independently selected E now permits
                // replay verification from the exact audit itself.
                (void)EraseNeededBTCCCertificate(m_needed_btcc_certificate,
                    NeededBTCCCertificateSource::PAYMENT_AUDIT_SEAL, stalled_seal->source_token);
                m_pending_payment_audit_seal.reset();
                m_pending_payment_audit_last_request = std::chrono::microseconds{0};
            }
        }
    }
    std::optional<uint256> seal_logical_id;
    {
        LOCK(m_pending_payment_audit_receipt_mutex);
        if (m_pending_payment_audit_seal) {
            seal_logical_id =
                m_pending_payment_audit_seal->RequestedIdentity().logical_id;
        }
    }
    if (seal_logical_id) {
        const auto capability{
            GetPaymentAuditSealFetchCapability(*seal_logical_id)};
        if (capability && m_store &&
            m_store->GetVerifiedRosterAuthorizationBase(
                capability->dependency.RequestedIdentity())) {
            CompletePaymentAuditSealFetch(*capability);
        }
        // GETCLSIG is owned by the single needed-certificate scheduler lane.
        // Never re-request the large audit until its exact seal is available.
        return;
    }
    std::optional<uint256> witness_id;
    const auto now{GetTime<std::chrono::microseconds>()};
    {
        LOCK(m_pending_payment_audit_receipt_mutex);
        if (m_pending_payment_audit_receipt &&
            (m_pending_payment_audit_last_request.count() == 0 ||
             now - m_pending_payment_audit_last_request >=
                 std::chrono::seconds{5})) {
            witness_id = m_pending_payment_audit_receipt
                             ->receipt.audit_witness_id;
            m_pending_payment_audit_last_request = now;
        }
    }
    if (!witness_id) return;
    if (m_payment_audit_recovery_store) {
        const auto retained{m_payment_audit_recovery_store->GetRaw(*witness_id)};
        if (retained) {
            std::optional<PaymentAuditHistoricalContext> historical;
            {
                LOCK(cs_main);
                historical = ResolvePendingPaymentAuditContext(*witness_id);
            }
            // A reopened raw package must traverse all signature, branch,
            // owner and generation checks before regaining RAM authority.
            if (historical && TryProcessPaymentAuditHistoricalReplay(
                    retained->audit, *historical).has_value()) return;
        }
    }
    m_connman.ForEachNode([&](CNode* node) {
        if (!SupportsPQChainLocks(node->GetCommonVersion())) return;
        CNetMsgMaker maker{node->GetCommonVersion()};
        m_connman.PushMessage(
            node, maker.Make(NetMsgType::GETPQPOSE, *witness_id));
    });
    LogPrint(BCLog::CHAINLOCKS,
             "CChainLocksHandler::%s -- requesting receipt payment audit "
             "%s\n",
             __func__, witness_id->ToString());
}

void CChainLocksHandler::RetryPendingBTCCBlock()
{
    if (!m_retry_pending_btcc_block.exchange(false)) return;

    BlockValidationState state;
    if (!m_chainman.ActiveChainstate().ActivateBestChain(state)) {
        LogPrintf("CChainLocksHandler::%s -- failed to retry BTCC receipt "
                  "dependency: %s\n",
                  __func__, state.ToString());
        if (!static_cast<bool>(m_chainman.m_interrupt)) {
            m_retry_pending_btcc_block.store(true);
        }
    }
}

PaymentAuditContextStatus
CChainLocksHandler::ClassifyHistoricalReceiptIndexRangeCached(
    const CBlockIndex& last, int32_t first_height) const
{
    AssertLockHeld(cs_main);
    return ClassifyHistoricalReceiptIndexRange(
        last, first_height, m_historical_index_validation_cache,
        m_chainman.GetPQProvenanceRevocationRevision());
}

bool CChainLocksHandler::HasChainLockTargetValidationCached(
    const CBlockIndex& candidate, int32_t predecessor_height,
    HistoricalIndexValidationMode mode) const
{
    AssertLockHeld(cs_main);
    return HasChainLockTargetValidation(
        candidate, predecessor_height, mode,
        m_historical_index_validation_cache,
        m_chainman.GetPQProvenanceRevocationRevision());
}

BTCCCatchupRangeStatus
CChainLocksHandler::GetFullyValidatedBTCCCatchupRangeStatusCached(
    const CBlockIndex& candidate,
    const pq::BTCCReceiptAssumptionAnchor& anchor) const
{
    AssertLockHeld(cs_main);
    return GetFullyValidatedBTCCCatchupRangeStatusImpl(
        m_chainman, candidate, anchor,
        m_historical_index_validation_cache,
        m_chainman.GetPQProvenanceRevocationRevision());
}

PaymentAuditContextStatus
CChainLocksHandler::ClassifyPaymentAuditSealContextCached(
    const CBlockIndex* seal, int32_t expected_height,
    int32_t predecessor_height, const uint256& predecessor_hash,
    PaymentAuditSealValidation validation) const
{
    AssertLockHeld(cs_main);
    return ClassifyPaymentAuditSealContextImpl(
        seal, expected_height, predecessor_height, predecessor_hash,
        validation, m_historical_index_validation_cache,
        m_chainman.GetPQProvenanceRevocationRevision());
}

std::optional<pq::BTCCReceiptState>
CChainLocksHandler::RecomputeBTCCReceiptStateCached(
    const CBlockIndex& target,
    int32_t first_carrier_height,
    const pq::BTCCReceiptState& initial_state,
    const uint256& context_token,
    bool* transient_failure,
    std::size_t* examined_carriers) const
{
    AssertLockHeld(cs_main);
    if (transient_failure != nullptr) *transient_failure = false;
    if (examined_carriers != nullptr) *examined_carriers = 0;
    if (!m_config || context_token.IsNull() ||
        !initial_state.IsStructurallyValid() || first_carrier_height < 0 ||
        target.nHeight < first_carrier_height ||
        !pq::IsBTCCReceiptCarrierHeight(
            m_config->btcc_schedule, first_carrier_height)) {
        return std::nullopt;
    }

    auto& frontier{m_btcc_receipt_recompute_frontier};
    const uint64_t provenance_revocation_revision{
        m_chainman.GetPQProvenanceRevocationRevision()};
    if (!frontier.initialized ||
        frontier.context_token != context_token ||
        frontier.provenance_revocation_revision !=
            provenance_revocation_revision ||
        frontier.target_height != target.nHeight ||
        frontier.target_hash != target.GetBlockHash() ||
        frontier.first_carrier_height != first_carrier_height ||
        frontier.initial_state != initial_state) {
        frontier = {};
        frontier.initialized = true;
        frontier.context_token = context_token;
        frontier.provenance_revocation_revision =
            provenance_revocation_revision;
        frontier.target_height = target.nHeight;
        frontier.target_hash = target.GetBlockHash();
        frontier.first_carrier_height = first_carrier_height;
        frontier.next_carrier_height = first_carrier_height;
        frontier.initial_state = initial_state;
        frontier.state = initial_state;
    }

    static constexpr std::size_t CARRIER_BUDGET{64};
    std::size_t examined{0};
    while (frontier.next_carrier_height <= target.nHeight &&
           examined < CARRIER_BUDGET) {
        const CBlockIndex* carrier{
            target.GetAncestor(
                static_cast<int32_t>(frontier.next_carrier_height))};
        if (carrier == nullptr) return std::nullopt;
        CBlock block;
        if (!m_chainman.m_blockman.ReadBlockFromDisk(block, *carrier)) {
            if (transient_failure != nullptr) *transient_failure = true;
            return std::nullopt;
        }
        ++examined;
        if (examined_carriers != nullptr) ++*examined_carriers;
        pq::BTCCReceipt receipt;
        if (!ExtractBTCCReceipt(block, receipt) ||
            !pq::ValidateBTCCReceiptOnBranch(
                m_config->chainlock_schedule, m_config->btcc_schedule,
                m_config->activation_predecessor_height, *carrier,
                frontier.state, receipt)) {
            return std::nullopt;
        }
        const auto next{pq::ApplyBTCCReceiptState(
            m_chainman.GetConsensus().hashGenesisBlock,
            m_config->chainlock_schedule, m_config->btcc_schedule,
            m_config->activation_predecessor_height, carrier->nHeight,
            carrier->GetBlockHash(), frontier.state, receipt)};
        if (!next) return std::nullopt;
        frontier.state = *next;
        frontier.next_carrier_height +=
            m_config->btcc_schedule.candidate_period;
    }
    if (frontier.next_carrier_height <= target.nHeight) {
        if (transient_failure != nullptr) *transient_failure = true;
        return std::nullopt;
    }
    return frontier.state;
}

std::optional<pq::BTCCReceiptState>
CChainLocksHandler::GetCatchupHistoricalProof(
    const CBlockIndex& candidate,
    HistoricalAdmission admission) const
{
    AssertLockHeld(cs_main);
    // The tip can age out without changing any of the cached proof's inputs.
    if (!m_config || !m_chainman.IsBaseBlockSyncComplete()) return std::nullopt;
    const CBlockIndex* active_tip{m_chainman.ActiveTip()};
    const bool current_candidate{
        admission == HistoricalAdmission::CURRENT_CATCHUP &&
        active_tip != nullptr &&
        IsCurrentChainLockCatchupCandidateAdmissible(
            m_config->chainlock_schedule, *active_tip, candidate)};
    const bool active_marker_candidate{
        admission != HistoricalAdmission::CURRENT_CATCHUP &&
        admission != HistoricalAdmission::NONE &&
        active_tip != nullptr &&
        active_tip->GetAncestor(candidate.nHeight) == &candidate};
    if (!current_candidate && !active_marker_candidate) {
        return std::nullopt;
    }
    auto proof_config{*m_config};
    const auto imported{GetPoWHistoricalSyncAuthorization()};
    const bool covered{imported &&
        candidate.nHeight > imported->boundary.coverage_height &&
        candidate.GetAncestor(imported->boundary.coverage_height)->GetBlockHash() ==
            imported->boundary.coverage_hash};
    if (covered) {
        proof_config.btcc_receipt_assumption_anchor = {
            imported->boundary.coverage_height, imported->boundary.coverage_hash,
            imported->boundary.receipt_state};
    }
    // Derive the marker token directly from durable state so every mutation
    // invalidates both successful and backed-off proof entries.
    pq::BTCCPresealState preseal;
    pq::PaymentAuditPresealState payment_audit_preseal;
    {
        LOCK(m_btcc_preseal_mutex);
        preseal = m_btcc_preseal_state;
        payment_audit_preseal = m_payment_audit_preseal_state;
    }
    const uint256 marker_token{PresealAdmissionToken(
        preseal, payment_audit_preseal)};
    // The candidate hash itself commits to its ancestry. Keep proofs cached
    // across ordinary descendant tip extensions; admission excludes expired
    // or deep-fork candidates without forcing one historical scan per newly
    // connected block.
    const uint256 branch_token{
        CatchupValidationDomainToken(m_chainman, proof_config,
                                     marker_token)};
    const uint256 context_token{
        CatchupHistoricalContextToken(candidate, m_chainman, proof_config,
                                      marker_token)};
    auto proof{m_catchup_proof_cache.GetOrCompute(
        branch_token, context_token,
        [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main)
            -> pq::CatchupHistoricalProofCache::BuildResult {
            const auto range_status{GetFullyValidatedBTCCCatchupRangeStatusCached(
                candidate,
                proof_config.btcc_receipt_assumption_anchor)};
            if (range_status != BTCCCatchupRangeStatus::VALID) {
                return {std::nullopt,
                        range_status ==
                            BTCCCatchupRangeStatus::DEFINITIVE_INVALID};
            }
            const auto indexed{IndexedBTCCReceiptState(candidate)};
            if (!indexed) return {std::nullopt, true};
            // The immutable imported endpoint already covers the old marker
            // range. Only the fully validated suffix above it is new work.
            if (covered) return {*indexed, true};

            // SYSCOIN: Ordinary current catch-up trusts the branch-local state
            // only after every post-receipt-anchor index proves full non-assumed
            // validation. A pre-seal candidate additionally recomputes the
            // retained marker-to-target carrier range, never pruned anchor
            // history.
            const pq::BTCCPresealMarker* first_marker{
                SelectBTCCPresealRecomputeMarker(preseal, candidate)};
            if (first_marker == nullptr) return {*indexed, true};

            const CBlockIndex* earliest{candidate.GetAncestor(
                first_marker->earliest_carrier_height)};
            const CBlockIndex* predecessor{
                earliest == nullptr ? nullptr : earliest->pprev};
            const auto predecessor_state{
                predecessor == nullptr
                    ? std::optional<pq::BTCCReceiptState>{}
                    : IndexedBTCCReceiptState(*predecessor)};
            if (predecessor == nullptr ||
                !HasBTCCIndexProvenance(*predecessor) ||
                predecessor->IsAssumedValid() ||
                !predecessor->IsValid(BLOCK_VALID_SCRIPTS)) {
                return {std::nullopt, false};
            }
            if (!predecessor_state ||
                *predecessor_state !=
                    first_marker->predecessor_receipt_state) {
                return {std::nullopt, true};
            }
            bool transient_failure{false};
            auto proof{RecomputeBTCCReceiptStateCached(
                candidate,
                first_marker->earliest_carrier_height,
                first_marker->predecessor_receipt_state,
                context_token,
                &transient_failure)};
            if (proof && *proof != *indexed) proof.reset();
            return {std::move(proof), !transient_failure};
        })};
    if (proof && !m_chainman.IsBaseBlockSyncComplete()) return std::nullopt;
    return proof;
}

int32_t CChainLocksHandler::CandidateFullValidationFloor(
    const pq::ChainLockCandidateContextRequest& request,
    int32_t activation_predecessor_height) noexcept
{
    if (request.admission ==
            pq::ChainLockCandidateAdmission::RECEIPT_ARCHIVE ||
        request.admission ==
            pq::ChainLockCandidateAdmission::TRUSTED_UNSEALED_PERSISTENCE) {
        return request.statement.previous_chainlock_height;
    }
    return request.has_local_chainlock ? request.local_best.height
                                       : activation_predecessor_height;
}

HistoricalIndexValidationMode
CChainLocksHandler::CandidateTargetValidationMode(
    pq::ChainLockCandidateAdmission admission) noexcept
{
    // Exact fsynced winners and unsealed advances were already admitted with
    // live governance provenance. Reindex can reproduce scripts and both
    // receipt accumulators, but not historical governance vote availability.
    return admission ==
                pq::ChainLockCandidateAdmission::TRUSTED_PERSISTENCE ||
            admission == pq::ChainLockCandidateAdmission::
                             TRUSTED_UNSEALED_PERSISTENCE
        ? HistoricalIndexValidationMode::FULL_RECEIPT
        : HistoricalIndexValidationMode::FULL_FINALITY;
}

bool CChainLocksHandler::IsCandidateTargetValidationSufficient(
    pq::ChainLockCandidateAdmission admission,
    bool has_local_chainlock,
    bool marker_authorized_catchup,
    bool exact_local_target,
    bool historical_receipt_range_ready) noexcept
{
    if (exact_local_target) return true;
    // SYSCOIN: An ordinary first winner must prove full finality provenance
    // from the activation predecessor. Marker-authorized preseal catch-up is
    // the sole exception: its durable replay obligation and authenticated
    // retained-range proof are what allow a covering CLSIG to restore the
    // first local winner after reindex.
    return admission == pq::ChainLockCandidateAdmission::CATCHUP &&
        (has_local_chainlock || marker_authorized_catchup) &&
        historical_receipt_range_ready;
}

std::optional<pq::ChainLockCandidateContext>
CChainLocksHandler::BuildCandidateContext(
    const pq::ChainLockCandidateContextRequest& request,
    const CBlockIndex** candidate_out) const
{
    if (!m_config || request.btcc_schedule != m_config->btcc_schedule) {
        return std::nullopt;
    }

    LOCK(cs_main);
    const CBlockIndex* candidate{
        m_chainman.m_blockman.LookupBlockIndex(request.statement.block_hash)};
    if (candidate == nullptr || candidate->nHeight != request.statement.height) {
        return pq::ChainLockCandidateContext{};
    }
    if (m_chainman.IsSnapshotActive() &&
        !m_chainman.IsSnapshotValidated()) {
        if (candidate_out != nullptr) *candidate_out = candidate;
        pq::ChainLockCandidateContext unavailable;
        unavailable.block_known = true;
        return unavailable;
    }

    const CBlockIndex* active_tip{m_chainman.ActiveTip()};
    const bool active_candidate{
        active_tip != nullptr && active_tip->nHeight >= candidate->nHeight &&
        active_tip->GetAncestor(candidate->nHeight) == candidate};
    const bool live_candidate_admissible{
        request.admission != pq::ChainLockCandidateAdmission::LIVE ||
        (active_tip != nullptr && IsLiveChainLockCandidateAdmissible(
                                      m_config->chainlock_schedule,
                                      *active_tip, *candidate))};
    const bool catchup{
        request.admission == pq::ChainLockCandidateAdmission::CATCHUP};
    const bool preseal_receipt{
        request.admission ==
        pq::ChainLockCandidateAdmission::PRESEAL_RECEIPT};
    const auto historical{(catchup || preseal_receipt)
        ? GetHistoricalAdmissionLocked(
              request.statement,
              pq::GetLogicalChainLockId(m_genesis_hash, request.statement))
        : HistoricalAdmissionContext{}};
    const bool current_round_candidate{
        request.admission == pq::ChainLockCandidateAdmission::LIVE ||
        (catchup &&
         (historical.admission == HistoricalAdmission::CURRENT_CATCHUP ||
          historical.admission == HistoricalAdmission::RETAINED_SUCCESSOR ||
          historical.admission == HistoricalAdmission::RECOVERY))};
    const bool declared_predecessor_is_local{
        request.statement.previous_chainlock_height ==
            request.local_best.height &&
        request.statement.previous_chainlock_hash ==
            request.local_best.block_hash};
    const bool historical_local_cursor_matches{
        !(catchup || preseal_receipt) ||
        IsHistoricalLocalPredecessorCursorCompatible(
            current_round_candidate, declared_predecessor_is_local,
            request.statement.previous_btcc_cursor,
            request.local_best.btcc_cursor)};
    pq::BTCCPresealState preseal;
    pq::PaymentAuditPresealState payment_audit_preseal;
    {
        LOCK(m_btcc_preseal_mutex);
        preseal = m_btcc_preseal_state;
        payment_audit_preseal = m_payment_audit_preseal_state;
    }
    const uint256 marker_token{
        PresealAdmissionToken(preseal, payment_audit_preseal)};
    const bool marker_authorized_historical{
        historical.admission == HistoricalAdmission::PRESEAL_CATCHUP ||
        historical.admission == HistoricalAdmission::PRESEAL_RECEIPT};
    const bool marker_snapshot_matches_historical{
        !marker_authorized_historical ||
        marker_token == historical.marker_token};
    const bool side_candidate_blocked_by_preseal{
        IsCurrentChainLockCandidateBlockedByPreseal(
            active_candidate, current_round_candidate,
            !preseal.IsEmpty(), !payment_audit_preseal.IsEmpty())};
    const bool exact_catchup_target{
        !catchup ||
        historical.admission == HistoricalAdmission::CURRENT_CATCHUP ||
        historical.admission == HistoricalAdmission::RETAINED_SUCCESSOR ||
        historical.admission == HistoricalAdmission::RECOVERY ||
        historical.admission == HistoricalAdmission::PRESEAL_CATCHUP ||
        historical.admission == HistoricalAdmission::PRESEAL_RECEIPT};
    const bool exact_preseal_receipt{
        !preseal_receipt ||
        historical.admission == HistoricalAdmission::PRESEAL_RECEIPT};
    // SYSCOIN: Before the first durable winner, a catch-up or restored
    // certificate's declared predecessor is only part of its signed chain.
    // It cannot narrow full validation of the branch segment from A-1.
    int32_t validation_floor{CandidateFullValidationFloor(
        request, m_config->activation_predecessor_height)};
    const auto imported{catchup ? GetPoWHistoricalSyncAuthorization() : nullptr};
    const bool historical_prefix{imported &&
        candidate->nHeight > imported->boundary.coverage_height &&
        candidate->GetAncestor(imported->boundary.coverage_height)->GetBlockHash() ==
            imported->boundary.coverage_hash};
    if (historical_prefix) {
        validation_floor = std::max(validation_floor, imported->boundary.coverage_height);
    }
    const bool exact_local_target{HasChainLockTargetValidationCached(
        *candidate, validation_floor,
        CandidateTargetValidationMode(request.admission))};
    const bool payment_only_catchup{
        catchup && exact_local_target &&
        historical.admission == HistoricalAdmission::PRESEAL_CATCHUP &&
        m_config->btcc_receipt_assumption_anchor.IsDisabled()};
    const bool staged_recovery_catchup{
        catchup && exact_local_target &&
        historical.admission == HistoricalAdmission::RECOVERY};
    const auto catchup_proof{
        (catchup || preseal_receipt) && exact_catchup_target &&
                exact_preseal_receipt && active_tip != nullptr
            ? (payment_only_catchup || staged_recovery_catchup
                   ? IndexedBTCCReceiptState(*candidate)
                   : GetCatchupHistoricalProof(
                         *candidate, historical.admission))
            : std::optional<pq::BTCCReceiptState>{}};
    const bool trusted_persistence{
        request.admission ==
            pq::ChainLockCandidateAdmission::TRUSTED_PERSISTENCE ||
        request.admission == pq::ChainLockCandidateAdmission::
                                 TRUSTED_UNSEALED_PERSISTENCE};
    const bool catchup_historical_receipt_range{
        catchup && !historical_prefix && !exact_local_target && validation_floor >= 0 &&
        ClassifyHistoricalReceiptIndexRangeCached(
            *candidate, validation_floor) ==
            PaymentAuditContextStatus::READY};
    const bool target_validation_sufficient{
        IsCandidateTargetValidationSufficient(
            request.admission, request.has_local_chainlock,
            historical.admission == HistoricalAdmission::PRESEAL_CATCHUP,
            exact_local_target, catchup_historical_receipt_range)};
    const bool validated{
        live_candidate_admissible && exact_catchup_target &&
        exact_preseal_receipt && marker_snapshot_matches_historical &&
        !side_candidate_blocked_by_preseal &&
        (trusted_persistence
             ? target_validation_sufficient
             : (catchup ? (catchup_proof.has_value() &&
                           target_validation_sufficient)
                        : (preseal_receipt
                               ? (exact_local_target ||
                                  catchup_proof.has_value())
                               : exact_local_target)))};
    bool declared_predecessor_is_ancestor{false};
    if (request.statement.previous_chainlock_height >= 0 &&
        request.statement.previous_chainlock_height < candidate->nHeight) {
        const CBlockIndex* declared_predecessor{candidate->GetAncestor(
            request.statement.previous_chainlock_height)};
        declared_predecessor_is_ancestor =
            declared_predecessor != nullptr &&
            declared_predecessor->GetBlockHash() ==
                request.statement.previous_chainlock_hash;
    }

    bool descends_from_local_best{false};
    if (request.admission ==
            pq::ChainLockCandidateAdmission::RECEIPT_ARCHIVE ||
        request.admission ==
            pq::ChainLockCandidateAdmission::TRUSTED_UNSEALED_PERSISTENCE) {
        const CBlockIndex* local_best{
            m_chainman.m_blockman.LookupBlockIndex(
                request.local_best.block_hash)};
        const CBlockIndex* historical_target{
            local_best != nullptr &&
                    local_best->nHeight == request.local_best.height
                ? local_best->GetAncestor(candidate->nHeight)
                : nullptr};
        descends_from_local_best =
            historical_target == candidate;
    } else if (preseal_receipt) {
        const CBlockIndex* local_best{
            m_chainman.m_blockman.LookupBlockIndex(
                request.local_best.block_hash)};
        if (local_best != nullptr &&
            local_best->nHeight == request.local_best.height) {
            descends_from_local_best =
                candidate->nHeight >= local_best->nHeight
                    ? candidate->GetAncestor(local_best->nHeight) == local_best
                    : local_best->GetAncestor(candidate->nHeight) == candidate;
        }
    } else if (catchup) {
        const CBlockIndex* anchor{
            candidate->GetAncestor(request.local_best.height)};
        descends_from_local_best =
            anchor != nullptr &&
            anchor->GetBlockHash() == request.local_best.block_hash;
    } else if (request.local_best.height >= 0 &&
               request.local_best.height < candidate->nHeight) {
        const CBlockIndex* local_best{
            candidate->GetAncestor(request.local_best.height)};
        descends_from_local_best =
            local_best != nullptr &&
            local_best->GetBlockHash() == request.local_best.block_hash;
    }

    pq::BTCCValidationError btcc_error{pq::BTCCValidationError::NONE};
    const bool known_predecessor_matches =
        !request.declared_predecessor_btcc_cursor ||
        *request.declared_predecessor_btcc_cursor ==
            request.statement.previous_btcc_cursor;
    const auto indexed_receipt_state{IndexedBTCCReceiptState(*candidate)};
    const auto indexed_payment_audit_state{
        IndexedPaymentAuditReceiptState(*candidate)};
    const auto durable_best{m_store ? m_store->GetBestRecord()
                                    : std::nullopt};
    const bool durable_snapshot_matches{
        request.has_local_chainlock
            ? (durable_best &&
               durable_best->metadata.statement.height == request.local_best.height &&
               durable_best->metadata.statement.block_hash ==
                   request.local_best.block_hash &&
               durable_best->metadata.statement.accepted_btcc_cursor ==
                   request.local_best.btcc_cursor)
            : !durable_best};
    std::optional<pq::BTCCCursorReconciliationProof>
        btcc_cursor_reconciliation;
    bool current_btcc_valid{true};
    if (current_round_candidate) {
        const auto canonical{durable_snapshot_matches
            ? SelectCurrentBTCCWithVerifiedInitializationReceipt(
                  *candidate,
                  durable_best ? &durable_best->metadata : nullptr)
            : std::optional<CurrentChainLockBTCCSelection>{}};
        current_btcc_valid = canonical &&
            MatchesCurrentChainLockBTCCSelection(
                *canonical, request.statement,
                request.local_best.btcc_cursor,
                &btcc_cursor_reconciliation) &&
            (!btcc_cursor_reconciliation ||
             (catchup &&
              (historical.admission ==
                   HistoricalAdmission::CURRENT_CATCHUP ||
               historical.admission ==
                   HistoricalAdmission::RETAINED_SUCCESSOR ||
               historical.admission ==
                   HistoricalAdmission::RECOVERY)));
    }
    // The durable record exists only after live validation and fsync. On a
    // crash, that fsync can precede persistence of CBlockIndex BTCPREV metadata,
    // so startup restoration trusts only that previously attested transition.
    // Network admission can never select this mode.
    const bool btcc_valid = known_predecessor_matches &&
        historical_local_cursor_matches && current_btcc_valid &&
        indexed_receipt_state &&
        indexed_payment_audit_state &&
        *indexed_receipt_state == request.statement.btcc_receipt_state &&
        *indexed_payment_audit_state ==
            request.statement.payment_audit_receipt_state &&
        candidate->pqPaymentProbationStateHash ==
            request.statement.payment_probation_state_hash &&
        (!(catchup || (preseal_receipt && !exact_local_target)) ||
         (catchup_proof && *catchup_proof == *indexed_receipt_state)) &&
        ((request.admission ==
              pq::ChainLockCandidateAdmission::TRUSTED_PERSISTENCE ||
          request.admission == pq::ChainLockCandidateAdmission::
                                   TRUSTED_UNSEALED_PERSISTENCE) ||
         pq::ValidateBTCCursorTransition(
             request.btcc_schedule, *candidate,
             request.statement.previous_btcc_cursor,
             request.statement.accepted_btcc_cursor,
             request.statement.btcc_advance, &btcc_error));
    if (candidate_out != nullptr) *candidate_out = candidate;
    uint256 admission_token{(marker_authorized_historical ||
                            (current_round_candidate && !active_candidate))
                               ? marker_token : uint256{}};
    if (historical_prefix) {
        CHashWriter writer{SER_GETHASH, 0};
        writer << admission_token << pq::GetHistoricalSyncBoundaryHash(
            m_genesis_hash, *m_config, imported->boundary)
               << imported->provenance_revision;
        admission_token = writer.GetHash();
    }
    return pq::ChainLockCandidateContext{
        true,
        validated,
        validated,
        declared_predecessor_is_ancestor,
        descends_from_local_best,
        btcc_valid,
        candidate->nHeight,
        candidate->GetBlockHash(),
        CandidateContextToken(*candidate, request,
                              (catchup || preseal_receipt) ? active_tip
                                                          : nullptr,
                              admission_token),
        btcc_cursor_reconciliation};
}

bool CChainLocksHandler::FlushBTCCIndexStateForDurableAcceptance(
    const pq::FinalChainLock& chainlock) const
{
    LOCK(cs_main);
    return FlushBTCCIndexStateForDurableAcceptanceLocked(chainlock);
}

bool CChainLocksHandler::FlushBTCCIndexStateForDurableAcceptanceLocked(
    const pq::FinalChainLock& chainlock) const
{
    AssertLockHeld(cs_main);
    CBlockIndex* target{m_chainman.m_blockman.LookupBlockIndex(
        chainlock.statement.block_hash)};
    if (target == nullptr ||
        target->nHeight != chainlock.statement.height) {
        return false;
    }

    const auto indexed_state{IndexedBTCCReceiptState(*target)};
    const auto indexed_payment_audit_state{
        IndexedPaymentAuditReceiptState(*target)};
    if (!indexed_state || !indexed_payment_audit_state ||
        *indexed_state != chainlock.statement.btcc_receipt_state ||
        *indexed_payment_audit_state !=
            chainlock.statement.payment_audit_receipt_state ||
        target->pqPaymentProbationStateHash !=
            chainlock.statement.payment_probation_state_hash) {
        return false;
    }
    if (!indexed_state->cursor.IsNull()) {
        const CBlockIndex* source{
            target->GetAncestor(indexed_state->cursor.sys_height)};
        if (source == nullptr ||
            source->GetBlockHash() != indexed_state->cursor.sys_hash ||
            source->btcpPrevCommitment != indexed_state->cursor.btc_hash) {
            return false;
        }
    }

    // Block connection marks every derived BTCPREV/receipt index mutation
    // dirty. Make the target's block and undo stream durable before publishing
    // that metadata, then fsync the certificate record. A crash before the
    // latter leaves no winner; one after it can reverify the durable branch.
    return m_chainman.m_blockman.FlushChainstateBlockFile(target->nHeight) &&
           m_chainman.m_blockman.WriteBlockIndexDB();
}

void CChainLocksHandler::MaintainPaymentAuditCheckpointGC()
{
    if (!m_chainman.IsPQParticipationAllowed()) return;
    bool expected{false};
    if (!m_payment_audit_gc_active.compare_exchange_strong(
            expected, true, std::memory_order_acquire,
            std::memory_order_relaxed)) {
        return;
    }
    struct MaintenanceGuard final {
        std::atomic_bool& active;
        ~MaintenanceGuard()
        {
            active.store(false, std::memory_order_release);
        }
    } maintenance_guard{m_payment_audit_gc_active};
    if (ContinuePaymentAuditCheckpointGC() || !m_store) return;
    const auto record{m_store->GetBestRecord()};
    if (record) MaybeCheckpointPaymentAuditPreseal(record->metadata);
}

bool CChainLocksHandler::ContinuePaymentAuditCheckpointGC()
{
    if (!m_payment_audit_store || !deterministicMNManager ||
        m_persistence_failed.load()) {
        return false;
    }

    const auto pending_archive{
        m_payment_audit_store->GetPendingPruneCheckpoint()};
    const auto pending_probation{
        deterministicMNManager->GetPendingPaymentProbationGCRequest()};
    const auto completed_archive{
        m_payment_audit_store->GetPruneCheckpoint()};
    const bool completed_probation{
        completed_archive &&
        deterministicMNManager
            ->IsPaymentProbationGCCompleteForCheckpoint(
                *completed_archive)};
    const auto plan{SelectPaymentAuditGCMaintenancePlan(
        pending_archive,
        pending_probation
            ? std::optional<pq::PaymentAuditStoreCheckpoint>{
                  pending_probation->checkpoint}
            : std::nullopt,
        pending_probation
            ? std::span<const uint256>{
                  pending_probation->retained_state_hashes}
            : std::span<const uint256>{},
        completed_archive, completed_probation)};
    if (plan.phase == PaymentAuditGCMaintenancePhase::NONE) {
        return false;
    }
    const auto fail = [&](const char* reason, uint8_t status = 0) {
        LogPrintf("CChainLocksHandler::%s -- payment-audit GC %s "
                  "(status=%u, checkpoint=%s); disabling ChainLock "
                  "share admission\n",
                  __func__, reason, status,
                  plan.checkpoint.authorizing_chainlock_witness_id
                      .ToString());
        m_persistence_failed.store(true);
        DisableShareAdmission();
    };
    if (plan.phase == PaymentAuditGCMaintenancePhase::INVALID) {
        fail("has conflicting durable intents");
        return true;
    }

    LOCK(cs_main);
    const CBlockIndex* authorizer{
        m_chainman.m_blockman.LookupBlockIndex(
            plan.checkpoint.authorizing_target_hash)};
    if (authorizer == nullptr ||
        authorizer->nHeight !=
            plan.checkpoint.authorizing_target_height ||
        !IsPaymentAuditCheckpointAuthenticated(
            plan.checkpoint, *authorizer)) {
        // Import/enforcement and active-chain connection may still be
        // converging. The durable intent remains authoritative and is retried
        // without allowing a newer checkpoint to pass it.
        return true;
    }

    if (plan.phase == PaymentAuditGCMaintenancePhase::ARCHIVE) {
        const auto progress{
            m_payment_audit_store->PruneThroughCheckpointStep(
                plan.checkpoint)};
        if (progress.status == pq::PaymentAuditPruneStatus::IN_PROGRESS) {
            return true;
        }
        if (progress.status != pq::PaymentAuditPruneStatus::COMPLETE) {
            fail("archive step failed",
                 static_cast<uint8_t>(progress.status));
            return true;
        }
        // SYSCOIN: Keep each scheduler invocation to one bounded database
        // phase while cs_main pins the authorizing branch. The completed
        // archive checkpoint durably selects probation work on the next pass.
        return true;
    }

    std::vector<uint256> retained_probation_roots{
        plan.retained_probation_roots};
    const auto pending_probation_request{
        deterministicMNManager->GetPendingPaymentProbationGCRequest()};
    if (pending_probation_request) {
        if (!HasSamePaymentAuditCheckpointBoundary(
                pending_probation_request->checkpoint,
                plan.checkpoint)) {
            fail("probation intent does not match completed archive");
            return true;
        }
        retained_probation_roots =
            pending_probation_request->retained_state_hashes;
    } else if (plan.derive_retained_probation_roots) {
        // Coins may have advanced asynchronously during archive GC or after
        // restart. Make the endpoints durable before freezing their roots in
        // the first probation intent. Existing intents already pin that set.
        BlockValidationState flush_state;
        if (!FlushChainstatesForPaymentAuditGC(m_chainman, flush_state)) {
            LogPrintf("CChainLocksHandler::%s -- probation GC coins barrier "
                      "failed: %s\n", __func__, flush_state.ToString());
            fail("could not persist retained chainstate endpoints");
            return true;
        }
        pq::PaymentAuditPresealState retained_markers;
        {
            LOCK(m_btcc_preseal_mutex);
            retained_markers = m_payment_audit_preseal_state;
        }
        const auto retain_probation_root = [&](const uint256& root) {
            if (!root.IsNull() &&
                std::find(retained_probation_roots.begin(),
                          retained_probation_roots.end(), root) ==
                    retained_probation_roots.end()) {
                retained_probation_roots.push_back(root);
            }
        };
        retain_probation_root(
            plan.checkpoint.authenticated_probation_state_hash);
        retain_probation_root(authorizer->pqPaymentProbationStateHash);
        const auto chainstate_probation_roots{
            CollectChainstatePaymentProbationRoots(m_chainman)};
        if (!chainstate_probation_roots) {
            fail("could not collect retained probation roots");
            return true;
        }
        for (const uint256& root : *chainstate_probation_roots) {
            retain_probation_root(root);
        }
        if (retained_markers.active) {
            retain_probation_root(
                retained_markers.active
                    ->predecessor_probation_state_hash);
        }
        if (retained_markers.prospective) {
            retain_probation_root(
                retained_markers.prospective
                    ->predecessor_probation_state_hash);
        }
    }

    const auto probation_progress{
        deterministicMNManager
            ->PrunePaymentProbationStatesThroughCheckpointStep(
                plan.checkpoint,
                std::span<const uint256>{retained_probation_roots})};
    if (probation_progress.status ==
            pq::PQPaymentProbationPruneStatus::IN_PROGRESS) {
        return true;
    }
    if (probation_progress.status ==
            pq::PQPaymentProbationPruneStatus::COMPLETE) {
        // The bounded archive and probation stores are now both durable. The
        // next maintenance pass observes NONE, so this transition is the
        // single completion notification for asynchronous checkpoint GC.
        LogPrint(BCLog::CHAINLOCKS,
                 "CChainLocksHandler::%s -- authenticated payment-audit "
                 "archive through epoch %u with durable CLSIG %s at %d\n",
                 __func__, plan.checkpoint.prune_through_epoch,
                 plan.checkpoint.authorizing_chainlock_witness_id.ToString(),
                 plan.checkpoint.authorizing_target_height);
        return true;
    }
    fail("probation step failed",
         static_cast<uint8_t>(probation_progress.status));
    return true;
}

void CChainLocksHandler::MaybeCheckpointPaymentAuditPreseal(
    const pq::FinalChainLockRecordMetadata& durable_winner)
{
    if (!m_store || !m_persistence || !m_payment_audit_store ||
        !m_config || m_persistence_failed.load() ||
        !durable_winner.IsInternallyConsistent(m_genesis_hash)) {
        return;
    }
    const auto accepted{m_store->GetBestRecord()};
    const auto persisted{m_persistence->GetFinalityState().best};
    if (!accepted || !persisted || accepted->metadata != durable_winner ||
        *persisted != durable_winner) {
        return;
    }

    LOCK(cs_main);
    CBlockIndex* target{m_chainman.m_blockman.LookupBlockIndex(
        durable_winner.statement.block_hash)};
    const CBlockIndex* active_tip{m_chainman.ActiveTip()};
    if (target == nullptr || active_tip == nullptr ||
        target->nHeight != durable_winner.statement.height ||
        active_tip->nHeight < target->nHeight ||
        active_tip->GetAncestor(target->nHeight) != target ||
        (target->nStatus & BLOCK_FAILED_MASK) ||
        target->IsAssumedValid() ||
        !target->IsValid(BLOCK_VALID_SCRIPTS) ||
        !HasFullReceiptIndexProvenance(*target)) {
        return;
    }
    const auto target_receipt_state{
        IndexedPaymentAuditReceiptState(*target)};
    if (!target_receipt_state ||
        *target_receipt_state !=
            durable_winner.statement.payment_audit_receipt_state ||
        target->pqPaymentProbationStateHash !=
            durable_winner.statement.payment_probation_state_hash) {
        return;
    }

    const pq::PaymentAuditScheduleConfig schedule{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    std::optional<uint32_t> prune_through{
        LatestFullyCoveredPaymentAuditEpoch(schedule, target->nHeight)};
    if (!target_receipt_state->cursor.IsNull()) {
        prune_through = prune_through
            ? std::max(*prune_through,
                       target_receipt_state->cursor.epoch)
            : std::optional<uint32_t>{
                  target_receipt_state->cursor.epoch};
    }
    if (!prune_through) return;

    const auto previous_checkpoint{
        m_payment_audit_store->GetPruneCheckpoint()};
    if (previous_checkpoint &&
        *prune_through < previous_checkpoint->prune_through_epoch) {
        return;
    }
    pq::PaymentAuditStoreCheckpoint checkpoint;
    checkpoint.prune_through_epoch = *prune_through;
    checkpoint.covered_through_height = target->nHeight;
    checkpoint.covered_through_hash = target->GetBlockHash();
    checkpoint.authenticated_receipt_state = *target_receipt_state;
    checkpoint.authenticated_probation_state_hash =
        target->pqPaymentProbationStateHash;
    if (previous_checkpoint &&
        checkpoint.prune_through_epoch ==
            previous_checkpoint->prune_through_epoch) {
        if (checkpoint.authenticated_receipt_state !=
                previous_checkpoint->authenticated_receipt_state ||
            checkpoint.authenticated_probation_state_hash !=
                previous_checkpoint->authenticated_probation_state_hash) {
            // The current winner still authenticates the old prefix by
            // ancestry, but the store boundary cannot advance until the new
            // receipt epoch is itself safe to prune.
            return;
        }
        checkpoint.covered_through_height =
            previous_checkpoint->covered_through_height;
        checkpoint.covered_through_hash =
            previous_checkpoint->covered_through_hash;
    }
    checkpoint.authorizing_target_height =
        durable_winner.statement.height;
    checkpoint.authorizing_target_hash =
        durable_winner.statement.block_hash;
    checkpoint.authorizing_chainlock_logical_id =
        durable_winner.logical_id;
    checkpoint.authorizing_chainlock_witness_id =
        durable_winner.witness_id;
    if (!checkpoint.IsStructurallyValid()) return;

    // A later durable descendant already authenticates an unchanged archive
    // boundary, so the multi-megabyte archive needs no rewrite or rescan.
    const bool reuse_archive_checkpoint{
        previous_checkpoint &&
        HasSamePaymentAuditCheckpointBoundary(
            *previous_checkpoint, checkpoint) &&
        IsPaymentAuditPrefixAuthenticated(*target)};
    const pq::PaymentAuditStoreCheckpoint committed_checkpoint{
        reuse_archive_checkpoint ? *previous_checkpoint : checkpoint};
    const CBlockIndex* checkpoint_target{target};

    // The state-owned completion marker is removed by -reindex-chainstate.
    // Thus an unchanged winner is a zero-fsync no-op during steady state, but
    // a crash between the archive and state commits (or a rebuild that
    // recreated covered roots) performs one repair pass.
    const bool probation_gc_complete{
        deterministicMNManager != nullptr &&
        deterministicMNManager
            ->IsPaymentProbationGCCompleteForCheckpoint(
                committed_checkpoint)};
    const bool requires_durable_gc{ShouldRunPaymentAuditDurableGC(
        reuse_archive_checkpoint, probation_gc_complete)};
    if (requires_durable_gc) {
        // Pruning either store is irreversible across a crash. Synchronize
        // recoverable coins markers after their auxiliary-state barriers.
        // Holding cs_main pins the authenticated branch through publication.
        if (reuse_archive_checkpoint) {
            // A completed archive with unfinished probation state is resumed
            // by the exact durable-request path on the next bounded pass.
            return;
        }
        BlockValidationState flush_state;
        if (!FlushChainstatesForPaymentAuditGC(m_chainman, flush_state)) {
            LogPrintf("CChainLocksHandler::%s -- chainstate flush before "
                      "payment-audit GC failed: %s\n",
                      __func__, flush_state.ToString());
            m_persistence_failed.store(true);
            DisableShareAdmission();
            return;
        }

        // The checkpoint batch follows index/probation fsync, durable
        // certificate installation, active-chain enforcement, and the
        // chainstate marker. Only one bounded archive slice runs here; exact
        // durable intent recovery owns every continuation and probation pass.
        const auto archive_progress{
            m_payment_audit_store->PruneThroughCheckpointStep(checkpoint)};
        if (archive_progress.status !=
                pq::PaymentAuditPruneStatus::IN_PROGRESS &&
            archive_progress.status !=
                pq::PaymentAuditPruneStatus::COMPLETE) {
            LogPrintf("CChainLocksHandler::%s -- payment-audit archive GC "
                      "failed with status %u\n",
                      __func__,
                      static_cast<unsigned>(archive_progress.status));
            m_persistence_failed.store(true);
            DisableShareAdmission();
        }
        return;
    }

    LOCK(m_btcc_preseal_mutex);
    pq::PaymentAuditPresealState next{
        m_payment_audit_preseal_state};
    const auto marker_conflicts_with_winner = [&](const auto& marker)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!marker || !marker->IsStructurallyValid()) return false;
        const CBlockIndex* earliest{
            m_chainman.m_blockman.LookupBlockIndex(
                marker->earliest_carrier_hash)};
        const CBlockIndex* terminal{
            m_chainman.m_blockman.LookupBlockIndex(
                marker->terminal_carrier_hash)};
        return (earliest != nullptr &&
                earliest->nHeight <= checkpoint_target->nHeight &&
                checkpoint_target->GetAncestor(earliest->nHeight) !=
                    earliest) ||
               (terminal != nullptr &&
                terminal->nHeight <= checkpoint_target->nHeight &&
                checkpoint_target->GetAncestor(terminal->nHeight) !=
                    terminal);
    };
    const bool clear_active{marker_conflicts_with_winner(next.active)};
    const bool clear_prospective{
        marker_conflicts_with_winner(next.prospective)};
    if (clear_active) next.active.reset();
    if (clear_prospective) next.prospective.reset();
    if (next != m_payment_audit_preseal_state &&
        !PersistPaymentAuditPresealStateLocked(next)) {
        return;
    }
    if (!previous_checkpoint ||
        *previous_checkpoint != committed_checkpoint) {
        LogPrint(BCLog::CHAINLOCKS,
                 "CChainLocksHandler::%s -- authenticated payment-audit "
                 "archive through epoch %u with durable CLSIG %s at %d\n",
                 __func__, committed_checkpoint.prune_through_epoch,
                 committed_checkpoint.authorizing_chainlock_witness_id
                     .ToString(),
                 committed_checkpoint.authorizing_target_height);
    }
}

std::optional<pq::ChainLockCandidateContext>
CChainLocksHandler::PrepareCandidate(
    const pq::ChainLockCandidateContextRequest& request) const
{
    return BuildCandidateContext(request);
}

std::optional<pq::ChainLockCandidateContext>
CChainLocksHandler::RecheckCandidate(
    const pq::ChainLockCandidateContextRequest& request,
    const pq::ChainLockCandidateContext& prepared) const
{
    const auto current{BuildCandidateContext(request)};
    if (!current || *current != prepared) return std::nullopt;
    return current;
}

pq::AcceptedBranchRelation CChainLocksHandler::QueryAcceptedBranch(
    int32_t height,
    const uint256& block_hash,
    int32_t accepted_tip_height,
    const uint256& accepted_tip_hash) const
{
    if (height < 0 || block_hash.IsNull() || accepted_tip_height < height ||
        accepted_tip_hash.IsNull()) {
        return pq::AcceptedBranchRelation::UNKNOWN;
    }
    LOCK(cs_main);
    const CBlockIndex* accepted_tip{
        m_chainman.m_blockman.LookupBlockIndex(accepted_tip_hash)};
    if (accepted_tip == nullptr || accepted_tip->nHeight != accepted_tip_height) {
        return pq::AcceptedBranchRelation::UNKNOWN;
    }
    const CBlockIndex* ancestor{accepted_tip->GetAncestor(height)};
    if (ancestor == nullptr) return pq::AcceptedBranchRelation::UNKNOWN;
    return ancestor->GetBlockHash() == block_hash
               ? pq::AcceptedBranchRelation::MATCH
               : pq::AcceptedBranchRelation::CONFLICT;
}

std::optional<CChainLocksHandler::ObjectiveRosterAuthorizationContext>
CChainLocksHandler::ResolveObjectiveRosterAuthorizationContext(
    const CBlockIndex& candidate,
    const pq::VerifiedRosterAuthorizationBaseView* exact_base,
    std::optional<pq::RosterAuthorizationBaseIdentity>* selected_identity) const
{
    AssertLockHeld(cs_main);
    if (selected_identity != nullptr) selected_identity->reset();
    if (!m_config || !m_store || candidate.nHeight < 0 ||
        (candidate.nStatus & BLOCK_FAILED_MASK)) {
        return std::nullopt;
    }
    const auto target_epoch{pq::EpochForHeight(
        m_config->chainlock_schedule, candidate.nHeight)};
    if (candidate.nHeight <
        static_cast<int32_t>(m_config->chainlock_schedule.sign_lag)) {
        return std::nullopt;
    }
    const int32_t authority_height{
        candidate.nHeight -
        static_cast<int32_t>(m_config->chainlock_schedule.sign_lag)};
    const CBlockIndex* authority_anchor{
        candidate.GetAncestor(authority_height)};
    if (authority_anchor == nullptr ||
        (authority_anchor->nStatus & BLOCK_FAILED_MASK)) {
        return std::nullopt;
    }
    // Competing targets in one signing round share this anchor. Freezing
    // roster authority here prevents target-local receipts from selecting
    // different normal and recovery signer sets for the same round.
    const auto receipt_state{IndexedBTCCReceiptState(*authority_anchor)};
    if (!target_epoch || !receipt_state) return std::nullopt;

    const std::optional<int32_t> latest_target{
        receipt_state->latest_chainlock_target_height >= 0
            ? std::optional<int32_t>{
                  receipt_state->latest_chainlock_target_height}
            : std::nullopt};
    const auto mode{pq::GetObjectiveRosterAuthorizationMode(
        m_config->chainlock_schedule, m_config->btcc_schedule,
        *target_epoch, candidate.nHeight, latest_target)};
    if (!mode) return std::nullopt;

    ObjectiveRosterAuthorizationContext result;
    result.mode = *mode;
    if (*mode == pq::ObjectiveRosterAuthorizationMode::PAUSE) {
        return result;
    }

    const int32_t carrier_height{
        receipt_state->latest_receipt_carrier_height};
    const int32_t receipted_target_height{
        receipt_state->latest_chainlock_target_height};
    const CBlockIndex* carrier{
        authority_anchor->GetAncestor(carrier_height)};
    const CBlockIndex* receipted_target{
        authority_anchor->GetAncestor(receipted_target_height)};
    if (carrier == nullptr || carrier->pprev == nullptr ||
        receipted_target == nullptr ||
        (carrier->nStatus & BLOCK_FAILED_MASK) ||
        carrier->pqBTCCReceiptLogicalId.IsNull()) {
        return std::nullopt;
    }
    const auto carrier_state{IndexedBTCCReceiptState(*carrier)};
    const auto previous_state{IndexedBTCCReceiptState(*carrier->pprev)};
    const auto target_state{IndexedBTCCReceiptState(*receipted_target)};
    if (!carrier_state || !previous_state || !target_state ||
        *carrier_state != *receipt_state) {
        return std::nullopt;
    }
    const auto receipt{pq::ReconstructBTCCReceipt(
        m_genesis_hash, m_config->chainlock_schedule,
        m_config->btcc_schedule,
        m_config->activation_predecessor_height, *carrier,
        *previous_state, *carrier_state,
        carrier->pqBTCCReceiptLogicalId)};
    if (!receipt || receipt->IsNull()) return std::nullopt;

    // This identity only authorizes fetching the exact receipt-selected
    // certificate. It never supplies the missing ordinary authorization edge.
    if (selected_identity != nullptr) {
        *selected_identity = pq::RosterAuthorizationBaseIdentity{
            receipted_target_height, receipted_target->GetBlockHash(),
            receipt->chainlock_logical_id};
    }
    auto base{exact_base != nullptr
        ? std::optional<pq::VerifiedRosterAuthorizationBaseView>{*exact_base}
        : m_store->GetVerifiedRosterAuthorizationBaseByLogicalId(
              receipt->chainlock_logical_id)};
    if (!base && exact_base == nullptr) {
        const auto imported{GetPoWHistoricalSyncAuthorization()};
        if (imported && imported->boundary.receipt == *receipt &&
            imported->boundary.carrier_hash == carrier->GetBlockHash() &&
            candidate.nHeight > imported->boundary.coverage_height &&
            candidate.GetAncestor(imported->boundary.coverage_height)->GetBlockHash() ==
                imported->boundary.coverage_hash) {
            base = imported->base;
        }
    }
    if (!base || !base->metadata.IsInternallyConsistent(m_genesis_hash) ||
        base->metadata.logical_id != carrier->pqBTCCReceiptLogicalId ||
        base->metadata.statement.height != receipted_target_height ||
        base->metadata.statement.block_hash !=
            receipted_target->GetBlockHash() ||
        base->metadata.statement.accepted_btcc_cursor !=
            receipt->accepted_cursor ||
        base->metadata.statement.btcc_receipt_state != *target_state) {
        return std::nullopt;
    }

    pq::RecoveryRosterAuthoritySource source{
        base->metadata.statement.roster_beacons.active
            .recovery_authority_source};
    // The signed authorization transition may deliberately retain an older
    // usable source after rejecting a newly READY source with fewer than 400
    // rooted members. Re-deriving the source from the newest seed here would
    // discard that authenticated decision after its receipt is connected.
    if (!source.IsStructurallyValid() || source.IsNull()) {
        return std::nullopt;
    }
    if (*mode == pq::ObjectiveRosterAuthorizationMode::RECOVER) {
        if (!m_quorum_build_config) return std::nullopt;
        const auto source_mode{pq::GetRecoveryRefreshMode(
            m_config->chainlock_schedule, m_config->btcc_schedule,
            m_quorum_build_config->recovery_refresh, candidate.nHeight,
            receipted_target_height)};
        if (!source_mode) return std::nullopt;
        if (*source_mode == pq::RecoveryRefreshMode::POW_REFRESHED_SOURCE) {
            pq::FrozenQuorumRosterCachePtr cache;
            {
                LOCK(m_lookup_mutex);
                cache = m_quorum_roster_cache;
            }
            const auto universe{cache ? cache->BuildPoWRefreshUniverse(
                *target_epoch / pq::ACTIVE_QUORUMS, candidate) : nullptr};
            if (!universe) return std::nullopt;
            source = universe->Source();
            result.refresh_authority =
                std::shared_ptr<const pq::VerifiedPoWRefreshAuthority>{
                    new pq::VerifiedPoWRefreshAuthority{
                        m_genesis_hash, candidate.nHeight,
                        candidate.GetBlockHash(), source}};
        }
    }
    result.base = std::move(*base);
    result.recovery_source = std::move(source);
    return result;
}

std::optional<pq::NormalRosterAuthorizationInput>
CChainLocksHandler::BuildNormalRosterAuthorizationInput(
    const pq::ChainLockStatement& statement,
    const pq::FinalChainLockRecordMetadata& prior,
    pq::RosterAuthorizationTransitionKind requested_transition,
    RosterBeaconEvidence evidence) const
{
    AssertLockNotHeld(cs_main);
    if (!m_config || !m_quorum_build_config ||
        !prior.IsInternallyConsistent(m_genesis_hash) ||
        requested_transition ==
            pq::RosterAuthorizationTransitionKind::INITIALIZE ||
        requested_transition ==
            pq::RosterAuthorizationTransitionKind::RECOVER) {
        return std::nullopt;
    }

    pq::NormalRosterAuthorizationInput input;
    input.target_height = statement.height;
    input.target_block_hash = statement.block_hash;
    input.predecessor_height = statement.previous_chainlock_height;
    input.predecessor_block_hash = statement.previous_chainlock_hash;
    input.authorization_base = prior.AuthorizationBase();
    input.previous = pq::RosterAuthorizationPriorState{
        prior.statement.roster_authorization_state_hash,
        prior.statement.roster_beacons};
    input.previous_btcc_cursor = statement.previous_btcc_cursor;
    input.accepted_btcc_cursor = statement.accepted_btcc_cursor;
    input.btcc_advance = statement.btcc_advance;
    input.recovery_authority_source =
        statement.roster_beacons.active.recovery_authority_source;

    const CBlockIndex* candidate_index{nullptr};
    {
        LOCK(cs_main);
        const CBlockIndex* candidate{
            m_chainman.m_blockman.LookupBlockIndex(statement.block_hash)};
        if (candidate == nullptr || candidate->nHeight != statement.height) {
            return std::nullopt;
        }
        candidate_index = candidate;
        const CBlockIndex* wire_predecessor{
            candidate->GetAncestor(statement.previous_chainlock_height)};
        const CBlockIndex* authorization_predecessor{
            candidate->GetAncestor(prior.statement.height)};
        if (wire_predecessor == nullptr ||
            wire_predecessor->GetBlockHash() !=
                statement.previous_chainlock_hash ||
            authorization_predecessor == nullptr ||
            authorization_predecessor->GetBlockHash() !=
                prior.statement.block_hash) {
            return std::nullopt;
        }
        const auto newest_epoch{pq::EpochForHeight(
            m_config->chainlock_schedule, statement.height)};
        if (!newest_epoch ||
            *newest_epoch == std::numeric_limits<uint32_t>::max()) {
            return std::nullopt;
        }
        input.newest_epoch = *newest_epoch;
        input.next_snapshot.epoch = *newest_epoch + 1;
        const auto snapshot_height{pq::RegistrationCutoffHeight(
            m_config->chainlock_schedule, input.next_snapshot.epoch,
            m_quorum_build_config->roster_snapshot_lag_blocks)};
        if (!snapshot_height) return std::nullopt;
        input.next_snapshot.height = *snapshot_height;
        if (prior.statement.height >= *snapshot_height) {
            const CBlockIndex* snapshot{
                authorization_predecessor->GetAncestor(*snapshot_height)};
            if (snapshot == nullptr) return std::nullopt;
            input.next_snapshot.hash = snapshot->GetBlockHash();
            input.next_snapshot.prior_authorization_is_descendant = true;
        }

        const auto check_cursor = [&](const pq::BTCCursor& cursor) {
            if (cursor.IsNull()) return true;
            const CBlockIndex* source{
                candidate->GetAncestor(cursor.sys_height)};
            return source != nullptr &&
                   source->GetBlockHash() == cursor.sys_hash &&
                   source->btcpPrevCommitment == cursor.btc_hash;
        };
        if (!check_cursor(statement.previous_btcc_cursor) ||
            !check_cursor(statement.accepted_btcc_cursor)) {
            return std::nullopt;
        }
    }

    const uint32_t prior_newest_epoch{
        input.previous.window.active.seeds.back().epoch};
    const bool rotates{prior_newest_epoch != input.newest_epoch};
    const bool request_observation{
        requested_transition ==
            pq::RosterAuthorizationTransitionKind::OBSERVE ||
        requested_transition ==
            pq::RosterAuthorizationTransitionKind::ROTATE};
    const bool observation_required{
        request_observation &&
        statement.btcc_advance == pq::BTCCAdvance::ADVANCE &&
        input.next_snapshot.prior_authorization_is_descendant &&
        ((rotates && requested_transition ==
                         pq::RosterAuthorizationTransitionKind::ROTATE) ||
         (!rotates && input.previous.window.next.state ==
                          pq::RosterBeaconState::EMPTY))};
    const bool range_required{
        requested_transition ==
            pq::RosterAuthorizationTransitionKind::REVEAL ||
        requested_transition ==
            pq::RosterAuthorizationTransitionKind::ROTATE};
    const auto finalize_recovery_source = [&]() {
        if (!range_required) return true;

        auto candidate_seed{input.previous.window.next};
        if (!candidate_seed.IsReady()) {
            if (!input.pending_reveal ||
                candidate_seed.state != pq::RosterBeaconState::PENDING) {
                return false;
            }
            candidate_seed.state = pq::RosterBeaconState::READY;
            candidate_seed.future_btc_hash =
                input.pending_reveal->future_hash;
        }

        auto prospective_active{input.previous.window.active.seeds};
        if (rotates) {
            for (std::size_t slot{0}; slot + 1 < pq::ACTIVE_QUORUMS;
                 ++slot) {
                prospective_active[slot] = prospective_active[slot + 1];
            }
            prospective_active.back() = candidate_seed;
        }
        if (std::any_of(
                prospective_active.begin(), prospective_active.end(),
                [](const pq::RosterBeaconSeed& seed) {
                    return seed.IsRecovery();
                })) {
            return true;
        }

        const pq::RecoveryRosterAuthoritySource candidate_source{
            candidate_seed};
        if (candidate_source ==
            input.previous.window.active.recovery_authority_source) {
            return true;
        }
        const auto roster_cache{GetQuorumRosterCache()};
        if (!roster_cache || candidate_index == nullptr) return false;
        pq::QuorumBuildError build_error{pq::QuorumBuildError::NONE};
        const auto usable{roster_cache->EvaluateNormalRecoverySource(
            candidate_source, *candidate_index, &build_error)};
        if (!usable) return false;
        input.recovery_source_evaluation =
            pq::NormalRosterAuthorizationInput::RecoverySourceEvaluation{
                candidate_source, *usable};
        if (evidence == RosterBeaconEvidence::SIGNER_POLICY) {
            input.recovery_authority_source = *usable
                ? candidate_source
                : input.previous.window.active.recovery_authority_source;
        }
        return true;
    };
    if (!observation_required && !range_required) return input;

    if (evidence == RosterBeaconEvidence::THRESHOLD_CERTIFICATE) {
        if (range_required) {
            const pq::RosterBeaconSeed* claimed_ready{nullptr};
            if (requested_transition ==
                pq::RosterAuthorizationTransitionKind::REVEAL) {
                claimed_ready = &statement.roster_beacons.next;
            } else if (input.previous.window.next.IsReady()) {
                claimed_ready = &input.previous.window.next;
            } else {
                claimed_ready =
                    &statement.roster_beacons.active.seeds.back();
            }
            const auto range{
                ThresholdCertificateRosterBeaconRange(*claimed_ready)};
            if (!range) return std::nullopt;
            if (input.previous.window.next.IsReady()) {
                input.ready_rotation = *range;
            } else {
                input.pending_reveal = *range;
            }
        }
        if (observation_required) {
            const auto anchor{ThresholdCertificateRosterBeaconAnchor(
                statement.roster_beacons.next)};
            if (!anchor) return std::nullopt;
            input.accepted_anchor = *anchor;
        }
        return finalize_recovery_source()
            ? std::optional<pq::NormalRosterAuthorizationInput>{
                  std::move(input)}
            : std::nullopt;
    }

    std::string reason;
    if (!pq::IsBTCHeaderPolicyEnabled() ||
        !m_chainman.ActiveChainstate().CheckBTCHeaderNodeHealth(
            /*recover=*/true, reason)) {
        return std::nullopt;
    }
    auto config{pq::GetConfiguredBTCHeaderPolicy(reason)};
    if (!config) return std::nullopt;
    const auto policy{pq::MakeConfiguredBTCHeaderPolicy()};

    if (observation_required) {
        config->max_lag_blocks = pq::ROSTER_BEACON_MAX_ANCHOR_BTC_LAG;
        if (!config->IsValid()) return std::nullopt;
        std::optional<uint256> previous_hash;
        if (!statement.previous_btcc_cursor.IsNull()) {
            previous_hash = statement.previous_btcc_cursor.btc_hash;
        }
        const auto checked{policy.CheckCandidate(
            *config, statement.accepted_btcc_cursor.btc_hash,
            previous_hash, GetTime(), reason)};
        if (!checked || checked->btc_hash !=
                            statement.accepted_btcc_cursor.btc_hash ||
            checked->btc_height < 0 || checked->confirmations <= 0 ||
            static_cast<int64_t>(checked->btc_height) +
                    checked->confirmations - 1 >
                std::numeric_limits<int32_t>::max()) {
            return std::nullopt;
        }
        input.accepted_anchor = pq::ValidatedRosterBeaconAnchor{
            statement.accepted_btcc_cursor, checked->btc_height,
            static_cast<int32_t>(
                static_cast<int64_t>(checked->btc_height) +
                checked->confirmations - 1),
            true};
    }

    if (range_required) {
        const auto& seed{input.previous.window.next};
        if (seed.state == pq::RosterBeaconState::EMPTY) {
            return std::nullopt;
        }
        const auto checked{policy.CheckPaymentAuditActiveRange(
            *config, seed.anchor_cursor.btc_hash, GetTime(), reason)};
        const auto future_height{seed.FutureBTCHeight()};
        if (!checked || !future_height ||
            checked->anchor_hash != seed.anchor_cursor.btc_hash ||
            checked->anchor_height != seed.anchor_btc_height ||
            checked->future_height != *future_height ||
            checked->future_hash.IsNull() ||
            checked->future_height >
                std::numeric_limits<int32_t>::max() -
                    static_cast<int32_t>(
                        pq::ROSTER_BEACON_MIN_FUTURE_CONFIRMATIONS - 1)) {
            return std::nullopt;
        }
        pq::ValidatedRosterBeaconRange range{
            checked->anchor_hash, checked->anchor_height,
            checked->future_hash, checked->future_height,
            checked->future_height +
                static_cast<int32_t>(
                    pq::ROSTER_BEACON_MIN_FUTURE_CONFIRMATIONS - 1),
            true};
        if (seed.state == pq::RosterBeaconState::PENDING) {
            input.pending_reveal = std::move(range);
        } else if (seed.state == pq::RosterBeaconState::READY) {
            input.ready_rotation = std::move(range);
        } else {
            return std::nullopt;
        }
    }
    return finalize_recovery_source()
        ? std::optional<pq::NormalRosterAuthorizationInput>{
              std::move(input)}
        : std::nullopt;
}

std::optional<pq::RosterAuthorizationVerificationContext>
CChainLocksHandler::BuildNetworkRosterAuthorizationContext(
    const pq::ChainLockStatement& statement,
    const CBlockIndex& candidate,
    const ObjectiveRosterAuthorizationContext* objective) const
{
    if (!m_config || candidate.nHeight != statement.height ||
        candidate.GetBlockHash() != statement.block_hash) {
        return std::nullopt;
    }

    pq::RosterAuthorizationVerificationContext authorization;
    authorization.reset_policy =
        MakeRosterResetVerificationPolicy(*m_config);
    authorization.predecessor_height =
        statement.previous_chainlock_height;
    authorization.predecessor_block_hash =
        statement.previous_chainlock_hash;
    authorization.authorization_base =
        statement.roster_authorization_base;

    const auto transition{statement.roster_transition};
    if (transition ==
        pq::RosterAuthorizationTransitionKind::INITIALIZE) {
        if (objective != nullptr ||
            statement.btcc_receipt_state != pq::BTCCReceiptState{} ||
            !pq::IsInitialNormalRosterBeaconWindow(
                statement.roster_beacons) ||
            statement.btcc_advance != pq::BTCCAdvance::ADVANCE) {
            return std::nullopt;
        }
        const CBlockIndex* activation_predecessor{
            candidate.GetAncestor(
                m_config->activation_predecessor_height)};
        if (!pq::IsCanonicalRosterInitializationTarget(
                m_config->chainlock_schedule, m_config->btcc_schedule,
                m_config->activation_predecessor_height, candidate.nHeight) ||
            statement.previous_chainlock_height !=
                m_config->activation_predecessor_height ||
            activation_predecessor == nullptr ||
            statement.previous_chainlock_hash !=
                activation_predecessor->GetBlockHash() ||
            !statement.previous_btcc_cursor.IsNull()) {
            return std::nullopt;
        }
        const auto& ready{
            statement.roster_beacons.active.seeds.back()};
        const auto target_epoch{pq::EpochForHeight(
            m_config->chainlock_schedule, candidate.nHeight)};
        const auto canonical{target_epoch
            ? pq::CanonicalRosterRecoveryTargetHeight(
                  m_config->chainlock_schedule,
                  m_config->btcc_schedule, *target_epoch)
            : std::optional<int32_t>{}};
        if (!ready.IsReady() || !target_epoch || !canonical ||
            ready.epoch != *target_epoch || *canonical != candidate.nHeight ||
            statement.accepted_btcc_cursor != ready.anchor_cursor) {
            return std::nullopt;
        }

        {
            LOCK(cs_main);
            if (candidate.nHeight !=
                    ready.anchor_cursor.sys_height ||
                candidate.GetBlockHash() !=
                    ready.anchor_cursor.sys_hash ||
                candidate.btcpPrevCommitment !=
                    ready.anchor_cursor.btc_hash) {
                return std::nullopt;
            }
        }

        // Bitcoin active-chain/range checks are signer policy. Network
        // admission must remain deterministic for ordinary full nodes, which
        // authenticate these exact bytes through the threshold certificate.
        authorization.admission =
            pq::RosterAuthorizationAdmission::INITIALIZE;
        return authorization;
    }

    if (objective == nullptr || !objective->base ||
        !objective->recovery_source ||
        objective->mode == pq::ObjectiveRosterAuthorizationMode::PAUSE) {
        return std::nullopt;
    }
    const auto& prior{*objective->base};
    if (!prior.metadata.IsInternallyConsistent(m_genesis_hash) ||
        prior.metadata.AuthorizationBase() !=
            statement.roster_authorization_base ||
        !prior.certificate || !prior.verification_context ||
        prior.certificate->statement != prior.metadata.statement ||
        prior.verification_context->Statement() !=
            prior.metadata.statement ||
        prior.verification_context->StatementLogicalId() !=
            prior.metadata.logical_id) {
        return std::nullopt;
    }

    if (transition == pq::RosterAuthorizationTransitionKind::RECOVER) {
        if (objective->mode !=
                pq::ObjectiveRosterAuthorizationMode::RECOVER ||
            statement.btcc_advance != pq::BTCCAdvance::KEEP) {
            return std::nullopt;
        }
        const auto target_epoch{pq::EpochForHeight(
            m_config->chainlock_schedule, candidate.nHeight)};
        const auto canonical{target_epoch
            ? pq::CanonicalRosterRecoveryTargetHeight(
                  m_config->chainlock_schedule,
                  m_config->btcc_schedule, *target_epoch)
            : std::optional<int32_t>{}};
        const auto& source{
            statement.roster_beacons.active.recovery_authority_source};
        const auto expected_window{target_epoch
            ? pq::MakeRecoveryRosterBeaconWindow(
                  *objective->recovery_source, *target_epoch)
            : std::optional<pq::RosterBeaconWindow>{}};
        if (!target_epoch || !canonical ||
            *canonical != candidate.nHeight || source.IsNull() ||
            source != *objective->recovery_source ||
            !expected_window || *expected_window != statement.roster_beacons) {
            return std::nullopt;
        }
        authorization.admission =
            pq::RosterAuthorizationAdmission::RECOVER;
        authorization.previous = pq::RosterAuthorizationPriorState{
            prior.metadata.statement.roster_authorization_state_hash,
            prior.metadata.statement.roster_beacons};
        authorization.m_pow_refresh = objective->refresh_authority;
        return authorization;
    }

    if (objective->mode != pq::ObjectiveRosterAuthorizationMode::NORMAL) {
        return std::nullopt;
    }
    authorization.previous = pq::RosterAuthorizationPriorState{
        prior.metadata.statement.roster_authorization_state_hash,
        prior.metadata.statement.roster_beacons};
    authorization.admission = pq::RosterAuthorizationAdmission::LIVE;
    authorization.normal_input = BuildNormalRosterAuthorizationInput(
        statement, prior.metadata, transition,
        RosterBeaconEvidence::THRESHOLD_CERTIFICATE);
    if (!authorization.normal_input) return std::nullopt;
    return authorization;
}

std::optional<CChainLocksHandler::RuntimeVerificationContext>
CChainLocksHandler::BuildRuntimeVerificationContext(
    const pq::PreparedFinalChainLockCandidate& prepared,
    bool* definitively_invalid,
    bool publish_roster,
    const BTCCReceiptArchiveCapability*
        receipt_archive_capability,
    const pq::DurableChainLockRecord* trusted_record) const
{
    if (definitively_invalid != nullptr) *definitively_invalid = false;
    if (!m_config || !m_quorum_build_config) return std::nullopt;

    const CBlockIndex* candidate{nullptr};
    const pq::ChainLockCandidateContextRequest request{
        prepared.statement, prepared.predecessor,
        prepared.has_local_chainlock,
        prepared.declared_predecessor_btcc_cursor,
        prepared.admission, m_config->btcc_schedule};
    const auto current{
        BuildCandidateContext(request, &candidate)};
    if (!current || *current != prepared.context || candidate == nullptr) {
        return std::nullopt;
    }

    HistoricalAdmissionContext historical;
    if (prepared.admission == pq::ChainLockCandidateAdmission::CATCHUP ||
        prepared.admission ==
            pq::ChainLockCandidateAdmission::PRESEAL_RECEIPT) {
        historical = GetHistoricalAdmission(prepared.statement,
                                             prepared.logical_id);
        const bool expected_catchup{
            prepared.admission == pq::ChainLockCandidateAdmission::CATCHUP &&
            (historical.admission ==
                 HistoricalAdmission::CURRENT_CATCHUP ||
             historical.admission ==
                 HistoricalAdmission::RETAINED_SUCCESSOR ||
             historical.admission ==
                 HistoricalAdmission::RECOVERY ||
             historical.admission ==
                 HistoricalAdmission::PRESEAL_CATCHUP ||
             historical.admission ==
                 HistoricalAdmission::PRESEAL_RECEIPT)};
        const bool expected_receipt{
            prepared.admission ==
                pq::ChainLockCandidateAdmission::PRESEAL_RECEIPT &&
            historical.admission == HistoricalAdmission::PRESEAL_RECEIPT};
        if (!expected_catchup && !expected_receipt) return std::nullopt;
    }

    pq::RosterAuthorizationVerificationContext authorization;
    std::optional<ObjectiveRosterAuthorizationContext>
        objective_authorization;
    std::optional<pq::VerifiedRosterAuthorizationBaseView>
        exact_authorization_prior;
    authorization.predecessor_height =
        prepared.statement.previous_chainlock_height;
    authorization.predecessor_block_hash =
        prepared.statement.previous_chainlock_hash;
    const bool trusted_persistence{
        prepared.admission ==
        pq::ChainLockCandidateAdmission::TRUSTED_PERSISTENCE};
    std::optional<pq::DurableChainLockRecord> exact_persisted_record;
    if (trusted_persistence && !m_persistence) return std::nullopt;
    if (trusted_persistence && m_persistence) {
        const auto matches_prepared = [&](
            const pq::DurableChainLockRecord& record) {
            const auto& certificate{record.ChainLock()};
            return certificate.statement == prepared.statement &&
                   certificate.GetLogicalId(m_genesis_hash) ==
                       prepared.logical_id &&
                   certificate.GetWitnessId(m_genesis_hash) ==
                       prepared.witness_id;
        };
        if (trusted_record == nullptr ||
            !matches_prepared(*trusted_record)) {
            return std::nullopt;
        }
        const auto persisted_best{m_persistence->LoadBest()};
        if (persisted_best && matches_prepared(*persisted_best)) {
            exact_persisted_record = persisted_best;
        } else {
            const auto base{m_persistence->LoadAuthorizationBase(
                prepared.logical_id)};
            if (base && matches_prepared(*base)) {
                exact_persisted_record = base;
            }
        }
        if (!exact_persisted_record ||
            exact_persisted_record->RecordIdentity() !=
                trusted_record->RecordIdentity()) {
            return std::nullopt;
        }
    }
    const bool trusted_unsealed{
        prepared.admission == pq::ChainLockCandidateAdmission::
                                  TRUSTED_UNSEALED_PERSISTENCE};
    const auto persisted_unsealed{
        trusted_unsealed && m_persistence
            ? m_persistence->LoadUnsealedBTCC()
            : std::optional<pq::DurableChainLockRecord>{}};
    const bool exact_persisted_unsealed{
        persisted_unsealed && trusted_record != nullptr &&
        persisted_unsealed->ChainLock().statement == prepared.statement &&
        persisted_unsealed->ChainLock().GetLogicalId(m_genesis_hash) ==
            prepared.logical_id &&
        persisted_unsealed->ChainLock().GetWitnessId(m_genesis_hash) ==
            prepared.witness_id &&
        persisted_unsealed->RecordIdentity() ==
            trusted_record->RecordIdentity()};
    const bool network_receipt_archive{
        prepared.admission ==
            pq::ChainLockCandidateAdmission::RECEIPT_ARCHIVE};
    const bool preseal_receipt_archive{
        prepared.admission ==
                pq::ChainLockCandidateAdmission::PRESEAL_RECEIPT &&
        prepared.statement.roster_transition !=
            pq::RosterAuthorizationTransitionKind::INITIALIZE};
    const bool authorized_receipt_archive{
        network_receipt_archive || preseal_receipt_archive};
    if (trusted_unsealed && !exact_persisted_unsealed) {
        return std::nullopt;
    }
    if (authorized_receipt_archive &&
        (receipt_archive_capability == nullptr ||
         receipt_archive_capability->logical_id != prepared.logical_id ||
         !IsBTCCReceiptArchiveCapabilityCurrent(
             *receipt_archive_capability))) {
        return std::nullopt;
    }
    if (prepared.admission ==
            pq::ChainLockCandidateAdmission::TRUSTED_PERSISTENCE ||
        trusted_unsealed) {
        authorization.admission =
            pq::RosterAuthorizationAdmission::TRUSTED_PERSISTENCE;
    } else {
        const auto best{m_store ? m_store->GetBestRecord()
                                : std::nullopt};
        if (prepared.has_local_chainlock != best.has_value() ||
            (best &&
             (best->metadata.statement.height !=
                  prepared.predecessor.height ||
              best->metadata.statement.block_hash !=
                  prepared.predecessor.block_hash))) {
            return std::nullopt;
        }
        if (authorized_receipt_archive) {
            if (!best || best->metadata.statement.height <
                             receipt_archive_capability->authorization
                                 .owner.statement.height ||
                prepared.statement.height <=
                    receipt_archive_capability->authorization.predecessor
                        .statement.height ||
                prepared.statement.height >
                    receipt_archive_capability->authorization
                        .owner.statement.previous_chainlock_height) {
                return std::nullopt;
            }
            if (best->metadata.logical_id !=
                    receipt_archive_capability->authorization
                        .covering_logical_id ||
                best->metadata.witness_id !=
                    receipt_archive_capability->authorization
                        .covering_witness_id) {
                return std::nullopt;
            }
            LOCK(cs_main);
            const CBlockIndex* best_index{
                m_chainman.m_blockman.LookupBlockIndex(
                    best->metadata.statement.block_hash)};
            const CBlockIndex* owner_index{
                best_index != nullptr &&
                        best_index->nHeight ==
                            best->metadata.statement.height
                    ? best_index->GetAncestor(
                          receipt_archive_capability->authorization
                              .owner.statement.height)
                    : nullptr};
            if (owner_index == nullptr ||
                owner_index->GetBlockHash() !=
                    receipt_archive_capability->authorization
                        .owner.statement.block_hash ||
                owner_index->GetAncestor(prepared.statement.height) !=
                    candidate) {
                return std::nullopt;
            }
        }
        const auto authorization_route{
            SelectHistoricalRosterAuthorization(
                prepared.admission, historical.admission,
                prepared.statement.roster_transition)};
        if (authorization_route ==
            HistoricalRosterAuthorization::EXACT_NETWORK) {
            if (prepared.statement.roster_transition !=
                pq::RosterAuthorizationTransitionKind::INITIALIZE) {
                LOCK(cs_main);
                objective_authorization =
                    ResolveObjectiveRosterAuthorizationContext(*candidate);
                if (!objective_authorization ||
                    !objective_authorization->base) {
                    return std::nullopt;
                }
                exact_authorization_prior =
                    objective_authorization->base;
            }
            const auto derived{BuildNetworkRosterAuthorizationContext(
                prepared.statement, *candidate,
                objective_authorization
                    ? &*objective_authorization
                    : nullptr)};
            if (!derived) return std::nullopt;
            authorization = *derived;
            if (!IsStateAdvancingAuthorizationBaseAdmissible(
                    prepared.admission,
                    prepared.selected_quorum_mask,
                    prepared.statement, *candidate, best,
                    exact_authorization_prior
                        ? &*exact_authorization_prior
                        : nullptr,
                    authorization,
                    prepared.context.btcc_cursor_reconciliation)) {
                return std::nullopt;
            }
        } else {
            return std::nullopt;
        }
    }
    if (trusted_persistence || trusted_unsealed) {
        pq::ChainLockVerificationError verification_error{
            pq::ChainLockVerificationError::NONE};
        auto prepared_context{
            pq::PreparedChainLockContext::CreateFromTrustedPersistence(
                m_config->chainlock_schedule, prepared.statement,
                trusted_record->RosterContext(), authorization,
                &verification_error)};
        if (!prepared_context) {
            if (definitively_invalid != nullptr) {
                *definitively_invalid = true;
            }
            return std::nullopt;
        }
        return RuntimeVerificationContext{
            std::move(prepared_context), historical,
            /*roster_source_generation=*/0};
    }

    uint64_t roster_source_generation{0};
    const auto roster_cache{
        GetQuorumRosterCache(&roster_source_generation)};
    if (!roster_cache) return std::nullopt;
    pq::QuorumBuildError build_error{pq::QuorumBuildError::NONE};
    const auto roster_set{publish_roster
        ? roster_cache->GetVerifiedActive(
              prepared.statement.height, *candidate,
              prepared.statement.roster_beacons.active, &build_error)
        : roster_cache->GetVerifiedActiveNoPublish(
              prepared.statement.height, *candidate,
              prepared.statement.roster_beacons.active, &build_error)};
    if (!roster_set) {
        if (definitively_invalid != nullptr) {
            *definitively_invalid =
                build_error != pq::QuorumBuildError::MISSING_BRANCH_ANCESTOR &&
                build_error != pq::QuorumBuildError::SNAPSHOT_LOOKUP_FAILED &&
                build_error != pq::QuorumBuildError::INVALID_FROZEN_ROSTER;
        }
        return std::nullopt;
    }
    pq::ChainLockVerificationError verification_error{
        pq::ChainLockVerificationError::NONE};
    auto prepared_context{pq::PreparedChainLockContext::Create(
        m_config->chainlock_schedule, prepared.statement, roster_set,
        authorization, &verification_error)};
    if (!prepared_context) {
        if (definitively_invalid != nullptr) {
            *definitively_invalid = true;
        }
        return std::nullopt;
    }
    return RuntimeVerificationContext{
        std::move(prepared_context), historical,
        roster_source_generation};
}

std::optional<CChainLocksHandler::RuntimeVerificationContext>
CChainLocksHandler::BuildHistoricalPreVerificationContext(
    const pq::FinalChainLock& chainlock,
    const HistoricalAdmissionContext& expected,
    const BTCCReceiptArchiveCapability* receipt_archive_capability,
    bool* definitively_invalid) const
{
    if (definitively_invalid != nullptr) *definitively_invalid = false;
    if (!m_config || !m_quorum_build_config || !m_store ||
        expected.admission == HistoricalAdmission::NONE) {
        return std::nullopt;
    }
    uint64_t roster_source_generation{0};
    const auto roster_cache{
        GetQuorumRosterCache(&roster_source_generation)};
    if (!roster_cache) return std::nullopt;

    const CBlockIndex* candidate{nullptr};
    pq::VerifiedRosterSetPtr roster_set;
    {
        LOCK(cs_main);
        if (GetHistoricalAdmissionLocked(
                chainlock.statement,
                chainlock.GetLogicalId(m_genesis_hash)) != expected ||
            !m_chainman.IsBaseBlockSyncComplete() ||
            (m_chainman.IsSnapshotActive() &&
             !m_chainman.IsSnapshotValidated())) {
            return std::nullopt;
        }
        candidate = m_chainman.m_blockman.LookupBlockIndex(
            chainlock.statement.block_hash);
        if (candidate == nullptr ||
            candidate->nHeight != chainlock.statement.height) {
            return std::nullopt;
        }
        if (candidate->nStatus & BLOCK_FAILED_MASK) {
            if (definitively_invalid != nullptr) {
                *definitively_invalid = true;
            }
            return std::nullopt;
        }
        if (candidate->IsAssumedValid() ||
            !candidate->IsValid(BLOCK_VALID_SCRIPTS) ||
            !HasFullReceiptIndexProvenance(*candidate)) {
            return std::nullopt;
        }
        const CBlockIndex* active_tip{m_chainman.ActiveTip()};
        const bool active_candidate{
            active_tip != nullptr &&
            active_tip->nHeight >= candidate->nHeight &&
            active_tip->GetAncestor(candidate->nHeight) == candidate};
        if ((expected.admission ==
                 HistoricalAdmission::CURRENT_CATCHUP ||
             expected.admission ==
                 HistoricalAdmission::RETAINED_SUCCESSOR ||
             expected.admission ==
                 HistoricalAdmission::RECOVERY) &&
            !active_candidate &&
            !(candidate->nStatus & BLOCK_HAVE_DATA)) {
            return std::nullopt;
        }

    }

    const auto best{m_store->GetBestRecord()};
    std::optional<pq::RosterAuthorizationVerificationContext>
        authorization;
    std::optional<ObjectiveRosterAuthorizationContext>
        objective_authorization;
    const auto candidate_admission{
        SelectHistoricalPreVerificationAdmission(
            expected.admission, chainlock.statement.height,
            best ? std::optional<int32_t>{best->metadata.statement.height}
                 : std::nullopt)};
    std::optional<pq::BTCCCursorReconciliationProof>
        preverification_reconciliation;
    if (candidate_admission ==
            pq::ChainLockCandidateAdmission::CATCHUP &&
        best) {
        LOCK(cs_main);
        const auto canonical{SelectCurrentBTCCWithVerifiedInitializationReceipt(
            *candidate, &best->metadata)};
        if (canonical) {
            (void)MatchesCurrentChainLockBTCCSelection(
                *canonical, chainlock.statement,
                best->metadata.statement.accepted_btcc_cursor,
                &preverification_reconciliation);
        }
    }
    const bool authorized_preseal_receipt{
        candidate_admission ==
            pq::ChainLockCandidateAdmission::PRESEAL_RECEIPT &&
        chainlock.statement.roster_transition !=
            pq::RosterAuthorizationTransitionKind::INITIALIZE};
    if (authorized_preseal_receipt &&
        (receipt_archive_capability == nullptr ||
         receipt_archive_capability->logical_id !=
             chainlock.GetLogicalId(m_genesis_hash) ||
         !IsBTCCReceiptArchiveCapabilityCurrent(
             *receipt_archive_capability) ||
         !best ||
         best->metadata.logical_id !=
             receipt_archive_capability->authorization
                 .covering_logical_id ||
         best->metadata.witness_id !=
             receipt_archive_capability->authorization
                 .covering_witness_id ||
         chainlock.statement.height <=
             receipt_archive_capability->authorization.predecessor
                 .statement.height ||
         chainlock.statement.height >
             receipt_archive_capability->authorization.owner.statement
                 .previous_chainlock_height)) {
        return std::nullopt;
    }
    if (authorized_preseal_receipt) {
        LOCK(cs_main);
        const CBlockIndex* best_index{
            m_chainman.m_blockman.LookupBlockIndex(
                best->metadata.statement.block_hash)};
        const CBlockIndex* owner_index{
            best_index != nullptr &&
                    best_index->nHeight == best->metadata.statement.height
                ? best_index->GetAncestor(
                      receipt_archive_capability->authorization.owner
                          .statement.height)
                : nullptr};
        if (owner_index == nullptr ||
            owner_index->GetBlockHash() !=
                receipt_archive_capability->authorization.owner
                    .statement.block_hash ||
            owner_index->GetAncestor(chainlock.statement.height) !=
                candidate) {
            return std::nullopt;
        }
    }
    std::optional<pq::VerifiedRosterAuthorizationBaseView>
        exact_authorization_prior;
    const auto authorization_route{SelectHistoricalRosterAuthorization(
        candidate_admission, expected.admission,
        chainlock.statement.roster_transition)};
    if (authorization_route ==
        HistoricalRosterAuthorization::EXACT_NETWORK) {
        if (chainlock.statement.roster_transition !=
            pq::RosterAuthorizationTransitionKind::INITIALIZE) {
            LOCK(cs_main);
            objective_authorization =
                ResolveObjectiveRosterAuthorizationContext(*candidate);
            if (!objective_authorization ||
                !objective_authorization->base) {
                return std::nullopt;
            }
            exact_authorization_prior = objective_authorization->base;
        }
        authorization = BuildNetworkRosterAuthorizationContext(
            chainlock.statement, *candidate,
            objective_authorization ? &*objective_authorization
                                    : nullptr);
    }
    if (!authorization) return std::nullopt;
    if (!IsStateAdvancingAuthorizationBaseAdmissible(
            candidate_admission, chainlock.selected_quorum_mask,
            chainlock.statement, *candidate, best,
            exact_authorization_prior ? &*exact_authorization_prior
                                      : nullptr,
            *authorization, preverification_reconciliation)) {
        return std::nullopt;
    }
    pq::QuorumBuildError build_error{pq::QuorumBuildError::NONE};
    roster_set = roster_cache->GetVerifiedActiveNoPublish(
        chainlock.statement.height, *candidate,
        chainlock.statement.roster_beacons.active, &build_error);
    if (!roster_set) {
        if (definitively_invalid != nullptr) {
            *definitively_invalid =
                build_error !=
                    pq::QuorumBuildError::MISSING_BRANCH_ANCESTOR &&
                build_error !=
                    pq::QuorumBuildError::SNAPSHOT_LOOKUP_FAILED &&
                build_error !=
                    pq::QuorumBuildError::INVALID_FROZEN_ROSTER;
        }
        return std::nullopt;
    }
    pq::ChainLockVerificationError verification_error{
        pq::ChainLockVerificationError::NONE};
    auto prepared_context{pq::PreparedChainLockContext::Create(
        m_config->chainlock_schedule, chainlock.statement,
        std::move(roster_set), *authorization, &verification_error)};
    if (!prepared_context) {
        if (definitively_invalid != nullptr) {
            *definitively_invalid = true;
        }
        return std::nullopt;
    }
    return RuntimeVerificationContext{
        std::move(prepared_context), expected,
        roster_source_generation};
}

CChainLocksHandler::HistoricalRosterAuthorization
CChainLocksHandler::SelectHistoricalRosterAuthorization(
    pq::ChainLockCandidateAdmission candidate_admission,
    HistoricalAdmission historical_admission,
    pq::RosterAuthorizationTransitionKind transition) noexcept
{
    const bool reset_transition{
        transition ==
            pq::RosterAuthorizationTransitionKind::INITIALIZE ||
        transition == pq::RosterAuthorizationTransitionKind::RECOVER};
    switch (historical_admission) {
    case HistoricalAdmission::RECOVERY:
        return reset_transition
            ? HistoricalRosterAuthorization::EXACT_NETWORK
            : HistoricalRosterAuthorization::INVALID;
    case HistoricalAdmission::CURRENT_CATCHUP:
    case HistoricalAdmission::RETAINED_SUCCESSOR:
        return reset_transition
            ? HistoricalRosterAuthorization::INVALID
            : HistoricalRosterAuthorization::EXACT_NETWORK;
    case HistoricalAdmission::PRESEAL_CATCHUP:
        return HistoricalRosterAuthorization::EXACT_NETWORK;
    case HistoricalAdmission::PRESEAL_RECEIPT:
        return HistoricalRosterAuthorization::EXACT_NETWORK;
    case HistoricalAdmission::NONE:
        (void)candidate_admission;
        return HistoricalRosterAuthorization::EXACT_NETWORK;
    }
    return HistoricalRosterAuthorization::INVALID;
}

pq::ChainLockCandidateAdmission
CChainLocksHandler::SelectHistoricalPreVerificationAdmission(
    HistoricalAdmission historical_admission,
    int32_t statement_height,
    std::optional<int32_t> best_height) noexcept
{
    return historical_admission == HistoricalAdmission::PRESEAL_RECEIPT &&
                   best_height && statement_height < *best_height
        ? pq::ChainLockCandidateAdmission::PRESEAL_RECEIPT
        : pq::ChainLockCandidateAdmission::CATCHUP;
}

bool CChainLocksHandler::IsHistoricalArchiveIdentity(
    pq::ChainLockCandidateAdmission candidate_admission) noexcept
{
    return candidate_admission ==
               pq::ChainLockCandidateAdmission::PRESEAL_RECEIPT ||
           candidate_admission ==
               pq::ChainLockCandidateAdmission::RECEIPT_ARCHIVE ||
           candidate_admission == pq::ChainLockCandidateAdmission::
                                      TRUSTED_UNSEALED_PERSISTENCE;
}

bool CChainLocksHandler::IsHistoricalAuthorizationBaseAheadOfDurableWinner(
    const pq::FinalChainLockRecordMetadata* current,
    const pq::FinalChainLockRecordMetadata& historical_base) noexcept
{
    return !current || current->statement.height < historical_base.statement.height;
}

bool CChainLocksHandler::IsStateAdvancingAuthorizationBaseAdmissible(
    pq::ChainLockCandidateAdmission candidate_admission,
    uint8_t selected_quorum_mask,
    const pq::ChainLockStatement& statement,
    const CBlockIndex& candidate,
    const std::optional<pq::AcceptedFinalChainLockView>& current,
    const pq::VerifiedRosterAuthorizationBaseView* exact_prior,
    const pq::RosterAuthorizationVerificationContext&
        exact_authorization,
    const std::optional<pq::BTCCCursorReconciliationProof>&
        btcc_cursor_reconciliation) const
{
    if (candidate_admission != pq::ChainLockCandidateAdmission::LIVE &&
        candidate_admission != pq::ChainLockCandidateAdmission::CATCHUP) {
        return true;
    }
    // A different unreceipted initializer never displaces the block-finality
    // floor. The exact verified first receipt may authorize only its later
    // same-ancestry successor, with the private import consumed at persistence.
    if (candidate_admission == pq::ChainLockCandidateAdmission::CATCHUP &&
        exact_prior && current) {
        LOCK(cs_main);
        const auto imported{GetVerifiedInitializationReceiptAuthority(candidate, current->metadata)};
        if (imported && exact_prior->metadata == imported->base.metadata &&
            exact_prior->verification_context == imported->base.verification_context &&
            statement.roster_authorization_base == exact_prior->metadata.AuthorizationBase() &&
            statement.btcc_receipt_state == imported->boundary.receipt_state) {
            const bool regresses{!pq::IsDurableBTCCursorMonotonic(
                current->metadata.statement.accepted_btcc_cursor, statement.accepted_btcc_cursor)};
            if (regresses) {
                const auto selected{SelectCurrentBTCCWithVerifiedInitializationReceipt(
                    candidate, &current->metadata)};
                if (!selected || !selected->cursor_reconciliation ||
                    !btcc_cursor_reconciliation ||
                    *selected->cursor_reconciliation != *btcc_cursor_reconciliation) return false;
            }
            const auto mask{pq::ValidateRosterAuthorizationState(m_genesis_hash, statement, exact_authorization)};
            return mask && (selected_quorum_mask & ~*mask) == 0 &&
                exact_authorization.admission != pq::RosterAuthorizationAdmission::POW_HISTORY &&
                exact_authorization.admission != pq::RosterAuthorizationAdmission::TRUSTED_PERSISTENCE;
        }
    }
    // Other historical imports only bridge D < B. Once D advances through B,
    // its roster decisions retain their ordinary convergence checks.
    if (candidate_admission == pq::ChainLockCandidateAdmission::CATCHUP && exact_prior &&
        IsHistoricalAuthorizationBaseAheadOfDurableWinner(
            current ? &current->metadata : nullptr, exact_prior->metadata)) {
        bool exact_historical_base{false};
        {
            LOCK(cs_main);
            const auto imported{GetPoWHistoricalSyncAuthorization()};
            exact_historical_base = imported &&
                exact_prior->metadata == imported->base.metadata &&
                exact_prior->verification_context == imported->base.verification_context &&
                statement.roster_authorization_base == exact_prior->metadata.AuthorizationBase() &&
                candidate.nHeight > imported->boundary.coverage_height &&
                candidate.GetAncestor(imported->boundary.coverage_height)->GetBlockHash() ==
                    imported->boundary.coverage_hash;
        }
        if (exact_historical_base) {
            // The imported receipt authorizes this one missing historical base,
            // not the new state edge. Validate that edge under ordinary rules.
            const auto mask{pq::ValidateRosterAuthorizationState(
                m_genesis_hash, statement, exact_authorization)};
            return mask && (selected_quorum_mask & ~*mask) == 0 &&
                exact_authorization.admission != pq::RosterAuthorizationAdmission::POW_HISTORY &&
                exact_authorization.admission != pq::RosterAuthorizationAdmission::TRUSTED_PERSISTENCE;
        }
    }
    if (!current) {
        return statement.roster_transition ==
                   pq::RosterAuthorizationTransitionKind::INITIALIZE &&
               statement.roster_authorization_base.IsNull();
    }
    if (statement.roster_authorization_base ==
        current->metadata.AuthorizationBase()) {
        return true;
    }
    if (!exact_prior || !m_config ||
        statement.roster_transition ==
            pq::RosterAuthorizationTransitionKind::INITIALIZE ||
        !current->metadata.IsInternallyConsistent(m_genesis_hash) ||
        !exact_prior->metadata.IsInternallyConsistent(m_genesis_hash) ||
        exact_prior->metadata.AuthorizationBase() !=
            statement.roster_authorization_base ||
        exact_prior->metadata.statement.height >=
            current->metadata.statement.height ||
        current->metadata.statement.height >= statement.height) {
        return false;
    }

    {
        LOCK(cs_main);
        const CBlockIndex* current_ancestor{
            candidate.GetAncestor(current->metadata.statement.height)};
        const CBlockIndex* base_ancestor{
            candidate.GetAncestor(exact_prior->metadata.statement.height)};
        if (current_ancestor == nullptr ||
            current_ancestor->GetBlockHash() !=
                current->metadata.statement.block_hash ||
            base_ancestor == nullptr ||
            base_ancestor->GetBlockHash() !=
                exact_prior->metadata.statement.block_hash) {
            return false;
        }
    }

    pq::ChainLockVerificationError verification_error{
        pq::ChainLockVerificationError::NONE};
    const auto exact_mask{pq::ValidateRosterAuthorizationState(
        m_genesis_hash, statement, exact_authorization,
        &verification_error)};
    if (!exact_mask ||
        (selected_quorum_mask & ~*exact_mask) != 0) {
        return false;
    }

    if (statement.roster_transition ==
        pq::RosterAuthorizationTransitionKind::RECOVER) {
        if (candidate_admission !=
            pq::ChainLockCandidateAdmission::CATCHUP) {
            return false;
        }
        const auto target_epoch{pq::EpochForHeight(
            m_config->chainlock_schedule, statement.height)};
        const auto canonical{target_epoch
            ? pq::CanonicalRosterRecoveryTargetHeight(
                  m_config->chainlock_schedule,
                  m_config->btcc_schedule, *target_epoch)
            : std::optional<int32_t>{}};
        const auto& candidate_bundle{
            statement.roster_beacons.active};
        const auto& current_bundle{
            current->metadata.statement.roster_beacons.active};
        auto expected_source{current_bundle.recovery_authority_source};
        std::shared_ptr<const pq::VerifiedPoWRefreshAuthority> refresh_authority;
        if (exact_authorization.HasPoWRefreshAuthority(m_genesis_hash, statement)) {
            expected_source = candidate_bundle.recovery_authority_source;
            refresh_authority = exact_authorization.m_pow_refresh;
        }
        if (!target_epoch || !canonical ||
            *canonical != statement.height ||
            candidate_bundle.recovery_authority_source.IsNull() ||
            candidate_bundle.recovery_authority_source !=
                expected_source) {
            return false;
        }
        const auto expected_window{pq::MakeRecoveryRosterBeaconWindow(
            expected_source,
            *target_epoch)};
        if (!expected_window ||
            *expected_window != statement.roster_beacons) {
            return false;
        }

        auto projected_statement{statement};
        projected_statement.roster_authorization_base =
            current->metadata.AuthorizationBase();
        pq::RosterAuthorizationTransition projected_transition;
        projected_transition.kind =
            pq::RosterAuthorizationTransitionKind::RECOVER;
        projected_transition.target_height = statement.height;
        projected_transition.target_block_hash = statement.block_hash;
        projected_transition.predecessor_height =
            statement.previous_chainlock_height;
        projected_transition.predecessor_block_hash =
            statement.previous_chainlock_hash;
        projected_transition.authorization_base =
            projected_statement.roster_authorization_base;
        projected_transition.previous =
            pq::RosterAuthorizationPriorState{
                current->metadata.statement
                    .roster_authorization_state_hash,
                current->metadata.statement.roster_beacons};
        projected_transition.new_window = statement.roster_beacons;
        const auto projected_state_hash{
            pq::GetRosterAuthorizationStateHash(
                m_genesis_hash, projected_transition)};
        if (!projected_state_hash) return false;
        projected_statement.roster_authorization_state_hash =
            *projected_state_hash;

        pq::RosterAuthorizationVerificationContext projected;
        projected.admission =
            pq::RosterAuthorizationAdmission::RECOVER;
        projected.predecessor_height =
            statement.previous_chainlock_height;
        projected.predecessor_block_hash =
            statement.previous_chainlock_hash;
        projected.authorization_base =
            projected_statement.roster_authorization_base;
        projected.reset_policy =
            MakeRosterResetVerificationPolicy(*m_config);
        projected.previous = projected_transition.previous;
        projected.m_pow_refresh = std::move(refresh_authority);
        const auto projected_mask{pq::ValidateRosterAuthorizationState(
            m_genesis_hash, projected_statement, projected,
            &verification_error)};
        return projected_mask &&
               (selected_quorum_mask & ~*projected_mask) == 0;
    }

    constexpr std::array<pq::RosterAuthorizationTransitionKind, 4>
        normal_transitions{
            pq::RosterAuthorizationTransitionKind::KEEP,
            pq::RosterAuthorizationTransitionKind::OBSERVE,
            pq::RosterAuthorizationTransitionKind::REVEAL,
            pq::RosterAuthorizationTransitionKind::ROTATE};
    for (const auto requested : normal_transitions) {
        const auto input{BuildNormalRosterAuthorizationInput(
            statement, current->metadata, requested,
            RosterBeaconEvidence::THRESHOLD_CERTIFICATE)};
        const auto decision{input
            ? pq::DeriveNormalRosterAuthorizationDecision(
                  m_genesis_hash, *input)
            : std::optional<pq::NormalRosterAuthorizationDecision>{}};
        if (!decision ||
            decision->transition.new_window.active !=
                statement.roster_beacons.active ||
            (selected_quorum_mask &
             ~decision->authorization_mask) != 0) {
            continue;
        }
        if (decision->transition.new_window.next ==
            statement.roster_beacons.next) {
            return true;
        }
        const auto& projected_next{
            decision->transition.new_window.next};
        const auto& candidate_next{statement.roster_beacons.next};
        const bool inverse_observation{
            candidate_admission ==
                pq::ChainLockCandidateAdmission::CATCHUP &&
            btcc_cursor_reconciliation &&
            btcc_cursor_reconciliation->IsStructurallyValid() &&
            candidate_next.anchor_kind ==
                pq::RosterBeaconAnchorKind::NORMAL &&
            candidate_next.state == pq::RosterBeaconState::EMPTY &&
            projected_next.anchor_kind ==
                pq::RosterBeaconAnchorKind::NORMAL &&
            (projected_next.state == pq::RosterBeaconState::PENDING ||
             projected_next.state == pq::RosterBeaconState::READY) &&
            candidate_next.epoch == projected_next.epoch &&
            candidate_next.readiness_group_floor_plus_one ==
                projected_next.readiness_group_floor_plus_one &&
            projected_next.anchor_cursor ==
                btcc_cursor_reconciliation->skipped_cursor &&
            btcc_cursor_reconciliation->skipped_cursor ==
                current->metadata.statement.accepted_btcc_cursor &&
            btcc_cursor_reconciliation->previous_receipt_state ==
                current->metadata.statement.btcc_receipt_state &&
            statement.btcc_receipt_state ==
                btcc_cursor_reconciliation->current_receipt_state &&
            statement.height >=
                btcc_cursor_reconciliation->carrier_height &&
            statement.accepted_btcc_cursor ==
                btcc_cursor_reconciliation->current_receipt_state.cursor &&
            statement.btcc_advance == pq::BTCCAdvance::KEEP};
        if (inverse_observation) return true;
    }
    return false;
}

bool CChainLocksHandler::IsHistoricalVerificationCapabilityCurrent(
    const RuntimeVerificationContext& verification,
    const HistoricalAdmissionContext& expected) const
{
    uint64_t current_roster_generation{0};
    (void)GetQuorumRosterCache(&current_roster_generation);
    return verification.prepared_context != nullptr &&
           DoesHistoricalVerificationCapabilityMatch(
               verification.historical,
               verification.roster_source_generation, expected,
               current_roster_generation);
}

bool CChainLocksHandler::DoesHistoricalVerificationCapabilityMatch(
    const HistoricalAdmissionContext& verified,
    uint64_t verified_roster_generation,
    const HistoricalAdmissionContext& expected,
    uint64_t current_roster_generation) noexcept
{
    return verified == expected && verified_roster_generation != 0 &&
           verified_roster_generation == current_roster_generation;
}

std::shared_ptr<const CChainLocksHandler::PendingVerifiedHistoricalChainLock>
CChainLocksHandler::GetPendingVerifiedHistoricalChainLock() const
{
    return m_pending_verified_historical.load();
}

bool CChainLocksHandler::RetainVerifiedHistoricalChainLock(
    const pq::FinalChainLock& chainlock,
    const RuntimeVerificationContext& verification)
{
    const uint256 logical_id{chainlock.GetLogicalId(m_genesis_hash)};
    const uint256 witness_id{chainlock.GetWitnessId(m_genesis_hash)};
    auto pending{std::make_shared<PendingVerifiedHistoricalChainLock>()};
    pending->chainlock = chainlock;
    pending->verification = verification;
    pending->logical_id = logical_id;
    pending->witness_id = witness_id;
    std::shared_ptr<const PendingVerifiedHistoricalChainLock> desired{
        std::move(pending)};
    std::shared_ptr<const PendingVerifiedHistoricalChainLock> empty;
    if (m_pending_verified_historical.compare_exchange_strong(
            empty, desired)) {
        return true;
    }
    return empty && empty->logical_id == logical_id &&
           empty->witness_id == witness_id;
}

void CChainLocksHandler::ContinueVerifiedHistoricalChainLock()
{
    const auto pending{GetPendingVerifiedHistoricalChainLock()};
    if (!pending) return;

    BlockValidationState state;
    bool retain{false};
    const bool accepted{ProcessNewChainLockInternal(
        /*from=*/-1, pending->chainlock, state,
        /*peer_fault=*/nullptr, /*local_finalization=*/nullptr,
        pending.get(), &retain)};
    if (accepted || !retain) {
        auto expected{pending};
        (void)m_pending_verified_historical.compare_exchange_strong(
            expected, {});
    }
    if (!accepted && !retain) {
        LogPrint(BCLog::CHAINLOCKS,
                 "CChainLocksHandler::%s dropped stale verified historical "
                 "certificate %s: %s\n",
                 __func__, pending->witness_id.ToString(),
                 state.ToString());
    }
}

bool CChainLocksHandler::HasExactLiveSigningTargetEndpoint(
    const CBlockIndex& target)
{
    AssertLockHeld(cs_main);
    constexpr uint32_t target_provenance{
        BLOCK_PQ_BTCC_INDEX_VALIDATED |
        BLOCK_PQ_RECEIPT_INDEX_VALIDATED};
    return target.nHeight >= 0 &&
           (target.nStatus & BLOCK_HAVE_DATA) &&
           !(target.nStatus & BLOCK_FAILED_MASK) &&
           !target.IsAssumedValid() &&
           target.IsValid(BLOCK_VALID_SCRIPTS) &&
           (target.nStatus & target_provenance) == target_provenance &&
           (!CSuperblock::IsValidBlockHeight(target.nHeight) ||
            (target.nStatus & BLOCK_GOVERNANCE_VALIDATED));
}

bool CChainLocksHandler::AdvanceLiveSigningValidationFrontier(
    LiveSigningValidationFrontier& frontier,
    const CChain& active_chain,
    const CBlockIndex& target,
    const pq::ChainLockPredecessor& durable_predecessor,
    const pq::ChainLockFinalityStoreConfig& config,
    const uint256& genesis_hash,
    uint64_t provenance_revocation_revision,
    const std::function<BTCCReceiptCertificateStatus(
        const pq::BTCCReceipt&, const CBlockIndex&)>&
        certificate_status,
    uint64_t& examined_blocks,
    std::size_t block_budget,
    const pq::HistoricalSyncBoundary* historical_coverage)
{
    AssertLockHeld(cs_main);
    if (!config.IsValid() || genesis_hash.IsNull() ||
        durable_predecessor.height < 0 ||
        durable_predecessor.height >= target.nHeight ||
        durable_predecessor.block_hash.IsNull() ||
        !durable_predecessor.btcc_cursor.IsStructurallyValid()) {
        return false;
    }
    const CBlockIndex* active_floor{
        active_chain[durable_predecessor.height]};
    const CBlockIndex* active_target{active_chain[target.nHeight]};
    if (active_floor == nullptr ||
        active_floor->GetBlockHash() !=
            durable_predecessor.block_hash ||
        active_target != &target) {
        return false;
    }

    uint256 historical_coverage_token;
    if (historical_coverage != nullptr) {
        const auto& coverage{*historical_coverage};
        const CBlockIndex* endpoint{active_chain[coverage.coverage_height]};
        const CBlockIndex* carrier{active_chain[coverage.carrier_height]};
        const CBlockIndex* base{active_chain[coverage.receipt.chainlock_target_height]};
        const auto historical_provenance = [](const CBlockIndex* index)
            EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            return index && !(index->nStatus & BLOCK_FAILED_MASK) &&
                !index->IsAssumedValid() && index->IsValid(BLOCK_VALID_SCRIPTS) &&
                HasFullReceiptIndexProvenance(*index);
        };
        const bool prior_matches{coverage.durable_prior.IsNull()
            ? durable_predecessor.height == config.activation_predecessor_height &&
                  durable_predecessor.btcc_cursor.IsNull()
            : coverage.durable_prior.height == durable_predecessor.height &&
                  coverage.durable_prior.block_hash == durable_predecessor.block_hash};
        const auto receipt_state{endpoint
            ? IndexedBTCCReceiptState(*endpoint) : std::nullopt};
        const auto payment_state{endpoint
            ? IndexedPaymentAuditReceiptState(*endpoint) : std::nullopt};
        const auto carrier_prior{carrier && carrier->pprev
            ? IndexedBTCCReceiptState(*carrier->pprev) : std::nullopt};
        const auto carrier_state{carrier
            ? IndexedBTCCReceiptState(*carrier) : std::nullopt};
        const auto receipt{carrier && carrier_prior && carrier_state
            ? pq::ReconstructBTCCReceipt(
                  genesis_hash, config.chainlock_schedule, config.btcc_schedule,
                  config.activation_predecessor_height, *carrier,
                  *carrier_prior, *carrier_state, carrier->pqBTCCReceiptLogicalId)
            : std::nullopt};
        if (!coverage.IsStructurallyValid() || !prior_matches ||
            coverage.coverage_height <= durable_predecessor.height ||
            coverage.coverage_height >= target.nHeight ||
            coverage.receipt.chainlock_target_height <= config.activation_predecessor_height ||
            (!coverage.durable_prior.IsNull() && !historical_provenance(active_floor)) ||
            !historical_provenance(base) || !historical_provenance(carrier) ||
            !historical_provenance(carrier ? carrier->pprev : nullptr) ||
            !historical_provenance(endpoint) ||
            base->GetBlockHash() != coverage.receipt.chainlock_target_hash ||
            (coverage.receipt.chainlock_target_height == durable_predecessor.height &&
             (coverage.durable_prior.logical_id != coverage.receipt.chainlock_logical_id ||
              durable_predecessor.btcc_cursor != coverage.receipt.accepted_cursor)) ||
            endpoint == nullptr || endpoint->GetBlockHash() != coverage.coverage_hash ||
            carrier == nullptr || carrier->GetBlockHash() != coverage.carrier_hash ||
            !receipt_state || *receipt_state != coverage.receipt_state ||
            !payment_state || *payment_state != coverage.payment_audit_state ||
            endpoint->pqPaymentProbationStateHash != coverage.probation_state_hash ||
            !receipt || *receipt != coverage.receipt) {
            frontier = {};
            return false;
        }
        historical_coverage_token = pq::GetHistoricalSyncBoundaryHash(
            genesis_hash, config, coverage);
        if (historical_coverage_token.IsNull()) {
            frontier = {};
            return false;
        }
    }

    const auto reset_to_floor = [&] {
        frontier.initialized = true;
        frontier.provenance_revocation_revision =
            provenance_revocation_revision;
        frontier.historical_coverage_token = historical_coverage_token;
        frontier.durable_predecessor = durable_predecessor;
        frontier.validated_through_height =
            durable_predecessor.height;
        frontier.validated_through_hash =
            durable_predecessor.block_hash;
    };
    if (!frontier.initialized) {
        reset_to_floor();
    } else {
        const bool shape_valid{
            frontier.durable_predecessor.height >= 0 &&
            frontier.validated_through_height >=
                frontier.durable_predecessor.height &&
            !frontier.durable_predecessor.block_hash.IsNull() &&
            !frontier.validated_through_hash.IsNull()};
        const CBlockIndex* active_through{
            shape_valid
                ? active_chain[frontier.validated_through_height]
                : nullptr};
        const bool through_current{
            active_through != nullptr &&
            active_through->GetBlockHash() ==
                frontier.validated_through_hash};
        const bool exact_floor{
            frontier.durable_predecessor == durable_predecessor};
        const bool same_branch_floor_advance{
            shape_valid && through_current &&
            durable_predecessor.height >
                frontier.durable_predecessor.height &&
            active_chain[frontier.durable_predecessor.height] != nullptr &&
            active_chain[frontier.durable_predecessor.height]
                    ->GetBlockHash() ==
                frontier.durable_predecessor.block_hash};
        if (!shape_valid || !through_current ||
            frontier.provenance_revocation_revision !=
                provenance_revocation_revision ||
            frontier.historical_coverage_token != historical_coverage_token ||
            target.nHeight < frontier.validated_through_height ||
            (!exact_floor && !same_branch_floor_advance)) {
            reset_to_floor();
        } else if (same_branch_floor_advance) {
            frontier.durable_predecessor = durable_predecessor;
            if (frontier.validated_through_height <
                durable_predecessor.height) {
                frontier.validated_through_height =
                    durable_predecessor.height;
                frontier.validated_through_hash =
                    durable_predecessor.block_hash;
            }
        }
    }

    std::size_t examined_this_call{0};
    for (int32_t height{frontier.validated_through_height + 1};
         height <= target.nHeight; ++height) {
        if (examined_this_call == block_budget) return false;
        ++examined_this_call;
        if (examined_blocks != std::numeric_limits<uint64_t>::max()) {
            ++examined_blocks;
        }
        const CBlockIndex* index{active_chain[height]};
        // Established PoW history supplies deferred certificate/governance
        // authorization only through this exact endpoint. It neither records
        // individual verification nor relaxes the remaining live suffix.
        const bool historically_covered{historical_coverage != nullptr &&
            height <= historical_coverage->coverage_height};
        if (index == nullptr || index->nHeight != height ||
            (index->nStatus & BLOCK_FAILED_MASK) ||
            index->IsAssumedValid() ||
            !index->IsValid(BLOCK_VALID_SCRIPTS) ||
            !HasFullReceiptIndexProvenance(*index) ||
            (!historically_covered && CSuperblock::IsValidBlockHeight(height) &&
             !(index->nStatus & BLOCK_GOVERNANCE_VALIDATED))) {
            return false;
        }

        if (pq::IsBTCCReceiptCarrierHeight(config.btcc_schedule,
                                           height)) {
            if (index->pprev == nullptr) return false;
            const auto previous_state{
                IndexedBTCCReceiptState(*index->pprev)};
            const auto current_state{IndexedBTCCReceiptState(*index)};
            const auto receipt{
                previous_state && current_state
                    ? pq::ReconstructBTCCReceipt(
                          genesis_hash, config.chainlock_schedule,
                          config.btcc_schedule,
                          config.activation_predecessor_height, *index,
                          *previous_state, *current_state,
                          index->pqBTCCReceiptLogicalId)
                    : std::optional<pq::BTCCReceipt>{}};
            if (!receipt ||
                (!receipt->IsNull() &&
                 !historically_covered &&
                 (!certificate_status ||
                  certificate_status(*receipt, *index) !=
                      BTCCReceiptCertificateStatus::VERIFIED))) {
                return false;
            }
        }

        frontier.validated_through_height = height;
        frontier.validated_through_hash = index->GetBlockHash();
    }
    return frontier.validated_through_height == target.nHeight &&
           frontier.validated_through_hash == target.GetBlockHash();
}

bool CChainLocksHandler::ShouldExtendPoWHistoricalCoverageForGovernance(
    const pq::HistoricalSyncBoundary& established,
    const pq::HistoricalSyncBoundary& selected,
    const LiveSigningValidationFrontier& frontier,
    const CChain& active_chain, uint64_t provenance_revision,
    const uint256& genesis_hash,
    const pq::ChainLockFinalityStoreConfig& config)
{
    AssertLockHeld(cs_main);
    if (!frontier.initialized ||
        frontier.provenance_revocation_revision != provenance_revision ||
        frontier.historical_coverage_token.IsNull() ||
        frontier.historical_coverage_token !=
            pq::GetHistoricalSyncBoundaryHash(genesis_hash, config, established) ||
        !selected.IsStructurallyValid() ||
        established.receipt != selected.receipt ||
        established.carrier_hash != selected.carrier_hash ||
        established.durable_prior != selected.durable_prior ||
        selected.coverage_height <= established.coverage_height ||
        frontier.validated_through_height < established.coverage_height ||
        frontier.validated_through_height >= selected.coverage_height) {
        return false;
    }
    const CBlockIndex* previous_end{active_chain[established.coverage_height]};
    const CBlockIndex* selected_end{active_chain[selected.coverage_height]};
    const CBlockIndex* validated{active_chain[frontier.validated_through_height]};
    const CBlockIndex* blocked{active_chain[frontier.validated_through_height + 1]};
    // A scan budget or an alternate witness is not a reason to move E. The
    // next block must instead prove a specific deferred historical obligation.
    return previous_end && selected_end && validated && blocked &&
        previous_end->GetBlockHash() == established.coverage_hash &&
        selected_end->GetBlockHash() == selected.coverage_hash &&
        validated->GetBlockHash() == frontier.validated_through_hash &&
        CSuperblock::IsValidBlockHeight(blocked->nHeight) &&
        !(blocked->nStatus & (BLOCK_FAILED_MASK | BLOCK_GOVERNANCE_VALIDATED)) &&
        !blocked->IsAssumedValid() && blocked->IsValid(BLOCK_VALID_SCRIPTS) &&
        HasFullReceiptIndexProvenance(*blocked);
}

bool CChainLocksHandler::IsLiveSigningValidationRevisionCurrent(
    const CurrentSigningSource& source,
    uint64_t provenance_revocation_revision) noexcept
{
    return source.provenance_revocation_revision ==
           provenance_revocation_revision;
}

std::optional<CChainLocksHandler::CurrentSigningContexts>
CChainLocksHandler::BuildCurrentSigningContexts(
    uint64_t admission_generation)
{
    if (!IsShareAdmissionGenerationCurrent(admission_generation) ||
        !m_config || !m_quorum_build_config || !m_store ||
        !m_persistence || !m_payment_audit_store) {
        return std::nullopt;
    }

    uint64_t roster_source_generation{0};
    const auto roster_cache{
        GetQuorumRosterCache(&roster_source_generation)};
    if (!roster_cache) return std::nullopt;

    const pq::ChainLockFinalityStateObservation finality{
        m_store->ObserveState()};
    const pq::DurableFinalityStateView persistence{
        m_persistence->GetFinalityState()};
    if (persistence.best != finality.best) return std::nullopt;
    if (!m_payment_audit_store->IsHealthy()) return std::nullopt;
    const auto payment_audit_checkpoint{
        m_payment_audit_store->GetPruneCheckpoint()};
    if (!m_payment_audit_store->IsHealthy()) return std::nullopt;
    const auto persisted_recovery{
        m_persistence->LoadRosterRecoveryPrecommit()};
    auto staged_recovery{persisted_recovery};
    if (staged_recovery && finality.best) return std::nullopt;
    if (!staged_recovery &&
        !RequestActiveMasternodeRecoveryChildKeyTrees(
            m_genesis_hash, {})) {
        return std::nullopt;
    }

    uint256 payment_audit_preseal_token;
    {
        LOCK(m_btcc_preseal_mutex);
        payment_audit_preseal_token = PaymentAuditPresealStateToken(
            m_payment_audit_preseal_state);
    }

    pq::ChainLockPredecessor durable_predecessor;
    CurrentChainLockBTCCSelection btcc;
    CurrentSigningSource source;
    std::optional<uint32_t> target_epoch;
    std::optional<ObjectiveRosterAuthorizationContext>
        objective_authorization;
    bool reset_path{false};
    bool staged_pending_target_mismatch{false};
    pq::RecoveryRosterAuthoritySource recovery_authority_source;
    {
        LOCK(cs_main);
        if (IsPaymentAuditPresealActive() ||
            (m_chainman.IsSnapshotActive() &&
             !m_chainman.IsSnapshotValidated())) {
            return std::nullopt;
        }
        const CBlockIndex* tip{m_chainman.ActiveTip()};
        const CChain& active_chain{m_chainman.ActiveChain()};
        if (finality.best) {
            durable_predecessor = pq::ChainLockPredecessor{
                finality.best->statement.height,
                finality.best->statement.block_hash,
                finality.best->statement.accepted_btcc_cursor};
        } else {
            const CBlockIndex* activation_predecessor{
                active_chain[m_config->activation_predecessor_height]};
            if (activation_predecessor == nullptr) return std::nullopt;
            durable_predecessor = pq::ChainLockPredecessor{
                m_config->activation_predecessor_height,
                activation_predecessor->GetBlockHash(), {}};
        }
        if (tip == nullptr) return std::nullopt;
        const auto imported{GetPoWHistoricalSyncAuthorization()};
        const auto historical{imported &&
                imported->boundary.coverage_height > durable_predecessor.height
            ? imported : nullptr};
        if (historical) {
            // The imported authority supersedes an unfinished INITIALIZE
            // attempt, not its durable journal or the actual finality floor.
            staged_recovery.reset();
            source.historical_coverage_token = pq::GetHistoricalSyncBoundaryHash(
                m_genesis_hash, *m_config, historical->boundary);
            if (source.historical_coverage_token.IsNull()) return std::nullopt;
        }
        const auto latest_window{pq::CurrentChainLockSigningWindow(
            m_config->chainlock_schedule,
            durable_predecessor.height, tip->nHeight)};
        if (!latest_window) return std::nullopt;
        std::optional<pq::ChainLockSigningWindow> window;
        if (!finality.best && !historical) {
            const auto initial_target{pq::CurrentRosterInitializationTargetHeight(
                m_config->chainlock_schedule, m_config->btcc_schedule,
                m_config->activation_predecessor_height, tip->nHeight)};
            if (!initial_target) return std::nullopt;
            if (staged_recovery &&
                staged_recovery->pending_seed.anchor_cursor.sys_height != *initial_target) {
                // A later chain-defined round supersedes even a READY attempt.
                // Its leaves remain burned; the new round uses different epochs.
                if (staged_recovery->pending_seed.anchor_cursor.sys_height > *initial_target) {
                    return std::nullopt;
                }
                staged_recovery.reset();
            }
            window = pq::ChainLockSigningWindow{
                *initial_target, durable_predecessor.height};
            reset_path = true;
        } else {
            window = latest_window;
        }
        if (!window) return std::nullopt;
        const CBlockIndex* indexed_target{
            active_chain[window->target_height]};
        const CBlockIndex* declared_predecessor{
            active_chain[window->declared_predecessor_height]};
        if (indexed_target == nullptr || declared_predecessor == nullptr) {
            return std::nullopt;
        }
        if (staged_recovery &&
            (staged_recovery->pending_seed.anchor_cursor.sys_height !=
                 indexed_target->nHeight ||
             staged_recovery->pending_seed.anchor_cursor.sys_hash !=
                 indexed_target->GetBlockHash() ||
             staged_recovery->pending_seed.anchor_cursor.btc_hash !=
                 indexed_target->btcpPrevCommitment)) {
            if (staged_recovery->pending_seed.state !=
                    pq::RosterBeaconState::PENDING ||
                staged_recovery->pending_seed.anchor_cursor.sys_height !=
                    indexed_target->nHeight) {
                return std::nullopt;
            }
            staged_pending_target_mismatch = true;
        }
        if (durable_predecessor.height >= 0) {
            const CBlockIndex* predecessor_index{
                active_chain[durable_predecessor.height]};
            if (predecessor_index == nullptr ||
                predecessor_index->GetBlockHash() !=
                    durable_predecessor.block_hash) {
                return std::nullopt;
            }
        } else if (!durable_predecessor.block_hash.IsNull()) {
            return std::nullopt;
        }
        const uint64_t provenance_revocation_revision{
            m_chainman.GetPQProvenanceRevocationRevision()};
        const uint256 live_source_token{LiveBTCCCertificateSourceToken(
            provenance_revocation_revision, durable_predecessor,
            indexed_target->nHeight, indexed_target->GetBlockHash())};
        const auto certificate_status = [this, live_source_token](
            const pq::BTCCReceipt& receipt,
            const CBlockIndex& carrier)
            EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            const auto status{
                CheckBTCCReceiptCertificate(receipt, carrier)};
            if (status == BTCCReceiptCertificateStatus::VERIFIED) {
                ClearNeededBTCCCertificate(
                    receipt.chainlock_logical_id);
            } else if (status ==
                       BTCCReceiptCertificateStatus::MISSING) {
                NoteNeededBTCCCertificate(
                    NeededBTCCCertificateSource::LIVE_FRONTIER,
                    receipt.chainlock_logical_id, live_source_token);
            }
            return status;
        };
        if (!AdvanceLiveSigningValidationFrontier(
                m_live_signing_validation_frontier, active_chain,
                *indexed_target, durable_predecessor, *m_config,
                m_genesis_hash, provenance_revocation_revision,
                certificate_status,
                m_live_signing_validation_examined_blocks,
                HistoricalIndexValidationCache::BLOCK_BUDGET,
                historical ? &historical->boundary : nullptr)) {
            return std::nullopt;
        }
        ClearNeededBTCCCertificate(
            NeededBTCCCertificateSource::LIVE_FRONTIER,
            live_source_token);
        if (!HasExactLiveSigningTargetEndpoint(*indexed_target)) {
            return std::nullopt;
        }
        const auto selected{SelectCurrentBTCCWithVerifiedInitializationReceipt(
            *indexed_target,
            finality.best ? &*finality.best : nullptr)};
        if (!selected) return std::nullopt;
        btcc = *selected;
        const auto indexed_receipt_state{
            IndexedBTCCReceiptState(*indexed_target)};
        if (!indexed_receipt_state) return std::nullopt;
        const auto indexed_payment_audit_state{
            IndexedPaymentAuditReceiptState(*indexed_target)};
        if (!indexed_payment_audit_state ||
            indexed_target->pqPaymentProbationStateHash.IsNull()) {
            return std::nullopt;
        }
        target_epoch = pq::EpochForHeight(
            m_config->chainlock_schedule, indexed_target->nHeight);
        if (!target_epoch) return std::nullopt;
        if (finality.best || historical) {
            objective_authorization =
                ResolveObjectiveRosterAuthorizationContext(*indexed_target);
            if (!objective_authorization ||
                !objective_authorization->base ||
                !objective_authorization->recovery_source ||
                objective_authorization->mode ==
                    pq::ObjectiveRosterAuthorizationMode::PAUSE) {
                return std::nullopt;
            }
            reset_path = objective_authorization->mode ==
                pq::ObjectiveRosterAuthorizationMode::RECOVER;
        }

        source.admission_generation = admission_generation;
        source.finality_store_revision = finality.state_revision;
        source.roster_source_generation = roster_source_generation;
        source.persistence_certificate_revision =
            persistence.certificate_revision;
        source.provenance_revocation_revision =
            provenance_revocation_revision;
        const uint256 recovery_token{persisted_recovery
            ? RosterRecoveryPrecommitToken(
                  m_genesis_hash, *persisted_recovery)
            : uint256{}};
        if (persisted_recovery && recovery_token.IsNull()) {
            return std::nullopt;
        }
        source.mutable_signing_context_token =
            MutableSigningContextToken(
                PaymentAuditCheckpointToken(payment_audit_checkpoint),
                recovery_token);
        source.staged_recovery = staged_recovery.has_value();
        source.durable_predecessor = durable_predecessor;
        source.window = *window;
        source.target_hash = indexed_target->GetBlockHash();
        source.declared_predecessor_hash =
            declared_predecessor->GetBlockHash();
        source.payment_audit_preseal_token =
            payment_audit_preseal_token;
        source.btcc_receipt_state = *indexed_receipt_state;
        source.payment_audit_receipt_state =
            *indexed_payment_audit_state;
        source.payment_probation_state_hash =
            indexed_target->pqPaymentProbationStateHash;
        if (objective_authorization) {
            source.objective_authorization_base =
                objective_authorization->base->metadata.AuthorizationBase();
        }
        source.has_durable_chainlock = finality.best.has_value();
        source.outage_recovery = objective_authorization.has_value() && reset_path;
    }

    if (objective_authorization) {
        recovery_authority_source =
            *objective_authorization->recovery_source;
    } else if (staged_recovery &&
               staged_recovery->pending_seed.IsReady()) {
        recovery_authority_source.normal_beacon =
            staged_recovery->pending_seed;
    }
    const bool requires_recovery_authority_source{
        objective_authorization.has_value() ||
        (staged_recovery && staged_recovery->pending_seed.IsReady())};
    if ((requires_recovery_authority_source &&
         recovery_authority_source.IsNull()) ||
        (!recovery_authority_source.IsNull() &&
         !recovery_authority_source.IsStructurallyValid())) {
        return std::nullopt;
    }

    CurrentSigningContexts contexts;
    contexts.source = std::move(source);
    std::array<pq::RosterAuthorizationVerificationContext,
               CurrentSigningContexts::MAX_VARIANTS> authorizations;
    for (auto& authorization : authorizations) {
        authorization.reset_policy =
            MakeRosterResetVerificationPolicy(*m_config);
    }
    const auto make_statement = [&](const pq::BTCCursor& accepted,
                                    pq::BTCCAdvance advance) {
        pq::ChainLockStatement statement;
        statement.height = contexts.source.window.target_height;
        statement.block_hash = contexts.source.target_hash;
        statement.previous_chainlock_height =
            contexts.source.window.declared_predecessor_height;
        statement.previous_chainlock_hash =
            contexts.source.declared_predecessor_hash;
        statement.previous_btcc_cursor = btcc.previous_cursor;
        statement.accepted_btcc_cursor = accepted;
        statement.btcc_advance = advance;
        statement.btcc_receipt_state = contexts.source.btcc_receipt_state;
        statement.payment_audit_receipt_state =
            contexts.source.payment_audit_receipt_state;
        statement.payment_probation_state_hash =
            contexts.source.payment_probation_state_hash;
        if (!recovery_authority_source.IsNull()) {
            statement.roster_beacons.active
                .recovery_authority_source =
                recovery_authority_source;
        }
        return statement;
    };

    const auto append_normal = [&](pq::ChainLockStatement statement) {
        if (!objective_authorization ||
            objective_authorization->mode !=
                pq::ObjectiveRosterAuthorizationMode::NORMAL ||
            !objective_authorization->base ||
            contexts.count >= CurrentSigningContexts::MAX_VARIANTS) {
            return false;
        }
        const auto& authorization_base{
            objective_authorization->base->metadata};
        statement.roster_authorization_base =
            authorization_base.AuthorizationBase();
        const auto& previous_window{
            authorization_base.statement.roster_beacons};
        const uint32_t previous_epoch{
            previous_window.active.seeds.back().epoch};
        pq::RosterAuthorizationTransitionKind requested{
            pq::RosterAuthorizationTransitionKind::KEEP};
        if (previous_epoch != *target_epoch) {
            requested = pq::RosterAuthorizationTransitionKind::ROTATE;
        } else if (previous_window.next.state ==
                   pq::RosterBeaconState::PENDING) {
            requested = pq::RosterAuthorizationTransitionKind::REVEAL;
        } else if (previous_window.next.state ==
                       pq::RosterBeaconState::EMPTY &&
                   statement.btcc_advance == pq::BTCCAdvance::ADVANCE) {
            requested = pq::RosterAuthorizationTransitionKind::OBSERVE;
        }

        auto input{BuildNormalRosterAuthorizationInput(
            statement, authorization_base, requested,
            RosterBeaconEvidence::SIGNER_POLICY)};
        auto decision{input
            ? pq::DeriveNormalRosterAuthorizationDecision(
                  m_genesis_hash, *input)
            : std::optional<pq::NormalRosterAuthorizationDecision>{}};
        if ((!decision || decision->transition.kind != requested) &&
            requested ==
                pq::RosterAuthorizationTransitionKind::REVEAL) {
            requested = pq::RosterAuthorizationTransitionKind::KEEP;
            input = BuildNormalRosterAuthorizationInput(
                statement, authorization_base, requested,
                RosterBeaconEvidence::SIGNER_POLICY);
            decision = input
                ? pq::DeriveNormalRosterAuthorizationDecision(
                      m_genesis_hash, *input)
                : std::optional<
                      pq::NormalRosterAuthorizationDecision>{};
        }
        if (!input || !decision) return false;
        statement.roster_transition = decision->transition.kind;
        statement.roster_beacons = decision->transition.new_window;
        statement.roster_authorization_state_hash =
            decision->state_hash;

        auto& authorization{authorizations[contexts.count]};
        authorization.admission =
            pq::RosterAuthorizationAdmission::LIVE;
        authorization.predecessor_height =
            statement.previous_chainlock_height;
        authorization.predecessor_block_hash =
            statement.previous_chainlock_hash;
        authorization.authorization_base =
            statement.roster_authorization_base;
        authorization.previous = input->previous;
        authorization.normal_input = std::move(*input);
        contexts.statements[contexts.count++] = std::move(statement);
        return true;
    };

    if (!reset_path) {
        (void)append_normal(make_statement(btcc.selected.cursor,
                                           btcc.selected.advance));
    }

    const bool allow_keep_variant{
        btcc.selected.advance == pq::BTCCAdvance::ADVANCE &&
        (pq::IsDurableBTCCursorMonotonic(
             durable_predecessor.btcc_cursor,
             btcc.previous_cursor) ||
         btcc.cursor_reconciliation.has_value())};
    if (!reset_path && allow_keep_variant) {
        (void)append_normal(make_statement(
            btcc.previous_cursor, pq::BTCCAdvance::KEEP));
    }

    if (reset_path) {
        const CBlockIndex* recovery_target{nullptr};
        {
            LOCK(cs_main);
            recovery_target = m_chainman.m_blockman.LookupBlockIndex(
                contexts.source.target_hash);
            if (recovery_target == nullptr ||
                recovery_target->nHeight !=
                    contexts.source.window.target_height) {
                return std::nullopt;
            }
        }
        if (*target_epoch < pq::ACTIVE_QUORUMS - 1 ||
            *target_epoch % pq::ACTIVE_QUORUMS !=
                pq::ACTIVE_QUORUMS - 1) {
            return std::nullopt;
        }
        const bool outage_recovery{contexts.source.outage_recovery};
        if (outage_recovery) {
            if (staged_recovery || !objective_authorization ||
                objective_authorization->mode !=
                    pq::ObjectiveRosterAuthorizationMode::RECOVER ||
                !objective_authorization->base ||
                recovery_authority_source.IsNull()) {
                return std::nullopt;
            }
            const auto& authorization_base{
                objective_authorization->base->metadata};
            const auto reset_window{pq::MakeRecoveryRosterBeaconWindow(
                recovery_authority_source,
                *target_epoch)};
            if (!reset_window) return std::nullopt;

            pq::RosterAuthorizationTransition transition;
            transition.kind =
                pq::RosterAuthorizationTransitionKind::RECOVER;
            transition.target_height =
                contexts.source.window.target_height;
            transition.target_block_hash = contexts.source.target_hash;
            transition.predecessor_height =
                contexts.source.window.declared_predecessor_height;
            transition.predecessor_block_hash =
                contexts.source.declared_predecessor_hash;
            transition.authorization_base =
                authorization_base.AuthorizationBase();
            transition.previous = pq::RosterAuthorizationPriorState{
                authorization_base.statement
                    .roster_authorization_state_hash,
                authorization_base.statement.roster_beacons};
            transition.new_window = *reset_window;
            const auto state_hash{pq::GetRosterAuthorizationStateHash(
                m_genesis_hash, transition)};
            if (!state_hash) return std::nullopt;

            auto statement{make_statement(
                btcc.previous_cursor, pq::BTCCAdvance::KEEP)};
            statement.roster_transition = transition.kind;
            statement.roster_beacons = transition.new_window;
            statement.roster_authorization_state_hash = *state_hash;
            statement.roster_authorization_base =
                transition.authorization_base;
            auto& authorization{authorizations[contexts.count]};
            authorization.admission =
                pq::RosterAuthorizationAdmission::RECOVER;
            authorization.predecessor_height =
                statement.previous_chainlock_height;
            authorization.predecessor_block_hash =
                statement.previous_chainlock_hash;
            authorization.authorization_base =
                statement.roster_authorization_base;
            authorization.previous = transition.previous;
            authorization.m_pow_refresh = objective_authorization->refresh_authority;
            contexts.statements[contexts.count++] =
                std::move(statement);
        } else {
        if (!staged_recovery) {
            const pq::BTCCursor anchor_cursor{btcc.selected.cursor};
            if (btcc.selected.advance != pq::BTCCAdvance::ADVANCE ||
                anchor_cursor.IsNull() ||
                anchor_cursor.sys_height !=
                    contexts.source.window.target_height ||
                anchor_cursor.sys_hash != contexts.source.target_hash) {
                return std::nullopt;
            }
            std::string reason;
            if (!pq::IsBTCHeaderPolicyEnabled() ||
                !m_chainman.ActiveChainstate().CheckBTCHeaderNodeHealth(
                    /*recover=*/true, reason)) {
                return std::nullopt;
            }
            auto btc_config{pq::GetConfiguredBTCHeaderPolicy(reason)};
            if (!btc_config) return std::nullopt;
            btc_config->max_lag_blocks =
                pq::ROSTER_BEACON_MAX_ANCHOR_BTC_LAG;
            std::optional<uint256> previous_btc_hash;
            if (!durable_predecessor.btcc_cursor.IsNull()) {
                previous_btc_hash =
                    durable_predecessor.btcc_cursor.btc_hash;
            }
            const auto anchor{btc_config->IsValid()
                ? pq::MakeConfiguredBTCHeaderPolicy().CheckCandidate(
                      *btc_config, anchor_cursor.btc_hash,
                      previous_btc_hash,
                      GetTime(), reason)
                : std::optional<pq::BTCHeaderPolicyResult>{}};
            if (!anchor || anchor->btc_hash != anchor_cursor.btc_hash ||
                anchor->btc_height < 0) {
                return std::nullopt;
            }
            pq::RosterBeaconSeed pending;
            pending.anchor_kind = pq::RosterBeaconAnchorKind::NORMAL;
            pending.state = pq::RosterBeaconState::PENDING;
            pending.epoch = *target_epoch;
            pending.anchor_cursor = anchor_cursor;
            pending.anchor_btc_height = anchor->btc_height;
            pq::RosterRecoveryPrecommit precommit;
            precommit.pending_seed = std::move(pending);
            const bool persisted{
                m_chainman.ActiveChainstate().RunWithStableActiveChain([&] {
                    {
                        LOCK(cs_main);
                        const auto* tip{m_chainman.ActiveTip()};
                        const auto current{tip
                            ? pq::CurrentRosterInitializationTargetHeight(
                                  m_config->chainlock_schedule,
                                  m_config->btcc_schedule,
                                  m_config->activation_predecessor_height,
                                  tip->nHeight)
                            : std::optional<int32_t>{}};
                        const auto* target{current
                            ? m_chainman.ActiveChain()[*current] : nullptr};
                        if (!target || *current != anchor_cursor.sys_height ||
                            target->GetBlockHash() != anchor_cursor.sys_hash ||
                            target->btcpPrevCommitment != anchor_cursor.btc_hash) {
                            return false;
                        }
                    }
                    return persisted_recovery
                        ? m_persistence->AdvanceRosterRecoveryPrecommit(
                              *persisted_recovery, precommit)
                        : m_persistence->PersistRosterRecoveryPrecommit(precommit);
                })};
            if (!persisted) {
                return std::nullopt;
            }
            (void)RequestActiveMasternodeRecoveryChildKeyTrees(
                m_genesis_hash, {});
            return std::nullopt;
        }
        const auto& staged{*staged_recovery};
        if (staged_pending_target_mismatch) {
            const pq::BTCCursor replacement_cursor{btcc.selected.cursor};
            if (staged.pending_seed.state !=
                    pq::RosterBeaconState::PENDING ||
                btcc.selected.advance != pq::BTCCAdvance::ADVANCE ||
                replacement_cursor.IsNull() ||
                replacement_cursor.sys_height !=
                    contexts.source.window.target_height ||
                replacement_cursor.sys_hash != contexts.source.target_hash) {
                return std::nullopt;
            }

            std::string reason;
            if (!pq::IsBTCHeaderPolicyEnabled() ||
                !m_chainman.ActiveChainstate().CheckBTCHeaderNodeHealth(
                    /*recover=*/true, reason)) {
                return std::nullopt;
            }
            auto btc_config{pq::GetConfiguredBTCHeaderPolicy(reason)};
            if (!btc_config) return std::nullopt;
            btc_config->max_lag_blocks =
                pq::ROSTER_BEACON_MAX_ANCHOR_BTC_LAG;
            std::optional<uint256> previous_btc_hash;
            if (!durable_predecessor.btcc_cursor.IsNull()) {
                previous_btc_hash =
                    durable_predecessor.btcc_cursor.btc_hash;
            }
            auto replacement{staged};
            replacement.pending_seed.epoch = *target_epoch;
            replacement.pending_seed.anchor_cursor = replacement_cursor;
            const auto anchor{btc_config->IsValid()
                ? pq::MakeConfiguredBTCHeaderPolicy().CheckCandidate(
                      *btc_config, replacement_cursor.btc_hash,
                      previous_btc_hash, GetTime(), reason)
                : std::optional<pq::BTCHeaderPolicyResult>{}};
            if (!anchor ||
                anchor->btc_hash != replacement_cursor.btc_hash ||
                anchor->btc_height < 0) {
                return std::nullopt;
            }

            replacement.pending_seed.anchor_btc_height =
                anchor->btc_height;
            const bool replaced{
                m_chainman.ActiveChainstate().RunWithStableActiveChain(
                    [&] {
                        {
                            LOCK(cs_main);
                            const CBlockIndex* active_target{
                                m_chainman.ActiveChain()[
                                    replacement_cursor.sys_height]};
                            if (active_target == nullptr ||
                                active_target->GetBlockHash() !=
                                    replacement_cursor.sys_hash ||
                                active_target->btcpPrevCommitment !=
                                    replacement_cursor.btc_hash) {
                                return false;
                            }
                        }
                        return m_persistence
                            ->ReplaceRosterRecoveryPrecommit(
                                staged, replacement);
                    })};
            if (!replaced) return std::nullopt;
            (void)RequestActiveMasternodeRecoveryChildKeyTrees(
                m_genesis_hash, {});
            // Rebuild from the newly fsynced source generation before any
            // one-time signing leaf can be consumed.
            return std::nullopt;
        }
        if (staged.pending_seed.epoch != *target_epoch ||
            btcc.selected.advance != pq::BTCCAdvance::ADVANCE ||
            btcc.selected.cursor != staged.pending_seed.anchor_cursor) {
            return std::nullopt;
        }
        {
            LOCK(cs_main);
            const CBlockIndex* target{m_chainman.m_blockman.LookupBlockIndex(
                contexts.source.target_hash)};
            if (target == nullptr ||
                target->nHeight != contexts.source.window.target_height ||
                target->nHeight !=
                    staged.pending_seed.anchor_cursor.sys_height ||
                target->GetBlockHash() !=
                    staged.pending_seed.anchor_cursor.sys_hash ||
                target->btcpPrevCommitment !=
                    staged.pending_seed.anchor_cursor.btc_hash) {
                return std::nullopt;
            }
        }
        std::string reason;
        if (!pq::IsBTCHeaderPolicyEnabled() ||
            !m_chainman.ActiveChainstate().CheckBTCHeaderNodeHealth(
                /*recover=*/true, reason)) {
            return std::nullopt;
        }
        const auto btc_config{pq::GetConfiguredBTCHeaderPolicy(reason)};
        const auto range{btc_config
            ? pq::MakeConfiguredBTCHeaderPolicy()
                  .CheckPaymentAuditActiveRange(
                      *btc_config,
                      staged.pending_seed.anchor_cursor.btc_hash,
                      GetTime(), reason)
            : std::optional<pq::BTCHeaderActiveRange>{}};
        const auto future_height{staged.pending_seed.FutureBTCHeight()};
        if (!range || !future_height ||
            range->anchor_hash !=
                staged.pending_seed.anchor_cursor.btc_hash ||
            range->anchor_height != staged.pending_seed.anchor_btc_height ||
            range->future_height != *future_height ||
            range->future_hash.IsNull()) {
            return std::nullopt;
        }

        if (staged.pending_seed.state ==
            pq::RosterBeaconState::PENDING) {
            auto resolved{staged};
            resolved.pending_seed.state = pq::RosterBeaconState::READY;
            resolved.pending_seed.future_btc_hash = range->future_hash;
            if (!DoesStagedRosterSeedAuthorizeReady(
                    staged.pending_seed, resolved.pending_seed)) {
                return std::nullopt;
            }
            const bool persisted_ready{
                m_chainman.ActiveChainstate().RunWithStableActiveChain(
                    [&] {
                        {
                            LOCK(cs_main);
                            const CBlockIndex* active_target{
                                m_chainman.ActiveChain()[
                                    staged.pending_seed.anchor_cursor
                                        .sys_height]};
                            if (active_target == nullptr ||
                                active_target->GetBlockHash() !=
                                    staged.pending_seed.anchor_cursor
                                        .sys_hash ||
                                active_target->btcpPrevCommitment !=
                                    staged.pending_seed.anchor_cursor
                                        .btc_hash) {
                                return false;
                            }
                        }
                        return m_persistence
                            ->PersistRosterRecoveryPrecommit(resolved);
                    })};
            if (!persisted_ready) return std::nullopt;
            // The READY hash must be a distinct fsynced source generation.
            // A later pass rebuilds every roster and source token from it
            // before any one-time leaf can be consumed.
            return std::nullopt;
        }
        if (!staged.pending_seed.IsReady() ||
            staged.pending_seed.future_btc_hash != range->future_hash) {
            return std::nullopt;
        }
        if (recovery_authority_source.IsNull()) {
            return std::nullopt;
        }

        pq::RosterBeaconWindow reset_window;
        const uint32_t oldest_epoch{
            *target_epoch - static_cast<uint32_t>(
                                pq::ACTIVE_QUORUMS - 1)};
        for (std::size_t slot{0}; slot < pq::ACTIVE_QUORUMS; ++slot) {
            auto seed{staged.pending_seed};
            seed.epoch = oldest_epoch + static_cast<uint32_t>(slot);
            reset_window.active.seeds[slot] = std::move(seed);
        }
        reset_window.active.recovery_authority_source =
            recovery_authority_source;
        reset_window.next.epoch = *target_epoch + 1;
        if (!pq::IsInitialNormalRosterBeaconWindow(reset_window)) {
            return std::nullopt;
        }
        pq::RosterAuthorizationTransition transition;
        transition.kind =
            pq::RosterAuthorizationTransitionKind::INITIALIZE;
        transition.target_height = contexts.source.window.target_height;
        transition.target_block_hash = contexts.source.target_hash;
        transition.predecessor_height =
            contexts.source.window.declared_predecessor_height;
        transition.predecessor_block_hash =
            contexts.source.declared_predecessor_hash;
        transition.new_window = reset_window;
        const auto state_hash{pq::GetRosterAuthorizationStateHash(
            m_genesis_hash, transition)};
        if (!state_hash) return std::nullopt;

        const auto append_reset = [&](pq::ChainLockStatement statement) {
            if (contexts.count >= CurrentSigningContexts::MAX_VARIANTS) {
                return false;
            }
            statement.roster_transition = transition.kind;
            statement.roster_beacons = transition.new_window;
            statement.roster_authorization_state_hash = *state_hash;
            statement.roster_authorization_base =
                transition.authorization_base;
            auto& authorization{authorizations[contexts.count]};
            authorization.admission =
                pq::RosterAuthorizationAdmission::INITIALIZE;
            authorization.predecessor_height =
                statement.previous_chainlock_height;
            authorization.predecessor_block_hash =
                statement.previous_chainlock_hash;
            authorization.authorization_base =
                statement.roster_authorization_base;
            contexts.statements[contexts.count++] =
                std::move(statement);
            return true;
        };
        (void)append_reset(make_statement(btcc.selected.cursor,
                                          btcc.selected.advance));
        }
    }

    if (contexts.count == 0) return std::nullopt;
    const auto& active_beacons{
        contexts.statements[0].roster_beacons.active};
    for (std::size_t i{1}; i < contexts.count; ++i) {
        if (contexts.statements[i].roster_beacons.active !=
            active_beacons) {
            return std::nullopt;
        }
    }
    pq::QuorumBuildError build_error{pq::QuorumBuildError::NONE};
    {
        LOCK(cs_main);
        const CBlockIndex* target{m_chainman.m_blockman.LookupBlockIndex(
            contexts.source.target_hash)};
        if (target == nullptr ||
            target->nHeight != contexts.source.window.target_height) {
            return std::nullopt;
        }
        contexts.roster_set = roster_cache->GetVerifiedActive(
            target->nHeight, *target, active_beacons, &build_error);
    }
    if (!contexts.roster_set) return std::nullopt;
    std::vector<pq::FrozenChildRootRecord> reset_child_roots;
    if (reset_path) {
        uint256 local_pro_tx_hash;
        uint32_t local_key_version{0};
        pq::GlobalPublicKey local_global_key{};
        CService local_service;
        if (GetActiveMasternodeIdentity(
                local_pro_tx_hash, local_key_version,
                local_global_key, local_service)) {
            reset_child_roots.reserve(pq::ACTIVE_QUORUMS);
            for (const auto& roster : contexts.roster_set->Rosters()) {
                for (const auto& member : roster.members) {
                    if (member.pro_tx_hash == local_pro_tx_hash &&
                        member.eligible && member.child_root) {
                        reset_child_roots.push_back(*member.child_root);
                        break;
                    }
                }
            }
        }
    }
    if (!RequestActiveMasternodeRecoveryChildKeyTrees(
            m_genesis_hash, reset_child_roots)) {
        return std::nullopt;
    }
    const auto descriptors{Descriptors(contexts.roster_set->Rosters())};
    for (std::size_t i{0}; i < contexts.count; ++i) {
        auto& statement{contexts.statements[i]};
        statement.quorum_context_hash = pq::GetQuorumContextHash(
            m_genesis_hash, statement.height, statement.block_hash,
            descriptors);
        if (!statement.IsStructurallyValid()) return std::nullopt;
        pq::ChainLockVerificationError verification_error{
            pq::ChainLockVerificationError::NONE};
        contexts.prepared_contexts[i] =
            pq::PreparedChainLockContext::Create(
                m_config->chainlock_schedule, statement,
                contexts.roster_set, authorizations[i],
                &verification_error);
        if (!contexts.prepared_contexts[i]) return std::nullopt;
    }
    if (!IsCurrentSigningSource(contexts.source)) return std::nullopt;
    return contexts;
}

bool CChainLocksHandler::IsCurrentSigningSource(
    const CurrentSigningSource& source) const
{
    if (!IsShareAdmissionGenerationCurrent(source.admission_generation) ||
        !m_config || !m_store || !m_persistence ||
        !m_payment_audit_store ||
        source.window.target_height < 0 || source.target_hash.IsNull()) {
        return false;
    }

    const auto finality{m_store->ObserveState()};
    const auto durable{m_persistence->GetFinalityState()};
    if (!m_payment_audit_store->IsHealthy()) return false;
    const auto payment_audit_checkpoint{
        m_payment_audit_store->GetPruneCheckpoint()};
    if (!m_payment_audit_store->IsHealthy()) return false;
    const auto recovery_precommit{
        m_persistence->LoadRosterRecoveryPrecommit()};
    const uint256 recovery_precommit_token{recovery_precommit
        ? RosterRecoveryPrecommitToken(
              m_genesis_hash, *recovery_precommit)
        : uint256{}};
    const uint256 mutable_signing_context_token{
        MutableSigningContextToken(
            PaymentAuditCheckpointToken(payment_audit_checkpoint),
            recovery_precommit_token)};
    uint256 payment_audit_preseal_token;
    {
        LOCK(m_btcc_preseal_mutex);
        payment_audit_preseal_token = PaymentAuditPresealStateToken(
            m_payment_audit_preseal_state);
    }
    const bool predecessor_shape_valid{
        finality.best
            ? source.durable_predecessor == pq::ChainLockPredecessor{
                  finality.best->statement.height,
                  finality.best->statement.block_hash,
                  finality.best->statement.accepted_btcc_cursor}
            : source.durable_predecessor.height ==
                      m_config->activation_predecessor_height &&
                  !source.durable_predecessor.block_hash.IsNull() &&
                  source.durable_predecessor.btcc_cursor.IsNull()};
    const bool uses_historical_coverage{!source.historical_coverage_token.IsNull()};
    if (finality.state_revision != source.finality_store_revision ||
        durable.certificate_revision !=
            source.persistence_certificate_revision ||
        durable.best != finality.best || !predecessor_shape_valid ||
        source.has_durable_chainlock != finality.best.has_value() ||
        (source.outage_recovery &&
         (source.staged_recovery ||
          (!source.has_durable_chainlock && !uses_historical_coverage))) ||
        mutable_signing_context_token !=
            source.mutable_signing_context_token ||
        source.staged_recovery !=
            (recovery_precommit.has_value() && !uses_historical_coverage) ||
        payment_audit_preseal_token !=
            source.payment_audit_preseal_token ||
        !IsQuorumRosterSourceGenerationCurrent(
            source.roster_source_generation)) {
        return false;
    }

    const auto branch_is_current = [&]() {
        LOCK(cs_main);
        if (uses_historical_coverage) {
            const auto historical{GetPoWHistoricalSyncAuthorization()};
            if (!historical ||
                historical->boundary.coverage_height <=
                    source.durable_predecessor.height ||
                historical->boundary.coverage_height >= source.window.target_height ||
                pq::GetHistoricalSyncBoundaryHash(
                    m_genesis_hash, *m_config, historical->boundary) !=
                    source.historical_coverage_token) {
                return false;
            }
        }
        const CBlockIndex* tip{m_chainman.ActiveTip()};
        const auto window = [&]() {
            if (tip == nullptr) {
                return std::optional<pq::ChainLockSigningWindow>{};
            }
            if (!source.staged_recovery) {
                return pq::CurrentChainLockSigningWindow(
                    m_config->chainlock_schedule,
                    source.durable_predecessor.height, tip->nHeight);
            }
            return recovery_precommit ? StagedRecoverySigningWindow(
                                            m_config->chainlock_schedule,
                                            m_config->btcc_schedule, *recovery_precommit,
                                            source.durable_predecessor.height, tip->nHeight) :
                                        std::optional<pq::ChainLockSigningWindow>{};
        }();
        const CChain& active_chain{m_chainman.ActiveChain()};
        const CBlockIndex* target{
            tip != nullptr && tip->nHeight >= source.window.target_height
                ? active_chain[source.window.target_height]
                : nullptr};
        const CBlockIndex* declared_predecessor{
            target == nullptr
                ? nullptr
                : active_chain[
                      source.window.declared_predecessor_height]};
        const CBlockIndex* durable_index{
            target != nullptr && source.durable_predecessor.height >= 0
                ? active_chain[source.durable_predecessor.height]
                : nullptr};
        const auto receipt_state{target == nullptr
            ? std::optional<pq::BTCCReceiptState>{}
            : IndexedBTCCReceiptState(*target)};
        const auto payment_audit_state{target == nullptr
            ? std::optional<pq::PaymentAuditReceiptState>{}
            : IndexedPaymentAuditReceiptState(*target)};
        const auto objective{target != nullptr &&
                (source.has_durable_chainlock || uses_historical_coverage)
            ? ResolveObjectiveRosterAuthorizationContext(*target)
            : std::optional<ObjectiveRosterAuthorizationContext>{}};
        const bool objective_current{
            !source.has_durable_chainlock && !uses_historical_coverage
                ? source.objective_authorization_base.IsNull()
                : objective && objective->base &&
                      objective->base->metadata.AuthorizationBase() ==
                          source.objective_authorization_base &&
                      objective->mode ==
                          (source.outage_recovery
                               ? pq::ObjectiveRosterAuthorizationMode::RECOVER
                               : pq::ObjectiveRosterAuthorizationMode::NORMAL)};
        const bool durable_branch{
            source.durable_predecessor.height >= 0
                ? durable_index != nullptr &&
                      durable_index->GetBlockHash() ==
                          source.durable_predecessor.block_hash
                : source.durable_predecessor.block_hash.IsNull()};
        return
            !(m_chainman.IsSnapshotActive() &&
              !m_chainman.IsSnapshotValidated()) &&
            !IsPaymentAuditPresealActive() &&
            IsLiveSigningValidationRevisionCurrent(
                source,
                m_chainman.GetPQProvenanceRevocationRevision()) &&
            window && *window == source.window && target != nullptr &&
            target->GetBlockHash() == source.target_hash &&
            declared_predecessor != nullptr &&
            declared_predecessor->GetBlockHash() ==
                source.declared_predecessor_hash &&
            durable_branch &&
            objective_current &&
            HasExactLiveSigningTargetEndpoint(*target) &&
            receipt_state &&
            *receipt_state == source.btcc_receipt_state &&
            payment_audit_state &&
            *payment_audit_state ==
                source.payment_audit_receipt_state &&
            target->pqPaymentProbationStateHash ==
                source.payment_probation_state_hash;
    };
    if (!branch_is_current()) return false;

    // These observations bracket the chain-index check. A source is usable
    // only when every independently synchronized input remained unchanged.
    const auto finality_after{m_store->ObserveState()};
    const auto durable_after{m_persistence->GetFinalityState()};
    if (!m_payment_audit_store->IsHealthy()) return false;
    const auto payment_audit_checkpoint_after{
        m_payment_audit_store->GetPruneCheckpoint()};
    const auto recovery_precommit_after{
        m_persistence->LoadRosterRecoveryPrecommit()};
    const uint256 recovery_precommit_token_after{
        recovery_precommit_after
            ? RosterRecoveryPrecommitToken(
                  m_genesis_hash, *recovery_precommit_after)
            : uint256{}};
    const uint256 mutable_signing_context_token_after{
        MutableSigningContextToken(
            PaymentAuditCheckpointToken(
                payment_audit_checkpoint_after),
            recovery_precommit_token_after)};
    uint256 payment_audit_preseal_after;
    {
        LOCK(m_btcc_preseal_mutex);
        payment_audit_preseal_after = PaymentAuditPresealStateToken(
            m_payment_audit_preseal_state);
    }
    return IsShareAdmissionGenerationCurrent(source.admission_generation) &&
           finality_after == finality && durable_after == durable &&
           m_payment_audit_store->IsHealthy() &&
           payment_audit_checkpoint_after ==
               payment_audit_checkpoint &&
           mutable_signing_context_token_after ==
               mutable_signing_context_token &&
           payment_audit_preseal_after ==
               payment_audit_preseal_token &&
           IsQuorumRosterSourceGenerationCurrent(
               source.roster_source_generation) &&
           (!uses_historical_coverage || branch_is_current());
}

bool CChainLocksHandler::CheckBTCHeaderSigningPolicy(
    const pq::ChainLockStatement& statement)
{
    if (!m_config || !statement.IsStructurallyValid()) return false;
    if (!pq::IsBTCHeaderPolicyEnabled()) {
        return true;
    }
    if (statement.btcc_advance != pq::BTCCAdvance::KEEP &&
        statement.btcc_advance != pq::BTCCAdvance::ADVANCE) {
        return false;
    }

    const uint256 statement_id{
        pq::GetLogicalChainLockId(m_genesis_hash, statement)};
    const auto deny = [&](const std::string& reason) {
        bool log_rejection{false};
        {
            LOCK(m_btc_header_policy_mutex);
            log_rejection = m_btc_header_policy_last_denied != statement_id ||
                            m_btc_header_policy_last_reason != reason;
            m_btc_header_policy_last_denied = statement_id;
            m_btc_header_policy_last_reason = reason;
        }
        if (log_rejection) {
            LogPrint(BCLog::CHAINLOCKS,
                     "CChainLocksHandler::%s -- refusing roster/BTCC share "
                     "at height %d: %s\n",
                     __func__, statement.height, reason);
        }
        return false;
    };
    const auto accept = [&] {
        LOCK(m_btc_header_policy_mutex);
        m_btc_header_policy_last_denied.reset();
        m_btc_header_policy_last_reason.clear();
        return true;
    };

    if (statement.btcc_advance == pq::BTCCAdvance::ADVANCE) {
        if (statement.accepted_btcc_cursor.IsNull()) return false;
        // Do not trust the statement's serialized cursor in isolation.
        // Re-derive the source and exact indexed BTCPREV before consulting
        // this sentry's independent Bitcoin view.
        LOCK(cs_main);
        const CChain& active_chain{m_chainman.ActiveChain()};
        const CBlockIndex* tip{m_chainman.ActiveTip()};
        const CBlockIndex* target{
            tip != nullptr && tip->nHeight >= statement.height
                ? active_chain[statement.height]
                : nullptr};
        const auto selected{
            target != nullptr &&
                    target->GetBlockHash() == statement.block_hash
                ? pq::SelectBTCCForChainLock(
                      m_config->btcc_schedule, *target,
                      statement.previous_btcc_cursor)
                : std::nullopt};
        const CBlockIndex* source{
            selected && selected->advance == pq::BTCCAdvance::ADVANCE
                ? active_chain[selected->cursor.sys_height]
                : nullptr};
        if (!selected || selected->cursor != statement.accepted_btcc_cursor ||
            selected->advance != statement.btcc_advance || source == nullptr ||
            source->GetBlockHash() !=
                statement.accepted_btcc_cursor.sys_hash ||
            source->btcpPrevCommitment !=
                statement.accepted_btcc_cursor.btc_hash) {
            return false;
        }
    }

    std::string reason;
    if (statement.roster_transition ==
            pq::RosterAuthorizationTransitionKind::INITIALIZE &&
        pq::IsInitialNormalRosterBeaconWindow(
            statement.roster_beacons)) {
        const bool backend_healthy{
            m_chainman.ActiveChainstate().CheckBTCHeaderNodeHealth(
                /*recover=*/true, reason)};
        const auto config{backend_healthy
            ? pq::GetConfiguredBTCHeaderPolicy(reason)
            : std::nullopt};
        if (statement.btcc_advance != pq::BTCCAdvance::ADVANCE ||
            !config) {
            return deny(reason.empty() ? "btc-recovery-policy-unavailable"
                                       : reason);
        }
        const auto& ready{
            statement.roster_beacons.active.seeds.back()};
        const auto range{
            pq::MakeConfiguredBTCHeaderPolicy()
                .CheckPaymentAuditActiveRange(
                    *config, ready.anchor_cursor.btc_hash,
                    GetTime(), reason)};
        const auto future_height{ready.FutureBTCHeight()};
        if (!range || !future_height ||
            statement.accepted_btcc_cursor != ready.anchor_cursor ||
            ready.anchor_cursor.sys_height != statement.height ||
            ready.anchor_cursor.sys_hash != statement.block_hash ||
            range->anchor_hash != ready.anchor_cursor.btc_hash ||
            range->anchor_height != ready.anchor_btc_height ||
            range->future_height != *future_height ||
            range->future_hash != ready.future_btc_hash) {
            return deny(reason.empty() ? "btc-recovery-range-mismatch"
                                       : reason);
        }
        return accept();
    }

    std::optional<ObjectiveRosterAuthorizationContext>
        objective_authorization;
    {
        LOCK(cs_main);
        const CBlockIndex* tip{m_chainman.ActiveTip()};
        const CBlockIndex* target{
            tip != nullptr && tip->nHeight >= statement.height
                ? tip->GetAncestor(statement.height)
                : nullptr};
        if (target == nullptr ||
            target->GetBlockHash() != statement.block_hash) {
            return deny("btc-roster-target-mismatch");
        }
        AssertLockNotHeld(m_lookup_mutex);
        objective_authorization =
            ResolveObjectiveRosterAuthorizationContext(*target);
    }
    const auto expected_mode{
        statement.roster_transition ==
                pq::RosterAuthorizationTransitionKind::RECOVER
            ? pq::ObjectiveRosterAuthorizationMode::RECOVER
            : pq::ObjectiveRosterAuthorizationMode::NORMAL};
    if (!objective_authorization ||
        objective_authorization->mode != expected_mode ||
        !objective_authorization->base ||
        !objective_authorization->recovery_source ||
        statement.roster_authorization_base !=
            objective_authorization->base->metadata.AuthorizationBase()) {
        return deny("btc-roster-objective-base-mismatch");
    }

    if (statement.roster_transition ==
        pq::RosterAuthorizationTransitionKind::RECOVER) {
        if (statement.btcc_advance != pq::BTCCAdvance::KEEP ||
            statement.roster_beacons.active.recovery_authority_source !=
                *objective_authorization->recovery_source ||
            !pq::IsRecoveryRosterBeaconWindow(
                statement.roster_beacons)) {
            return deny("btc-recovery-state-mismatch");
        }
        return accept();
    }

    if (statement.roster_transition !=
        pq::RosterAuthorizationTransitionKind::KEEP) {
        const auto& authorization_base{
            objective_authorization->base->metadata};
        const auto input{BuildNormalRosterAuthorizationInput(
            statement, authorization_base,
            statement.roster_transition,
            RosterBeaconEvidence::SIGNER_POLICY)};
        if (!input) {
            return deny(reason.empty() ? "btc-roster-evidence-mismatch"
                                       : reason);
        }
        pq::RosterAuthorizationTransition transition;
        transition.kind = statement.roster_transition;
        transition.target_height = statement.height;
        transition.target_block_hash = statement.block_hash;
        transition.predecessor_height =
            statement.previous_chainlock_height;
        transition.predecessor_block_hash =
            statement.previous_chainlock_hash;
        transition.authorization_base =
            statement.roster_authorization_base;
        transition.previous = pq::RosterAuthorizationPriorState{
            authorization_base.statement.roster_authorization_state_hash,
            authorization_base.statement.roster_beacons};
        transition.new_window = statement.roster_beacons;
        if (!pq::ValidateNormalRosterAuthorizationDecision(
                m_genesis_hash, *input, transition,
                statement.roster_authorization_state_hash)) {
            return deny("btc-roster-transition-mismatch");
        }
    }

    if (statement.btcc_advance == pq::BTCCAdvance::KEEP) {
        return accept();
    }

    const bool backend_healthy{
        m_chainman.ActiveChainstate().CheckBTCHeaderNodeHealth(
            /*recover=*/true, reason)};
    auto config{backend_healthy
        ? pq::GetConfiguredBTCHeaderPolicy(reason)
        : std::nullopt};
    if (config) {
        const auto epoch{pq::EpochForHeight(
            m_config->chainlock_schedule, statement.height)};
        const pq::PaymentAuditScheduleConfig audit_config{
            m_config->chainlock_schedule, m_config->btcc_schedule};
        const auto audit_schedule{
            epoch ? pq::BuildPaymentAuditEpochSchedule(audit_config, *epoch)
                  : std::nullopt};
        if (audit_schedule &&
            audit_schedule->anchor_height == statement.height) {
            // K proves the anchor was recent before H+37 could be known.
            // At delayed B it is rechecked only for active-chain membership.
            config->max_lag_blocks =
                config->max_lag_blocks == 0
                    ? pq::DEFAULT_BTC_HEADER_MAX_LAG_BLOCKS
                    : std::min<int64_t>(
                          config->max_lag_blocks,
                          pq::DEFAULT_BTC_HEADER_MAX_LAG_BLOCKS);
        }
    }
    std::optional<uint256> previous_hash;
    if (!statement.previous_btcc_cursor.IsNull()) {
        previous_hash = statement.previous_btcc_cursor.btc_hash;
    }
    const auto checked{
        config ? pq::MakeConfiguredBTCHeaderPolicy().CheckCandidate(
                     *config, statement.accepted_btcc_cursor.btc_hash,
                     previous_hash, GetTime(), reason)
               : std::nullopt};
    if (!checked) {
        return deny(reason);
    }

    // This result is Bitcoin policy only. External calls hold no Syscoin
    // authority; the caller must capture the exact published collector and
    // recheck its source and both local pre-seals before any signer-journal
    // state is consumed.
    if (checked->previous_was_reorged) {
        LogPrint(BCLog::CHAINLOCKS,
                 "CChainLocksHandler::%s -- Bitcoin reorg recovery accepted "
                 "for BTCC ADVANCE at height %d after recent-fork policy "
                 "cleared\n",
                 __func__, statement.height);
    }
    if (checked->previous_was_unknown) {
        LogPrint(BCLog::CHAINLOCKS,
                 "CChainLocksHandler::%s -- accepting fresh BTCC ADVANCE at "
                 "height %d after Bitcoin reported the previous cursor unknown\n",
                 __func__, statement.height);
    }
    return accept();
}

bool CChainLocksHandler::CheckPaymentAuditSeedSigningPolicy(
    const pq::PaymentAuditStatement& statement)
{
    if (!statement.IsStructurallyValid() || !m_config ||
        !pq::IsBTCHeaderPolicyEnabled()) {
        return false;
    }
    const pq::PaymentAuditScheduleConfig schedule_config{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    const auto schedule{pq::BuildPaymentAuditEpochSchedule(
        schedule_config, statement.commitment.seed.epoch)};
    if (!schedule) return false;
    const auto syscoin_context_current = [&] {
        LOCK(cs_main);
        const CBlockIndex* tip{m_chainman.ActiveTip()};
        const CBlockIndex* seal{
            tip != nullptr && tip->nHeight >= statement.commitment.seal_height
                ? tip->GetAncestor(statement.commitment.seal_height)
                : nullptr};
        if (seal == nullptr || seal->GetBlockHash() !=
                                   statement.seal_statement.block_hash) {
            return false;
        }
        const auto seed_context{GetPaymentAuditSeedReceiptContext(
            m_genesis_hash, schedule_config,
            m_config->activation_predecessor_height, *schedule, *seal)};
        return seed_context.status == PaymentAuditContextStatus::READY &&
               seed_context.seed_point &&
               *seed_context.seed_point == statement.commitment.seed.anchor;
    };
    if (!syscoin_context_current()) return false;

    std::string reason;
    const bool backend_healthy{
        m_chainman.ActiveChainstate().CheckBTCHeaderNodeHealth(
            /*recover=*/true, reason)};
    const auto config{
        backend_healthy ? pq::GetConfiguredBTCHeaderPolicy(reason)
                        : std::optional<pq::BTCHeaderPolicyConfig>{}};
    const auto checked{
        config ? pq::MakeConfiguredBTCHeaderPolicy()
                     .CheckPaymentAuditActiveRange(
                         *config,
                         statement.commitment.seed.anchor
                             .accepted_cursor.btc_hash,
                         GetTime(), reason)
               : std::optional<pq::BTCHeaderActiveRange>{}};
    const bool exact{
        checked &&
        checked->anchor_hash ==
            statement.commitment.seed.anchor.accepted_cursor.btc_hash &&
        checked->anchor_height ==
            statement.commitment.seed.anchor_btc_height &&
        checked->future_height ==
            statement.commitment.seed.future_btc_height &&
        checked->future_hash ==
            statement.commitment.seed.future_btc_hash};
    if (!exact || !syscoin_context_current()) {
        const uint256 statement_id{pq::GetPaymentAuditLogicalId(
            m_genesis_hash, statement)};
        bool log_rejection{false};
        {
            LOCK(m_btc_header_policy_mutex);
            log_rejection =
                m_btc_header_policy_last_denied != statement_id ||
                m_btc_header_policy_last_reason != reason;
            m_btc_header_policy_last_denied = statement_id;
            m_btc_header_policy_last_reason = reason;
        }
        if (log_rejection) {
            LogPrint(BCLog::CHAINLOCKS,
                     "CChainLocksHandler::%s -- refusing payment-audit "
                     "share for epoch %u: %s\n",
                     __func__, statement.commitment.seed.epoch, reason);
        }
        return false;
    }
    {
        LOCK(m_btc_header_policy_mutex);
        m_btc_header_policy_last_denied.reset();
        m_btc_header_policy_last_reason.clear();
    }
    return true;
}

CChainLocksHandler::CurrentSigningContextsPtr
CChainLocksHandler::GetPublishedCurrentSigningContexts(
    uint64_t admission_generation) const
{
    if (!IsShareAdmissionGenerationCurrent(admission_generation)) return {};
    LOCK(m_collector_mutex);
    const auto& current{m_current_signing_contexts};
    if (!current ||
        current->source.admission_generation != admission_generation ||
        current->count == 0 ||
        current->count > CurrentSigningContexts::MAX_VARIANTS ||
        !current->roster_set || !current->relay_plan) {
        return {};
    }
    for (std::size_t i{0}; i < current->count; ++i) {
        if (!current->prepared_contexts[i] || !m_collectors[i] ||
            m_collectors[i]->GetStatement() != current->statements[i] ||
            m_collectors[i]->GetPreparedContext() !=
                current->prepared_contexts[i] ||
            current->prepared_contexts[i]->RosterSetPtr() !=
                current->roster_set ||
            !pq::IsSigningRosterAuthorizationMask(
                current->prepared_contexts[i]->AuthorizationMask())) {
            return {};
        }
    }
    return IsShareAdmissionGenerationCurrent(admission_generation)
        ? current
        : CurrentSigningContextsPtr{};
}

bool CChainLocksHandler::RefreshCurrentSigningContexts(
    uint64_t admission_generation)
{
    // The synthetic regtest fixture exercises collector admission without a
    // live operator key. Production nodes build these contexts only when they
    // are actually capable of signing and relaying as a masternode.
    const bool synthetic_regtest_collector{
        Params().MineBlocksOnDemand() &&
        gArgs.IsArgSet("-pqchainlocktestfixture")};
    if ((!fMasternodeMode && !synthetic_regtest_collector) ||
        !IsShareAdmissionGenerationCurrent(admission_generation)) {
        return false;
    }
    const auto is_current = [this](
                                const CurrentSigningContextsPtr& contexts) {
        return contexts &&
               IsPQRelayPlanForCurrentIdentityState(
                   contexts->relay_plan) &&
               IsCurrentSigningSource(contexts->source);
    };
    auto cached{GetPublishedCurrentSigningContexts(admission_generation)};
    const bool initial_current{is_current(cached)};
    if (initial_current) {
        ApplyCurrentChainLockRelayPlan(cached);
        return true;
    }

    LOCK(m_context_build_mutex);
    if (!IsShareAdmissionGenerationCurrent(admission_generation)) {
        return false;
    }
    cached = GetPublishedCurrentSigningContexts(admission_generation);
    const bool cached_current{is_current(cached)};
    if (cached_current) {
        ApplyCurrentChainLockRelayPlan(cached);
        return true;
    }

    uint64_t build_generation{0};
    CurrentSigningContextsPtr replaced;
    {
        LOCK(m_collector_mutex);
        if (!IsShareAdmissionGenerationCurrent(admission_generation)) {
            return false;
        }
        build_generation = m_collector_generation;
        replaced = m_current_signing_contexts;
    }
    const auto retire_replaced_if_exact = [&]() {
        if (!replaced) return;
        LOCK(m_collector_mutex);
        if (m_collector_generation == build_generation &&
            m_current_signing_contexts == replaced) {
            ResetCollectors();
        }
    };
    auto built{BuildCurrentSigningContexts(admission_generation)};
    if (!built) {
        retire_replaced_if_exact();
        return false;
    }
    built->relay_plan = BuildPQRelayPlanForCurrentIdentity(
        built->roster_set->Rosters());
    if (!built->relay_plan) {
        retire_replaced_if_exact();
        return false;
    }

    std::array<std::unique_ptr<pq::ChainLockCollector>,
               CurrentSigningContexts::MAX_VARIANTS> collectors;
    for (std::size_t i{0}; i < built->count; ++i) {
        if (!built->prepared_contexts[i] ||
            built->prepared_contexts[i]->Statement() !=
                built->statements[i] ||
            built->prepared_contexts[i]->RosterSetPtr() !=
                built->roster_set) {
            retire_replaced_if_exact();
            return false;
        }
        pq::ShareCollectionError error{pq::ShareCollectionError::NONE};
        collectors[i] = pq::ChainLockCollector::Create(
            built->prepared_contexts[i], &error);
        if (!collectors[i]) {
            retire_replaced_if_exact();
            return false;
        }
    }
    auto published{std::make_shared<const CurrentSigningContexts>(
        std::move(*built))};

    auto fallback_candidates{BuildPQShareRelayFallbackCandidates(
        published->roster_set->Rosters(), published->relay_plan->local_pro_tx_hash)};
    Shuffle(fallback_candidates.begin(), fallback_candidates.end(), FastRandomContext{});
    uint64_t published_generation{0};
    {
        LOCK(m_collector_mutex);
        if (!IsShareAdmissionGenerationCurrent(admission_generation) ||
            m_collector_generation != build_generation ||
            m_current_signing_contexts != replaced) {
            return false;
        }
        m_collectors = std::move(collectors);
        m_current_signing_contexts = published;
        m_chainlock_relay_cache.SetPreparedRosters(published->roster_set);
        published_generation = ++m_collector_generation;
        for (auto& shares : m_local_journaled_shares) shares.clear();
        (void)m_share_relay_fallback.Start(
            {published->statements[0].quorum_context_hash,
             published->relay_plan->local_pro_tx_hash, admission_generation,
             published_generation}, std::move(fallback_candidates),
            TicksSinceEpoch<std::chrono::seconds>(SteadyClock::now()));
    }
    // Source inputs are not serialized by the publication mutex. Retire only
    // this exact pointer/generation if the post-publication safety check loses
    // a race; never tear down a replacement installed by another transition.
    if (!is_current(published)) {
        LOCK(m_collector_mutex);
        if (m_collector_generation == published_generation &&
            m_current_signing_contexts == published) {
            ResetCollectors();
        }
        return false;
    }
    // The first INITIALIZE context has no accepted predecessor for the
    // tip-driven overlay path. Reapplying cached contexts also repairs a plan
    // cleared by IBD or a racing tip callback before any share announcement.
    ApplyCurrentChainLockRelayPlan(published);
    LogPrint(BCLog::CHAINLOCKS,
             "CChainLocksHandler::%s -- published PQ ChainLock signing "
             "context height=%d variants=%u\n",
             __func__, published->source.window.target_height,
             static_cast<unsigned int>(published->count));
    return true;
}

std::optional<CChainLocksHandler::PaymentAuditResponseDefinition>
CChainLocksHandler::BuildPaymentAuditResponseDefinition(
    uint32_t epoch,
    uint8_t row_index) const
{
    if (!m_share_admission_gate.IsOpen() || !m_config ||
        !m_quorum_build_config ||
        !m_store || !m_payment_audit_staging_store ||
        row_index >= pq::PAYMENT_AUDIT_ROW_COUNT) {
        return std::nullopt;
    }
    {
        LOCK(cs_main);
        if (IsPaymentAuditPresealActive()) return std::nullopt;
    }
    const auto row{m_payment_audit_staging_store->GetOpenRowMetadata(
        epoch, row_index)};
    if (!row) return std::nullopt;

    const auto finalized_record{
        m_store->GetRecordByHeight(row->expected.response_height)};
    const auto finalized{finalized_record
        ? finalized_record->certificate
        : CChainLockSigCPtr{}};
    const std::optional<pq::ChainLockStatement> response_statement{
        finalized
            ? std::optional<pq::ChainLockStatement>{finalized->statement}
            : std::nullopt};
    if (!response_statement ||
        response_statement->height != row->expected.response_height ||
        response_statement->block_hash != row->response_block_hash ||
        response_statement->btcc_advance != row->response_advance ||
        response_statement->accepted_btcc_cursor.sys_height !=
            row->expected.response_height ||
        pq::GetLogicalChainLockId(m_genesis_hash, *response_statement) !=
            row->expected.response_chainlock_logical_id) {
        return std::nullopt;
    }

    {
        LOCK(cs_main);
        const CBlockIndex* tip{m_chainman.ActiveTip()};
        const CBlockIndex* response_index{
            tip != nullptr &&
                    tip->nHeight >= row->expected.response_height
                ? tip->GetAncestor(row->expected.response_height)
                : nullptr};
        if (tip == nullptr || response_index == nullptr ||
            tip->nHeight >= row->deadline_height ||
            response_index->GetBlockHash() != row->response_block_hash ||
            !(response_index->nStatus & BLOCK_HAVE_DATA) ||
            (response_index->nStatus & BLOCK_FAILED_MASK) ||
            response_index->IsAssumedValid() ||
            !response_index->IsValid(BLOCK_VALID_SCRIPTS)) {
            return std::nullopt;
        }
    }
    const auto response_context{finalized_record
        ? finalized_record->verification_context
        : pq::PreparedChainLockContextPtr{}};
    const auto roster_set{response_context
        ? response_context->RosterSetPtr()
        : pq::VerifiedRosterSetPtr{}};
    if (!roster_set || roster_set->Rosters().back().descriptor.epoch != epoch ||
        response_statement->roster_beacons.active.seeds.back().IsRecovery() ||
        roster_set->Rosters().back().descriptor.valid_members !=
            row->subject_valid_members ||
        pq::GetPaymentAuditDescriptorHash(
            m_genesis_hash, roster_set->Rosters().back().descriptor) !=
            row->expected.subject_descriptor_hash ||
        !response_context ||
        response_context->Statement() != *response_statement ||
        !pq::IsSigningRosterAuthorizationMask(
            response_context->AuthorizationMask()) ||
        (response_context->AuthorizationMask() &
         (uint8_t{1} << (pq::ACTIVE_QUORUMS - 1))) == 0) {
        return std::nullopt;
    }
    const auto current{m_payment_audit_staging_store->GetOpenRowMetadata(
        row->expected.epoch, row->expected.row_index)};
    if (!current || !SamePaymentAuditOpenRowIdentity(*current, *row) ||
        !IsCurrentPaymentAuditNetworkRow(*row)) {
        return std::nullopt;
    }
    std::vector<uint256> active_relays;
    active_relays.reserve(
        response_context->Rosters().size() * pq::QUORUM_SIZE);
    for (const auto& roster : response_context->Rosters()) {
        for (const auto& member : roster.members) {
            if (member.eligible && member.child_root) {
                active_relays.push_back(member.pro_tx_hash);
            }
        }
    }
    std::sort(active_relays.begin(), active_relays.end());
    active_relays.erase(
        std::unique(active_relays.begin(), active_relays.end()),
        active_relays.end());
    auto relay_plan{BuildPQRelayPlanForCurrentIdentity(
        response_context->Rosters())};
    if (!relay_plan) return std::nullopt;
    return PaymentAuditResponseDefinition{
        *row, std::move(response_context), std::move(active_relays),
        std::move(relay_plan)};
}

bool CChainLocksHandler::IsPaymentAuditResponseDefinitionSourceCurrent(
    const PaymentAuditResponseDefinition& definition) const
{
    if (!m_store || !definition.response_context ||
        !IsPQRelayPlanForCurrentIdentityState(
            definition.relay_plan)) {
        return false;
    }
    const auto finalized{m_store->GetRecordByHeight(
        definition.row.expected.response_height)};
    if (!finalized || !finalized->certificate ||
        finalized->verification_context != definition.response_context) {
        return false;
    }
    return pq::MatchesPaymentAuditResponseContext(
        definition.row.expected, *definition.response_context,
        finalized->certificate->statement);
}

std::shared_ptr<const CChainLocksHandler::PaymentAuditNetworkContext>
CChainLocksHandler::GetPaymentAuditNetworkContext() const
{
    LOCK(m_payment_audit_mutex);
    return m_payment_audit_network_context;
}

bool CChainLocksHandler::IsCurrentPaymentAuditNetworkRow(
    const pq::PaymentAuditOpenRowMetadata& row) const
{
    if (!m_share_admission_gate.IsOpen() ||
        !m_payment_audit_staging_store) {
        return false;
    }
    const auto current{
        m_payment_audit_staging_store->GetOpenRowMetadata(
            row.expected.epoch, row.expected.row_index)};
    if (!current || !SamePaymentAuditOpenRowIdentity(*current, row)) {
        return false;
    }
    LOCK(cs_main);
    if (IsPaymentAuditPresealActive()) return false;
    const CBlockIndex* tip{m_chainman.ActiveTip()};
    const CBlockIndex* response{
        tip != nullptr && tip->nHeight >= row.expected.response_height
            ? tip->GetAncestor(row.expected.response_height)
            : nullptr};
    return tip != nullptr && response != nullptr &&
           tip->nHeight < row.deadline_height &&
           response->GetBlockHash() == row.response_block_hash &&
           (response->nStatus & BLOCK_HAVE_DATA) &&
           !(response->nStatus & BLOCK_FAILED_MASK) &&
           !response->IsAssumedValid() &&
           response->IsValid(BLOCK_VALID_SCRIPTS);
}

bool CChainLocksHandler::RefreshPaymentAuditNetworkContext()
{
    if (!RefreshPaymentAuditStaging() ||
        !m_payment_audit_staging_store) {
        LOCK(m_payment_audit_mutex);
        m_payment_audit_network_context.reset();
        return false;
    }

    // Only the scheduler builds branch/roster context. Network messages may
    // consume this immutable snapshot but never trigger a rebuild.
    std::vector<pq::PaymentAuditOpenRowMetadata> rows;
    const auto epoch{m_payment_audit_staging_store->ActiveEpoch()};
    if (epoch) {
        rows = m_payment_audit_staging_store->GetOpenRowsMetadata(*epoch);
    }
    const auto current{GetPaymentAuditNetworkContext()};
    const auto find_current = [&](const auto& row)
        -> const PaymentAuditResponseDefinition* {
        if (!current) return nullptr;
        const auto found{std::find_if(
            current->rows.begin(), current->rows.end(),
            [&](const auto& definition) {
                return SamePaymentAuditOpenRowIdentity(
                           definition.row, row) &&
                       IsPaymentAuditResponseDefinitionSourceCurrent(
                           definition);
            })};
        return found != current->rows.end() ? &*found : nullptr;
    };
    const bool removed{current && std::any_of(
        current->rows.begin(), current->rows.end(),
        [&](const auto& definition) {
            return !IsPaymentAuditResponseDefinitionSourceCurrent(
                       definition) ||
                   std::none_of(rows.begin(), rows.end(),
                                [&](const auto& row) {
                       return SamePaymentAuditOpenRowIdentity(
                           definition.row, row);
                   });
        })};
    std::vector<PaymentAuditResponseDefinition> built;
    built.reserve(rows.size());
    for (const auto& row : rows) {
        if (find_current(row) != nullptr) continue;
        auto definition{BuildPaymentAuditResponseDefinition(
            row.expected.epoch, row.expected.row_index)};
        if (definition &&
            SamePaymentAuditOpenRowIdentity(definition->row, row)) {
            built.push_back(std::move(*definition));
        }
    }
    if (current && !removed && built.empty()) return true;

    auto next{std::make_shared<PaymentAuditNetworkContext>()};
    next->rows.reserve(rows.size());
    for (const auto& row : rows) {
        if (const auto* existing{find_current(row)}) {
            next->rows.push_back(*existing);
            continue;
        }
        const auto created{std::find_if(
            built.begin(), built.end(), [&](const auto& definition) {
                return SamePaymentAuditOpenRowIdentity(
                    definition.row, row);
            })};
        if (created != built.end()) {
            next->rows.push_back(std::move(*created));
        }
    }
    {
        LOCK(m_payment_audit_mutex);
        m_payment_audit_network_context = std::move(next);
    }
    return true;
}

bool CChainLocksHandler::RefreshPaymentAuditStaging()
{
    if (!m_share_admission_gate.IsOpen() || !m_config ||
        !m_quorum_build_config ||
        !m_store || !m_payment_audit_staging_store ||
        !m_payment_audit_staging_store->IsHealthy()) {
        return false;
    }
    {
        LOCK(cs_main);
        if (IsPaymentAuditPresealActive()) return false;
    }

    int32_t tip_height{-1};
    uint256 tip_hash;
    std::optional<uint32_t> epoch;
    {
        LOCK(cs_main);
        const CBlockIndex* tip{m_chainman.ActiveTip()};
        if (tip == nullptr) return false;
        tip_height = tip->nHeight;
        tip_hash = tip->GetBlockHash();
        epoch = pq::EpochForHeight(m_config->chainlock_schedule,
                                   tip_height);
    }
    if (!epoch) return false;

    const auto active_epoch{m_payment_audit_staging_store->ActiveEpoch()};
    if (!active_epoch || *active_epoch != *epoch) {
        const auto activated{
            m_payment_audit_staging_store->ActivateEpoch(*epoch)};
        if (activated != pq::PaymentAuditStagingResult::ACCEPTED &&
            activated != pq::PaymentAuditStagingResult::DUPLICATE) {
            return false;
        }
    }

    const pq::PaymentAuditScheduleConfig schedule_config{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    const auto schedule{pq::BuildPaymentAuditEpochSchedule(
        schedule_config, *epoch)};
    if (!schedule) return false;

    // Deadline equality is already frozen: stop admission before opening the
    // next overlapping row at the same height.
    for (const auto& row :
         m_payment_audit_staging_store->GetOpenRowsMetadata(*epoch)) {
        if (tip_height < row.deadline_height) continue;

        uint256 active_response_hash;
        uint256 active_deadline_hash;
        bool tip_consistent{false};
        bool active_branch{false};
        {
            LOCK(cs_main);
            const CBlockIndex* tip{m_chainman.ActiveTip()};
            const CBlockIndex* response_index{
                tip != nullptr &&
                        tip->nHeight >= row.expected.response_height
                    ? tip->GetAncestor(row.expected.response_height)
                    : nullptr};
            const CBlockIndex* deadline_index{
                tip != nullptr && tip->nHeight >= row.deadline_height
                    ? tip->GetAncestor(row.deadline_height)
                    : nullptr};
            tip_consistent = tip != nullptr && tip->nHeight == tip_height &&
                             tip->GetBlockHash() == tip_hash;
            if (tip_consistent &&
                response_index != nullptr && deadline_index != nullptr &&
                (response_index->nStatus & BLOCK_HAVE_DATA) &&
                !(response_index->nStatus & BLOCK_FAILED_MASK) &&
                !response_index->IsAssumedValid() &&
                response_index->IsValid(BLOCK_VALID_SCRIPTS) &&
                (deadline_index->nStatus & BLOCK_HAVE_DATA) &&
                !(deadline_index->nStatus & BLOCK_FAILED_MASK) &&
                !deadline_index->IsAssumedValid() &&
                deadline_index->IsValid(BLOCK_VALID_SCRIPTS)) {
                active_response_hash = response_index->GetBlockHash();
                active_deadline_hash = deadline_index->GetBlockHash();
                active_branch = true;
            }
        }
        if (!tip_consistent) return false;
        const auto final_response{
            m_store->GetByHeight(row.expected.response_height)};
        if (!active_branch ||
            active_response_hash != row.response_block_hash ||
            !final_response ||
            final_response->statement.block_hash !=
                row.response_block_hash ||
            final_response->statement.btcc_advance !=
                pq::BTCCAdvance::ADVANCE ||
            final_response->statement.accepted_btcc_cursor.sys_height !=
                row.expected.response_height ||
            final_response->GetLogicalId(m_genesis_hash) !=
                row.expected.response_chainlock_logical_id) {
            (void)m_payment_audit_staging_store->DiscardOpenRow(
                row.expected.epoch, row.expected.row_index);
            continue;
        }
        if (m_payment_audit_staging_store->FreezeRow(
                row.expected.epoch, row.expected.row_index,
                active_response_hash, active_deadline_hash) !=
            pq::PaymentAuditStagingResult::ACCEPTED) {
            return false;
        }
    }

    for (uint8_t row_index{0};
         row_index < pq::PAYMENT_AUDIT_ROW_COUNT; ++row_index) {
        const auto& row_schedule{schedule->rows[row_index]};
        if (tip_height < row_schedule.response_height ||
            tip_height >= row_schedule.deadline_height ||
            m_payment_audit_staging_store->GetSummary(
                *epoch, row_index)) {
            continue;
        }
        const auto response_record{
            m_store->GetRecordByHeight(row_schedule.response_height)};
        const auto response_chainlock{response_record
            ? response_record->certificate
            : CChainLockSigCPtr{}};
        if (!response_chainlock ||
            !response_record->verification_context ||
            response_record->verification_context->Statement() !=
                response_chainlock->statement ||
            response_chainlock->statement.roster_beacons.active.seeds.back()
                    .IsRecovery() ||
            response_chainlock->statement.height !=
                row_schedule.response_height ||
            response_chainlock->statement.btcc_advance !=
                pq::BTCCAdvance::ADVANCE ||
            response_chainlock->statement.accepted_btcc_cursor.sys_height !=
                row_schedule.response_height) {
            continue;
        }

        pq::FrozenQuorumRostersPtr rosters;
        uint256 response_block_hash;
        {
            LOCK(cs_main);
            const CBlockIndex* tip{m_chainman.ActiveTip()};
            const CBlockIndex* response_index{
                tip != nullptr &&
                        tip->nHeight >= row_schedule.response_height
                    ? tip->GetAncestor(row_schedule.response_height)
                    : nullptr};
            if (tip == nullptr || tip->nHeight != tip_height ||
                tip->GetBlockHash() != tip_hash ||
                response_index == nullptr ||
                response_index->GetBlockHash() !=
                    response_chainlock->statement.block_hash ||
                !(response_index->nStatus & BLOCK_HAVE_DATA) ||
                (response_index->nStatus & BLOCK_FAILED_MASK) ||
                response_index->IsAssumedValid() ||
                !response_index->IsValid(BLOCK_VALID_SCRIPTS)) {
                continue;
            }
            response_block_hash = response_index->GetBlockHash();
            rosters = response_record->verification_context->RostersPtr();
        }
        if (!rosters || rosters->back().descriptor.epoch != *epoch) {
            continue;
        }
        const auto& subject{rosters->back().descriptor};
        pq::PaymentAuditStagingRow row;
        row.expected.epoch = *epoch;
        row.expected.row_index = row_index;
        row.expected.response_height = row_schedule.response_height;
        row.expected.response_chainlock_logical_id =
            response_chainlock->GetLogicalId(m_genesis_hash);
        row.expected.subject_descriptor_hash =
            pq::GetPaymentAuditDescriptorHash(m_genesis_hash, subject);
        row.deadline_height = row_schedule.deadline_height;
        row.response_block_hash = response_block_hash;
        row.subject_valid_members = subject.valid_members;
        if (!row.IsStructurallyValid(m_genesis_hash)) continue;

        auto result{m_payment_audit_staging_store->EnsureRow(row)};
        if (result == pq::PaymentAuditStagingResult::BRANCH_CONFLICT) {
            result =
                m_payment_audit_staging_store->ReplaceRowBranch(row);
        }
        if (result != pq::PaymentAuditStagingResult::ACCEPTED &&
            result != pq::PaymentAuditStagingResult::DUPLICATE) {
            return false;
        }
    }

    std::set<uint256> active_logical_ids;
    for (const auto& row :
         m_payment_audit_staging_store->GetOpenRowsMetadata(*epoch)) {
        active_logical_ids.insert(
            row.expected.response_chainlock_logical_id);
    }
    {
        LOCK(m_payment_audit_mutex);
        for (auto peer{m_payment_audit_supplied_to_peer.begin()};
             peer != m_payment_audit_supplied_to_peer.end();) {
            std::erase_if(peer->second, [&](const auto& supplied) {
                return !active_logical_ids.contains(supplied.first);
            });
            if (peer->second.empty()) {
                peer = m_payment_audit_supplied_to_peer.erase(peer);
            } else {
                ++peer;
            }
        }
    }
    return m_payment_audit_staging_store->IsHealthy();
}

void CChainLocksHandler::MaybeCapturePaymentAuditResponse(
    const pq::ChainLockShare& share,
    const pq::FrozenQuorumRostersPtr& rosters,
    uint64_t admission_generation)
{
    LOCK(m_share_lifecycle_mutex);
    if (!IsShareAdmissionGenerationCurrent(admission_generation)) return;
    {
        LOCK(cs_main);
        if (IsPaymentAuditPresealActive()) return;
    }
    if (!rosters || !m_config || !m_payment_audit_staging_store ||
        !m_payment_audit_staging_store->IsHealthy() ||
        share.GetStatement().btcc_advance != pq::BTCCAdvance::ADVANCE ||
        share.GetStatement().accepted_btcc_cursor.sys_height !=
            share.GetStatement().height) {
        return;
    }
    const auto epoch{pq::EpochForHeight(
        m_config->chainlock_schedule, share.GetStatement().height)};
    if (!epoch) return;
    const pq::PaymentAuditScheduleConfig schedule_config{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    const auto schedule{pq::BuildPaymentAuditEpochSchedule(
        schedule_config, *epoch)};
    if (!schedule) return;
    std::optional<uint8_t> row_index;
    for (uint8_t index{0}; index < pq::PAYMENT_AUDIT_ROW_COUNT; ++index) {
        if (schedule->rows[index].response_height ==
            share.GetStatement().height) {
            row_index = index;
            break;
        }
    }
    if (!row_index) return;
    const auto& row_schedule{schedule->rows[*row_index]};

    int32_t tip_height{-1};
    {
        LOCK(cs_main);
        const CBlockIndex* tip{m_chainman.ActiveTip()};
        const CBlockIndex* response_index{
            tip != nullptr && tip->nHeight >= share.GetStatement().height
                ? tip->GetAncestor(share.GetStatement().height)
                : nullptr};
        if (tip == nullptr || response_index == nullptr ||
            tip->nHeight >= row_schedule.deadline_height ||
            response_index->GetBlockHash() !=
                share.GetStatement().block_hash ||
            !(response_index->nStatus & BLOCK_HAVE_DATA) ||
            (response_index->nStatus & BLOCK_FAILED_MASK) ||
            response_index->IsAssumedValid() ||
            !response_index->IsValid(BLOCK_VALID_SCRIPTS)) {
            return;
        }
        tip_height = tip->nHeight;
    }

    const auto& subject{rosters->back()};
    if (subject.descriptor.epoch != *epoch ||
        share.transcript.quorum_epoch != subject.descriptor.epoch ||
        share.transcript.quorum_base_hash != subject.descriptor.base_hash ||
        share.transcript.member_index >= pq::QUORUM_SIZE) {
        return;
    }
    pq::PaymentAuditResponse response;
    response.epoch = subject.descriptor.epoch;
    response.row_index = *row_index;
    response.subject_descriptor_hash =
        pq::GetPaymentAuditDescriptorHash(m_genesis_hash,
                                          subject.descriptor);
    response.response = share;
    if (!response.IsStructurallyValid()) return;
    pq::PaymentAuditHave expected;
    expected.epoch = *epoch;
    expected.row_index = *row_index;
    expected.response_height = row_schedule.response_height;
    expected.response_chainlock_logical_id =
        pq::GetLogicalChainLockId(m_genesis_hash, share.GetStatement());
    expected.subject_descriptor_hash =
        response.subject_descriptor_hash;
    pq::PaymentAuditStagingRow row;
    row.expected = expected;
    row.deadline_height = row_schedule.deadline_height;
    row.response_block_hash = share.GetStatement().block_hash;
    row.subject_valid_members = subject.descriptor.valid_members;
    if (!row.IsStructurallyValid(m_genesis_hash)) return;

    const auto active_epoch{m_payment_audit_staging_store->ActiveEpoch()};
    if (!IsShareAdmissionGenerationCurrent(admission_generation)) return;
    if (!active_epoch || *active_epoch != *epoch) {
        const auto activated{
            m_payment_audit_staging_store->ActivateEpoch(*epoch)};
        if (activated != pq::PaymentAuditStagingResult::ACCEPTED &&
            activated != pq::PaymentAuditStagingResult::DUPLICATE) {
            return;
        }
    }
    if (!IsShareAdmissionGenerationCurrent(admission_generation)) return;
    auto ensured{m_payment_audit_staging_store->EnsureRow(row)};
    if (ensured == pq::PaymentAuditStagingResult::BRANCH_CONFLICT) {
        ensured = m_payment_audit_staging_store->ReplaceRowBranch(row);
    }
    if (ensured != pq::PaymentAuditStagingResult::ACCEPTED &&
        ensured != pq::PaymentAuditStagingResult::DUPLICATE) {
        return;
    }
    if (!IsShareAdmissionGenerationCurrent(admission_generation)) return;
    if (m_payment_audit_staging_store->AddVerifiedResponse(
            *epoch, *row_index, tip_height, response) ==
        pq::PaymentAuditStagingResult::ACCEPTED) {
        if (IsShareAdmissionGenerationCurrent(admission_generation)) {
            RelayPaymentAuditResponse(response);
        }
    }
}

void CChainLocksHandler::RelayPaymentAuditResponse(
    const pq::PaymentAuditResponse& response, uint256 excluded_identity)
{
    const auto context{GetPaymentAuditNetworkContext()};
    if (!context) return;
    const PaymentAuditResponseDefinition* definition{nullptr};
    for (const auto& candidate : context->rows) {
        if (candidate.row.expected.epoch == response.epoch &&
            candidate.row.expected.row_index == response.row_index) {
            definition = &candidate;
            break;
        }
    }
    if (definition == nullptr || !definition->relay_plan ||
        definition->row.expected.subject_descriptor_hash !=
            response.subject_descriptor_hash ||
        !IsPaymentAuditResponseDefinitionSourceCurrent(*definition) ||
        !IsCurrentPaymentAuditNetworkRow(definition->row)) {
        return;
    }
    PQRelayIdentityGate relay_gate{excluded_identity};
    m_connman.ForEachNode([&](CNode* node) {
        if (node == nullptr || node->fDisconnect ||
            node->GetCommonVersion() < PQ_MNAUTH_PROTO_VERSION) {
            return;
        }
        const uint256 identity{node->GetVerifiedProRegTxHash()};
        if (!relay_gate.Admit(
                identity,
                std::binary_search(
                    definition->active_relays.begin(),
                    definition->active_relays.end(), identity),
                definition->relay_plan->relay_members.contains(identity))) {
            return;
        }
        m_connman.PushMessage(
            node, CNetMsgMaker(node->GetCommonVersion())
                      .Make(NetMsgType::PQPOSERESP, response));
    });
}

void CChainLocksHandler::MaybeRelayPaymentAuditHave()
{
    if (!m_chainman.IsPQParticipationAllowed() ||
        !RefreshPaymentAuditNetworkContext() ||
        !m_payment_audit_staging_store) {
        return;
    }
    const auto context{GetPaymentAuditNetworkContext()};
    if (!context) return;
    for (const auto& definition : context->rows) {
        if (!definition.relay_plan) continue;
        const auto row{m_payment_audit_staging_store->GetOpenRowMetadata(
            definition.row.expected.epoch,
            definition.row.expected.row_index)};
        if (!row ||
            !SamePaymentAuditOpenRowIdentity(*row, definition.row) ||
            !IsPaymentAuditResponseDefinitionSourceCurrent(definition) ||
            !IsCurrentPaymentAuditNetworkRow(definition.row)) {
            continue;
        }
        pq::PaymentAuditHave have{definition.row.expected};
        have.available_members = row->available_members;
        PQRelayIdentityGate relay_gate;
        m_connman.ForEachNode([&](CNode* node) {
            if (node == nullptr || node->fDisconnect ||
                node->GetCommonVersion() < PQ_MNAUTH_PROTO_VERSION) {
                return;
            }
            const uint256 identity{node->GetVerifiedProRegTxHash()};
            if (!relay_gate.Admit(
                    identity,
                    std::binary_search(
                        definition.active_relays.begin(),
                        definition.active_relays.end(), identity),
                    definition.relay_plan->relay_members.contains(identity))) {
                return;
            }
            m_connman.PushMessage(
                node, CNetMsgMaker(node->GetCommonVersion())
                          .Make(NetMsgType::PQPOSEHAVE, have));
        });
    }
}

void CChainLocksHandler::ResetPaymentAuditRuntime()
{
    ReleasePaymentAuditOverlay();
    m_payment_audit_runtime.reset();
    ++m_payment_audit_runtime_generation;
}

void CChainLocksHandler::ReleasePaymentAuditOverlay()
{
    if (pqQuorumConnectionOverlay == nullptr ||
        !m_payment_audit_runtime ||
        m_payment_audit_runtime->relay_group_id.IsNull()) {
        return;
    }
    (void)pqQuorumConnectionOverlay->RemovePaymentAuditContext(
        m_payment_audit_runtime->relay_group_id,
        m_payment_audit_runtime_generation);
}

bool CChainLocksHandler::ApplyPaymentAuditOverlay(
    uint64_t expected_runtime_generation)
{
    std::optional<pq::PaymentAuditStatement> statement;
    std::shared_ptr<const PQRelayPlan> relay_plan;
    uint256 relay_group_id;
    uint64_t roster_source_generation{0};
    bool already_finalized{false};
    {
        LOCK(m_payment_audit_mutex);
        if (m_payment_audit_runtime_generation !=
                expected_runtime_generation ||
            !m_payment_audit_runtime ||
            !m_payment_audit_runtime->statement ||
            !m_payment_audit_runtime->relay_plan) {
            return false;
        }
        statement = m_payment_audit_runtime->statement;
        relay_plan = m_payment_audit_runtime->relay_plan;
        relay_group_id = m_payment_audit_runtime->relay_group_id;
        roster_source_generation =
            m_payment_audit_runtime->roster_source_generation;
        already_finalized =
            m_payment_audit_runtime->finalized.has_value();
    }
    if (already_finalized) {
        if (pqQuorumConnectionOverlay != nullptr &&
            !relay_group_id.IsNull()) {
            (void)pqQuorumConnectionOverlay->RemovePaymentAuditContext(
                relay_group_id, expected_runtime_generation);
        }
        return true;
    }
    if (!statement || relay_group_id.IsNull() ||
        relay_group_id !=
            pq::GetPaymentAuditLogicalId(m_genesis_hash, *statement) ||
        !IsPQRelayPlanForCurrentIdentityState(relay_plan) ||
        !IsQuorumRosterSourceGenerationCurrent(
            roster_source_generation) ||
        !IsCurrentPaymentAuditStatement(*statement)) {
        return false;
    }
    const bool has_relay_identity{
        IsPQRelayPlanForActiveIdentity(relay_plan)};
    if (pqQuorumConnectionOverlay != nullptr &&
        has_relay_identity &&
        !pqQuorumConnectionOverlay->ApplyPaymentAuditContext(
            relay_group_id, relay_plan->relay_members,
            expected_runtime_generation)) {
        return false;
    }

    bool exact{false};
    bool finalized{false};
    {
        LOCK(m_payment_audit_mutex);
        exact = m_payment_audit_runtime_generation ==
                    expected_runtime_generation &&
                m_payment_audit_runtime &&
                m_payment_audit_runtime->statement == statement &&
                m_payment_audit_runtime->relay_plan == relay_plan &&
                m_payment_audit_runtime->relay_group_id ==
                    relay_group_id &&
                m_payment_audit_runtime->roster_source_generation ==
                    roster_source_generation;
        finalized = exact &&
                    m_payment_audit_runtime->finalized.has_value();
    }
    if (finalized) {
        if (pqQuorumConnectionOverlay != nullptr) {
            (void)pqQuorumConnectionOverlay->RemovePaymentAuditContext(
                relay_group_id, expected_runtime_generation);
        }
        return true;
    }
    exact = exact &&
            IsPQRelayPlanForCurrentIdentityState(relay_plan) &&
            IsQuorumRosterSourceGenerationCurrent(
                roster_source_generation) &&
            IsCurrentPaymentAuditStatement(*statement);
    if (!exact && pqQuorumConnectionOverlay != nullptr) {
        (void)pqQuorumConnectionOverlay->RemovePaymentAuditContext(
            relay_group_id, expected_runtime_generation);
    }
    return exact;
}

uint64_t CChainLocksHandler::PublishPaymentAuditRuntime(
    PaymentAuditResponseRuntime runtime)
{
    ReleasePaymentAuditOverlay();
    ++m_payment_audit_runtime_generation;
    m_payment_audit_runtime.emplace(std::move(runtime));
    return m_payment_audit_runtime_generation;
}

std::optional<pq::VerifiedRosterAuthorizationBaseView>
CChainLocksHandler::ResolvePaymentAuditSealRecord(
    const pq::ChainLockFinalityStore& store,
    const uint256& genesis_hash,
    const pq::ChainLockStatement& seal_statement)
{
    const uint256 logical_id{
        pq::GetLogicalChainLockId(genesis_hash, seal_statement)};
    const auto retained{
        store.GetVerifiedRosterAuthorizationBaseByLogicalId(logical_id)};
    if (!retained || logical_id.IsNull() || !retained->certificate ||
        !retained->verification_context ||
        retained->metadata.logical_id != logical_id ||
        retained->metadata.statement != seal_statement ||
        retained->certificate->statement != seal_statement ||
        retained->verification_context->Statement() != seal_statement ||
        retained->verification_context->StatementLogicalId() != logical_id) {
        return std::nullopt;
    }
    return retained;
}

bool CChainLocksHandler::PreparePaymentAuditSigningRuntime()
{
    if (!RefreshPaymentAuditStaging() || !m_store ||
        !m_payment_audit_store || !m_config ||
        !m_payment_audit_staging_store ||
        !pq::IsBTCHeaderPolicyEnabled()) {
        return false;
    }
    uint64_t current_roster_source_generation{0};
    const auto roster_cache{
        GetQuorumRosterCache(&current_roster_source_generation)};
    const uint64_t current_admission_generation{
        GetShareAdmissionGeneration()};
    if (!roster_cache || current_admission_generation == 0) return false;
    const uint256 current_relay_identity{
        GetActiveMasternodeRelayIdentity()};

    std::optional<pq::PaymentAuditStatement> cached_statement;
    uint64_t cached_runtime_generation{0};
    {
        LOCK(m_payment_audit_mutex);
        if (m_payment_audit_runtime &&
            (!m_payment_audit_runtime->relay_plan ||
             !IsPQRelayPlanForIdentityState(
                 m_payment_audit_runtime->relay_plan,
                 current_relay_identity) ||
             ShouldResetPaymentAuditRuntime(
                 m_payment_audit_runtime->finalized.has_value(),
                 m_payment_audit_runtime->finalized
                     ? m_payment_audit_runtime->finalized
                           ->admission_generation
                     : 0,
                 current_admission_generation,
                 m_payment_audit_runtime->roster_source_generation,
                 current_roster_source_generation))) {
            ResetPaymentAuditRuntime();
        }
        if (m_payment_audit_runtime &&
            m_payment_audit_runtime->collector &&
            m_payment_audit_runtime->statement &&
            m_payment_audit_runtime->seal_chainlock &&
            m_payment_audit_runtime->signing_rosters &&
            m_payment_audit_runtime->relay_plan &&
            pq::IsSigningRosterAuthorizationMask(
                m_payment_audit_runtime->authorization_mask)) {
            cached_statement = m_payment_audit_runtime->statement;
            cached_runtime_generation =
                m_payment_audit_runtime_generation;
        }
    }
    if (cached_statement &&
        IsCurrentPaymentAuditStatement(*cached_statement)) {
        const auto candidates{
            m_payment_audit_candidate_metadata_cache.GetOrBuild(
                *m_payment_audit_store, m_genesis_hash,
                cached_statement->commitment.seed.epoch)};
        if (!candidates) return false;
        if (!candidates->ContainsExactStatement(*cached_statement)) {
            if (!m_payment_audit_store->IsCandidateRevisionCurrent(
                    candidates->candidate_revision)) {
                return false;
            }
            if (!ApplyPaymentAuditOverlay(
                    cached_runtime_generation) ||
                !m_payment_audit_store->IsCandidateRevisionCurrent(
                    candidates->candidate_revision)) {
                LOCK(m_payment_audit_mutex);
                if (m_payment_audit_runtime_generation ==
                    cached_runtime_generation) {
                    ResetPaymentAuditRuntime();
                }
                return false;
            }
            return true;
        }
    }

    std::vector<uint32_t> candidate_epochs;
    if (const auto active{
            m_payment_audit_staging_store->ActiveEpoch()}) {
        candidate_epochs.push_back(*active);
    }
    for (const uint32_t retained :
         m_payment_audit_staging_store->RetainedEpochs()) {
        if (std::find(candidate_epochs.begin(), candidate_epochs.end(),
                      retained) == candidate_epochs.end()) {
            candidate_epochs.push_back(retained);
        }
    }
    std::sort(candidate_epochs.begin(), candidate_epochs.end(),
              std::greater<uint32_t>{});

    const pq::PaymentAuditScheduleConfig schedule_config{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    for (const uint32_t epoch : candidate_epochs) {
        const auto schedule{pq::BuildPaymentAuditEpochSchedule(
            schedule_config, epoch)};
        if (!schedule) continue;
        const auto summaries{
            m_payment_audit_staging_store->GetEpochSummaries(epoch)};
        if (summaries.size() != pq::PAYMENT_AUDIT_ROW_COUNT) continue;

        std::array<std::optional<pq::PaymentAuditFrozenRowSummary>,
                   pq::PAYMENT_AUDIT_ROW_COUNT> rows;
        bool complete{true};
        uint256 subject_descriptor_hash;
        pq::QuorumBitmap subject_valid_members{};
        for (const auto& summary : summaries) {
            const std::size_t row{summary.identity.row_index};
            if (row >= rows.size() || rows[row] ||
                summary.identity.epoch != epoch ||
                summary.identity.response_height !=
                    schedule->rows[row].response_height ||
                summary.deadline_height !=
                    schedule->rows[row].deadline_height ||
                summary.response_advance != pq::BTCCAdvance::ADVANCE) {
                complete = false;
                break;
            }
            if (subject_descriptor_hash.IsNull()) {
                subject_descriptor_hash =
                    summary.identity.subject_descriptor_hash;
                subject_valid_members = summary.subject_valid_members;
            } else if (summary.identity.subject_descriptor_hash !=
                           subject_descriptor_hash ||
                       summary.subject_valid_members !=
                           subject_valid_members) {
                complete = false;
                break;
            }
            rows[row] = summary;
        }
        if (!complete || subject_descriptor_hash.IsNull() ||
            std::any_of(rows.begin(), rows.end(),
                        [](const auto& row) { return !row.has_value(); })) {
            continue;
        }

        std::optional<pq::FinalChainLockRecordMetadata> seal_metadata;
        if (const auto recent{
                m_store->GetRecordByHeight(schedule->seal_height)}) {
            seal_metadata = recent->metadata;
        } else if (const auto capsule{
                       m_persistence
                           ? m_persistence->LoadPaymentAuditSealContext()
                           : std::optional<
                                 pq::PaymentAuditSealContextCapsule>{}};
                   capsule && capsule->IsInternallyConsistent(
                                  m_genesis_hash, *m_config) &&
                   capsule->Epoch() == epoch &&
                   capsule->Seal().statement.height ==
                       schedule->seal_height &&
                   capsule->CarrierEndHeightExclusive() ==
                       schedule->carrier_end_height_exclusive) {
            seal_metadata = capsule->Seal();
        }
        auto seal_record{seal_metadata
            ? ResolvePaymentAuditSealRecord(
                  *m_store, m_genesis_hash,
                  seal_metadata->statement)
            : std::optional<
                  pq::VerifiedRosterAuthorizationBaseView>{}};
        if (seal_record && seal_record->metadata != *seal_metadata) {
            seal_record.reset();
        }
        const auto seal_chainlock{seal_record
            ? seal_record->certificate
            : CChainLockSigCPtr{}};
        if (!seal_chainlock ||
            seal_chainlock->statement.height != schedule->seal_height) {
            continue;
        }

        bool active_context{true};
        std::optional<pq::PaymentAuditSeedPoint> anchor_seed_point;
        {
            LOCK(cs_main);
            const CBlockIndex* tip{m_chainman.ActiveTip()};
            const CBlockIndex* seal{
                tip != nullptr && tip->nHeight >= schedule->seal_height
                    ? tip->GetAncestor(schedule->seal_height)
                    : nullptr};
            const auto seed_context{
                seal != nullptr
                    ? GetPaymentAuditSeedReceiptContext(
                          m_genesis_hash, schedule_config,
                          m_config->activation_predecessor_height,
                          *schedule, *seal)
                    : PaymentAuditSeedReceiptContext{}};
            active_context =
                tip != nullptr &&
                tip->nHeight < schedule->carrier_end_height_exclusive &&
                seal != nullptr &&
                seal->GetBlockHash() ==
                    seal_chainlock->statement.block_hash &&
                seed_context.status == PaymentAuditContextStatus::READY &&
                seed_context.seed_point.has_value();
            if (active_context) {
                anchor_seed_point = seed_context.seed_point;
            }
            for (const auto& row : rows) {
                if (!active_context) break;
                const auto& summary{*row};
                const CBlockIndex* response{tip->GetAncestor(
                    summary.identity.response_height)};
                const CBlockIndex* deadline{tip->GetAncestor(
                    summary.deadline_height)};
                active_context =
                    response != nullptr && deadline != nullptr &&
                    response->GetBlockHash() ==
                        summary.response_block_hash &&
                    deadline->GetBlockHash() ==
                        summary.deadline_block_hash;
            }
        }
        if (!active_context) continue;

        std::string reason;
        const bool backend_healthy{
            m_chainman.ActiveChainstate().CheckBTCHeaderNodeHealth(
                /*recover=*/true, reason)};
        const auto btc_config{
            backend_healthy
                ? pq::GetConfiguredBTCHeaderPolicy(reason)
                : std::optional<pq::BTCHeaderPolicyConfig>{}};
        const auto active_range{
            btc_config
                ? pq::MakeConfiguredBTCHeaderPolicy()
                      .CheckPaymentAuditActiveRange(
                          *btc_config,
                          anchor_seed_point->accepted_cursor.btc_hash,
                          GetTime(), reason)
                : std::optional<pq::BTCHeaderActiveRange>{}};
        if (!active_range) {
            LogPrint(BCLog::CHAINLOCKS,
                     "CChainLocksHandler::%s -- abstaining from payment "
                     "audit epoch %u: %s\n",
                     __func__, epoch, reason);
            continue;
        }

        pq::PaymentAuditSeed seed;
        seed.epoch = epoch;
        seed.anchor = *anchor_seed_point;
        seed.anchor_btc_height = active_range->anchor_height;
        seed.future_btc_height = active_range->future_height;
        seed.future_btc_hash = active_range->future_hash;
        const auto round{pq::SelectPaymentAuditRound(
            schedule_config, *schedule, m_genesis_hash,
            subject_descriptor_hash, seed)};
        if (!round) continue;
        const auto& selected{*rows[round->selected_row]};

        pq::PaymentAuditCommitment commitment;
        commitment.seed = seed;
        commitment.selected_row = round->selected_row;
        commitment.response_height = round->response_height;
        commitment.deadline_height = round->deadline_height;
        commitment.response_chainlock_logical_id =
            selected.identity.response_chainlock_logical_id;
        commitment.response_advance = selected.response_advance;
        commitment.seal_height = round->seal_height;
        commitment.subject_epoch = epoch;
        commitment.subject_quorum_base_hash.SetNull();
        commitment.subject_descriptor_hash = subject_descriptor_hash;
        commitment.subject_valid_members = subject_valid_members;
        commitment.previous_probation_state_hash =
            seal_chainlock->statement.payment_probation_state_hash;

        // Rebuilding the historical selected-row roster fills the one field
        // not carried by the compact staging summary and rejects any branch
        // or snapshot discontinuity before an audit key can be consumed.
        const pq::RosterBeaconSeed* subject_beacon{
            pq::FindRosterBeaconSeed(
                seal_chainlock->statement.roster_beacons.active,
                epoch)};
        std::unique_ptr<pq::FrozenQuorumRoster> response_subject;
        {
            LOCK(cs_main);
            const CBlockIndex* tip{m_chainman.ActiveTip()};
            const CBlockIndex* response{
                tip != nullptr && tip->nHeight >= round->response_height
                    ? tip->GetAncestor(round->response_height)
                    : nullptr};
            if (response == nullptr || response->GetBlockHash() !=
                                           selected.response_block_hash) {
                continue;
            }
            pq::QuorumBuildError build_error{
                pq::QuorumBuildError::NONE};
            if (subject_beacon != nullptr) {
                response_subject = BuildHistoricalFrozenRoster(
                    m_genesis_hash, *m_quorum_build_config,
                    *roster_cache, epoch, *response, *subject_beacon,
                    &build_error);
            }
        }
        if (!response_subject ||
            response_subject->descriptor.epoch != epoch ||
            response_subject->descriptor.valid_members !=
                subject_valid_members ||
            pq::GetPaymentAuditDescriptorHash(
                m_genesis_hash,
                response_subject->descriptor) !=
                subject_descriptor_hash) {
            continue;
        }
        commitment.subject_quorum_base_hash =
            response_subject->descriptor.base_hash;

        pq::PaymentAuditStatement statement{
            commitment, seal_chainlock->statement};
        if (!statement.IsStructurallyValid() ||
            !IsCurrentPaymentAuditStatement(statement)) {
            continue;
        }
        pq::RosterAuthorizationVerificationContext authorization;
        uint64_t roster_source_generation{0};
        auto signing_rosters{
            BuildPaymentAuditVerificationRosters(
                statement, nullptr, &authorization,
                /*require_live_transition_finality=*/true,
                /*status=*/nullptr, /*historical=*/nullptr,
                &roster_source_generation,
                /*reconstruction_floor=*/nullptr,
                /*defer_historical_provenance=*/false)};
        if (!signing_rosters) continue;
        const auto existing_candidates{
            m_payment_audit_candidate_metadata_cache.GetOrBuild(
                *m_payment_audit_store, m_genesis_hash, epoch)};
        if (!existing_candidates) return false;
        if (existing_candidates->ContainsExactStatement(statement)) {
            continue;
        }
        pq::ShareCollectionError collection_error{
            pq::ShareCollectionError::NONE};
        pq::PaymentAuditVerificationError audit_error{
            pq::PaymentAuditVerificationError::NONE};
        auto prepared_context{pq::PreparedPaymentAuditContext::Create(
            pq::PaymentAuditScheduleConfig{m_config->chainlock_schedule,
                                           m_config->btcc_schedule},
            statement, *seal_chainlock, signing_rosters,
            authorization,
            &audit_error)};
        if (!prepared_context) continue;
        const uint8_t authorization_mask{
            prepared_context->AuthorizationMask()};
        auto collector{pq::PaymentAuditCollector::Create(
            std::move(prepared_context), &collection_error)};
        if (!collector) continue;
        const auto signing_rosters_ptr{signing_rosters->RostersPtr()};

        const auto durable_selected{
            m_payment_audit_staging_store->GetSummary(
                epoch, round->selected_row)};
        if (!durable_selected || *durable_selected != selected ||
            !IsQuorumRosterSourceGenerationCurrent(
                roster_source_generation) ||
            !IsCurrentPaymentAuditStatement(statement)) {
            continue;
        }
        auto relay_plan{BuildPQRelayPlanForCurrentIdentity(
            *signing_rosters_ptr)};
        if (!relay_plan) continue;
        const uint256 relay_group_id{
            pq::GetPaymentAuditLogicalId(m_genesis_hash, statement)};
        if (relay_group_id.IsNull()) continue;

        // Bind publication to both immutable sources. If either changes
        // across publication, retire only the runtime installed by this pass.
        if (!m_payment_audit_store->IsCandidateRevisionCurrent(
                existing_candidates->candidate_revision) ||
            !IsQuorumRosterSourceGenerationCurrent(
                roster_source_generation) ||
            !IsPQRelayPlanForCurrentIdentityState(relay_plan)) {
            return false;
        }
        uint64_t published_generation{0};
        {
            LOCK(m_payment_audit_mutex);
            published_generation = PublishPaymentAuditRuntime(
                PaymentAuditResponseRuntime{
                    *round, selected, statement, *seal_chainlock,
                    signing_rosters_ptr, relay_plan, relay_group_id,
                    authorization_mask, roster_source_generation,
                    std::move(collector), std::nullopt, std::nullopt,
                    false});
        }
        if (!m_payment_audit_store->IsCandidateRevisionCurrent(
                existing_candidates->candidate_revision) ||
            !IsQuorumRosterSourceGenerationCurrent(
                roster_source_generation) ||
            !IsPQRelayPlanForCurrentIdentityState(relay_plan) ||
            !ApplyPaymentAuditOverlay(published_generation) ||
            !m_payment_audit_store->IsCandidateRevisionCurrent(
                existing_candidates->candidate_revision)) {
            LOCK(m_payment_audit_mutex);
            if (m_payment_audit_runtime_generation ==
                published_generation) {
                ResetPaymentAuditRuntime();
            }
            return false;
        }
        return true;
    }

    LOCK(m_payment_audit_mutex);
    ResetPaymentAuditRuntime();
    return false;
}

bool CChainLocksHandler::IsCurrentPaymentAuditStatement(
    const pq::PaymentAuditStatement& statement) const
{
    if (!statement.IsStructurallyValid() || !m_store || !m_config) {
        return false;
    }
    const auto seal_record{ResolvePaymentAuditSealRecord(
        *m_store, m_genesis_hash, statement.seal_statement)};
    const auto seal{seal_record ? seal_record->certificate
                                : CChainLockSigCPtr{}};
    if (!seal || seal->statement != statement.seal_statement) {
        return false;
    }
    LOCK(cs_main);
    if (IsPaymentAuditPresealActive()) return false;
    if (m_chainman.IsSnapshotActive() &&
        !m_chainman.IsSnapshotValidated()) {
        return false;
    }
    const CBlockIndex* tip{m_chainman.ActiveTip()};
    const pq::PaymentAuditScheduleConfig schedule_config{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    const auto schedule{pq::BuildPaymentAuditEpochSchedule(
        schedule_config, statement.commitment.subject_epoch)};
    if (tip == nullptr || !schedule ||
        !IsPaymentAuditSigningHeightLive(
            schedule_config, statement.commitment.subject_epoch,
            tip->nHeight)) {
        return false;
    }
    const CBlockIndex* active{
        m_chainman.ActiveChain()[statement.commitment.seal_height]};
    if (active == nullptr ||
        active->GetBlockHash() != statement.seal_statement.block_hash ||
        ClassifyPaymentAuditSealContextCached(
            active, statement.commitment.seal_height,
            statement.seal_statement.previous_chainlock_height,
            statement.seal_statement.previous_chainlock_hash,
            PaymentAuditSealValidation::LIVE_EXACT) !=
            PaymentAuditContextStatus::READY) {
        return false;
    }
    const auto indexed_btcc{IndexedBTCCReceiptState(*active)};
    const auto indexed_audit{IndexedPaymentAuditReceiptState(*active)};
    const auto seed_context{
        GetPaymentAuditSeedReceiptContext(
            m_genesis_hash, schedule_config,
            m_config->activation_predecessor_height, *schedule, *active)};
    pq::BTCCValidationError btcc_error{pq::BTCCValidationError::NONE};
    return indexed_btcc &&
           *indexed_btcc == statement.seal_statement.btcc_receipt_state &&
           indexed_audit &&
           *indexed_audit ==
               statement.seal_statement.payment_audit_receipt_state &&
           active->pqPaymentProbationStateHash ==
               statement.seal_statement.payment_probation_state_hash &&
           active->pqPaymentProbationStateHash ==
               statement.commitment.previous_probation_state_hash &&
           seed_context.status == PaymentAuditContextStatus::READY &&
           seed_context.seed_point &&
           *seed_context.seed_point == statement.commitment.seed.anchor &&
           pq::ValidateBTCCursorTransition(
               m_config->btcc_schedule, *active,
               statement.seal_statement.previous_btcc_cursor,
               statement.seal_statement.accepted_btcc_cursor,
               statement.seal_statement.btcc_advance, &btcc_error);
}

bool CChainLocksHandler::HasExactPaymentAuditRuntime(
    uint64_t expected_runtime_generation,
    const pq::PaymentAuditStatement& statement,
    const pq::PreparedPaymentAuditContextPtr& prepared_context,
    const std::shared_ptr<const PQRelayPlan>& relay_plan) const
{
    if (!prepared_context ||
        !IsPQRelayPlanForCurrentIdentityState(relay_plan)) {
        return false;
    }
    LOCK(m_payment_audit_mutex);
    const bool runtime_present{m_payment_audit_runtime.has_value()};
    const bool collector_present{
        runtime_present && m_payment_audit_runtime->collector != nullptr};
    const auto current_context{
        collector_present
            ? m_payment_audit_runtime->collector->GetPreparedContext()
            : nullptr};
    return IsExactPaymentAuditRuntimeBinding(
        runtime_present,
        collector_present,
        m_payment_audit_runtime_generation == expected_runtime_generation,
        runtime_present && m_payment_audit_runtime->statement &&
            *m_payment_audit_runtime->statement == statement &&
            prepared_context->Statement() == statement,
        current_context == prepared_context &&
            m_payment_audit_runtime->signing_rosters ==
                prepared_context->RostersPtr() &&
            m_payment_audit_runtime->authorization_mask ==
                prepared_context->AuthorizationMask(),
        runtime_present && m_payment_audit_runtime->relay_plan &&
            m_payment_audit_runtime->relay_plan == relay_plan);
}

bool CChainLocksHandler::HasExactPaymentAuditFinalization(
    const LocalPaymentAuditFinalization& finalized) const
{
    if (!finalized.proof) return false;
    LOCK(m_payment_audit_mutex);
    return m_payment_audit_runtime_generation ==
               finalized.runtime_generation &&
           m_payment_audit_runtime &&
           m_payment_audit_runtime->finalization_attempt_in_flight &&
           m_payment_audit_runtime->finalized &&
           m_payment_audit_runtime->finalized->proof == finalized.proof &&
           m_payment_audit_runtime->finalized->admission_generation ==
               finalized.admission_generation &&
           m_payment_audit_runtime->finalized->runtime_generation ==
               finalized.runtime_generation &&
           m_payment_audit_runtime->finalized->roster_source_generation ==
               finalized.roster_source_generation &&
           m_payment_audit_runtime->roster_source_generation ==
               finalized.roster_source_generation &&
           m_payment_audit_runtime->collector &&
           m_payment_audit_runtime->collector->GetPreparedContext() ==
               finalized.proof->ContextPtr() &&
           m_payment_audit_runtime->statement &&
           *m_payment_audit_runtime->statement ==
               finalized.proof->Certificate().statement;
}

void CChainLocksHandler::RelayPaymentAuditShare(
    const pq::PaymentAuditShare& share,
    const pq::PreparedPaymentAuditContextPtr& prepared_context,
    const std::shared_ptr<const PQRelayPlan>& relay_plan,
    uint64_t runtime_generation,
    uint64_t admission_generation,
    uint256 excluded_identity)
{
    LOCK(m_share_lifecycle_mutex);
    if (!IsShareAdmissionGenerationCurrent(admission_generation)) return;
    {
        LOCK(cs_main);
        if (IsPaymentAuditPresealActive()) return;
    }
    if (!HasExactPaymentAuditRuntime(
            runtime_generation, share.transcript.statement,
            prepared_context, relay_plan) ||
        !IsCurrentPaymentAuditStatement(share.transcript.statement)) {
        return;
    }
    PQRelayIdentityGate relay_gate{excluded_identity};
    m_connman.ForEachNode([&](CNode* node) {
        if (!IsShareAdmissionGenerationCurrent(admission_generation)) return;
        if (node == nullptr || node->fDisconnect ||
            node->GetCommonVersion() < PQ_MNAUTH_PROTO_VERSION) {
            return;
        }
        const uint256 identity{node->GetVerifiedProRegTxHash()};
        if (!relay_gate.Admit(
                identity,
                relay_plan->authorized_recipients.contains(identity),
                relay_plan->relay_members.contains(identity))) {
            return;
        }
        m_connman.PushMessage(
            node, CNetMsgMaker(node->GetCommonVersion())
                      .Make(NetMsgType::PQPOSESHARE, share));
    });
}

CChainLocksHandler::PaymentAuditShareCollectionOutcome
CChainLocksHandler::CollectPaymentAuditShare(
    const pq::PaymentAuditShare& share,
    const pq::PaymentAuditStatement& statement,
    uint64_t admission_generation,
    uint64_t expected_runtime_generation)
{
    PaymentAuditShareCollectionOutcome outcome;
    std::optional<
        pq::PaymentAuditCollector::ShareVerificationReservation> reservation;
    {
        LOCK(m_payment_audit_mutex);
        if (!IsShareAdmissionGenerationCurrent(admission_generation) ||
            m_payment_audit_runtime_generation !=
                expected_runtime_generation ||
            !m_payment_audit_runtime ||
            !m_payment_audit_runtime->collector ||
            !m_payment_audit_runtime->statement ||
            *m_payment_audit_runtime->statement != statement) {
            if (m_payment_audit_runtime_generation ==
                expected_runtime_generation) {
                ResetPaymentAuditRuntime();
            }
            outcome.stale = true;
            return outcome;
        }
        if (m_payment_audit_runtime->finalized) {
            outcome.closed = true;
            return outcome;
        }
        auto pending{
            m_payment_audit_runtime->collector->ReserveShareVerification(
                share, &outcome.error)};
        if (pending) {
            reservation.emplace(std::move(*pending));
        } else {
            outcome.result = outcome.error ==
                    pq::ShareCollectionError::DUPLICATE
                ? pq::ShareCollectionResult::DUPLICATE
                : pq::ShareCollectionResult::REJECTED;
            outcome.accepted_duplicate =
                outcome.result == pq::ShareCollectionResult::DUPLICATE &&
                m_payment_audit_runtime->collector->HasAcceptedShare(
                    share.transcript);
        }
    }

    const auto retire_if_exact = [&]() {
        LOCK(m_payment_audit_mutex);
        if (m_payment_audit_runtime_generation ==
            expected_runtime_generation) {
            ResetPaymentAuditRuntime();
        }
    };
    const auto is_current = [&]() {
        return IsShareAdmissionGenerationCurrent(admission_generation) &&
               IsCurrentPaymentAuditStatement(statement);
    };

    if (!reservation) {
        if (outcome.result == pq::ShareCollectionResult::DUPLICATE) {
            return outcome;
        }
        if (!is_current()) {
            retire_if_exact();
            outcome.stale = true;
        }
        return outcome;
    }

    if (!is_current()) {
        retire_if_exact();
        outcome.stale = true;
        return outcome;
    }

    try {
        pq::PaymentAuditCollector::VerifyReservedShare(*reservation);
    } catch (const std::exception&) {
        // Completion below releases the exact pending slot as a local error.
    }

    if (!is_current()) {
        retire_if_exact();
        outcome.stale = true;
        return outcome;
    }

    {
        LOCK(m_payment_audit_mutex);
        if (!IsShareAdmissionGenerationCurrent(admission_generation) ||
            m_payment_audit_runtime_generation !=
                expected_runtime_generation ||
            !m_payment_audit_runtime ||
            !m_payment_audit_runtime->collector ||
            !m_payment_audit_runtime->statement ||
            *m_payment_audit_runtime->statement != statement) {
            if (m_payment_audit_runtime_generation ==
                expected_runtime_generation) {
                ResetPaymentAuditRuntime();
            }
            outcome.stale = true;
            return outcome;
        }
        outcome.closed = static_cast<bool>(
            m_payment_audit_runtime->finalized);
        outcome.result =
            m_payment_audit_runtime->collector->CompleteShareVerification(
                std::move(*reservation), &outcome.error);
        if (!outcome.closed &&
            outcome.result == pq::ShareCollectionResult::ACCEPTED) {
            auto proof{
                m_payment_audit_runtime->collector->FinalizeCollection()};
            if (proof) {
                LocalPaymentAuditFinalization finalized{
                    std::move(proof), admission_generation,
                    expected_runtime_generation,
                    m_payment_audit_runtime->roster_source_generation};
                outcome.finalized = finalized;
                m_payment_audit_runtime->finalized =
                    std::move(finalized);
                ReleasePaymentAuditOverlay();
                m_payment_audit_runtime->finalization_last_attempt =
                    GetTime<std::chrono::microseconds>();
                m_payment_audit_runtime->finalization_attempt_in_flight =
                    true;
            }
        }
    }

    if (!is_current()) {
        retire_if_exact();
        outcome.finalized.reset();
        outcome.stale = true;
    }
    return outcome;
}

void CChainLocksHandler::ProcessPaymentAuditShare(
    CNode* from, CDataStream& payload)
{
    const uint64_t admission_generation{GetShareAdmissionGeneration()};
    if (admission_generation == 0) return;
    if (from == nullptr ||
        from->GetCommonVersion() < PQ_MNAUTH_PROTO_VERSION) {
        if (from != nullptr) from->fDisconnect = true;
        return;
    }
    const NodeId node_id{from->GetId()};
    const auto punish = [&](const char* reason) {
        if (PeerRef peer{m_peerman.GetPeerRef(node_id)}) {
            m_peerman.Misbehaving(*peer, 100, reason);
        }
    };
    const uint256 peer_identity{from->GetVerifiedProRegTxHash()};
    if (peer_identity.IsNull()) {
        punish("unauthenticated-pq-payment-audit-share");
        return;
    }
    if (payload.size() != pq::PaymentAuditShare::WIRE_SIZE) {
        punish("bad-pq-payment-audit-share-size");
        return;
    }
    pq::PaymentAuditShare share;
    try {
        payload >> share;
        if (!payload.empty()) {
            throw std::ios_base::failure(
                "trailing payment-audit share bytes");
        }
    } catch (const std::exception&) {
        punish("bad-pq-payment-audit-share-encoding");
        return;
    }
    std::shared_ptr<const PQRelayPlan> relay_plan;
    pq::PreparedPaymentAuditContextPtr prepared_context;
    uint64_t runtime_generation{0};
    {
        // Runtime construction belongs to the scheduler. This lock admits a
        // share only to an already-authenticated, generation-bound collector.
        LOCK(m_payment_audit_mutex);
        if (!IsShareAdmissionGenerationCurrent(admission_generation)) return;
        if (!m_payment_audit_runtime ||
            !m_payment_audit_runtime->collector ||
            !m_payment_audit_runtime->statement ||
            !m_payment_audit_runtime->signing_rosters ||
            !m_payment_audit_runtime->relay_plan) {
            return;
        }
        relay_plan = m_payment_audit_runtime->relay_plan;
        if (!relay_plan->authorized_recipients.contains(peer_identity) ||
            share.transcript.statement !=
                *m_payment_audit_runtime->statement) {
            return;
        }
        if (m_payment_audit_runtime->finalized) return;
        prepared_context =
            m_payment_audit_runtime->collector->GetPreparedContext();
        if (!prepared_context) return;
        runtime_generation = m_payment_audit_runtime_generation;
    }

    auto collection{CollectPaymentAuditShare(
        share, share.transcript.statement, admission_generation,
        runtime_generation)};
    if (collection.stale || collection.closed) return;
    if (!IsShareAdmissionGenerationCurrent(admission_generation)) {
        if (collection.finalized) {
            FinishPaymentAuditFinalizationAttempt(
                *collection.finalized);
        }
        return;
    }
    if (collection.result != pq::ShareCollectionResult::ACCEPTED) {
        if (collection.error ==
            pq::ShareCollectionError::INVALID_SIGNATURE) {
            punish("bad-pq-payment-audit-share-signature");
        }
        return;
    }
    if (!HasExactPaymentAuditRuntime(
            runtime_generation, share.transcript.statement,
            prepared_context, relay_plan) ||
        !IsCurrentPaymentAuditStatement(share.transcript.statement)) {
        if (collection.finalized) {
            FinishPaymentAuditFinalizationAttempt(
                *collection.finalized);
        }
        return;
    }
    RelayPaymentAuditShare(
        share, prepared_context, relay_plan,
        runtime_generation, admission_generation, peer_identity);
    if (!IsShareAdmissionGenerationCurrent(admission_generation)) {
        if (collection.finalized) {
            FinishPaymentAuditFinalizationAttempt(
                *collection.finalized);
        }
        return;
    }
    if (collection.finalized) {
        LOCK(m_share_lifecycle_mutex);
        if (!IsShareAdmissionGenerationCurrent(admission_generation)) {
            FinishPaymentAuditFinalizationAttempt(
                *collection.finalized);
            return;
        }
        SubmitPaymentAuditFinalizationAttempt(*collection.finalized);
    }
}

CChainLocksHandler::ChainLockShareCollectionOutcome
CChainLocksHandler::CollectChainLockShare(
    const pq::ChainLockShare& share,
    CurrentSigningContextsPtr signing_contexts,
    std::size_t variant_index,
    uint64_t admission_generation)
{
    ChainLockShareCollectionOutcome outcome;
    if (!signing_contexts ||
        variant_index >= signing_contexts->count ||
        share.GetStatement() !=
            signing_contexts->statements[variant_index]) {
        outcome.stale = true;
        return outcome;
    }
    const pq::ChainLockStatement& statement{
        signing_contexts->statements[variant_index]};
    uint64_t collector_generation{0};
    std::optional<
        pq::ChainLockCollector::ShareVerificationReservation> reservation;
    {
        LOCK(m_collector_mutex);
        if (!IsShareAdmissionGenerationCurrent(admission_generation) ||
            m_current_signing_contexts != signing_contexts ||
            variant_index >= signing_contexts->count) {
            outcome.stale = true;
            return outcome;
        }
        if (!m_collectors[variant_index]) {
            outcome.stale = true;
            return outcome;
        }
        collector_generation = m_collector_generation;
        outcome.collector_generation = collector_generation;
    }

    const auto retire_if_exact = [&]() {
        LOCK(m_collector_mutex);
        if (m_collector_generation == collector_generation &&
            m_current_signing_contexts == signing_contexts) {
            ResetCollectors();
        }
    };
    const auto has_exact_collector = [&]() {
        LOCK(m_collector_mutex);
        return m_collector_generation == collector_generation &&
               m_current_signing_contexts == signing_contexts &&
               variant_index < signing_contexts->count &&
               m_collectors[variant_index] != nullptr &&
               m_collectors[variant_index]->GetStatement() == statement;
    };
    const auto is_current = [&]() {
        return IsShareAdmissionGenerationCurrent(admission_generation) &&
               IsCurrentSigningSource(signing_contexts->source) &&
               has_exact_collector();
    };
    if (!is_current()) {
        retire_if_exact();
        outcome.stale = true;
        return outcome;
    }

    {
        LOCK(m_collector_mutex);
        if (!IsShareAdmissionGenerationCurrent(admission_generation) ||
            m_collector_generation != collector_generation ||
            m_current_signing_contexts != signing_contexts ||
            !m_collectors[variant_index]) {
            outcome.stale = true;
            return outcome;
        }
        pq::ChainLockCollector* collector{
            m_collectors[variant_index].get()};
        auto pending{collector->ReserveShareVerification(
            share, &outcome.error)};
        if (pending) {
            reservation.emplace(std::move(*pending));
        } else {
            outcome.result = outcome.error ==
                    pq::ShareCollectionError::DUPLICATE
                ? pq::ShareCollectionResult::DUPLICATE
                : pq::ShareCollectionResult::REJECTED;
        }
    }
    if (!reservation) {
        if (outcome.result == pq::ShareCollectionResult::DUPLICATE) {
            return outcome;
        }
        if (!is_current()) {
            retire_if_exact();
            outcome.stale = true;
        }
        return outcome;
    }

    try {
        pq::ChainLockCollector::VerifyReservedShare(*reservation, &m_verifier);
    } catch (const std::exception&) {
        // Completion below classifies an unverified reservation as local and
        // releases its exact pending slot.
    }

    if (!is_current()) {
        retire_if_exact();
        outcome.stale = true;
        return outcome;
    }

    {
        LOCK(m_collector_mutex);
        if (!IsShareAdmissionGenerationCurrent(admission_generation) ||
            m_collector_generation != collector_generation ||
            m_current_signing_contexts != signing_contexts) {
            if (m_collector_generation == collector_generation &&
                m_current_signing_contexts == signing_contexts) {
                ResetCollectors();
            }
            outcome.stale = true;
            return outcome;
        }
        pq::ChainLockCollector* collector{
            m_collectors[variant_index].get()};
        if (collector == nullptr) {
            ResetCollectors();
            outcome.stale = true;
            return outcome;
        }
        outcome.result = collector->CompleteShareVerification(
            std::move(*reservation), &outcome.error);
        if (outcome.result == pq::ShareCollectionResult::ACCEPTED) {
            auto proof{collector->FinalizeCollection()};
            if (proof) {
                outcome.finalized.emplace(LocalChainLockFinalization{
                    std::move(proof), signing_contexts, variant_index,
                    admission_generation,
                    collector_generation});
            }
        }
    }

    if (!is_current()) {
        retire_if_exact();
        outcome.finalized.reset();
        outcome.stale = true;
    }
    return outcome;
}

void CChainLocksHandler::SendRequestedChainLockShare(
    CNode& peer, const pq::ChainLockShareRef& ref, const CurrentSigningContextsPtr& contexts,
    std::size_t variant, uint64_t admission_generation)
{
    // Check the cheap connection-bound credit before consulting the live chain.
    if (!peer.HasShareRepair(ref)) return;
    if (!IsCurrentSigningSource(contexts->source) || !IsPQRelayPlanForActiveIdentity(contexts->relay_plan)) return;
    LOCK(m_share_lifecycle_mutex);
    if (!IsShareAdmissionGenerationCurrent(admission_generation)) return;
    bool allow_fallback;
    {
        LOCK(cs_main);
        if (IsPaymentAuditPresealActive()) return;
        allow_fallback = !IsBTCCPresealActive();
    }
    std::optional<pq::CompactChainLockShare> reply;
    {
        LOCK(m_collector_mutex);
        if (m_current_signing_contexts != contexts || !m_collectors[variant]) return;
        reply = m_collectors[variant]->GetVerifiedShare(ref);
    }
    if (reply && peer.TakeShareRepair(ref, allow_fallback)) {
        m_connman.PushMessage(&peer, CNetMsgMaker(peer.GetCommonVersion()).Make(NetMsgType::PQCLSHARE, *reply));
    }
}

void CChainLocksHandler::ProcessChainLockShare(CNode* from,
                                               CDataStream& payload, bool acknowledgement)
{
    const uint64_t admission_generation{GetShareAdmissionGeneration()};
    if (admission_generation == 0) return;
    if (from == nullptr || from->GetCommonVersion() < PQ_MNAUTH_PROTO_VERSION) {
        if (from != nullptr) from->fDisconnect = true;
        return;
    }
    const NodeId node_id{from->GetId()};
    const auto punish = [&](int score, const char* reason) {
        if (PeerRef peer{m_peerman.GetPeerRef(node_id)}) {
            m_peerman.Misbehaving(*peer, score, reason);
        }
    };
    const uint256 peer_identity{from->GetVerifiedProRegTxHash()};
    if (peer_identity.IsNull()) {
        punish(100, "unauthenticated-pq-clshare");
        return;
    }
    const auto size{payload.size()};
    const bool repair{size == pq::ChainLockShareRef::WIRE_SIZE};
    if (acknowledgement && !repair) {
        punish(100, "bad-pq-clack-size");
        return;
    }
    const bool has_sibling{size == pq::DescriptorChainLockShare::WITH_SIBLING_SIZE};
    const bool descriptor_share{has_sibling || size == pq::DescriptorChainLockShare::WIRE_SIZE};
    if (!repair && !descriptor_share && size != pq::CompactChainLockShare::WIRE_SIZE) {
        punish(100, "bad-pq-clshare-size");
        return;
    }

    pq::ChainLockShareRef ref;
    pq::DescriptorChainLockShare warm;
    std::optional<scheduled_wots::hidden::Hash> warm_sibling;
    pq::CompactChainLockShare full;
    try {
        if (repair) {
            payload >> ref;
        } else if (descriptor_share) {
            payload >> warm;
            if (has_sibling) payload >> warm_sibling.emplace();
            ref = warm;
        } else {
            payload >> full;
            ref = full;
        }
        if (!payload.empty()) throw std::ios_base::failure("trailing PQ ChainLock share bytes");
    } catch (const std::exception&) {
        punish(100, "bad-pq-clshare-encoding");
        return;
    }
    // A peer can use an already-published scheduler context. It cannot trigger
    // construction of chain, receipt, roster or collector state.
    const auto contexts{GetPublishedCurrentSigningContexts(admission_generation)};
    const auto current{contexts ? contexts->Find(ref.statement_logical_id) : std::nullopt};
    if (!current || !current->rosters || !contexts->relay_plan ||
        !contexts->relay_plan->authorized_recipients.contains(peer_identity)) return;
    const auto& prepared_context{contexts->prepared_contexts[current->variant_index]};
    if (!prepared_context) return;
    const auto signer{ref.GetSignerPosition()};
    if (!signer || !(prepared_context->AuthorizationMask() & (1U << signer->quorum_slot)) ||
        !pq::IsQuorumMemberSet(prepared_context->Rosters()[signer->quorum_slot].descriptor.valid_members,
                              signer->member_index)) return;
    if (acknowledgement) {
        if (prepared_context->Rosters()[signer->quorum_slot].members[signer->member_index].pro_tx_hash ==
            contexts->relay_plan->local_pro_tx_hash) {
            from->RememberSharePossession(contexts->OtherStatementId(current->variant_index), ref);
        }
        return;
    }
    if (repair) {
        SendRequestedChainLockShare(*from, ref, contexts, current->variant_index, admission_generation);
        return;
    }
    if (descriptor_share) {
        auto restored{m_chainlock_relay_cache.AssembleShareCandidate(warm, *prepared_context, warm_sibling)};
        if (!restored) {
            // A report can race a roster change or cache reset. Request one
            // descriptor-independent copy over the same authenticated link.
            if (from->RequestShareRepair(contexts->OtherStatementId(current->variant_index), ref, SteadyClock::now())) {
                m_connman.PushMessage(from, CNetMsgMaker(from->GetCommonVersion()).Make(NetMsgType::PQCLSHARE, ref));
            }
            return;
        }
        full = std::move(*restored);
    }
    const auto expanded{pq::ExpandCompactChainLockShare(full, *prepared_context)};
    if (!expanded) return;
    const pq::ChainLockShare& share{*expanded};
    if (!IsAuthorizedChainLockShareRelay(
            *current->rosters,
            contexts->relay_plan->authorized_recipients,
            peer_identity, share.transcript)) {
        // Shares are multi-hop gossip. The authenticated transport peer must
        // belong to an active roster, while the signed transcript identifies
        // the original member and is checked by the collector below. A share
        // can race a tip/predecessor change, which is not misbehavior.
        return;
    }

    auto collection{CollectChainLockShare(
        share, contexts, current->variant_index,
        admission_generation)};
    if (collection.stale ||
        !IsShareAdmissionGenerationCurrent(admission_generation)) {
        return;
    }
    // A first acceptance, including a relayed copy, establishes local possession.
    // Send only to the originating signer, which is the peer that retries its own shares.
    if (peer_identity == share.transcript.member_pro_tx_hash && !from->HasSharePossession(ref)) {
        bool held{collection.result == pq::ShareCollectionResult::ACCEPTED};
        if (!held && collection.result == pq::ShareCollectionResult::DUPLICATE) {
            LOCK(m_collector_mutex);
            held = m_current_signing_contexts == contexts && m_collectors[current->variant_index] &&
                   m_collectors[current->variant_index]->GetVerifiedShare(ref).has_value();
        }
        if (held) {
            from->RememberSharePossession(contexts->OtherStatementId(current->variant_index), ref);
            m_connman.PushMessage(from, CNetMsgMaker(from->GetCommonVersion()).Make(NetMsgType::PQCLACK, ref));
        }
    }
    if (collection.result != pq::ShareCollectionResult::ACCEPTED) {
        if (collection.error == pq::ShareCollectionError::LOCAL_ERROR) {
            return;
        }
        if (collection.error ==
            pq::ShareCollectionError::INVALID_SIGNATURE) {
            punish(100, "bad-pq-clshare-signature");
        } else if (collection.result ==
                   pq::ShareCollectionResult::REJECTED) {
            punish(100, "bad-pq-clshare-context");
        }
        return;
    }
    m_chainlock_relay_cache.RememberVerifiedShare(full, *prepared_context, &m_verifier);
    const auto collection_is_current = [&]() {
        if (!IsShareAdmissionGenerationCurrent(admission_generation) ||
            !IsCurrentSigningSource(contexts->source)) {
            return false;
        }
        LOCK(m_collector_mutex);
        return m_collector_generation ==
                   collection.collector_generation &&
               m_current_signing_contexts == contexts &&
               current->variant_index < contexts->count &&
               m_collectors[current->variant_index] != nullptr &&
               m_collectors[current->variant_index]->GetStatement() ==
                   share.GetStatement();
    };
    // Verification runs outside the collector lock. Bind both subsequent
    // side effects to the exact capability generation that accepted it.
    if (!collection_is_current()) return;
    MaybeCapturePaymentAuditResponse(
        share, current->rosters, admission_generation);
    if (!collection_is_current()) return;
    RelayChainLockShare(share, contexts, current->variant_index,
                        admission_generation, peer_identity);

    if (!IsShareAdmissionGenerationCurrent(admission_generation)) return;
    if (collection.finalized) {
        LOCK(m_share_lifecycle_mutex);
        if (!IsShareAdmissionGenerationCurrent(admission_generation)) return;
        BlockValidationState state;
        if (!ProcessCollectedChainLock(*collection.finalized, state)) {
            LogPrint(BCLog::CHAINLOCKS,
                     "CChainLocksHandler::%s -- locally collected PQ "
                     "ChainLock was rejected: %s\n",
                     __func__, state.ToString());
        }
    }
}

std::optional<CChainLocksHandler::PaymentAuditHistoricalReplayBoundary>
CChainLocksHandler::GetPaymentAuditHistoricalReplayBoundaryView(
    const PendingPaymentAuditReceiptDependency& owner,
    std::optional<int32_t> coverage_height) const
{
    AssertLockHeld(cs_main);
    AssertLockNotHeld(m_lookup_mutex);
    AssertLockNotHeld(m_btcc_preseal_mutex);
    // Observe marker/source state without m_store or dependency/frontier
    // queries: this bounded check also precedes external replay operations.
    if (!m_config || !m_persistence || m_persistence_failed.load() ||
        !m_chainman.IsBaseBlockSyncComplete() ||
        (m_chainman.IsSnapshotActive() && !m_chainman.IsSnapshotValidated()) ||
        owner.source != PaymentAuditReceiptDependencySource::PRESEAL_REPLAY ||
        owner.source_token.IsNull() ||
        owner.source_token != GetPaymentAuditReplaySourceToken() ||
        owner.receipt.IsNull() || !owner.receipt.IsStructurallyValid()) {
        return std::nullopt;
    }
    const CChain& chain{m_chainman.ActiveChain()};
    const CBlockIndex* active_tip{chain.Tip()};
    const CBlockIndex* selection_tip{active_tip
        ? ResolvePoWHistoricalSelectionTip(
              *active_tip, m_config->chainlock_schedule, coverage_height)
        : nullptr};
    const auto target{selection_tip ? pq::LatestEligibleChainLockTargetHeight(
        m_config->chainlock_schedule, selection_tip->nHeight) : std::nullopt};
    if (!target || *target <
            static_cast<int32_t>(m_config->chainlock_schedule.sign_lag)) {
        return std::nullopt;
    }
    const CBlockIndex* coverage{selection_tip->GetAncestor(
        *target - m_config->chainlock_schedule.sign_lag)};
    const auto usable = [](const CBlockIndex* index)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        return index && !index->IsAssumedValid() &&
               index->IsValid(BLOCK_VALID_SCRIPTS) &&
               !(index->nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) &&
               HasFullReceiptIndexProvenance(*index);
    };
    const CBlockIndex* carrier{chain[owner.receipt.carrier_height]};
    if (!usable(coverage) || !usable(carrier) || !usable(carrier->pprev) ||
        carrier->GetBlockHash() != owner.carrier_hash ||
        carrier->pprev->GetBlockHash() != owner.carrier_parent_hash ||
        carrier->nHeight > coverage->nHeight) return std::nullopt;
    if (ClassifyPaymentAuditReceiptCarrierContext(owner.receipt, *carrier,
            pq::PaymentAuditScheduleConfig{m_config->chainlock_schedule, m_config->btcc_schedule}) !=
        PaymentAuditContextStatus::READY) return std::nullopt;
    const auto durable{m_persistence->GetFinalityState().best};
    const int32_t floor{durable ? durable->statement.height
        : m_config->activation_predecessor_height};
    const CBlockIndex* predecessor{chain[floor]};
    if (!predecessor || coverage->nHeight <= floor ||
        (durable && predecessor->GetBlockHash() != durable->statement.block_hash)) {
        return std::nullopt;
    }
    pq::PaymentAuditPresealState markers;
    {
        LOCK(m_btcc_preseal_mutex);
        markers = m_payment_audit_preseal_state;
    }
    if (!markers.IsStructurallyValid()) return std::nullopt;
    const pq::PaymentAuditPresealMarker* latest{nullptr};
    for (const auto* candidate : {&markers.active, &markers.prospective}) {
        if (!*candidate) continue;
        const auto& marker{**candidate};
        const CBlockIndex* terminal{chain[marker.terminal_carrier_height]};
        if (!terminal || terminal->GetBlockHash() != marker.terminal_carrier_hash) continue;
        const CBlockIndex* earliest{chain[marker.earliest_carrier_height]};
        if (!usable(earliest) || !usable(earliest->pprev) ||
            !usable(terminal) || !usable(terminal->pprev) ||
            earliest->GetBlockHash() != marker.earliest_carrier_hash ||
            IndexedPaymentAuditReceiptState(*earliest->pprev) !=
                marker.predecessor_receipt_state ||
            earliest->pprev->pqPaymentProbationStateHash !=
                marker.predecessor_probation_state_hash) return std::nullopt;
        if (!latest || marker.terminal_carrier_height > latest->terminal_carrier_height) {
            latest = &marker;
        }
    }
    if (!latest || latest->terminal_carrier_hash != owner.carrier_hash ||
        latest->terminal_receipt != owner.receipt) return std::nullopt;
    const auto previous{IndexedPaymentAuditReceiptState(*carrier->pprev)};
    const auto applied{previous ? pq::ApplyPaymentAuditReceipt(
        m_genesis_hash, *previous, owner.receipt) : std::nullopt};
    const auto btcc{IndexedBTCCReceiptState(*coverage)};
    const auto audit{IndexedPaymentAuditReceiptState(*coverage)};
    if (!applied || applied != IndexedPaymentAuditReceiptState(*carrier) ||
        owner.receipt.next_probation_state_hash != carrier->pqPaymentProbationStateHash ||
        !btcc || !audit || coverage->pqPaymentProbationStateHash.IsNull()) {
        return std::nullopt;
    }
    return PaymentAuditHistoricalReplayBoundary{owner, coverage->nHeight,
        coverage->GetBlockHash(), durable, *btcc, *audit,
        coverage->pqPaymentProbationStateHash};
}

std::optional<CChainLocksHandler::PaymentAuditHistoricalReplayBoundary>
CChainLocksHandler::SelectPaymentAuditHistoricalReplayBoundary(
    const PendingPaymentAuditReceiptDependency& owner,
    std::optional<int32_t> coverage_height) const
{
    AssertLockHeld(cs_main);
    const auto selected{GetPaymentAuditHistoricalReplayBoundaryView(owner, coverage_height)};
    if (!selected || !m_store) return std::nullopt;
    const auto accepted{m_store->GetBestRecord()};
    if (accepted.has_value() != selected->durable_prior.has_value() ||
        (accepted && accepted->metadata != *selected->durable_prior)) return std::nullopt;
    const CBlockIndex* coverage{m_chainman.ActiveChain()[selected->coverage_height]};
    const int32_t floor{selected->durable_prior
        ? selected->durable_prior->statement.height : m_config->activation_predecessor_height};
    if (ClassifyHistoricalReceiptIndexRangeCached(*coverage, floor + 1) !=
            PaymentAuditContextStatus::READY) return std::nullopt;
    const CBlockIndex* carrier{m_chainman.ActiveChain()[owner.receipt.carrier_height]};
    CBlock block;
    pq::PaymentAuditReceipt decoded;
    if (!m_chainman.m_blockman.ReadBlockFromDisk(block, *carrier) ||
        block.GetHash() != owner.carrier_hash ||
        !ExtractPaymentAuditReceipt(block, decoded) || decoded != owner.receipt) {
        return std::nullopt;
    }
    return selected;
}

pq::PreparedChainLockContextPtr
CChainLocksHandler::BuildPaymentAuditHistoricalReplaySealContext(
    const PaymentAuditHistoricalReplayBoundary& boundary,
    const pq::PaymentAuditStatement& statement) const
{
    AssertLockHeld(cs_main);
    const auto selected{SelectPaymentAuditHistoricalReplayBoundary(
        boundary.owner, boundary.coverage_height)};
    const auto& receipt{boundary.owner.receipt};
    const auto& seal_statement{statement.seal_statement};
    const CBlockIndex* seal{m_chainman.ActiveChain()[receipt.seal_height]};
    if (!selected || *selected != boundary || !statement.IsStructurallyValid() ||
        pq::GetPaymentAuditLogicalId(m_genesis_hash, statement) != receipt.audit_logical_id ||
        seal == nullptr || seal->GetBlockHash() != receipt.seal_block_hash ||
        seal_statement.height != receipt.seal_height ||
        seal_statement.block_hash != receipt.seal_block_hash ||
        !IsPaymentAuditReplayFloorStatementValid(seal_statement, *seal)) return nullptr;
    const auto cache{GetQuorumRosterCache()};
    const auto rosters{cache ? cache->GetVerifiedActiveNoPublish(
        seal->nHeight, *seal, seal_statement.roster_beacons.active) : nullptr};
    if (!rosters) return nullptr;
    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_PAYMENT_AUDIT_HISTORICAL_REPLAY_V1"}
           << m_genesis_hash << receipt << boundary.owner.carrier_hash
           << boundary.owner.carrier_parent_hash << boundary.owner.source_token
           << boundary.coverage_height << boundary.coverage_hash
           << boundary.receipt_state << boundary.payment_audit_state
           << boundary.probation_state_hash << boundary.durable_prior.has_value();
    if (boundary.durable_prior) {
        writer << boundary.durable_prior->statement << boundary.durable_prior->logical_id
               << boundary.durable_prior->witness_id;
    }
    const pq::VerifiedPoWHistoricalBoundary proof{
        m_genesis_hash, m_config->chainlock_schedule,
        pq::GetLogicalChainLockId(m_genesis_hash, seal_statement), writer.GetHash()};
    return pq::PreparedChainLockContext::CreateFromPoWHistory(
        m_config->chainlock_schedule, seal_statement, rosters, proof);
}

VerifiedPaymentAuditReceiptTransitionPtr
CChainLocksHandler::GetPaymentAuditHistoricalReplayTransition(
    const pq::PaymentAuditReceipt& receipt, const CBlockIndex& carrier) const
{
    AssertLockHeld(cs_main);
    const auto& proof{m_payment_audit_historical_replay_proof};
    if (!proof || !proof->transition || !deterministicMNManager) return nullptr;
    const auto& verified{*proof->transition};
    const auto& boundary{proof->boundary};
    const auto current{GetPaymentAuditHistoricalReplayBoundaryView(
        boundary.owner, boundary.coverage_height)};
    const CBlockIndex* seal{m_chainman.ActiveChain()[receipt.seal_height]};
    if (!current || *current != boundary || receipt != boundary.owner.receipt ||
        receipt != verified.m_receipt || carrier.GetBlockHash() != boundary.owner.carrier_hash ||
        carrier.nHeight != receipt.carrier_height || !carrier.pprev ||
        carrier.pprev->GetBlockHash() != verified.m_carrier_parent_hash ||
        carrier.pprev->nHeight != verified.m_carrier_parent_height ||
        carrier.pprev->pqPaymentProbationStateHash != verified.m_parent_probation_state_hash ||
        verified.m_statement.commitment.previous_probation_state_hash !=
            verified.m_parent_probation_state_hash ||
        verified.m_archive_revision != 0 ||
        !IsQuorumRosterSourceGenerationCurrent(verified.m_roster_source_generation) ||
        deterministicMNManager->PaymentProbationStateViewGeneration() !=
            verified.m_probation_state_view_generation ||
        !seal || seal->IsAssumedValid() || !seal->IsValid(BLOCK_VALID_SCRIPTS) ||
        (seal->nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) ||
        !HasFullReceiptIndexProvenance(*seal) ||
        !IsPaymentAuditReplayFloorStatementValid(verified.m_statement.seal_statement, *seal)) {
        return nullptr;
    }
    const pq::PQPaymentAuditReceiptIdentity identity{
        receipt.epoch, receipt.carrier_height, receipt.result_hash};
    const auto& transition{verified.m_transition};
    if (transition.ProvenanceGeneration() != verified.m_probation_state_view_generation ||
        transition.PreviousStateHash() != verified.m_parent_probation_state_hash ||
        transition.AppliedReceipt() != identity ||
        transition.Result().StateHash() != receipt.next_probation_state_hash) return nullptr;
    return proof->transition;
}

bool CChainLocksHandler::PersistPaymentAuditHistoricalReplayWitness(
    const pq::FinalPaymentAudit& audit,
    const PaymentAuditHistoricalReplayBoundary& boundary)
{
    AssertLockHeld(cs_main);
    if (!m_payment_audit_recovery_store || m_persistence_failed.load()) return false;
    const auto snapshot{m_payment_audit_recovery_store->GetRetentionSnapshot()};
    if (!snapshot) {
        m_persistence_failed.store(true);
        return false;
    }
    const auto& receipt{boundary.owner.receipt};
    const pq::PaymentAuditRecoveryIdentity identity{receipt.epoch,
        receipt.carrier_height, boundary.owner.carrier_hash,
        receipt.audit_logical_id, receipt.audit_witness_id};
    std::optional<pq::PaymentAuditRecoveryReplacement> replacement;
    const bool already_retained{std::any_of(snapshot->retained.begin(),
        snapshot->retained.end(), [&](const auto& retained) {
            return retained.witness_id == identity.witness_id;
        })};
    if (!already_retained && snapshot->retained.size() >=
            pq::PaymentAuditRecoveryStore::MAX_RETAINED_AUDITS) {
        pq::PaymentAuditPresealState markers;
        {
            LOCK(m_btcc_preseal_mutex);
            markers = m_payment_audit_preseal_state;
        }
        if (!markers.IsStructurallyValid()) return false;
        const CChain& chain{m_chainman.ActiveChain()};
        const CBlockIndex* seal{chain[receipt.seal_height]};
        if (!seal || seal->GetBlockHash() != receipt.seal_block_hash) return false;
        const pq::PaymentAuditRecoveryIdentity* victim{nullptr};
        bool victim_off_branch{false};
        for (const auto& retained : snapshot->retained) {
            // A marker may still need this exact witness even when its
            // original carrier was replaced on another branch.
            const std::array marker_slots{&markers.active, &markers.prospective};
            const bool owned{std::any_of(marker_slots.begin(), marker_slots.end(),
                [&](const auto* marker) {
                    return *marker && (*marker)->terminal_receipt.audit_witness_id ==
                        retained.witness_id;
                })};
            if (owned) continue;
            const CBlockIndex* old{chain[retained.carrier_height]};
            const bool off_branch{!old || old->GetBlockHash() != retained.carrier_hash};
            if (!off_branch) {
                const auto indexed{IndexedPaymentAuditReceiptState(*old)};
                if (retained.epoch >= identity.epoch || !indexed ||
                    indexed->cursor.epoch != retained.epoch ||
                    indexed->cursor.carrier_height != retained.carrier_height ||
                    indexed->cursor.audit_logical_id != retained.logical_id ||
                    indexed->cursor.audit_witness_id != retained.witness_id ||
                    seal->nHeight < old->nHeight ||
                    seal->GetAncestor(old->nHeight) != old) continue;
            }
            // Prefer obsolete branches, then the oldest covered package;
            // keep the most recent preceding recovery available to peers.
            if (!victim || (off_branch && !victim_off_branch) ||
                (off_branch == victim_off_branch &&
                 retained.carrier_height < victim->carrier_height)) {
                victim = &retained;
                victim_off_branch = off_branch;
            }
        }
        if (!victim) return false;
        replacement = pq::PaymentAuditRecoveryReplacement{
            *victim, identity, snapshot->revision};
    }
    const auto result{m_payment_audit_recovery_store->Persist(
        pq::VerifiedPaymentAuditRecoveryAdmission{identity, audit},
        std::move(replacement))};
    if (result == pq::PaymentAuditRecoveryStoreResult::ACCEPTED ||
        result == pq::PaymentAuditRecoveryStoreResult::DUPLICATE_WITNESS) return true;
    if (result == pq::PaymentAuditRecoveryStoreResult::CORRUPT ||
        result == pq::PaymentAuditRecoveryStoreResult::DATABASE_ERROR) {
        m_persistence_failed.store(true);
    }
    LogPrintf("CChainLocksHandler::%s -- failed to retain recovered payment audit %s (%d)\n",
              __func__, identity.witness_id.ToString(), static_cast<int>(result));
    return false;
}

void CChainLocksHandler::RetirePaymentAuditRecoveryThroughCheckpoint()
{
    AssertLockHeld(cs_main);
    if (!m_payment_audit_recovery_store || !m_payment_audit_store ||
        m_persistence_failed.load()) return;
    const auto checkpoint{m_payment_audit_store->GetPruneCheckpoint()};
    if (!checkpoint) return;
    const auto snapshot{m_payment_audit_recovery_store->GetRetentionSnapshot()};
    if (!snapshot) {
        m_persistence_failed.store(true);
        return;
    }
    for (const auto& retained : snapshot->retained) {
        const CBlockIndex* carrier{m_chainman.ActiveChain()[retained.carrier_height]};
        if (retained.epoch > checkpoint->prune_through_epoch ||
            retained.carrier_height > checkpoint->covered_through_height ||
            !carrier || carrier->GetBlockHash() != retained.carrier_hash ||
            !IsPaymentAuditCheckpointAuthenticated(*checkpoint, *carrier)) continue;
        const auto result{m_payment_audit_recovery_store->RetireCovered(
            pq::PaymentAuditRecoveryRetirement{retained, *checkpoint, snapshot->revision})};
        if (result == pq::PaymentAuditRecoveryStoreResult::CORRUPT ||
            result == pq::PaymentAuditRecoveryStoreResult::DATABASE_ERROR) {
            m_persistence_failed.store(true);
        }
        // One bounded fsync per scheduler pass; refresh the revision before
        // retiring another entry on the following pass.
        return;
    }
}

std::optional<bool> CChainLocksHandler::TryProcessPaymentAuditHistoricalReplay(
    const pq::FinalPaymentAudit& audit, const PaymentAuditHistoricalContext& historical)
{
    AssertLockNotHeld(cs_main);
    const auto& owner{historical.dependency};
    if (owner.source != PaymentAuditReceiptDependencySource::PRESEAL_REPLAY || !m_config) {
        return std::nullopt;
    }
    const auto& receipt{owner.receipt};
    std::optional<PaymentAuditHistoricalReplayBoundary> boundary;
    pq::PreparedChainLockContextPtr seal_context;
    ScopedFinalitySnapshotVerificationRetention retention{deterministicMNManager.get()};
    {
        LOCK(cs_main);
        // PoW-history selection starts only after base synchronization.
        // Ordinary certificate verification remains available before then.
        if (!m_chainman.IsBaseBlockSyncComplete() ||
            (m_chainman.IsSnapshotActive() && !m_chainman.IsSnapshotValidated())) {
            return std::nullopt;
        }
        const CBlockIndex* tip{m_chainman.ActiveTip()};
        const auto target{tip ? pq::LatestEligibleChainLockTargetHeight(
            m_config->chainlock_schedule, tip->nHeight) : std::nullopt};
        if (!target || int64_t{receipt.carrier_height} >
                int64_t{*target} - m_config->chainlock_schedule.sign_lag) return std::nullopt;
        const auto current{ResolvePendingPaymentAuditContext(receipt.audit_witness_id)};
        if (!current || *current != historical) return false;
        boundary = SelectPaymentAuditHistoricalReplayBoundary(owner);
        if (!boundary) return false;
        seal_context = BuildPaymentAuditHistoricalReplaySealContext(*boundary, audit.statement);
    }
    const auto classification{pq::ClassifyPaymentAuditReports(audit)};
    const auto* subject_beacon{pq::FindRosterBeaconSeed(
        audit.statement.seal_statement.roster_beacons.active, receipt.epoch)};
    if (!seal_context || !audit.IsStructurallyValid() || !classification ||
        audit.GetLogicalId(m_genesis_hash) != receipt.audit_logical_id ||
        audit.GetWitnessId(m_genesis_hash) != receipt.audit_witness_id ||
        audit.statement.commitment.seed.epoch != receipt.epoch ||
        pq::GetPaymentAuditCommitmentHash(m_genesis_hash, audit.statement.commitment) != receipt.commitment_hash ||
        pq::GetPaymentAuditResultHash(m_genesis_hash, audit, *classification) != receipt.result_hash ||
        classification->online_members != receipt.online_members ||
        !subject_beacon || *subject_beacon != receipt.subject_roster_beacon) return false;
    pq::RosterAuthorizationVerificationContext authorization;
    uint64_t roster_generation{0};
    int32_t reconstruction_floor{-1};
    const auto rosters{BuildPaymentAuditVerificationRosters(audit.statement,
        nullptr, &authorization, false, nullptr, &historical, &roster_generation,
        &reconstruction_floor, true, nullptr, seal_context)};
    const pq::PaymentAuditScheduleConfig schedule{m_config->chainlock_schedule, m_config->btcc_schedule};
    auto prepared{rosters ? pq::PrepareFinalPaymentAuditVerification(
        schedule, audit, rosters, authorization) : std::nullopt};
    if (!prepared) return false;
    {
        LOCK(m_verification_mutex);
        if (!m_verifier.VerifyChecks(std::move(prepared->checks))) return false;
    }
    return m_chainman.ActiveChainstate().RunWithStableActiveChain([&]() EXCLUSIVE_LOCKS_REQUIRED(!cs_main) {
        pq::PreparedChainLockContextPtr current_seal;
        {
            LOCK(cs_main);
            const auto current{ResolvePendingPaymentAuditContext(receipt.audit_witness_id)};
            if (!current || *current != historical) return false;
            current_seal = BuildPaymentAuditHistoricalReplaySealContext(*boundary, audit.statement);
        }
        if (!current_seal) return false;
        pq::FrozenQuorumRoster subject;
        pq::RosterAuthorizationVerificationContext current_authorization;
        uint64_t current_generation{0};
        int32_t current_floor{-1};
        const auto current_rosters{BuildPaymentAuditVerificationRosters(audit.statement,
            &subject, &current_authorization, false, nullptr, &historical,
            &current_generation, &current_floor, false, nullptr, current_seal)};
        if (!current_rosters || current_generation != roster_generation ||
            current_floor != reconstruction_floor ||
            current_seal->AuthorizationMask() != seal_context->AuthorizationMask()) return false;
        for (std::size_t slot{0}; slot < rosters->Rosters().size(); ++slot) {
            if (!SameFrozenQuorumRoster(rosters->Rosters()[slot], current_rosters->Rosters()[slot])) {
                return false;
            }
        }
        LOCK(cs_main);
        const auto current{ResolvePendingPaymentAuditContext(receipt.audit_witness_id)};
        const auto selected{SelectPaymentAuditHistoricalReplayBoundary(owner, boundary->coverage_height)};
        if (!current || *current != historical || !selected || *selected != *boundary ||
            !IsQuorumRosterSourceGenerationCurrent(roster_generation)) return false;
        const CBlockIndex* carrier{m_chainman.ActiveChain()[receipt.carrier_height]};
        auto transition{DerivePaymentAuditProbationTransition(audit.statement.commitment,
            subject, *carrier->pprev, receipt.carrier_height, receipt.result_hash, receipt.online_members)};
        if (!transition || transition->Result().StateHash() != receipt.next_probation_state_hash) return false;
        // Publish replay authority only after the complete verified package
        // is durable. Raw bytes alone can never recreate this authority.
        if (!PersistPaymentAuditHistoricalReplayWitness(audit, *boundary)) return false;
        const uint64_t probation_generation{transition->ProvenanceGeneration()};
        VerifiedPaymentAuditReceiptTransitionPtr verified{new VerifiedPaymentAuditReceiptTransition{
            receipt, audit.statement, carrier->pprev->GetBlockHash(), carrier->pprev->nHeight,
            carrier->pprev->pqPaymentProbationStateHash, 0, roster_generation,
            probation_generation, reconstruction_floor, seal_context->AuthorizationMask(),
            std::move(*transition)}};
        // The historical trust substitute belongs only to this RAM proof.
        // It never enters the ordinary audit archive or finality store.
        m_payment_audit_historical_replay_proof =
            std::make_shared<const PaymentAuditHistoricalReplayProof>(
                PaymentAuditHistoricalReplayProof{*boundary, std::move(verified)});
        if (!GetPaymentAuditHistoricalReplayTransition(receipt, *carrier)) {
            m_payment_audit_historical_replay_proof.reset();
            return false;
        }
        return true;
    });
}

pq::VerifiedRosterSetPtr
CChainLocksHandler::BuildPaymentAuditVerificationRosters(
    const pq::PaymentAuditStatement& statement,
    pq::FrozenQuorumRoster* subject_out,
    pq::RosterAuthorizationVerificationContext* authorization_out,
    bool require_live_transition_finality,
    PaymentAuditRosterBuildStatus* status,
    const PaymentAuditHistoricalContext* historical,
    uint64_t* roster_source_generation_out,
    int32_t* reconstruction_floor_out,
    bool defer_historical_provenance,
    std::optional<PendingPaymentAuditSealDependency>*
        missing_seal,
    pq::PreparedChainLockContextPtr historical_seal_context) const
{
    if (status != nullptr) {
        *status = PaymentAuditRosterBuildStatus::INVALID;
    }
    if (authorization_out != nullptr) {
        *authorization_out = {};
    }
    if (roster_source_generation_out != nullptr) {
        *roster_source_generation_out = 0;
    }
    if (reconstruction_floor_out != nullptr) {
        *reconstruction_floor_out = -1;
    }
    if (missing_seal != nullptr) missing_seal->reset();
    if (!statement.IsStructurallyValid() ||
        (historical != nullptr && require_live_transition_finality)) {
        return nullptr;
    }
    if (!m_config || !m_quorum_build_config) {
        if (status != nullptr) {
            *status = PaymentAuditRosterBuildStatus::LOCAL_ERROR;
        }
        return nullptr;
    }
    const auto expected_seal{pq::NextEligibleChainLockTargetHeight(
        m_config->chainlock_schedule,
        statement.seal_statement.previous_chainlock_height)};
    if (!expected_seal || statement.commitment.seal_height !=
                              *expected_seal) {
        return nullptr;
    }
    uint64_t roster_source_generation{0};
    const auto roster_cache{
        GetQuorumRosterCache(&roster_source_generation)};
    if (!roster_cache) {
        if (status != nullptr) {
            *status = PaymentAuditRosterBuildStatus::LOCAL_ERROR;
        }
        return nullptr;
    }

    const pq::PaymentAuditScheduleConfig schedule_config{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    const auto epoch_schedule{pq::BuildPaymentAuditEpochSchedule(
        schedule_config, statement.commitment.seed.epoch)};
    const auto round{
        epoch_schedule
            ? pq::SelectPaymentAuditRound(
                  schedule_config, *epoch_schedule, m_genesis_hash,
                  statement.commitment.subject_descriptor_hash,
                  statement.commitment.seed)
            : std::nullopt};
    if (!round || round->selected_row !=
                      statement.commitment.selected_row ||
        round->response_height != statement.commitment.response_height ||
        round->deadline_height != statement.commitment.deadline_height ||
        round->seal_height != statement.commitment.seal_height) {
        return nullptr;
    }

    LOCK(cs_main);
    if (m_chainman.IsSnapshotActive() &&
        !m_chainman.IsSnapshotValidated()) {
        if (status != nullptr) {
            *status = PaymentAuditRosterBuildStatus::LOCAL_ERROR;
        }
        return nullptr;
    }
    const CBlockIndex* seal{
        m_chainman.m_blockman.LookupBlockIndex(
            statement.seal_statement.block_hash)};
    const auto seal_status{ClassifyPaymentAuditSealContextCached(
        seal, round->seal_height,
        statement.seal_statement.previous_chainlock_height,
        statement.seal_statement.previous_chainlock_hash,
        historical == nullptr
            ? PaymentAuditSealValidation::LIVE_EXACT
            : PaymentAuditSealValidation::THRESHOLD_ATTESTED_HISTORY)};
    if (seal_status != PaymentAuditContextStatus::READY) {
        if (status != nullptr &&
            seal_status == PaymentAuditContextStatus::LOCAL_ERROR) {
            *status = PaymentAuditRosterBuildStatus::LOCAL_ERROR;
        }
        return nullptr;
    }
    if (statement.seal_statement.previous_chainlock_height <
            m_config->activation_predecessor_height) {
        return nullptr;
    }
    const auto indexed_btcc{IndexedBTCCReceiptState(*seal)};
    const auto indexed_audit{IndexedPaymentAuditReceiptState(*seal)};
    pq::BTCCValidationError btcc_error{pq::BTCCValidationError::NONE};
    if (!indexed_btcc || !indexed_audit) {
        if (status != nullptr) {
            *status = PaymentAuditRosterBuildStatus::LOCAL_ERROR;
        }
        return nullptr;
    }
    if (*indexed_btcc != statement.seal_statement.btcc_receipt_state ||
        *indexed_audit !=
            statement.seal_statement.payment_audit_receipt_state ||
        seal->pqPaymentProbationStateHash !=
            statement.seal_statement.payment_probation_state_hash ||
        !pq::ValidateBTCCursorTransition(
            m_config->btcc_schedule, *seal,
            statement.seal_statement.previous_btcc_cursor,
            statement.seal_statement.accepted_btcc_cursor,
            statement.seal_statement.btcc_advance, &btcc_error)) {
        return nullptr;
    }
    const auto seed_context{GetPaymentAuditSeedReceiptContext(
        m_genesis_hash, schedule_config,
        m_config->activation_predecessor_height, *epoch_schedule, *seal)};
    if (seed_context.status != PaymentAuditContextStatus::READY) {
        if (status != nullptr &&
            seed_context.status == PaymentAuditContextStatus::LOCAL_ERROR) {
            *status = PaymentAuditRosterBuildStatus::LOCAL_ERROR;
        }
        return nullptr;
    }
    if (!seed_context.seed_point ||
        *seed_context.seed_point != statement.commitment.seed.anchor) {
        return nullptr;
    }
    if (m_store) {
        const auto predecessor{m_store->GetByHeight(
            statement.seal_statement.previous_chainlock_height)};
        if (predecessor &&
            (predecessor->statement.block_hash !=
                 statement.seal_statement.previous_chainlock_hash ||
             predecessor->statement.accepted_btcc_cursor !=
                 statement.seal_statement.previous_btcc_cursor)) {
            return nullptr;
        }
    }

    const CBlockIndex* historical_carrier{nullptr};
    if (historical != nullptr) {
        const auto& receipt{historical->dependency.receipt};
        historical_carrier = m_chainman.m_blockman.LookupBlockIndex(
            historical->dependency.carrier_hash);
        if (historical_carrier == nullptr) {
            if (status != nullptr) {
                *status = PaymentAuditRosterBuildStatus::LOCAL_ERROR;
            }
            return nullptr;
        }
        if (historical_carrier->nHeight != receipt.carrier_height ||
            historical_carrier->pprev == nullptr ||
            historical_carrier->pprev->GetBlockHash() !=
                historical->dependency.carrier_parent_hash ||
            (historical_carrier->nStatus & BLOCK_FAILED_MASK) ||
            receipt.epoch != statement.commitment.seed.epoch ||
            receipt.seal_height != statement.commitment.seal_height ||
            receipt.seal_block_hash !=
                statement.seal_statement.block_hash ||
            receipt.audit_logical_id != pq::GetPaymentAuditLogicalId(
                m_genesis_hash, statement) ||
            receipt.commitment_hash != pq::GetPaymentAuditCommitmentHash(
                m_genesis_hash, statement.commitment) ||
            historical_carrier->GetAncestor(seal->nHeight) != seal) {
            return nullptr;
        }
    }
    auto seal_context{std::move(historical_seal_context)};
    if (seal_context &&
        (historical == nullptr ||
         historical->dependency.source !=
             PaymentAuditReceiptDependencySource::PRESEAL_REPLAY ||
         seal_context->GenesisHash() != m_genesis_hash ||
         seal_context->Schedule() != m_config->chainlock_schedule ||
         seal_context->Statement() != statement.seal_statement ||
         seal_context->Authorization().admission !=
             pq::RosterAuthorizationAdmission::POW_HISTORY)) {
        return nullptr;
    }
    if (!seal_context) {
        const auto accepted_seal_record{m_store
            ? ResolvePaymentAuditSealRecord(
                  *m_store, m_genesis_hash, statement.seal_statement)
            : std::optional<pq::VerifiedRosterAuthorizationBaseView>{}};
        if (!accepted_seal_record) {
            if (historical == nullptr || m_store == nullptr) {
                if (status != nullptr) {
                    *status = PaymentAuditRosterBuildStatus::LOCAL_ERROR;
                }
                return nullptr;
            }
            std::optional<pq::RosterAuthorizationBaseIdentity> objective_base;
            if (statement.seal_statement.roster_transition !=
                pq::RosterAuthorizationTransitionKind::INITIALIZE) {
                (void)ResolveObjectiveRosterAuthorizationContext(
                    *seal, nullptr, &objective_base);
                if (!objective_base) {
                    if (status != nullptr) {
                        *status = PaymentAuditRosterBuildStatus::LOCAL_ERROR;
                    }
                    return nullptr;
                }
                if (*objective_base !=
                    statement.seal_statement.roster_authorization_base) {
                    return nullptr;
                }
            }
            const auto dependency{MakePendingPaymentAuditSealDependency(
                m_genesis_hash, historical->dependency,
                statement.seal_statement, objective_base)};
            if (!dependency) return nullptr;
            if (missing_seal != nullptr) {
                *missing_seal = *dependency;
            }
            if (status != nullptr) {
                *status = PaymentAuditRosterBuildStatus::MISSING_SEAL;
            }
            return nullptr;
        }
        seal_context = accepted_seal_record->verification_context;
    }
    const CBlockIndex* response{
        seal->GetAncestor(round->response_height)};
    const auto response_status{ClassifyPaymentAuditResponseContext(
        response, require_live_transition_finality)};
    if (response_status != PaymentAuditContextStatus::READY) {
        if (status != nullptr &&
            response_status == PaymentAuditContextStatus::LOCAL_ERROR) {
            *status = PaymentAuditRosterBuildStatus::LOCAL_ERROR;
        }
        return nullptr;
    }

    const auto seal_rosters{seal_context->RosterSetPtr()};
    if (!seal_rosters) {
        if (status != nullptr) {
            *status = PaymentAuditRosterBuildStatus::LOCAL_ERROR;
        }
        return nullptr;
    }
    const std::optional<uint8_t> authorization_mask{
        seal_context->AuthorizationMask()};
    if (!authorization_mask ||
        !pq::IsSigningRosterAuthorizationMask(*authorization_mask)) {
        return nullptr;
    }
    const auto& authorization{seal_context->Authorization()};
    const pq::RosterBeaconSeed* subject_beacon{pq::FindRosterBeaconSeed(
        statement.seal_statement.roster_beacons.active,
        statement.commitment.subject_epoch)};
    if (subject_beacon == nullptr ||
        subject_beacon->anchor_kind !=
            pq::RosterBeaconAnchorKind::NORMAL) {
        return nullptr;
    }
    const auto subject_it{std::find_if(
        seal_rosters->Rosters().begin(),
        seal_rosters->Rosters().end(),
        [&](const pq::FrozenQuorumRoster& roster) {
            return roster.descriptor.epoch ==
                statement.commitment.subject_epoch;
        })};
    if (subject_it == seal_rosters->Rosters().end()) {
        return nullptr;
    }
    const auto& subject{subject_it->descriptor};
    if (subject.epoch != statement.commitment.subject_epoch ||
        subject.base_hash !=
            statement.commitment.subject_quorum_base_hash ||
        subject.valid_members !=
            statement.commitment.subject_valid_members ||
        pq::GetPaymentAuditDescriptorHash(m_genesis_hash, subject) !=
            statement.commitment.subject_descriptor_hash) {
        return nullptr;
    }
    if (statement.seal_statement.payment_probation_state_hash !=
            seal->pqPaymentProbationStateHash) {
        return nullptr;
    }
    const CBlockIndex* subject_snapshot{
        response->GetAncestor(subject.snapshot_height)};
    if (subject_snapshot == nullptr ||
        subject_snapshot->GetBlockHash() != subject.snapshot_hash) {
        if (status != nullptr) {
            *status = PaymentAuditRosterBuildStatus::LOCAL_ERROR;
        }
        return nullptr;
    }
    int32_t reconstruction_floor{-1};
    if (historical_carrier != nullptr) {
        reconstruction_floor =
            statement.seal_statement.previous_chainlock_height;
        const auto include_snapshots = [&](const pq::FrozenQuorumRosters& rosters) {
            for (const auto& roster : rosters) {
                reconstruction_floor = std::min(
                    reconstruction_floor,
                    roster.descriptor.snapshot_height);
            }
        };
        include_snapshots(seal_rosters->Rosters());
        reconstruction_floor = std::min(
            reconstruction_floor, subject.snapshot_height);
        if (!defer_historical_provenance) {
            const auto provenance_status{
                ClassifyHistoricalReceiptIndexRangeCached(
                    *historical_carrier->pprev, reconstruction_floor)};
            if (provenance_status != PaymentAuditContextStatus::READY) {
                if (status != nullptr &&
                    provenance_status ==
                        PaymentAuditContextStatus::LOCAL_ERROR) {
                    *status = PaymentAuditRosterBuildStatus::LOCAL_ERROR;
                }
                return nullptr;
            }
        }
    }
    if (subject_out != nullptr) {
        *subject_out = *subject_it;
    }
    if (authorization_out != nullptr) {
        *authorization_out = authorization;
    }
    if (status != nullptr) {
        *status = PaymentAuditRosterBuildStatus::VALID;
    }
    if (roster_source_generation_out != nullptr) {
        *roster_source_generation_out = roster_source_generation;
    }
    if (reconstruction_floor_out != nullptr) {
        *reconstruction_floor_out = reconstruction_floor;
    }
    return seal_rosters;
}

void CChainLocksHandler::ProcessPaymentAuditCertificate(
    CNode* from, CDataStream& payload)
{
    if (from == nullptr) return;
    const NodeId node_id{from->GetId()};
    const auto punish = [&](const char* reason) {
        if (PeerRef peer{m_peerman.GetPeerRef(node_id)}) {
            m_peerman.Misbehaving(*peer, 100, reason);
        }
    };
    PaymentAuditRemoteRequestContext remote;
    {
        LOCK(cs_main);
        remote.requested = m_peerman.GetRequestedPaymentAudit(node_id);
        remote.may_be_cancelled_response =
            m_peerman.HasCancelledPaymentAuditResponse(node_id);
        remote.required_response = remote.requested &&
                                   IsPendingPaymentAuditReceiptCertificate(*remote.requested);
    }
    const bool authorized_remote_response{
        remote.requested.has_value() ||
        remote.may_be_cancelled_response};
    const auto payment_audit_operational = [&] {
        if (!m_share_admission_gate.IsOpen()) return false;
        LOCK(cs_main);
        return !IsPaymentAuditPresealActive();
    };
    if (!IsPaymentAuditCertificateIngressAllowed(
            payment_audit_operational(),
            /*local_certificate=*/false,
            remote.required_response)) {
        if (remote.requested) {
            LOCK(cs_main);
            m_peerman.ReceivedPaymentAuditFailure(
                node_id, *remote.requested);
        }
        return;
    }
    if (!authorized_remote_response) {
        punish("unsolicited-pq-payment-audit");
        return;
    }
    if (payload.size() != pq::FinalPaymentAudit::WIRE_SIZE) {
        punish("bad-pq-payment-audit-size");
        if (remote.requested) {
            LOCK(cs_main);
            m_peerman.ReceivedPaymentAuditFailure(
                node_id, *remote.requested);
        }
        return;
    }

    pq::FinalPaymentAudit audit;
    try {
        payload >> audit;
        if (!payload.empty()) {
            throw std::ios_base::failure(
                "trailing PQ payment-audit bytes");
        }
    } catch (const std::exception&) {
        punish("bad-pq-payment-audit-encoding");
        if (remote.requested) {
            LOCK(cs_main);
            m_peerman.ReceivedPaymentAuditFailure(
                node_id, *remote.requested);
        }
        return;
    }
    ProcessPaymentAuditCertificateInternal(
        from, audit, remote, /*local_finalization=*/nullptr);
}

void CChainLocksHandler::ProcessCollectedPaymentAudit(
    const LocalPaymentAuditFinalization& finalized)
{
    if (!finalized.proof) return;
    ProcessPaymentAuditCertificateInternal(
        /*from=*/nullptr, finalized.proof->Certificate(),
        PaymentAuditRemoteRequestContext{}, &finalized);
}

void CChainLocksHandler::ProcessPaymentAuditCertificateInternal(
    CNode* from,
    const pq::FinalPaymentAudit& audit,
    const PaymentAuditRemoteRequestContext& remote,
    const LocalPaymentAuditFinalization* local_finalization)
{
    const bool local_certificate{local_finalization != nullptr};
    if ((from == nullptr) != local_certificate) return;
    if (local_certificate && !local_finalization->proof) return;

    const NodeId node_id{from != nullptr ? from->GetId() : -1};
    const auto punish = [&](const char* reason) {
        if (from == nullptr) return;
        if (PeerRef peer{m_peerman.GetPeerRef(node_id)}) {
            m_peerman.Misbehaving(*peer, 100, reason);
        }
    };
    const auto& requested{remote.requested};
    const auto fail_request = [&] {
        if (from == nullptr || !requested) return;
        LOCK(cs_main);
        m_peerman.ReceivedPaymentAuditFailure(node_id, *requested);
    };
    const auto complete_request = [&](const uint256& witness_id) {
        if (from == nullptr) return;
        LOCK(cs_main);
        m_peerman.ReceivedPaymentAuditResponse(node_id, witness_id);
    };
    const auto payment_audit_operational = [&] {
        if (!m_share_admission_gate.IsOpen()) return false;
        LOCK(cs_main);
        return !IsPaymentAuditPresealActive();
    };
    if (local_certificate &&
        !IsPaymentAuditCertificateIngressAllowed(
            payment_audit_operational(),
            /*local_certificate=*/true,
            /*required_remote_response=*/false)) {
        fail_request();
        return;
    }
    if (!local_certificate &&
        !requested && !remote.may_be_cancelled_response) {
        punish("unsolicited-pq-payment-audit");
        return;
    }

    const uint256 logical_id{audit.GetLogicalId(m_genesis_hash)};
    const uint256 witness_id{audit.GetWitnessId(m_genesis_hash)};
    if (logical_id.IsNull() || witness_id.IsNull()) {
        punish("wrong-pq-payment-audit-response");
        fail_request();
        return;
    }

    // A required dependency can replace a speculative or prior-fork request
    // while its multi-megabyte response is already in flight. Consume exactly
    // one bounded cancellation token for the matching witness and leave any
    // current request untouched.
    if (from != nullptr &&
        (!requested || *requested != witness_id)) {
        bool cancelled_response{false};
        {
            LOCK(cs_main);
            cancelled_response =
                m_peerman.TakeCancelledPaymentAuditResponse(
                    node_id, witness_id);
        }
        if (cancelled_response) return;
    }
    if (from != nullptr && !requested) {
        punish("unsolicited-pq-payment-audit");
        return;
    }
    if (requested && *requested != witness_id) {
        punish("wrong-pq-payment-audit-response");
        fail_request();
        return;
    }
    bool historical_required{remote.required_response};
    std::optional<PaymentAuditHistoricalContext> historical;
    if (from != nullptr && requested && *requested == witness_id) {
        LOCK(cs_main);
        historical_required = historical_required ||
            IsPendingPaymentAuditReceiptCertificate(witness_id);
        historical = ResolvePendingPaymentAuditContext(witness_id);
    }
    if (MustRetryPaymentAuditCertificateContext(
            historical_required, historical.has_value())) {
        fail_request();
        return;
    }
    if (historical) {
        const auto replay{TryProcessPaymentAuditHistoricalReplay(audit, *historical)};
        if (replay.has_value()) {
            // A historical trust substitute may only mint replay authority.
            // Neither an ordinary archive duplicate nor a failed attempt
            // may route it into ordinary admission or finality.
            if (*replay) {
                complete_request(witness_id);
                LogPrint(BCLog::CHAINLOCKS,
                         "CChainLocksHandler::%s -- accepted historical payment-audit replay proof %s\n",
                         __func__, witness_id.ToString());
            } else {
                fail_request();
            }
            return;
        }
    }
    if (!m_payment_audit_store || !m_payment_audit_store->IsHealthy()) {
        fail_request();
        return;
    }
    // Read the payload itself before treating the response as a duplicate.
    // Get() removes a stale presence record, allowing the fully verified
    // requested response below to atomically heal the exact witness.
    const auto archived{m_payment_audit_store->Get(witness_id)};
    const auto archive_status{ClassifyPaymentAuditArchiveRead(
        /*store_available=*/true, /*healthy_before_read=*/true,
        archived.has_value(), m_payment_audit_store->IsHealthy())};
    if (archive_status == PaymentAuditReceiptCertificateStatus::VERIFIED) {
        complete_request(witness_id);
        return;
    }
    if (archive_status != PaymentAuditReceiptCertificateStatus::MISSING) {
        fail_request();
        return;
    }
    if (historical) {
        const auto classification{pq::ClassifyPaymentAuditReports(audit)};
        const auto& receipt{historical->dependency.receipt};
        const pq::RosterBeaconSeed* subject_beacon{
            pq::FindRosterBeaconSeed(
                audit.statement.seal_statement.roster_beacons.active,
                receipt.epoch)};
        if (!classification || receipt.epoch !=
                                   audit.statement.commitment.seed.epoch ||
            receipt.seal_height !=
                audit.statement.commitment.seal_height ||
            receipt.seal_block_hash !=
                audit.statement.seal_statement.block_hash ||
            receipt.audit_logical_id != logical_id ||
            receipt.audit_witness_id != witness_id ||
            receipt.commitment_hash != pq::GetPaymentAuditCommitmentHash(
                m_genesis_hash, audit.statement.commitment) ||
            receipt.result_hash != pq::GetPaymentAuditResultHash(
                m_genesis_hash, audit, *classification) ||
            classification->online_members != receipt.online_members ||
            subject_beacon == nullptr ||
            *subject_beacon != receipt.subject_roster_beacon) {
            (void)RetireInvalidPendingPaymentAuditReceipt(*historical);
            fail_request();
            return;
        }
    }
    if (!historical) {
        const auto slot_status{
            m_payment_audit_store->ProbeLiveCandidateSlot(
                audit.statement.commitment.seed.epoch,
                audit.selected_quorum_mask)};
        if (slot_status ==
            pq::PaymentAuditStoreResult::LIVE_CANDIDATE_SLOT_FULL) {
            complete_request(witness_id);
            return;
        }
        if (slot_status != pq::PaymentAuditStoreResult::ACCEPTED &&
            slot_status != pq::PaymentAuditStoreResult::INVALID) {
            fail_request();
            return;
        }
    }
    const auto is_exact_local_runtime = [&] {
        return local_finalization && local_finalization->proof &&
               HasExactPaymentAuditFinalization(*local_finalization) &&
               local_finalization->proof->Certificate().statement ==
                   audit.statement;
    };
    PaymentAuditRosterBuildStatus roster_status{
        PaymentAuditRosterBuildStatus::INVALID};
    uint8_t authorization_mask{0};
    pq::RosterAuthorizationVerificationContext authorization;
    uint64_t roster_source_generation{0};
    pq::VerifiedRosterSetPtr rosters;
    std::optional<PendingPaymentAuditSealDependency>
        missing_seal;
    if (local_certificate) {
        if (!local_finalization || historical ||
            !is_exact_local_runtime() ||
            !IsShareAdmissionGenerationCurrent(
                local_finalization->admission_generation) ||
            !IsQuorumRosterSourceGenerationCurrent(
                local_finalization->roster_source_generation) ||
            !IsCurrentPaymentAuditStatement(audit.statement)) {
            return;
        }
        const auto& context{local_finalization->proof->ContextPtr()};
        if (!context || context->Statement() != audit.statement) return;
        rosters = context->RosterSetPtr();
        authorization_mask = context->AuthorizationMask();
        const auto& seal_context{context->SealContextPtr()};
        if (!seal_context) return;
        authorization = seal_context->Authorization();
        roster_source_generation =
            local_finalization->roster_source_generation;
        roster_status = PaymentAuditRosterBuildStatus::VALID;
    } else {
        // Defer the potentially long historical-prefix walk until after the
        // remote certificate takes the mandatory FULL signature path below.
        // The stable-chain rederivation retains the fail-safe default.
        rosters = BuildPaymentAuditVerificationRosters(
            audit.statement, nullptr, &authorization,
            /*require_live_transition_finality=*/false, &roster_status,
            historical ? &*historical : nullptr,
            &roster_source_generation,
            /*reconstruction_floor=*/nullptr,
            /*defer_historical_provenance=*/historical.has_value(),
            &missing_seal);
        const auto derived_mask{rosters
            ? pq::ValidateRosterAuthorizationState(
                  m_genesis_hash, audit.statement.seal_statement,
                  authorization)
            : std::optional<uint8_t>{}};
        if (rosters && !derived_mask) {
            rosters.reset();
            roster_status = PaymentAuditRosterBuildStatus::INVALID;
        } else if (derived_mask) {
            authorization_mask = *derived_mask;
        }
    }
    if (historical) {
        LOCK(cs_main);
        const auto current{ResolvePendingPaymentAuditContext(witness_id)};
        if (!current || *current != *historical) {
            fail_request();
            return;
        }
    }
    if (!rosters) {
        if (roster_status ==
            PaymentAuditRosterBuildStatus::MISSING_SEAL) {
            if (historical && missing_seal &&
                StagePendingPaymentAuditSealDependency(*missing_seal)) {
                // The peer supplied the exact requested audit. Its locally
                // missing seal is a separate dependency, not a source
                // failure; leave the receipt pending and permit an immediate
                // retry once that seal is admitted.
                complete_request(witness_id);
                return;
            }
            fail_request();
            return;
        }
        if (roster_status == PaymentAuditRosterBuildStatus::LOCAL_ERROR) {
            fail_request();
            return;
        }
        if (historical &&
            !RetireInvalidPendingPaymentAuditReceipt(*historical)) {
            fail_request();
            return;
        }
        punish("bad-pq-payment-audit-context");
        fail_request();
        return;
    }
    const bool runtime_generation_current{is_exact_local_runtime()};
    const pq::PaymentAuditScheduleConfig schedule{
        m_config->chainlock_schedule, m_config->btcc_schedule};
    const bool roster_source_generation_current{
        local_finalization &&
        roster_source_generation ==
            local_finalization->roster_source_generation &&
        IsQuorumRosterSourceGenerationCurrent(
            roster_source_generation)};
    const auto verification_path{
        SelectFinalPaymentAuditVerificationPath(
            local_finalization && local_finalization->proof ? local_finalization->proof.get() : nullptr,
            &audit, m_genesis_hash, schedule, rosters,
            authorization_mask,
            /*local_live_admission=*/local_finalization && !historical,
            local_finalization &&
                IsShareAdmissionGenerationCurrent(
                    local_finalization->admission_generation),
            runtime_generation_current,
            roster_source_generation_current)};
    if (!IsPaymentAuditVerificationPathAuthorized(
            local_certificate, verification_path)) {
        return;
    }
    if (verification_path == FinalPaymentAuditVerificationPath::FULL) {
        pq::PaymentAuditVerificationError verification_error{
            pq::PaymentAuditVerificationError::NONE};
        auto prepared{pq::PrepareFinalPaymentAuditVerification(
            schedule, audit, rosters, authorization,
            &verification_error)};
        if (!prepared) {
            if (historical &&
                !RetireInvalidPendingPaymentAuditReceipt(*historical)) {
                fail_request();
                return;
            }
            punish("bad-pq-payment-audit-context");
            fail_request();
            return;
        }
        bool signatures_valid{false};
        {
            LOCK(m_verification_mutex);
            signatures_valid =
                m_verifier.VerifyChecks(std::move(prepared->checks));
        }
        if (!signatures_valid) {
            if (historical &&
                !RetireInvalidPendingPaymentAuditReceipt(*historical)) {
                fail_request();
                return;
            }
            punish("bad-pq-payment-audit-signatures");
            fail_request();
            return;
        }
    }
    if ((verification_path !=
             FinalPaymentAuditVerificationPath::COLLECTED &&
         verification_path !=
             FinalPaymentAuditVerificationPath::FULL) ||
        !pq::IsSigningRosterAuthorizationMask(authorization_mask) ||
        (audit.selected_quorum_mask &
         static_cast<uint8_t>(~authorization_mask)) != 0) {
        return;
    }
    pq::VerifiedPaymentAuditAdmission verified_admission{
        audit, authorization_mask};

    // The historical exception is two phase: signatures are checked without
    // chain locks, then the exact highest-work deferred carrier and every
    // branch-derived roster input are rederived while activation is frozen.
    std::optional<pq::PaymentAuditStoreResult> stored_result;
    if (historical) {
        const bool stable{m_chainman.ActiveChainstate()
                              .RunWithStableActiveChain([&] {
            std::optional<PaymentAuditHistoricalContext> current;
            {
                LOCK(cs_main);
                current = ResolvePendingPaymentAuditContext(witness_id);
                if (!current || *current != *historical ||
                    m_peerman.GetRequestedPaymentAudit(node_id) !=
                        witness_id) {
                    return false;
                }
            }
            PaymentAuditRosterBuildStatus current_status{
                PaymentAuditRosterBuildStatus::INVALID};
            pq::RosterAuthorizationVerificationContext
                current_authorization;
            const auto current_rosters{BuildPaymentAuditVerificationRosters(
                audit.statement, nullptr, &current_authorization,
                /*require_live_transition_finality=*/false,
                &current_status, &*current,
                /*roster_source_generation=*/nullptr,
                /*reconstruction_floor=*/nullptr,
                /*defer_historical_provenance=*/false)};
            const auto current_authorization_mask{current_rosters
                ? pq::ValidateRosterAuthorizationState(
                      m_genesis_hash,
                      audit.statement.seal_statement,
                      current_authorization)
                : std::optional<uint8_t>{}};
            if (!current_rosters ||
                !current_authorization_mask ||
                *current_authorization_mask != authorization_mask) {
                return false;
            }
            for (std::size_t slot{0};
                 slot < current_rosters->Rosters().size(); ++slot) {
                if (!SameFrozenQuorumRoster(
                        current_rosters->Rosters()[slot],
                        rosters->Rosters()[slot])) {
                    return false;
                }
            }
            {
                LOCK(cs_main);
                const auto latest{
                    ResolvePendingPaymentAuditContext(witness_id)};
                if (!latest || *latest != *historical ||
                    m_peerman.GetRequestedPaymentAudit(node_id) !=
                        witness_id) {
                    return false;
                }
            }
            if (!IsPaymentAuditCertificateIngressAllowed(
                    payment_audit_operational(),
                    /*local_certificate=*/false,
                    /*required_remote_response=*/true)) {
                return false;
            }
            stored_result = m_payment_audit_store->AcceptVerified(
                std::move(verified_admission),
                /*required_witness=*/true);
            return true;
        })};
        if (!stable || !stored_result) {
            fail_request();
            return;
        }
    } else {
        if (!IsPaymentAuditCertificateIngressAllowed(
                payment_audit_operational(),
                local_certificate,
                /*required_remote_response=*/false)) {
            fail_request();
            return;
        }
        if (!m_payment_audit_store->IsHealthy()) {
            fail_request();
            return;
        }
        if (local_certificate &&
            (!local_finalization ||
             verification_path !=
                 FinalPaymentAuditVerificationPath::COLLECTED ||
             !IsShareAdmissionGenerationCurrent(
                 local_finalization->admission_generation) ||
             !is_exact_local_runtime() ||
             roster_source_generation !=
                 local_finalization->roster_source_generation ||
             !IsQuorumRosterSourceGenerationCurrent(
                 roster_source_generation) ||
             !IsCurrentPaymentAuditStatement(audit.statement))) {
            return;
        }
        stored_result = m_payment_audit_store->AcceptVerified(
            std::move(verified_admission),
            /*required_witness=*/false);
    }

    const auto result{*stored_result};
    if (result == pq::PaymentAuditStoreResult::ACCEPTED) {
        if (payment_audit_operational()) {
            m_peerman.RelayInv(CInv{MSG_PQPOSECERT, witness_id});
        }
    } else if (result ==
               pq::PaymentAuditStoreResult::LIVE_CANDIDATE_SLOT_FULL) {
        // A concurrent live winner satisfies request accounting even though
        // this alternate witness cannot consume the same bounded slot.
        complete_request(witness_id);
        return;
    } else if (result != pq::PaymentAuditStoreResult::DUPLICATE_WITNESS) {
        fail_request();
        return;
    }
    const bool reconsidered{WITH_LOCK(cs_main, {
        bool restored{false};
        for (Chainstate* chainstate : m_chainman.GetAll()) {
            restored = chainstate
                           ->ReconsiderPaymentAuditReceiptCandidates(
                               witness_id) ||
                       restored;
        }
        return restored;
    })};
    {
        LOCK(m_pending_payment_audit_receipt_mutex);
        if (m_pending_payment_audit_receipt &&
            m_pending_payment_audit_receipt
                    ->receipt.audit_witness_id == witness_id &&
            (!historical ||
             *m_pending_payment_audit_receipt == historical->dependency)) {
            m_pending_payment_audit_receipt.reset();
            m_pending_payment_audit_last_request =
                std::chrono::microseconds{0};
            m_retry_pending_btcc_block.store(true);
        }
    }
    if (reconsidered) m_retry_pending_btcc_block.store(true);
    complete_request(witness_id);
    {
        LOCK(cs_main);
        m_peerman.ForgetPaymentAudit(witness_id);
    }
}

void CChainLocksHandler::FinishPaymentAuditFinalizationAttempt(
    const LocalPaymentAuditFinalization& finalized)
{
    LOCK(m_payment_audit_mutex);
    if (m_payment_audit_runtime_generation ==
            finalized.runtime_generation &&
        m_payment_audit_runtime &&
        m_payment_audit_runtime->finalized &&
        m_payment_audit_runtime->finalized->proof == finalized.proof &&
        m_payment_audit_runtime->finalized->admission_generation ==
            finalized.admission_generation &&
        m_payment_audit_runtime->finalized->runtime_generation ==
            finalized.runtime_generation &&
        m_payment_audit_runtime->finalized->roster_source_generation ==
            finalized.roster_source_generation) {
        m_payment_audit_runtime->finalization_attempt_in_flight = false;
    }
}

void CChainLocksHandler::SubmitPaymentAuditFinalizationAttempt(
    const LocalPaymentAuditFinalization& finalized)
{
    if (!finalized.proof ||
        !IsShareAdmissionGenerationCurrent(
            finalized.admission_generation) ||
        !HasExactPaymentAuditFinalization(finalized) ||
        !IsCurrentPaymentAuditStatement(
            finalized.proof->Certificate().statement)) {
        FinishPaymentAuditFinalizationAttempt(finalized);
        return;
    }
    ProcessCollectedPaymentAudit(finalized);
    FinishPaymentAuditFinalizationAttempt(finalized);
}

void CChainLocksHandler::ProcessPaymentAuditHave(
    CNode* from, CDataStream& payload)
{
    if (from == nullptr ||
        from->GetCommonVersion() < PQ_MNAUTH_PROTO_VERSION) {
        if (from != nullptr) from->fDisconnect = true;
        return;
    }
    const NodeId node_id{from->GetId()};
    const auto punish = [&](const char* reason) {
        if (PeerRef peer{m_peerman.GetPeerRef(node_id)}) {
            m_peerman.Misbehaving(*peer, 100, reason);
        }
    };
    const uint256 peer_identity{from->GetVerifiedProRegTxHash()};
    if (peer_identity.IsNull()) {
        punish("unauthenticated-pq-payment-audit-have");
        return;
    }
    if (payload.size() != pq::PaymentAuditHave::WIRE_SIZE) {
        punish("bad-pq-payment-audit-have-size");
        return;
    }
    pq::PaymentAuditHave have;
    try {
        payload >> have;
        if (!payload.empty()) {
            throw std::ios_base::failure(
                "trailing PQ payment-audit HAVE bytes");
        }
    } catch (const std::exception&) {
        punish("bad-pq-payment-audit-have-encoding");
        return;
    }
    if (!m_share_admission_gate.IsOpen() ||
        !m_payment_audit_staging_store) {
        return;
    }
    const auto context{GetPaymentAuditNetworkContext()};
    if (!context) return;
    const PaymentAuditResponseDefinition* definition{nullptr};
    for (const auto& candidate : context->rows) {
        if (candidate.row.expected.epoch == have.epoch &&
            candidate.row.expected.row_index == have.row_index) {
            definition = &candidate;
            break;
        }
    }
    if (definition == nullptr ||
        !IsPaymentAuditResponseDefinitionSourceCurrent(*definition) ||
        !std::binary_search(definition->active_relays.begin(),
                            definition->active_relays.end(),
                            peer_identity) ||
        have.epoch != definition->row.expected.epoch ||
        have.row_index != definition->row.expected.row_index ||
        have.response_height !=
            definition->row.expected.response_height ||
        have.response_chainlock_logical_id !=
            definition->row.expected.response_chainlock_logical_id ||
        have.subject_descriptor_hash !=
            definition->row.expected.subject_descriptor_hash) {
        return;
    }
    for (std::size_t member{0}; member < pq::QUORUM_SIZE; ++member) {
        if (pq::IsQuorumMemberSet(have.available_members, member) &&
            !pq::IsQuorumMemberSet(definition->row.subject_valid_members,
                                   member)) {
            punish("bad-pq-payment-audit-have-bitmap");
            return;
        }
    }

    const auto current{m_payment_audit_staging_store->GetOpenRowMetadata(
        have.epoch, have.row_index)};
    if (!current ||
        !SamePaymentAuditOpenRowIdentity(*current, definition->row) ||
        !IsCurrentPaymentAuditNetworkRow(definition->row)) {
        return;
    }
    pq::QuorumBitmap excluded{have.available_members};
    pq::QuorumBitmap claimed{};
    {
        // Claim slots before copying 5 KiB responses so repeated or
        // concurrent HAVEs cannot rematerialize an already-served burst.
        LOCK(m_payment_audit_mutex);
        const auto peer{m_payment_audit_supplied_to_peer.find(
            peer_identity)};
        if (peer != m_payment_audit_supplied_to_peer.end()) {
            const auto supplied{peer->second.find(
                have.response_chainlock_logical_id)};
            if (supplied != peer->second.end()) {
                AddBitmap(excluded, supplied->second);
            }
        }
        claimed = MissingBitmap(current->available_members, excluded);
        if (HasBitmapBits(claimed)) {
            auto& supplied{
                m_payment_audit_supplied_to_peer[peer_identity]
                                                [have.response_chainlock_logical_id]};
            AddBitmap(supplied, claimed);
        }
    }
    if (!HasBitmapBits(claimed)) return;

    const auto responses{m_payment_audit_staging_store->GetVerifiedResponses(
        definition->row.expected, claimed)};
    if (!responses ||
        !IsPaymentAuditResponseDefinitionSourceCurrent(*definition) ||
        !IsCurrentPaymentAuditNetworkRow(definition->row)) {
        LOCK(m_payment_audit_mutex);
        const auto peer{m_payment_audit_supplied_to_peer.find(
            peer_identity)};
        if (peer != m_payment_audit_supplied_to_peer.end()) {
            const auto supplied{peer->second.find(
                have.response_chainlock_logical_id)};
            if (supplied != peer->second.end()) {
                RemoveBitmap(supplied->second, claimed);
                if (!HasBitmapBits(supplied->second)) {
                    peer->second.erase(supplied);
                }
            }
            if (peer->second.empty()) {
                m_payment_audit_supplied_to_peer.erase(peer);
            }
        }
        return;
    }
    for (const auto& response : *responses) {
        m_connman.PushMessage(
            from, CNetMsgMaker(from->GetCommonVersion())
                      .Make(NetMsgType::PQPOSERESP, response));
    }
}

void CChainLocksHandler::ProcessPaymentAuditResponse(
    CNode* from, CDataStream& payload)
{
    if (from == nullptr ||
        from->GetCommonVersion() < PQ_MNAUTH_PROTO_VERSION) {
        if (from != nullptr) from->fDisconnect = true;
        return;
    }
    const NodeId node_id{from->GetId()};
    const auto punish = [&](const char* reason) {
        if (PeerRef peer{m_peerman.GetPeerRef(node_id)}) {
            m_peerman.Misbehaving(*peer, 100, reason);
        }
    };
    const uint256 peer_identity{from->GetVerifiedProRegTxHash()};
    if (peer_identity.IsNull()) {
        punish("unauthenticated-pq-payment-audit-response");
        return;
    }
    if (payload.size() != pq::PaymentAuditResponse::WIRE_SIZE) {
        punish("bad-pq-payment-audit-response-size");
        return;
    }
    pq::PaymentAuditResponse response;
    try {
        payload >> response;
        if (!payload.empty()) {
            throw std::ios_base::failure(
                "trailing PQ payment-audit response bytes");
        }
    } catch (const std::exception&) {
        punish("bad-pq-payment-audit-response-encoding");
        return;
    }
    const uint64_t admission_generation{GetShareAdmissionGeneration()};
    if (admission_generation == 0 || !m_payment_audit_staging_store) {
        return;
    }
    const auto context{GetPaymentAuditNetworkContext()};
    if (!context) return;
    const PaymentAuditResponseDefinition* definition{nullptr};
    for (const auto& candidate : context->rows) {
        if (candidate.row.expected.epoch == response.epoch &&
            candidate.row.expected.row_index == response.row_index) {
            definition = &candidate;
            break;
        }
    }
    if (definition == nullptr ||
        !IsPaymentAuditResponseDefinitionSourceCurrent(*definition) ||
        !std::binary_search(definition->active_relays.begin(),
                            definition->active_relays.end(),
                            peer_identity) ||
        response.epoch != definition->row.expected.epoch ||
        response.row_index != definition->row.expected.row_index ||
        response.subject_descriptor_hash !=
            definition->row.expected.subject_descriptor_hash ||
        response.response.transcript.member_index >= pq::QUORUM_SIZE) {
        return;
    }
    const auto& statement{response.response.GetStatement()};
    if (response.response.GetStatement().height !=
            definition->row.expected.response_height ||
        !m_config ||
        !pq::HasCanonicalPaymentAuditResponsePredecessor(
            {m_config->chainlock_schedule, m_config->btcc_schedule},
            m_config->activation_predecessor_height, statement) ||
        statement.block_hash != definition->row.response_block_hash ||
        statement.btcc_advance != definition->row.response_advance ||
        pq::GetLogicalChainLockId(m_genesis_hash, statement) !=
            definition->row.expected.response_chainlock_logical_id) {
        return;
    }
    const auto& subject{definition->response_context->Rosters().back()};
    const std::size_t member{response.response.transcript.member_index};
    if (response.response.transcript.quorum_epoch !=
            subject.descriptor.epoch ||
        response.response.transcript.quorum_base_hash !=
            subject.descriptor.base_hash ||
        subject.members[member].pro_tx_hash !=
            response.response.transcript.member_pro_tx_hash) {
        return;
    }
    const auto current{m_payment_audit_staging_store->GetOpenRowMetadata(
        response.epoch, response.row_index)};
    if (!current ||
        !SamePaymentAuditOpenRowIdentity(*current, definition->row) ||
        pq::IsQuorumMemberSet(current->available_members, member) ||
        !IsCurrentPaymentAuditNetworkRow(definition->row)) {
        return;
    }
    pq::PaymentAuditVerificationError error{
        pq::PaymentAuditVerificationError::NONE};
    auto check{pq::PreparePaymentAuditResponseVerification(
        response, definition->row.expected,
        *definition->response_context, &error)};
    const bool verified{check && (*check)()};
    const bool peer_fault{
        (!check &&
         (error == pq::PaymentAuditVerificationError::INVALID_SIGNER ||
          error ==
              pq::PaymentAuditVerificationError::INVALID_CHILD_PROOF ||
          error == pq::PaymentAuditVerificationError::INVALID_PUBLIC_KEY)) ||
        (check && !verified)};
    if (!check && !peer_fault) return;

    bool punish_response{false};
    {
        LOCK(m_share_lifecycle_mutex);
        if (!IsShareAdmissionGenerationCurrent(admission_generation)) {
            return;
        }
        const auto latest_context{GetPaymentAuditNetworkContext()};
        const PaymentAuditResponseDefinition* latest_definition{nullptr};
        if (latest_context) {
            for (const auto& candidate : latest_context->rows) {
                if (candidate.row.expected.epoch == response.epoch &&
                    candidate.row.expected.row_index == response.row_index) {
                    latest_definition = &candidate;
                    break;
                }
            }
        }
        if (latest_definition == nullptr ||
            !IsPaymentAuditResponseDefinitionSourceCurrent(
                *latest_definition) ||
            latest_definition->response_context !=
                definition->response_context ||
            !SamePaymentAuditOpenRowIdentity(
                latest_definition->row, definition->row)) {
            return;
        }
        const auto latest{
            m_payment_audit_staging_store->GetOpenRowMetadata(
                response.epoch, response.row_index)};
        if (!latest ||
            !SamePaymentAuditOpenRowIdentity(*latest, definition->row) ||
            !IsCurrentPaymentAuditNetworkRow(definition->row)) {
            return;
        }
        if (peer_fault) {
            punish_response = true;
        } else {
            if (pq::IsQuorumMemberSet(latest->available_members, member)) return;
            pq::PaymentAuditStagingResult result{
                pq::PaymentAuditStagingResult::NOT_FOUND};
            {
                LOCK(cs_main);
                const CBlockIndex* tip{m_chainman.ActiveTip()};
                const CBlockIndex* response_index{
                    tip != nullptr &&
                            tip->nHeight >=
                                definition->row.expected.response_height
                        ? tip->GetAncestor(
                              definition->row.expected.response_height)
                        : nullptr};
                if (tip == nullptr || response_index == nullptr ||
                    response_index->GetBlockHash() !=
                        definition->row.response_block_hash) {
                    return;
                }
                result = m_payment_audit_staging_store->AddVerifiedResponse(
                    response.epoch, response.row_index, tip->nHeight,
                    response);
            }
            if (result == pq::PaymentAuditStagingResult::ACCEPTED) {
                // The WAL append precedes fan-out, while the lifecycle fence
                // prevents Stop from splitting those two publications.
                RelayPaymentAuditResponse(response, peer_identity);
            }
        }
    }
    if (punish_response) {
        punish("bad-pq-payment-audit-response-signature");
    }
}

void CChainLocksHandler::ProcessMessage(CNode* from,
                                        const std::string& command,
                                        CDataStream& payload,
                                        const pq::ChainLockAnnouncement* expected,
                                        bool compact_transport)
{
    if (!m_chainman.IsPQParticipationAllowed()) return;
    if (!m_store) {
        if (command == NetMsgType::CLSIG && from != nullptr) {
            std::optional<uint256> requested;
            {
                LOCK(cs_main);
                requested = m_peerman.GetRequestedChainLock(from->GetId());
            }
            if (requested) CompletePeerResponse(from->GetId(), *requested);
        }
        return;
    }
    if (command == NetMsgType::PQCLSHARE || command == NetMsgType::PQCLACK) {
        if (!m_share_admission_gate.IsOpen()) return;
        ProcessChainLockShare(from, payload, command == NetMsgType::PQCLACK);
        return;
    }
    if (command == NetMsgType::PQPOSECERT) {
        ProcessPaymentAuditCertificate(from, payload);
        return;
    }
    if (command == NetMsgType::PQPOSEHAVE) {
        ProcessPaymentAuditHave(from, payload);
        return;
    }
    if (command == NetMsgType::PQPOSERESP) {
        ProcessPaymentAuditResponse(from, payload);
        return;
    }
    if (command == NetMsgType::PQPOSESHARE) {
        if (!m_share_admission_gate.IsOpen()) return;
        ProcessPaymentAuditShare(from, payload);
        return;
    }
    if (command != NetMsgType::CLSIG) return;
    const NodeId node_id{from != nullptr ? from->GetId() : -1};
    std::optional<uint256> requested_logical_id;
    if (from != nullptr) {
        LOCK(cs_main);
        requested_logical_id = m_peerman.GetRequestedChainLock(node_id);
    }
    if (!IsChainLockVerificationAvailable()) {
        if (requested_logical_id) {
            CompletePeerResponse(node_id, *requested_logical_id);
        }
        return;
    }
    if (payload.size() != pq::FinalChainLockSerializedSize()) {
        if (from != nullptr) {
            if (PeerRef peer{m_peerman.GetPeerRef(node_id)}) {
                m_peerman.Misbehaving(*peer, 100, "bad-pq-clsig-size");
            }
        }
        if (requested_logical_id) {
            FailPeerResponse(node_id, *requested_logical_id);
        }
        return;
    }

    uint256 prefix_logical_id;
    try {
        prefix_logical_id = ReadChainLockLogicalIdPrefix(payload, m_genesis_hash);
    } catch (const std::exception&) {
        if (PeerRef peer{m_peerman.GetPeerRef(node_id)}) {
            m_peerman.Misbehaving(*peer, 100, "bad-pq-clsig-prefix");
        }
        if (requested_logical_id) {
            FailPeerResponse(node_id, *requested_logical_id);
        }
        return;
    }

    // A required receipt dependency may replace an earlier speculative
    // request on the same connection. Route the current response first; one
    // exact late response for the canceled ID is then consumed and discarded
    // without blocking or punishing the only honest required provider.
    if (!requested_logical_id ||
        prefix_logical_id != *requested_logical_id) {
        bool cancelled_response{false};
        if (from != nullptr) {
            LOCK(cs_main);
            cancelled_response =
                m_peerman.TakeCancelledChainLockResponse(
                    node_id, prefix_logical_id, compact_transport);
        }
        if (cancelled_response) return;
    }
    if (!requested_logical_id) {
        if (PeerRef peer{m_peerman.GetPeerRef(node_id)}) {
            m_peerman.Misbehaving(*peer, 100, "unsolicited-pq-clsig");
        }
        return;
    }
    if (prefix_logical_id != *requested_logical_id) {
        if (PeerRef peer{m_peerman.GetPeerRef(node_id)}) {
            m_peerman.Misbehaving(*peer, 100, "wrong-pq-clsig-response");
        }
        FailPeerResponse(node_id, *requested_logical_id);
        return;
    }

    CChainLockSig chainlock;
    try {
        chainlock = pq::ReadFinalChainLock(
            payload, pq::FinalChainLockSerializedSize());
        if (!payload.empty()) throw std::ios_base::failure("trailing PQ CLSIG bytes");
    } catch (const std::exception&) {
        if (from != nullptr) {
            if (PeerRef peer{m_peerman.GetPeerRef(node_id)}) {
                m_peerman.Misbehaving(*peer, 100, "bad-pq-clsig-encoding");
            }
        }
        FailPeerResponse(node_id, *requested_logical_id);
        return;
    }

    const uint256 logical_id{chainlock.GetLogicalId(m_genesis_hash)};
    if (logical_id != prefix_logical_id) {
        if (PeerRef peer{m_peerman.GetPeerRef(node_id)}) {
            m_peerman.Misbehaving(*peer, 100, "noncanonical-pq-clsig-id");
        }
        FailPeerResponse(node_id, *requested_logical_id);
        return;
    }

    BlockValidationState state;
    bool peer_fault{false};
    if (!ProcessNewChainLock(node_id, chainlock, state, &peer_fault, expected, compact_transport) &&
        peer_fault && state.IsInvalid()) {
        if (PeerRef peer{m_peerman.GetPeerRef(node_id)}) {
            m_peerman.Misbehaving(*peer, 100, state.GetRejectReason());
        }
    }
}

bool CChainLocksHandler::ProcessNewChainLock(
    NodeId from,
    const CChainLockSig& chainlock,
    BlockValidationState& state,
    bool* peer_fault,
    const pq::ChainLockAnnouncement* expected,
    bool compact_transport)
{
    const bool accepted{ProcessNewChainLockInternal(
        from, chainlock, state, peer_fault, /*local_finalization=*/nullptr,
        /*continuation=*/nullptr, /*retain_continuation=*/nullptr,
        /*retained_local_promotion=*/false, expected, compact_transport)};
    if (!accepted) {
        LogPrint(BCLog::CHAINLOCKS, "CChainLocksHandler::%s -- CLSIG %s at %d deferred/rejected: %s\n",
                 __func__, chainlock.GetLogicalId(m_genesis_hash).ToString(),
                 chainlock.statement.height, state.ToString());
    }
    return accepted;
}

bool CChainLocksHandler::ProcessCollectedChainLock(
    const LocalChainLockFinalization& finalized,
    BlockValidationState& state)
{
    if (!finalized.proof) {
        return state.Error("missing collected ChainLock finalization proof");
    }
    return ProcessNewChainLockInternal(
        /*from=*/-1, finalized.proof->Certificate(), state,
        /*peer_fault=*/nullptr, &finalized);
}

std::optional<CChainLocksHandler::LocalChainLockFinalization>
CChainLocksHandler::GetChainLockFinalizationForRetry(
    const CurrentSigningContextsPtr& expected_contexts,
    uint64_t expected_collector_generation,
    const CurrentSigningContextsPtr& current_contexts,
    uint64_t current_collector_generation,
    uint64_t admission_generation,
    std::size_t variant_index,
    pq::ChainLockCollector* collector)
{
    if (!expected_contexts || expected_contexts != current_contexts ||
        expected_collector_generation != current_collector_generation ||
        admission_generation == 0 ||
        expected_contexts->source.admission_generation != admission_generation ||
        variant_index >= expected_contexts->count ||
        variant_index >= CurrentSigningContexts::MAX_VARIANTS ||
        collector == nullptr) {
        return std::nullopt;
    }
    const auto& context{expected_contexts->prepared_contexts[variant_index]};
    if (!context || collector->GetPreparedContext() != context ||
        collector->GetStatement() != expected_contexts->statements[variant_index]) {
        return std::nullopt;
    }
    auto proof{collector->FinalizeCollection()};
    if (!proof || proof->ContextPtr() != context) return std::nullopt;
    return LocalChainLockFinalization{
        std::move(proof), expected_contexts, variant_index,
        admission_generation, expected_collector_generation};
}

void CChainLocksHandler::MaybeRetryChainLockFinalization()
{
    // A first submission can lose ordinary admission contention after the
    // last unique share arrived. Retry the immutable collector proof once per
    // scheduler pass; duplicate network shares never trigger this work.
    const uint64_t admission_generation{GetShareAdmissionGeneration()};
    if (admission_generation == 0) return;
    TRY_LOCK(m_share_lifecycle_mutex, lifecycle_lock);
    if (!lifecycle_lock) return;
    const auto contexts{GetPublishedCurrentSigningContexts(admission_generation)};
    if (!contexts || !IsCurrentSigningSource(contexts->source)) return;
    uint64_t collector_generation{0};
    {
        LOCK(m_collector_mutex);
        if (m_current_signing_contexts != contexts) return;
        collector_generation = m_collector_generation;
    }
    for (std::size_t variant{0}; variant < contexts->count; ++variant) {
        if (!IsShareAdmissionGenerationCurrent(admission_generation) ||
            !IsCurrentSigningSource(contexts->source)) {
            return;
        }
        std::optional<LocalChainLockFinalization> finalized;
        {
            LOCK(m_collector_mutex);
            finalized = GetChainLockFinalizationForRetry(
                contexts, collector_generation, m_current_signing_contexts,
                m_collector_generation, GetShareAdmissionGeneration(), variant,
                m_collectors[variant].get());
        }
        if (!finalized) continue;
        // The source check runs outside the collector mutex. A retired view
        // cannot regain authority merely because its certificate is complete.
        if (!IsShareAdmissionGenerationCurrent(admission_generation) ||
            !IsCurrentSigningSource(contexts->source)) {
            return;
        }
        {
            LOCK(m_collector_mutex);
            if (m_current_signing_contexts != contexts ||
                m_collector_generation != collector_generation) {
                return;
            }
        }
        BlockValidationState state;
        (void)ProcessCollectedChainLock(*finalized, state);
    }
}

std::optional<bool>
CChainLocksHandler::ProcessPaymentAuditSealCertificate(
    NodeId from,
    const pq::FinalChainLock& chainlock,
    const uint256& logical_id,
    const uint256& witness_id,
    BlockValidationState& state,
    bool* peer_fault)
{
    const auto capability{
        GetPaymentAuditSealFetchCapability(logical_id)};
    if (!capability) return std::nullopt;
    const pq::RosterAuthorizationBaseIdentity received{
        chainlock.statement.height, chainlock.statement.block_hash, logical_id};
    if (received != capability->dependency.RequestedIdentity() ||
        (!capability->dependency.requested_base &&
         chainlock.statement != capability->dependency.statement) ||
        witness_id.IsNull()) {
        if (peer_fault != nullptr) *peer_fault = true;
        FailPeerResponse(from, logical_id);
        return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK,
                             "pq-clsig-invalid-payment-audit-seal");
    }
    if (m_store->GetVerifiedRosterAuthorizationBase(received)) {
        CompletePaymentAuditSealFetch(*capability);
        CompletePeerResponse(from, logical_id);
        return true;
    }
    ScopedFinalitySnapshotVerificationRetention snapshot_retention{
        deterministicMNManager.get()};
    std::optional<pq::RosterAuthorizationBaseIdentity> missing_base;
    const auto verification{
        BuildPaymentAuditSealVerificationContext(
            *capability, chainlock.statement, /*publish_roster=*/false,
            &missing_base)};
    if (!verification) {
        const bool advanced{missing_base &&
            AdvancePaymentAuditSealDependency(*capability, *missing_base)};
        CompletePeerResponse(from, logical_id);
        if (advanced) {
            // Retain only the exact older identity. The current multi-megabyte
            // witness must be requested again after its ordinary base verifies.
            return true;
        }
        return state.Error("pq-clsig-payment-audit-seal-context-unavailable");
    }
    pq::ChainLockVerificationError verification_error{
        pq::ChainLockVerificationError::NONE};
    auto checks{pq::PrepareFinalChainLockVerification(
        chainlock, *verification->prepared_context,
        &verification_error)};
    if (!checks) {
        m_store->RejectWitness(chainlock);
        if (peer_fault != nullptr) *peer_fault = true;
        FailPeerResponse(from, logical_id);
        return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK,
                             "pq-clsig-invalid-payment-audit-seal-context");
    }
    if (peer_fault != nullptr) *peer_fault = true;
    bool signatures_valid{false};
    {
        LOCK(m_verification_mutex);
        signatures_valid =
            m_verifier.VerifyChecks(std::move(checks->checks));
    }
    if (!signatures_valid) {
        m_store->RejectWitness(chainlock);
        FailPeerResponse(from, logical_id);
        return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK,
                             "pq-clsig-invalid-payment-audit-seal-signatures");
    }
    if (peer_fault != nullptr) *peer_fault = false;

    pq::ChainLockFinalityError finality_error{
        pq::ChainLockFinalityError::NONE};
    bool index_persistence_failed{false};
    const bool accepted{
        m_chainman.ActiveChainstate().RunWithStableActiveChain([&]() EXCLUSIVE_LOCKS_REQUIRED(!cs_main) {
            if (!IsPaymentAuditSealFetchCapabilityCurrent(*capability)) {
                finality_error =
                    pq::ChainLockFinalityError::CONTEXT_CHANGED;
                return false;
            }
            const auto current{
                BuildPaymentAuditSealVerificationContext(
                    *capability, chainlock.statement, /*publish_roster=*/true)};
            if (!current ||
                current->roster_source_generation !=
                    verification->roster_source_generation ||
                !IsQuorumRosterSourceGenerationCurrent(
                    current->roster_source_generation) ||
                current->prepared_context->AuthorizationMask() !=
                    verification->prepared_context->AuthorizationMask() ||
                Descriptors(current->prepared_context->Rosters()) !=
                    Descriptors(
                        verification->prepared_context->Rosters())) {
                finality_error =
                    pq::ChainLockFinalityError::CONTEXT_CHANGED;
                return false;
            }
            pq::RecoveryUniverseCapsulePtr recovery_universe;
            if (!CaptureRecoveryUniverseForDurableCandidate(
                    chainlock, recovery_universe)) {
                finality_error =
                    pq::ChainLockFinalityError::CONTEXT_CHANGED;
                return false;
            }
            if (!FlushBTCCIndexStateForDurableAcceptance(chainlock)) {
                index_persistence_failed = true;
                return false;
            }
            const auto authorize_durable = [&] (
                const std::function<bool()>& persist_record,
                pq::ChainLockFinalityError* error) {
                return AuthorizePaymentAuditSealPersistence(
                    *capability, persist_record, error);
            };
            return m_store->AcceptVerifiedRosterAuthorizationBase(
                chainlock, /*signatures_valid=*/true,
                current->prepared_context, &finality_error,
                recovery_universe, authorize_durable);
        })};
    if (index_persistence_failed) {
        CompletePeerResponse(from, logical_id);
        m_persistence_failed.store(true);
        DisableShareAdmission();
        return state.Error(
            "pq-clsig-payment-audit-seal-index-persistence-failed");
    }
    if (!accepted) {
        CompletePeerResponse(from, logical_id);
        return state.Invalid(
            BlockValidationResult::BLOCK_CHAINLOCK,
            strprintf("pq-clsig-payment-audit-seal-%s",
                      FinalityErrorString(finality_error)));
    }

    CompletePaymentAuditSealFetch(*capability);
    m_peerman.RelayInv(CInv{MSG_CLSIG, logical_id});
    CompletePeerResponse(from, logical_id);
    ForgetAllRequests(logical_id);
    LogPrint(BCLog::CHAINLOCKS,
             "CChainLocksHandler::%s accepted payment-audit dependency CLSIG "
             "%s at height %d as authorization only\n",
             __func__, witness_id.ToString(), chainlock.statement.height);
    return true;
}

bool CChainLocksHandler::ProcessNewChainLockInternal(
    NodeId from,
    const pq::FinalChainLock& chainlock,
    BlockValidationState& state,
    bool* peer_fault,
    const LocalChainLockFinalization* local_finalization,
    const PendingVerifiedHistoricalChainLock* continuation,
    bool* retain_continuation,
    bool retained_local_promotion,
    const pq::ChainLockAnnouncement* expected,
    bool compact_transport)
{
    if (peer_fault != nullptr) *peer_fault = false;
    if (retain_continuation != nullptr) *retain_continuation = false;
    if (retained_local_promotion &&
        (from != -1 || local_finalization != nullptr ||
         continuation != nullptr || retain_continuation != nullptr)) {
        return state.Error("pq-clsig-invalid-retained-promotion");
    }
    if (!IsChainLockVerificationAvailable()) {
        return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK,
                             "pq-clsig-not-configured");
    }

    const uint256 logical_id{chainlock.GetLogicalId(m_genesis_hash)};
    const uint256 witness_id{chainlock.GetWitnessId(m_genesis_hash)};
    if (expected && *expected != pq::ChainLockAnnouncement::FromFull(chainlock, logical_id, witness_id)) {
        {
            LOCK(cs_main);
            if (m_peerman.TakeCancelledChainLockWitness(from, logical_id, witness_id, compact_transport)) return true;
        }
        if (peer_fault) *peer_fault = true;
        FailPeerResponse(from, logical_id);
        return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK, "wrong-chainlock-response-witness");
    }
    if (continuation != nullptr &&
        (from != -1 || local_finalization != nullptr ||
         continuation->logical_id != logical_id ||
         continuation->witness_id != witness_id ||
         continuation->chainlock != chainlock)) {
        return state.Error("pq-clsig-invalid-local-continuation");
    }
    if (continuation == nullptr) {
        const auto pending{GetPendingVerifiedHistoricalChainLock()};
        if (pending && pending->logical_id == logical_id) {
            CompletePeerResponse(from, logical_id);
            return state.Error("pq-clsig-verified-continuation-pending");
        }
    }
    if (from != -1) {
        if (PeerRef peer{m_peerman.GetPeerRef(from)}) {
            m_peerman.AddKnownTx(*peer, logical_id);
        }
    }

    // Bound every candidate-context lookup, including historical marker
    // range classification, before any peer can begin a second job.
    TRY_LOCK(m_chainlock_admission_mutex, admission_lock);
    if (!admission_lock) {
        CompletePeerResponse(from, logical_id);
        if (continuation != nullptr && retain_continuation != nullptr) {
            *retain_continuation = true;
        }
        return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK,
                             "pq-clsig-verifier-busy");
    }

    // The exact payment dependency owns this response even if these bytes
    // also name historical B. Only fresh ordinary verification may persist
    // its authorization edge; the PoW-history import below cannot supply it.
    if (!retained_local_promotion) {
        if (const auto payment_seal{ProcessPaymentAuditSealCertificate(
                from, chainlock, logical_id, witness_id, state, peer_fault)}) {
            return *payment_seal;
        }
    }

    if (!retained_local_promotion && !local_finalization && !continuation) {
        {
            LOCK(cs_main);
            const CBlockIndex* tip{m_chainman.ActiveTip()};
            const auto latest{tip ? pq::LatestEligibleChainLockTargetHeight(
                m_config->chainlock_schedule, tip->nHeight) : std::nullopt};
            const auto imported{GetPoWHistoricalSyncAuthorization()};
            if (m_catchup_retry_requested && m_catchup_candidate_hint &&
                !IsRequiredChainLockCatchupCertificate(m_catchup_candidate_hint->logical_id)) {
                m_catchup_candidate_hint.reset();
                m_catchup_retry_requested = false;
            }
            if (!m_catchup_retry_requested && latest &&
                chainlock.IsStructurallyValid() && chainlock.statement.height == *latest &&
                (!imported || chainlock.statement.roster_authorization_base !=
                    imported->base.metadata.AuthorizationBase()) &&
                tip->GetAncestor(*latest)->GetBlockHash() == chainlock.statement.block_hash) {
                m_catchup_candidate_hint = pq::RosterAuthorizationBaseIdentity{
                    *latest, chainlock.statement.block_hash, logical_id};
            }
        }
        if (const auto imported{ProcessPoWHistoricalSyncCertificate(
                from, chainlock, state, peer_fault)}) {
            return *imported;
        }
    }

    const auto current_best{m_store->GetBestRecord()};
    const auto historical{
        GetHistoricalAdmission(chainlock.statement, logical_id)};
    const bool preseal_receipt{
        historical.admission == HistoricalAdmission::PRESEAL_RECEIPT};
    const int32_t local_finality_height{
        current_best ? current_best->metadata.statement.height
                     : m_config->activation_predecessor_height};
    const bool preseal_receipt_rebase{
        ShouldRouteBTCCPresealReceiptToCatchup(
            preseal_receipt, chainlock.statement.height,
            local_finality_height)};
    const bool needed_receipt_certificate{
        IsNeededBTCCReceiptCertificate(logical_id)};
    const bool archive_only{
        (preseal_receipt && !preseal_receipt_rebase) ||
        ShouldArchiveRequiredBTCCReceiptCertificate(
            needed_receipt_certificate,
            current_best.has_value(), chainlock.statement.height,
            local_finality_height)};
    const bool preseal_receipt_requires_authorization{
        preseal_receipt &&
        chainlock.statement.roster_transition !=
            pq::RosterAuthorizationTransitionKind::INITIALIZE};
    const bool requires_receipt_archive_capability{
        (archive_only && !preseal_receipt) ||
        preseal_receipt_requires_authorization};
    const auto receipt_archive_capability{
        requires_receipt_archive_capability
            ? GetBTCCReceiptArchiveCapability(logical_id)
            : std::optional<BTCCReceiptArchiveCapability>{}};
    if (requires_receipt_archive_capability &&
        !receipt_archive_capability) {
        CompletePeerResponse(from, logical_id);
        return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK,
                             "pq-clsig-archive-authority-unavailable");
    }
    const bool catchup{
        historical.admission == HistoricalAdmission::CURRENT_CATCHUP ||
        historical.admission == HistoricalAdmission::RETAINED_SUCCESSOR ||
        historical.admission == HistoricalAdmission::RECOVERY ||
        historical.admission == HistoricalAdmission::PRESEAL_CATCHUP ||
        preseal_receipt_rebase};
    const bool historical_admission{catchup || preseal_receipt};
    if (continuation != nullptr && !historical_admission) {
        return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK,
                             "pq-clsig-stale-local-continuation");
    }
    pq::ChainLockFinalityError finality_error{pq::ChainLockFinalityError::NONE};
    std::optional<pq::PreparedFinalChainLockCandidate> prepared;
    std::optional<RuntimeVerificationContext> verification_context;
    bool index_persistence_failed{false};
    bool accepted{false};
    bool historical_acceptance_complete{false};
    std::optional<pq::VerifiedHistoricalSyncSuccessor> accepted_historical_successor;
    std::shared_ptr<const HistoricalSyncAuthorization> accepted_historical_authorization;
    bool historical_capability_reusable{false};
    std::optional<RuntimeVerificationContext> historical_preverification;
    std::optional<ScopedFinalitySnapshotVerificationRetention>
        snapshot_verification_retention;
    const auto retained_authorization{
        m_store->GetVerifiedRosterAuthorizationBaseByLogicalId(logical_id)};
    const bool exact_retained_authorization{
        retained_authorization && retained_authorization->certificate &&
        retained_authorization->metadata.witness_id == witness_id &&
        *retained_authorization->certificate == chainlock};

    if (!historical_admission) {
        prepared = archive_only
            ? m_store->PrepareReceiptArchiveCandidate(chainlock,
                                                       &finality_error)
            : m_store->PrepareCandidate(chainlock, &finality_error);
        if (!prepared) {
            FailPeerResponse(from, logical_id);
            return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK,
                                 strprintf("pq-clsig-%s",
                                           FinalityErrorString(finality_error)));
        }
    }

    {
        // Do not queue multi-megabyte certificates behind the CCheckQueue
        // master. This is a strict global admission bound and therefore also
        // limits each peer to one admitted verification job.
        // SYSCOIN: Synchronize behind any active maintenance pass before the
        // first roster lookup. The admission mutex bounds this transient
        // retain-all state to one network candidate without participating in
        // the cs_main-to-crypto lock order.
        snapshot_verification_retention.emplace(deterministicMNManager.get());

        // SYSCOIN: The early admission gate bounds marker-range
        // classification to one candidate. Authenticate the exact roster and
        // all 801 signatures before retained disk/carrier replay work, or
        // reuse only the byte-exact locally verified certificate under an
        // identical freshly derived context.
        if (historical_admission) {
            if (continuation != nullptr) {
                historical_preverification = continuation->verification;
                if (!IsHistoricalVerificationCapabilityCurrent(
                        *historical_preverification, historical)) {
                    return state.Invalid(
                        BlockValidationResult::BLOCK_CHAINLOCK,
                        "pq-clsig-stale-verification-capability");
                }
                historical_capability_reusable = true;
            } else if (m_store->AlreadyHaveWitness(witness_id) &&
                       !exact_retained_authorization) {
                CompletePeerResponse(from, logical_id);
                return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK,
                                     "pq-clsig-duplicate-witness");
            } else {
                historical_preverification =
                    BuildHistoricalPreVerificationContext(chainlock,
                        historical,
                        receipt_archive_capability
                            ? &*receipt_archive_capability
                            : nullptr);
                if (!historical_preverification) {
                    CompletePeerResponse(from, logical_id);
                    return state.Invalid(
                        BlockValidationResult::BLOCK_CHAINLOCK,
                        "pq-clsig-context-unavailable");
                }
                const bool reuse_retained{
                    exact_retained_authorization &&
                    CanReuseRetainedChainLockVerification(
                        *retained_authorization, chainlock,
                        *historical_preverification->prepared_context,
                        m_genesis_hash, m_config->chainlock_schedule)};
                if (retained_local_promotion && !reuse_retained) {
                    CompletePeerResponse(from, logical_id);
                    return state.Invalid(
                        BlockValidationResult::BLOCK_CHAINLOCK,
                        "pq-clsig-stale-retained-capability");
                }
                if (!reuse_retained) {
                    pq::ChainLockVerificationError verification_error{
                        pq::ChainLockVerificationError::NONE};
                    auto signature_checks{
                        pq::PrepareFinalChainLockVerification(
                            chainlock,
                            *historical_preverification->prepared_context,
                            &verification_error)};
                    if (!signature_checks) {
                        m_store->RejectWitness(chainlock);
                        if (peer_fault != nullptr) *peer_fault = true;
                        FailPeerResponse(from, logical_id);
                        return state.Invalid(
                            BlockValidationResult::BLOCK_CHAINLOCK,
                            "pq-clsig-invalid-context");
                    }
                    if (peer_fault != nullptr) *peer_fault = true;
                    bool signatures_valid{false};
                    {
                        LOCK(m_verification_mutex);
                        signatures_valid = m_verifier.VerifyChecks(
                            std::move(signature_checks->checks));
                    }
                    if (!signatures_valid) {
                        m_store->RejectWitness(chainlock);
                        FailPeerResponse(from, logical_id);
                        return state.Invalid(
                            BlockValidationResult::BLOCK_CHAINLOCK,
                            "pq-clsig-invalid-signatures");
                    }
                }
                historical_capability_reusable = true;
                if (peer_fault != nullptr) {
                    // Everything below is local historical state, storage, or
                    // a concurrent active/store context. A fully authenticated
                    // peer response must never be punished for those failures.
                    *peer_fault = false;
                }
            }

            // SYSCOIN: Marker catch-up derives authority from current best work
            // plus the current quorum. An exact terminal receipt newer than
            // the local winner follows the same fully verified catch-up path;
            // an older one is archived without rebasing. Keep ActivateBestChain
            // excluded through context rederivation and durable publication.
            accepted = m_chainman.ActiveChainstate().RunWithStableActiveChain(
                [&] {
                    if (GetHistoricalAdmission(chainlock.statement,
                                               logical_id) != historical) {
                        finality_error =
                            pq::ChainLockFinalityError::CONTEXT_CHANGED;
                        return false;
                    }
                    prepared = catchup
                        ? m_store->PrepareCatchupCandidate(
                              chainlock, &finality_error)
                        : m_store->PreparePresealReceiptCandidate(
                              chainlock, &finality_error);
                    if (!prepared) return false;
                    bool definitively_invalid{false};
                    verification_context = BuildRuntimeVerificationContext(
                        *prepared, &definitively_invalid,
                        /*publish_roster=*/true,
                        receipt_archive_capability
                            ? &*receipt_archive_capability
                            : nullptr);
                    if (!verification_context ||
                        Descriptors(verification_context->prepared_context
                                        ->Rosters()) !=
                            Descriptors(historical_preverification
                                            ->prepared_context->Rosters()) ||
                        verification_context->prepared_context
                                ->AuthorizationMask() !=
                            historical_preverification->prepared_context
                                ->AuthorizationMask() ||
                        verification_context->historical != historical ||
                        verification_context->roster_source_generation !=
                            historical_preverification
                                ->roster_source_generation) {
                        if (definitively_invalid || verification_context) {
                            historical_capability_reusable = false;
                        }
                        finality_error =
                            pq::ChainLockFinalityError::CONTEXT_CHANGED;
                        m_store->AbandonPrepared(*prepared);
                        return false;
                    }
                    if (!IsHistoricalVerificationCapabilityCurrent(
                            *historical_preverification, historical)) {
                        historical_capability_reusable = false;
                        finality_error =
                            pq::ChainLockFinalityError::CONTEXT_CHANGED;
                        m_store->AbandonPrepared(*prepared);
                        return false;
                    }
                    pq::RecoveryUniverseCapsulePtr recovery_universe;
                    if (!CaptureRecoveryUniverseForDurableCandidate(
                            chainlock, recovery_universe)) {
                        finality_error =
                            pq::ChainLockFinalityError::CONTEXT_CHANGED;
                        m_store->AbandonPrepared(*prepared);
                        return false;
                    }
                    std::optional<pq::VerifiedHistoricalSyncSuccessor> historical_successor;
                    std::shared_ptr<const HistoricalSyncAuthorization> historical_authorization;
                    if (catchup) {
                        LOCK(cs_main);
                        if (!PrepareHistoricalSyncSuccessor(chainlock, historical_successor)) {
                            finality_error = pq::ChainLockFinalityError::CONTEXT_CHANGED;
                            m_store->AbandonPrepared(*prepared);
                            return false;
                        }
                        historical_authorization = m_historical_sync;
                    }
                    const auto sync_index = [&] {
                        const bool flushed{
                            FlushBTCCIndexStateForDurableAcceptance(
                                chainlock)};
                        index_persistence_failed = !flushed;
                        return flushed;
                    };
                    const auto authorize_durable =
                        [&](const std::function<bool()>& persist_record,
                            pq::ChainLockFinalityError* error) {
                            const bool preseal_authorized{
                                historical.admission ==
                                    HistoricalAdmission::PRESEAL_CATCHUP ||
                                historical.admission ==
                                    HistoricalAdmission::PRESEAL_RECEIPT};
                            if (!preseal_authorized) {
                                return persist_record();
                            }
                            // SYSCOIN: The store holds its winner mutex while
                            // this callback holds the marker mutex across the
                            // certificate fsync. This is the authorization
                            // linearization point: promotion, terminal advance,
                            // replay-clear, and a competing winner cannot turn
                            // a stale proof into durable finality.
                            LOCK(m_btcc_preseal_mutex);
                            if (PresealAdmissionToken(
                                    m_btcc_preseal_state,
                                    m_payment_audit_preseal_state) !=
                                    historical.marker_token) {
                                if (error != nullptr) {
                                    *error = pq::ChainLockFinalityError::
                                        CONTEXT_CHANGED;
                                }
                                return false;
                            }
                            return persist_record();
                    };
                    if (catchup) {
                        const auto coverage_authorization{
                            GetReceiptArchiveCoverageAuthorization(
                                *prepared)};
                        const bool saved{m_store->AcceptCatchupVerified(
                            *prepared, chainlock, /*signatures_valid=*/true,
                            sync_index, authorize_durable,
                            &finality_error,
                            coverage_authorization
                                ? &*coverage_authorization
                                : nullptr,
                            verification_context->prepared_context,
                            recovery_universe,
                            historical_successor ? &*historical_successor : nullptr)};
                        if (saved && historical_successor) {
                            accepted_historical_successor = historical_successor;
                            accepted_historical_authorization = historical_authorization;
                            LOCK(cs_main);
                            CompleteHistoricalSyncSuccessor(*historical_successor, historical_authorization);
                        }
                        return saved;
                    }
                    return m_store->AcceptPresealReceiptVerified(
                        *prepared, chainlock, /*signatures_valid=*/true,
                        sync_index, authorize_durable,
                        &finality_error,
                        verification_context->prepared_context,
                        receipt_archive_capability
                            ? &receipt_archive_capability->authorization
                            : nullptr,
                        recovery_universe);
                });
            historical_acceptance_complete = true;
            // Retained disk/carrier replay cannot escape globally serialized
            // admission and requires a valid certificate.
        } else {
            verification_context = BuildRuntimeVerificationContext(
                *prepared, /*definitively_invalid=*/nullptr,
                /*publish_roster=*/false,
                receipt_archive_capability
                    ? &*receipt_archive_capability
                    : nullptr);
            if (!verification_context) {
                m_store->AbandonPrepared(*prepared);
                CompletePeerResponse(from, logical_id);
                return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK,
                                     "pq-clsig-context-unavailable");
            }

            bool collector_generation_current{false};
            if (local_finalization && local_finalization->proof &&
                local_finalization->signing_contexts &&
                local_finalization->variant_index <
                    local_finalization->signing_contexts->count) {
                LOCK(m_collector_mutex);
                const pq::ChainLockCollector* collector{
                    m_collectors[local_finalization->variant_index].get()};
                collector_generation_current =
                    m_collector_generation ==
                        local_finalization->collector_generation &&
                    m_current_signing_contexts ==
                        local_finalization->signing_contexts &&
                    local_finalization->signing_contexts
                            ->statements[local_finalization->variant_index] ==
                        chainlock.statement &&
                    collector != nullptr &&
                    collector->GetPreparedContext() ==
                        local_finalization->proof->ContextPtr();
            }
            const bool local_live_admission{
                local_finalization != nullptr && from == -1 &&
                !historical_admission && !archive_only &&
                prepared->admission == pq::ChainLockCandidateAdmission::LIVE};
            const auto verification_path{
                SelectFinalChainLockVerificationPath(
                    local_finalization && local_finalization->proof
                        ? local_finalization->proof.get()
                        : nullptr,
                    &chainlock, m_genesis_hash,
                    m_config->chainlock_schedule,
                    verification_context->prepared_context->RosterSetPtr(),
                    verification_context->prepared_context
                        ->AuthorizationMask(),
                    local_live_admission,
                    local_finalization &&
                        IsShareAdmissionGenerationCurrent(
                            local_finalization->admission_generation),
                    collector_generation_current)};
            const bool reuse_retained{
                exact_retained_authorization &&
                CanReuseRetainedChainLockVerification(
                    *retained_authorization, chainlock,
                    *verification_context->prepared_context,
                    m_genesis_hash, m_config->chainlock_schedule)};
            if (retained_local_promotion && !reuse_retained) {
                m_store->AbandonPrepared(*prepared);
                CompletePeerResponse(from, logical_id);
                return state.Invalid(
                    BlockValidationResult::BLOCK_CHAINLOCK,
                    "pq-clsig-stale-retained-capability");
            }
            if (!reuse_retained && verification_path ==
                                      FinalChainLockVerificationPath::FULL) {
                pq::ChainLockVerificationError verification_error{
                    pq::ChainLockVerificationError::NONE};
                auto signature_checks{pq::PrepareFinalChainLockVerification(
                    chainlock, *verification_context->prepared_context,
                    &verification_error)};
                if (!signature_checks) {
                    m_store->RejectPrepared(*prepared);
                    if (peer_fault != nullptr) *peer_fault = true;
                    FailPeerResponse(from, logical_id);
                    return state.Invalid(
                        BlockValidationResult::BLOCK_CHAINLOCK,
                        "pq-clsig-invalid-context");
                }
                if (peer_fault != nullptr) *peer_fault = true;
                bool signatures_valid{false};
                {
                    LOCK(m_verification_mutex);
                    signatures_valid = m_verifier.VerifyChecks(
                        std::move(signature_checks->checks));
                }
                if (!signatures_valid) {
                    if (archive_only) {
                        m_store->RejectPrepared(*prepared);
                    } else {
                        (void)m_store->AcceptVerified(
                            *prepared, chainlock,
                            /*signatures_valid=*/false, &finality_error);
                    }
                    FailPeerResponse(from, logical_id);
                    return state.Invalid(
                        BlockValidationResult::BLOCK_CHAINLOCK,
                        "pq-clsig-invalid-signatures");
                }
            }
            if (peer_fault != nullptr) *peer_fault = false;
        }
    }
    {
        // The inherited unlock does not remove UniqueLock's tracking entry.
        std::string lockname;
        CheckLastCritical(admission_lock.mutex(), lockname, "admission_lock",
                          __FILE__, __LINE__);
        admission_lock.unlock();
        LeaveCritical();
    }

    const auto accept_verified = [&] {
        const auto publication_context{
            prepared ? BuildRuntimeVerificationContext(
                           *prepared,
                           /*definitively_invalid=*/nullptr,
                           /*publish_roster=*/true,
                           receipt_archive_capability
                               ? &*receipt_archive_capability
                               : nullptr)
                     : std::nullopt};
        if (!verification_context || !publication_context ||
            publication_context->prepared_context->AuthorizationMask() !=
                verification_context->prepared_context
                    ->AuthorizationMask() ||
            Descriptors(publication_context->prepared_context->Rosters()) !=
                Descriptors(
                    verification_context->prepared_context->Rosters())) {
            finality_error = pq::ChainLockFinalityError::CONTEXT_CHANGED;
            return false;
        }
        const auto coverage_authorization{
            archive_only
                ? std::optional<
                      pq::ReceiptArchiveRosterAuthorization>{}
                : GetReceiptArchiveCoverageAuthorization(*prepared)};
        pq::RecoveryUniverseCapsulePtr recovery_universe;
        if (!CaptureRecoveryUniverseForDurableCandidate(
                chainlock, recovery_universe)) {
            finality_error = pq::ChainLockFinalityError::CONTEXT_CHANGED;
            return false;
        }
        if (!FlushBTCCIndexStateForDurableAcceptance(chainlock)) {
            index_persistence_failed = true;
            return false;
        }
        if (archive_only) {
            const auto authorize_durable =
                [&](const std::function<bool()>& persist_record,
                    pq::ChainLockFinalityError* error) {
                    return AuthorizeBTCCReceiptArchivePersistence(
                        *receipt_archive_capability, persist_record, error);
                };
            return m_store->AcceptReceiptArchiveVerified(
                *prepared, chainlock, /*signatures_valid=*/true,
                receipt_archive_capability->authorization,
                authorize_durable, &finality_error,
                verification_context->prepared_context,
                recovery_universe);
        }
        std::optional<pq::VerifiedHistoricalSyncSuccessor> historical_successor;
        std::shared_ptr<const HistoricalSyncAuthorization> historical_authorization;
        {
            LOCK(cs_main);
            if (!PrepareHistoricalSyncSuccessor(chainlock, historical_successor)) {
                finality_error = pq::ChainLockFinalityError::CONTEXT_CHANGED;
                return false;
            }
            historical_authorization = m_historical_sync;
        }
        const bool saved{coverage_authorization
            ? m_store->AcceptVerifiedCoveringReceiptArchive(
                  *prepared, chainlock, /*signatures_valid=*/true,
                  *coverage_authorization, &finality_error,
                  verification_context->prepared_context,
                  recovery_universe,
                  historical_successor ? &*historical_successor : nullptr)
            : m_store->AcceptVerified(
                  *prepared, chainlock, /*signatures_valid=*/true,
                  &finality_error,
                  verification_context->prepared_context,
                  recovery_universe,
                  historical_successor ? &*historical_successor : nullptr)};
        if (saved && historical_successor) {
            accepted_historical_successor = historical_successor;
            accepted_historical_authorization = historical_authorization;
            LOCK(cs_main);
            CompleteHistoricalSyncSuccessor(*historical_successor, historical_authorization);
        }
        return saved;
    };
    if (!historical_acceptance_complete) {
        accepted = m_chainman.ActiveChainstate().RunWithStableActiveChain(
            accept_verified);
    }
    if (index_persistence_failed) {
        // This is a local durability failure, never peer misbehavior. Refuse
        // the winner and all subsequent signing/admission until restart so a
        // certificate cannot outrun the branch state that authenticates it.
        if (prepared) m_store->AbandonPrepared(*prepared);
        CompletePeerResponse(from, logical_id);
        m_persistence_failed.store(true);
        DisableShareAdmission();
        return state.Error("pq-clsig-btcc-index-persistence-failed");
    }
    if (!accepted) {
        if (prepared) m_store->AbandonPrepared(*prepared);
        const bool retain_verified_historical{
            historical_preverification &&
            historical_capability_reusable &&
            finality_error ==
                pq::ChainLockFinalityError::CONTEXT_CHANGED &&
            IsHistoricalVerificationCapabilityCurrent(
                *historical_preverification, historical) &&
            GetHistoricalAdmission(chainlock.statement, logical_id) ==
                historical};
        if (retain_verified_historical) {
            const bool retained{
                continuation != nullptr ||
                RetainVerifiedHistoricalChainLock(
                    chainlock, *historical_preverification)};
            if (continuation != nullptr && retain_continuation != nullptr) {
                *retain_continuation = true;
            }
            CompletePeerResponse(from, logical_id);
            return retained
                ? state.Error("pq-clsig-historical-continuation-pending")
                : state.Error("pq-clsig-historical-continuation-occupied");
        }
        CompletePeerResponse(from, logical_id);
        return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK,
                             strprintf("pq-clsig-%s",
                                       FinalityErrorString(finality_error)));
    }
    const bool reconsider_deferred_candidates{WITH_LOCK(cs_main, {
        bool reconsidered{false};
        for (Chainstate* chainstate : m_chainman.GetAll()) {
            reconsidered =
                chainstate->ReconsiderBTCCReceiptCandidates(logical_id) ||
                reconsidered;
        }
        return reconsidered;
    })};
    ClearNeededBTCCCertificate(logical_id);
    {
        LOCK(m_pending_btcc_receipt_mutex);
        if (m_pending_btcc_receipt &&
            m_pending_btcc_receipt->logical_id == logical_id) {
            m_pending_btcc_receipt.reset();
            m_pending_btcc_last_request = std::chrono::microseconds{0};
            m_retry_pending_btcc_block.store(true);
        }
    }
    if (reconsider_deferred_candidates) {
        m_retry_pending_btcc_block.store(true);
    }

    if (archive_only) {
        const CInv inventory{MSG_CLSIG, logical_id};
        m_peerman.RelayInv(inventory);
        CompletePeerResponse(from, logical_id);
        ForgetAllRequests(logical_id);
        RefreshPQHistoryAuthState();
        LogPrint(BCLog::CHAINLOCKS,
                 "CChainLocksHandler::%s accepted archived receipt CLSIG "
                 "%s at height %d without rebasing finality\n",
                 __func__, witness_id.ToString(),
                 chainlock.statement.height);
        return true;
    }

    pq::PreparedChainLockContextPtr warm_context;
    {
        LOCK(m_persisted_mutex);
        const auto accepted_best{m_store->GetBestRecord()};
        if (accepted_best &&
            accepted_best->metadata.witness_id == witness_id) {
            if (accepted_best->verification_context) {
                warm_context = accepted_best->verification_context;
                m_chainlock_relay_cache.SetRosters(accepted_best->verification_context->RosterSetPtr());
            }
            m_threshold_attested_enforcement_witness =
                historical_admission ? witness_id : uint256{};
        }
    }

    if (warm_context) m_chainlock_relay_cache.RememberVerifiedCertificate(chainlock, *warm_context, &m_verifier);

    // Only a fully verified certificate that crossed the durable-accept fsync
    // may create the immutable accepted row used by payment-audit signing. A
    // crash before this call is recovered from the persisted winner at startup.
    uint256 local_pro_tx_hash;
    uint32_t local_key_version{0};
    pq::GlobalPublicKey local_public_key{};
    CService local_service;
    if (GetActiveMasternodeIdentity(local_pro_tx_hash, local_key_version,
                                    local_public_key, local_service)) {
        (void)ReconcileSignerJournal(local_pro_tx_hash);
    }

    const CInv inventory{MSG_CLSIG, logical_id};
    m_peerman.RelayInv(inventory);
    CompletePeerResponse(from, logical_id);
    ForgetAllRequests(logical_id);
    EnforceBestChainLock();
    if (accepted_historical_successor) {
        // A permitted competing C is not active until enforcement. Rebind its
        // same verified prefix before publishing post-enforcement readiness.
        (void)m_chainman.ActiveChainstate().RunWithStableActiveChain([&] {
            LOCK(cs_main);
            CompleteHistoricalSyncSuccessor(*accepted_historical_successor,
                                            accepted_historical_authorization);
            return true;
        });
    }
    MaintainPaymentAuditCheckpointGC();
    RefreshPQHistoryAuthState();
    if (pnevmdatadb) {
        const CBlockIndex* accepted_index{GetBestChainLockIndex()};
        if (accepted_index != nullptr &&
            !pnevmdatadb->PruneStandalone(accepted_index->GetMedianTimePast())) {
            LogPrintf("CChainLocksHandler::%s -- CNEVMDataDB::Prune failed\n",
                      __func__);
        }
    }
    LogPrint(BCLog::CHAINLOCKS,
             "CChainLocksHandler::%s accepted PQ ChainLock %s at height %d\n",
             __func__, witness_id.ToString(), chainlock.statement.height);
    {
        LOCK(m_collector_mutex);
        const bool collector_follows_winner{
            m_current_signing_contexts &&
            m_current_signing_contexts->count != 0 &&
            m_collectors[0] &&
            IsChainLockCollectorOnAcceptedSuccessorView(
                m_config->chainlock_schedule,
                m_collectors[0]->GetStatement(), chainlock.statement)};
        if (!collector_follows_winner) {
            // AcceptVerified is the atomic first-winner boundary. Discard the
            // losing KEEP/ADVANCE view together with the winner so late shares
            // cannot revive it. Preserve only a next-view collector that a
            // concurrent share created after the durable acceptance.
            ResetCollectors();
        }
    }
    // A delayed winner can make the following sequential target immediately
    // signable. Move relay connectivity to that new durable view without
    // waiting for another block-tip notification.
    if (pqQuorumConnectionOverlay != nullptr) {
        const CBlockIndex* tip{WITH_LOCK(cs_main, return m_chainman.ActiveTip())};
        pqQuorumConnectionOverlay->UpdatedBlockTip(
            tip, /*initial_download=*/false);
    }
    return true;
}

CChainLocksHandler::PersistedChainLockImport
CChainLocksHandler::TryImportPersistedRosterAuthorizationBase()
{
    std::optional<pq::DurableChainLockRecord> persisted_record;
    {
        LOCK(m_persisted_mutex);
        if (m_persisted_invalid) return PersistedChainLockImport::INVALID;
        if (m_pending_persisted_authorization_bases.empty()) {
            return PersistedChainLockImport::NONE;
        }
        persisted_record =
            m_pending_persisted_authorization_bases.front();
    }
    const pq::FinalChainLock& persisted{
        persisted_record->ChainLock()};
    if (!ShouldAttemptPersistedChainLockImport(
            m_chainman.IsPQParticipationAllowed(),
            IsConfiguredForVerification())) {
        return PersistedChainLockImport::PENDING;
    }

    TRY_LOCK(m_chainlock_admission_mutex, admission_lock);
    if (!admission_lock) return PersistedChainLockImport::PENDING;
    ScopedFinalitySnapshotVerificationRetention snapshot_retention{
        deterministicMNManager.get()};

    const auto exact_record_is_still_durable = [&] {
        if (!m_persistence) return false;
        const uint256 logical_id{persisted.GetLogicalId(m_genesis_hash)};
        const uint256 witness_id{persisted.GetWitnessId(m_genesis_hash)};
        const auto durable{
            m_persistence->LoadAuthorizationBase(logical_id)};
        return durable &&
               durable->RecordIdentity() ==
                   persisted_record->RecordIdentity() &&
               durable->ChainLock() == persisted &&
               durable->ChainLock().GetWitnessId(m_genesis_hash) ==
                   witness_id;
    };
    if (!exact_record_is_still_durable()) {
        QuarantineInvalidPersistedChainLock(
            "authorization-base record changed during startup import");
        return PersistedChainLockImport::INVALID;
    }

    pq::ChainLockFinalityError finality_error{
        pq::ChainLockFinalityError::NONE};
    auto prepared{
        m_store->PreparePersistedCandidate(persisted, &finality_error)};
    if (!prepared) {
        if (finality_error == pq::ChainLockFinalityError::UNKNOWN_BLOCK ||
            finality_error ==
                pq::ChainLockFinalityError::BLOCK_NOT_FULLY_VALIDATED ||
            finality_error == pq::ChainLockFinalityError::CONTEXT_CHANGED) {
            return PersistedChainLockImport::PENDING;
        }
        QuarantineInvalidPersistedChainLock(strprintf(
            "authorization-base preparation: %s",
            FinalityErrorString(finality_error)));
        return PersistedChainLockImport::INVALID;
    }

    bool context_definitively_invalid{false};
    const auto verification_context{BuildRuntimeVerificationContext(
        *prepared, &context_definitively_invalid,
        /*publish_roster=*/false,
        /*receipt_archive_capability=*/nullptr,
        &*persisted_record)};
    if (!verification_context) {
        m_store->AbandonPrepared(*prepared);
        if (context_definitively_invalid) {
            QuarantineInvalidPersistedChainLock(
                "invalid authorization-base roster context");
            return PersistedChainLockImport::INVALID;
        }
        return PersistedChainLockImport::PENDING;
    }

    pq::ChainLockVerificationError verification_error{
        pq::ChainLockVerificationError::NONE};
    auto signature_checks{pq::PrepareFinalChainLockVerification(
        persisted, *verification_context->prepared_context,
        &verification_error)};
    bool signatures_valid{false};
    if (signature_checks) {
        LOCK(m_verification_mutex);
        signatures_valid =
            m_verifier.VerifyChecks(std::move(signature_checks->checks));
    }
    if (!signature_checks || !signatures_valid) {
        m_store->RejectPrepared(*prepared);
        QuarantineInvalidPersistedChainLock(
            "failed authorization-base roster/signature verification");
        return PersistedChainLockImport::INVALID;
    }
    // Close the disk-to-context race without rewriting the already fsynced
    // row. Only the exact persisted witness may mint the in-memory capability.
    if (!exact_record_is_still_durable()) {
        m_store->AbandonPrepared(*prepared);
        QuarantineInvalidPersistedChainLock(
            "authorization-base record changed after verification");
        return PersistedChainLockImport::INVALID;
    }
    if (!m_store->AcceptPersistedRosterAuthorizationBase(
            persisted, /*signatures_valid=*/true,
            verification_context->prepared_context, &finality_error)) {
        m_store->AbandonPrepared(*prepared);
        QuarantineInvalidPersistedChainLock(strprintf(
            "authorization-base acceptance: %s",
            FinalityErrorString(finality_error)));
        return PersistedChainLockImport::INVALID;
    }

    bool queue_mismatch{false};
    {
        LOCK(m_persisted_mutex);
        if (m_pending_persisted_authorization_bases.empty() ||
            m_pending_persisted_authorization_bases.front()
                    .RecordIdentity() !=
                persisted_record->RecordIdentity()) {
            queue_mismatch = true;
        } else {
            m_pending_persisted_authorization_bases.erase(
                m_pending_persisted_authorization_bases.begin());
        }
    }
    if (queue_mismatch) {
        QuarantineInvalidPersistedChainLock(
            "authorization-base startup queue changed unexpectedly");
        return PersistedChainLockImport::INVALID;
    }
    LogPrint(BCLog::CHAINLOCKS,
             "CChainLocksHandler::%s -- fully reverified persisted roster "
             "authorization base at height %d\n",
             __func__, persisted.statement.height);
    return PersistedChainLockImport::ACCEPTED;
}

CChainLocksHandler::PersistedChainLockImport
CChainLocksHandler::TryImportPersistedChainLock()
{
    std::optional<pq::DurableChainLockRecord> persisted_record;
    {
        LOCK(m_persisted_mutex);
        if (m_persisted_invalid) return PersistedChainLockImport::INVALID;
        // Authorization-only rows are imported first while the in-memory
        // store is empty. That lets them cross the same branch/context seam as
        // the latest fsynced winner without weakening trusted persistence into
        // a general post-startup admission path.
        if (!m_pending_persisted_authorization_bases.empty()) {
            return PersistedChainLockImport::PENDING;
        }
        if (!m_pending_persisted) return PersistedChainLockImport::NONE;
        persisted_record = *m_pending_persisted;
    }
    const pq::FinalChainLock& persisted{
        persisted_record->ChainLock()};
    if (!ShouldAttemptPersistedChainLockImport(
            m_chainman.IsPQParticipationAllowed(),
            IsConfiguredForVerification())) {
        return PersistedChainLockImport::PENDING;
    }

    TRY_LOCK(m_chainlock_admission_mutex, admission_lock);
    if (!admission_lock) return PersistedChainLockImport::PENDING;
    ScopedFinalitySnapshotVerificationRetention snapshot_retention{
        deterministicMNManager.get()};

    const auto exact_record_is_still_durable = [&] {
        if (!m_persistence) return false;
        const auto durable{m_persistence->LoadBest()};
        return durable &&
               durable->RecordIdentity() ==
                   persisted_record->RecordIdentity() &&
               durable->ChainLock() == persisted;
    };
    if (!exact_record_is_still_durable()) {
        QuarantineInvalidPersistedChainLock(
            "best record changed during startup import");
        return PersistedChainLockImport::INVALID;
    }

    pq::ChainLockFinalityError finality_error{
        pq::ChainLockFinalityError::NONE};
    auto prepared{
        m_store->PreparePersistedCandidate(persisted, &finality_error)};
    if (!prepared) {
        // Unknown block/validation state can be transient during IBD/reindex.
        if (finality_error == pq::ChainLockFinalityError::UNKNOWN_BLOCK ||
            finality_error ==
                pq::ChainLockFinalityError::BLOCK_NOT_FULLY_VALIDATED ||
            finality_error == pq::ChainLockFinalityError::CONTEXT_CHANGED) {
            return PersistedChainLockImport::PENDING;
        }
        QuarantineInvalidPersistedChainLock(strprintf(
            "finality preparation: %s", FinalityErrorString(finality_error)));
        return PersistedChainLockImport::INVALID;
    }

    bool context_definitively_invalid{false};
    const auto verification_context{BuildRuntimeVerificationContext(
        *prepared, &context_definitively_invalid,
        /*publish_roster=*/false,
        /*receipt_archive_capability=*/nullptr,
        &*persisted_record)};
    if (!verification_context) {
        m_store->AbandonPrepared(*prepared);
        if (context_definitively_invalid) {
            QuarantineInvalidPersistedChainLock("invalid roster context");
            return PersistedChainLockImport::INVALID;
        }
        return PersistedChainLockImport::PENDING;
    }

    pq::ChainLockVerificationError verification_error{
        pq::ChainLockVerificationError::NONE};
    auto signature_checks{pq::PrepareFinalChainLockVerification(
        persisted, *verification_context->prepared_context,
        &verification_error)};
    bool signatures_valid{false};
    if (signature_checks) {
        LOCK(m_verification_mutex);
        signatures_valid =
            m_verifier.VerifyChecks(std::move(signature_checks->checks));
    }
    if (!signature_checks || !signatures_valid) {
        m_store->RejectPrepared(*prepared);
        QuarantineInvalidPersistedChainLock(
            "failed full roster/signature verification");
        return PersistedChainLockImport::INVALID;
    }
    if (!exact_record_is_still_durable()) {
        m_store->AbandonPrepared(*prepared);
        QuarantineInvalidPersistedChainLock(
            "best record changed after verification");
        return PersistedChainLockImport::INVALID;
    }
    const bool persisted_requires_historical_enforcement{
        WITH_LOCK(cs_main, {
            const CBlockIndex* target{
                m_chainman.m_blockman.LookupBlockIndex(
                    persisted.statement.block_hash)};
            return target != nullptr &&
                target->nHeight == persisted.statement.height &&
                !HasChainLockTargetValidationCached(
                    *target,
                    persisted.statement.previous_chainlock_height,
                    HistoricalIndexValidationMode::FULL_FINALITY);
        })};

    const auto publication{
        BeginChainLockAuxiliarySnapshotPublication()};
    if (!publication) {
        m_store->AbandonPrepared(*prepared);
        return PersistedChainLockImport::PENDING;
    }

    if (!m_store->AcceptPersistedVerified(
            *prepared, persisted, /*signatures_valid=*/true,
            &finality_error,
            verification_context->prepared_context)) {
        (void)CompleteChainLockAuxiliarySnapshotPublication(*publication);
        m_store->AbandonPrepared(*prepared);
        if (finality_error == pq::ChainLockFinalityError::CONTEXT_CHANGED) {
            return PersistedChainLockImport::PENDING;
        }
        QuarantineInvalidPersistedChainLock(strprintf(
            "final acceptance: %s", FinalityErrorString(finality_error)));
        return PersistedChainLockImport::INVALID;
    }


    // The record was loaded from the fsynced certificate DB and has now been
    // fully reverified and accepted. Repeating this after a crash is exact and
    // idempotent; transient pending and invalid records never reach this call.
    uint256 local_pro_tx_hash;
    uint32_t local_key_version{0};
    pq::GlobalPublicKey local_public_key{};
    CService local_service;
    if (GetActiveMasternodeIdentity(local_pro_tx_hash, local_key_version,
                                    local_public_key, local_service)) {
        (void)ReconcileSignerJournal(local_pro_tx_hash);
    }

    {
        LOCK(m_persisted_mutex);
        const uint256 persisted_witness{
            persisted.GetWitnessId(m_genesis_hash)};
        const auto accepted_best{m_store->GetBestRecord()};
        if (accepted_best &&
            accepted_best->metadata.witness_id ==
                persisted_witness) {
            if (accepted_best->verification_context) {
                m_chainlock_relay_cache.SetRosters(accepted_best->verification_context->RosterSetPtr());
            }
            m_threshold_attested_enforcement_witness =
                persisted_requires_historical_enforcement
                    ? persisted_witness
                    : uint256{};
        }
        if (m_pending_persisted &&
            m_pending_persisted->RecordIdentity() ==
                persisted_record->RecordIdentity() &&
            m_pending_persisted->ChainLock().GetWitnessId(
                m_genesis_hash) ==
                persisted_witness) {
            m_pending_persisted.reset();
        }
    }
    {
        LOCK(m_collector_mutex);
        const bool collector_follows_winner{
            m_current_signing_contexts &&
            m_current_signing_contexts->count != 0 &&
            m_collectors[0] &&
            IsChainLockCollectorOnAcceptedSuccessorView(
                m_config->chainlock_schedule,
                m_collectors[0]->GetStatement(), persisted.statement)};
        if (!collector_follows_winner) {
            ResetCollectors();
        }
    }
    if (pqQuorumConnectionOverlay != nullptr) {
        const CBlockIndex* tip{WITH_LOCK(cs_main, return m_chainman.ActiveTip())};
        pqQuorumConnectionOverlay->UpdatedBlockTip(
            tip, /*initial_download=*/false);
    }
    LogPrint(BCLog::CHAINLOCKS,
             "CChainLocksHandler::%s -- fully reverified persisted PQ "
             "ChainLock at height %d\n",
             __func__, persisted.statement.height);
    if (!CompleteChainLockAuxiliarySnapshotPublication(*publication)) {
        return PersistedChainLockImport::PENDING;
    }
    return PersistedChainLockImport::ACCEPTED;
}

CChainLocksHandler::PersistedChainLockImport
CChainLocksHandler::TryImportPersistedUnsealedBTCC()
{
    std::optional<pq::DurableChainLockRecord> persisted_record;
    {
        LOCK(m_persisted_mutex);
        if (m_persisted_invalid) return PersistedChainLockImport::INVALID;
        if (!m_pending_persisted_unsealed_btcc) {
            return PersistedChainLockImport::NONE;
        }
        if (m_pending_persisted ||
            !m_pending_persisted_authorization_bases.empty()) {
            return PersistedChainLockImport::PENDING;
        }
        persisted_record = *m_pending_persisted_unsealed_btcc;
    }
    const pq::FinalChainLock& persisted{
        persisted_record->ChainLock()};
    if (!ShouldAttemptPersistedChainLockImport(
            m_chainman.IsPQParticipationAllowed(),
            IsConfiguredForVerification())) {
        return PersistedChainLockImport::PENDING;
    }

    const auto imported_unsealed{m_store->GetUnsealedBTCC()};
    if (imported_unsealed && *imported_unsealed == persisted) {
        const auto publication{
            BeginChainLockAuxiliarySnapshotPublication()};
        if (!publication) {
            return PersistedChainLockImport::PENDING;
        }
        {
            LOCK(m_persisted_mutex);
            m_pending_persisted_unsealed_btcc.reset();
            m_persisted_unsealed_auth_pending = false;
        }
        if (!CompleteChainLockAuxiliarySnapshotPublication(*publication)) {
            return PersistedChainLockImport::PENDING;
        }
        return PersistedChainLockImport::ACCEPTED;
    }

    TRY_LOCK(m_chainlock_admission_mutex, admission_lock);
    if (!admission_lock) return PersistedChainLockImport::PENDING;
    ScopedFinalitySnapshotVerificationRetention snapshot_retention{
        deterministicMNManager.get()};

    // SYSCOIN: This admission is stronger than a network receipt archive.
    // Re-read the durable row under global certificate admission and require
    // exact witness identity before selecting reduced historical provenance.
    const auto exact_unsealed{
        m_persistence ? m_persistence->LoadUnsealedBTCC()
                      : std::optional<pq::DurableChainLockRecord>{}};
    if (!exact_unsealed ||
        exact_unsealed->RecordIdentity() !=
            persisted_record->RecordIdentity() ||
        exact_unsealed->ChainLock() != persisted) {
        return PersistedChainLockImport::PENDING;
    }

    pq::ChainLockFinalityError finality_error{
        pq::ChainLockFinalityError::NONE};
    auto prepared{
        m_store->PrepareTrustedUnsealedCandidate(persisted,
                                                 &finality_error)};
    if (!prepared) {
        if (finality_error == pq::ChainLockFinalityError::UNKNOWN_BLOCK ||
            finality_error ==
                pq::ChainLockFinalityError::BLOCK_NOT_FULLY_VALIDATED ||
            finality_error == pq::ChainLockFinalityError::CONTEXT_CHANGED) {
            return PersistedChainLockImport::PENDING;
        }
        QuarantineInvalidPersistedChainLock(strprintf(
            "unsealed BTCC preparation: %s",
            FinalityErrorString(finality_error)));
        return PersistedChainLockImport::INVALID;
    }

    bool context_definitively_invalid{false};
    const auto verification_context{BuildRuntimeVerificationContext(
        *prepared, &context_definitively_invalid,
        /*publish_roster=*/false,
        /*receipt_archive_capability=*/nullptr,
        &*persisted_record)};
    if (!verification_context) {
        m_store->AbandonPrepared(*prepared);
        if (context_definitively_invalid) {
            QuarantineInvalidPersistedChainLock(
                "invalid unsealed BTCC roster context");
            return PersistedChainLockImport::INVALID;
        }
        return PersistedChainLockImport::PENDING;
    }

    pq::ChainLockVerificationError verification_error{
        pq::ChainLockVerificationError::NONE};
    auto signature_checks{pq::PrepareFinalChainLockVerification(
        persisted, *verification_context->prepared_context,
        &verification_error)};
    bool signatures_valid{false};
    if (signature_checks) {
        LOCK(m_verification_mutex);
        signatures_valid =
            m_verifier.VerifyChecks(std::move(signature_checks->checks));
    }
    if (!signature_checks || !signatures_valid) {
        m_store->RejectPrepared(*prepared);
        QuarantineInvalidPersistedChainLock(
            "failed unsealed BTCC roster/signature verification");
        return PersistedChainLockImport::INVALID;
    }

    const auto publication{
        BeginChainLockAuxiliarySnapshotPublication()};
    if (!publication) {
        m_store->AbandonPrepared(*prepared);
        return PersistedChainLockImport::PENDING;
    }

    const auto rechecked_unsealed{
        m_persistence ? m_persistence->LoadUnsealedBTCC()
                      : std::optional<pq::DurableChainLockRecord>{}};
    if (!rechecked_unsealed ||
        rechecked_unsealed->RecordIdentity() !=
            persisted_record->RecordIdentity() ||
        rechecked_unsealed->ChainLock() != persisted) {
        (void)CompleteChainLockAuxiliarySnapshotPublication(*publication);
        m_store->AbandonPrepared(*prepared);
        return PersistedChainLockImport::PENDING;
    }

    if (!m_store->AcceptTrustedUnsealedVerified(
            *prepared, persisted, /*signatures_valid=*/true,
            &finality_error,
            verification_context->prepared_context)) {
        (void)CompleteChainLockAuxiliarySnapshotPublication(*publication);
        m_store->AbandonPrepared(*prepared);
        if (finality_error == pq::ChainLockFinalityError::CONTEXT_CHANGED) {
            return PersistedChainLockImport::PENDING;
        }
        QuarantineInvalidPersistedChainLock(strprintf(
            "unsealed BTCC acceptance: %s",
            FinalityErrorString(finality_error)));
        return PersistedChainLockImport::INVALID;
    }

    {
        LOCK(m_persisted_mutex);
        if (m_pending_persisted_unsealed_btcc &&
            m_pending_persisted_unsealed_btcc->RecordIdentity() ==
                persisted_record->RecordIdentity() &&
            m_pending_persisted_unsealed_btcc->ChainLock().GetWitnessId(
                m_genesis_hash) ==
                persisted.GetWitnessId(m_genesis_hash)) {
            m_pending_persisted_unsealed_btcc.reset();
            m_persisted_unsealed_auth_pending = false;
        }
    }
    LogPrint(BCLog::CHAINLOCKS,
             "CChainLocksHandler::%s -- fully reverified persisted unsealed "
             "BTCC certificate at height %d\n",
             __func__, persisted.statement.height);
    if (!CompleteChainLockAuxiliarySnapshotPublication(*publication)) {
        return PersistedChainLockImport::PENDING;
    }
    return PersistedChainLockImport::ACCEPTED;
}

void CChainLocksHandler::CompletePeerResponse(NodeId from,
                                              const uint256& logical_id)
{
    if (from == -1) return;
    LOCK(cs_main);
    m_peerman.ReceivedResponse(from, logical_id);
}

void CChainLocksHandler::FailPeerResponse(NodeId from,
                                         const uint256& logical_id)
{
    if (from == -1) return;
    LOCK(cs_main);
    m_peerman.ReceivedChainLockFailure(from, logical_id);
}

void CChainLocksHandler::ForgetAllRequests(const uint256& logical_id)
{
    LOCK(cs_main);
    m_peerman.ForgetTxHash(-1, logical_id);
}

ChainLockRelayRecipients BuildChainLockRelayRecipients(
    const std::array<pq::FrozenQuorumRoster, pq::ACTIVE_QUORUMS>& rosters)
{
    ChainLockRelayRecipients recipients;
    recipients.reserve(pq::ACTIVE_QUORUMS * pq::QUORUM_SIZE);
    for (const auto& roster : rosters) {
        for (const auto& member : roster.members) {
            if (!member.pro_tx_hash.IsNull() && member.eligible &&
                member.child_root) {
                recipients.insert(member.pro_tx_hash);
            }
        }
    }
    return recipients;
}

std::shared_ptr<const PQRelayPlan> BuildPQRelayPlan(
    const std::array<pq::FrozenQuorumRoster, pq::ACTIVE_QUORUMS>& rosters,
    const uint256& local_pro_tx_hash)
{
    PQRelayPlan plan;
    plan.authorized_recipients = BuildChainLockRelayRecipients(rosters);
    if (plan.authorized_recipients.empty()) return {};

    if (local_pro_tx_hash.IsNull()) {
        // Verification authority is roster-derived; absent local identity
        // deliberately yields no connection or gossip capability.
        return std::make_shared<const PQRelayPlan>(std::move(plan));
    }
    plan.local_pro_tx_hash = local_pro_tx_hash;
    plan.relay_members = GetPQQuorumUnionRelayConnections(
        rosters, local_pro_tx_hash);
    if (!std::all_of(
            plan.relay_members.begin(), plan.relay_members.end(),
            [&](const uint256& member) {
                return plan.authorized_recipients.contains(member);
            })) {
        return {};
    }
    return std::make_shared<const PQRelayPlan>(std::move(plan));
}

bool IsPQRelayPlanForIdentity(
    const PQRelayPlan& plan, const uint256& local_pro_tx_hash) noexcept
{
    return !plan.local_pro_tx_hash.IsNull() &&
           plan.local_pro_tx_hash == local_pro_tx_hash;
}

PQRelayIdentityGate::PQRelayIdentityGate(
    const uint256& excluded_identity)
    : m_excluded_identity{excluded_identity}
{
}

bool PQRelayIdentityGate::Admit(
    const uint256& identity, bool authorized_recipient,
    bool current_relay_member)
{
    if (identity.IsNull() || !authorized_recipient ||
        !current_relay_member ||
        identity == m_excluded_identity) {
        return false;
    }
    return m_admitted_identities.insert(identity).second;
}

bool IsAuthorizedChainLockShareRelay(
    const std::array<pq::FrozenQuorumRoster, pq::ACTIVE_QUORUMS>& rosters,
    const ChainLockRelayRecipients& relay_recipients,
    const uint256& relay_pro_tx_hash,
    const pq::ChainLockShareTranscript& transcript) noexcept
{
    if (relay_pro_tx_hash.IsNull() ||
        transcript.member_index >= pq::QUORUM_SIZE ||
        transcript.member_pro_tx_hash.IsNull()) {
        return false;
    }
    if (!relay_recipients.contains(relay_pro_tx_hash)) return false;

    bool signer_matches_transcript{false};
    for (const auto& roster : rosters) {
        if (roster.descriptor.epoch == transcript.quorum_epoch &&
            roster.descriptor.base_hash == transcript.quorum_base_hash) {
            const auto& signer{roster.members[transcript.member_index]};
            signer_matches_transcript =
                signer.eligible && signer.child_root &&
                signer.pro_tx_hash == transcript.member_pro_tx_hash;
        }
    }
    return signer_matches_transcript;
}

void CChainLocksHandler::ResetCollectors()
{
    for (auto& collector : m_collectors) collector.reset();
    m_current_signing_contexts.reset();
    m_chainlock_relay_cache.SetPreparedRosters(nullptr);
    m_share_relay_fallback.Reset();
    for (auto& shares : m_local_journaled_shares) shares.clear();
    ++m_collector_generation;
}

bool CChainLocksHandler::IsCurrentChainLockRelaySource(const PQShareRelayFallbackKey& key) const
{
    const auto contexts{GetPublishedCurrentSigningContexts(key.admission_generation)};
    if (!contexts || contexts->statements[0].quorum_context_hash != key.context_hash ||
        contexts->relay_plan->local_pro_tx_hash != key.local_pro_tx_hash) return false;
    const auto still_published = [&]() EXCLUSIVE_LOCKS_REQUIRED(m_collector_mutex) {
        return m_current_signing_contexts == contexts &&
               m_collector_generation == key.collector_generation &&
               m_share_relay_fallback.Key() == std::optional<PQShareRelayFallbackKey>{key} &&
               !m_share_relay_fallback.Members().empty();
    };
    {
        LOCK(m_collector_mutex);
        if (!still_published()) return false;
    }
    // Do not hold the collector lock across source validation or an overlay
    // callback. A replacement publication must invalidate this exact lease.
    if (!IsPQRelayPlanForActiveIdentity(contexts->relay_plan) ||
        !IsCurrentSigningSource(contexts->source)) return false;
    LOCK(m_collector_mutex);
    return still_published() && IsShareAdmissionGenerationCurrent(key.admission_generation);
}

void CChainLocksHandler::ApplyCurrentChainLockRelayPlan(
    const CurrentSigningContextsPtr& contexts)
{
    if (!pqQuorumConnectionOverlay || !contexts ||
        !IsCurrentSigningSource(contexts->source) ||
        !IsPQRelayPlanForActiveIdentity(contexts->relay_plan)) return;
    // Context refresh may still own its build mutex. A busy lifecycle is
    // retried by the next scheduler pass without changing fallback progress.
    TRY_LOCK(m_share_lifecycle_mutex, lifecycle_lock);
    if (!lifecycle_lock) return;
    if (!IsShareAdmissionGenerationCurrent(contexts->source.admission_generation)) return;
    PQQuorumConnectionSet members{contexts->relay_plan->relay_members};
    PQQuorumConnectionSet fallback;
    std::optional<PQShareRelayFallbackKey> source_key;
    {
        LOCK(m_collector_mutex);
        if (m_current_signing_contexts != contexts) return;
        if (!m_share_relay_fallback.Key()) {
            auto candidates{BuildPQShareRelayFallbackCandidates(
                contexts->roster_set->Rosters(), contexts->relay_plan->local_pro_tx_hash)};
            Shuffle(candidates.begin(), candidates.end(), FastRandomContext{});
            (void)m_share_relay_fallback.Start(
                {contexts->statements[0].quorum_context_hash,
                 contexts->relay_plan->local_pro_tx_hash,
                 contexts->source.admission_generation, m_collector_generation},
                std::move(candidates), TicksSinceEpoch<std::chrono::seconds>(SteadyClock::now()));
        }
        if (m_share_relay_fallback.Key() &&
            m_share_relay_fallback.Key()->collector_generation == m_collector_generation &&
            m_share_relay_fallback.Key()->admission_generation == contexts->source.admission_generation) {
            fallback = m_share_relay_fallback.Members();
            if (!fallback.empty()) source_key = m_share_relay_fallback.Key();
            members.insert(fallback.begin(), fallback.end());
        }
    }
    const std::optional<PQQuorumOverlayPredecessor> predecessor{
        contexts->source.has_durable_chainlock
            ? std::optional<PQQuorumOverlayPredecessor>{PQQuorumOverlayPredecessor{
                  contexts->source.durable_predecessor.height,
                  contexts->source.durable_predecessor.block_hash}}
            : std::nullopt};
    (void)pqQuorumConnectionOverlay->ApplyPreparedContext(
        contexts->statements[0].quorum_context_hash, members, predecessor, fallback,
        contexts->relay_plan->local_pro_tx_hash,
        PQQuorumOverlayTarget{contexts->statements[0].height, contexts->statements[0].block_hash,
            contexts->source.staged_recovery ||
                    (!contexts->source.has_durable_chainlock &&
                     contexts->source.historical_coverage_token.IsNull())
                ? PQQuorumOverlayTargetMode::ROSTER_INITIALIZATION
                : PQQuorumOverlayTargetMode::ORDINARY}, source_key);
}

void CChainLocksHandler::RememberLocalChainLockShare(
    const pq::ChainLockShare& share, const CurrentSigningContextsPtr& contexts,
    std::size_t variant_index, uint64_t admission_generation)
{
    LOCK(m_collector_mutex);
    if (!contexts || m_current_signing_contexts != contexts ||
        !IsShareAdmissionGenerationCurrent(admission_generation) ||
        variant_index >= contexts->count || !contexts->relay_plan ||
        contexts->relay_plan->local_pro_tx_hash != share.transcript.member_pro_tx_hash ||
        share.GetStatement() != contexts->statements[variant_index]) return;
    auto& cached{m_local_journaled_shares[variant_index]};
    const auto existing{std::find_if(cached.begin(), cached.end(), [&](const auto& old) {
        return old.transcript.quorum_epoch == share.transcript.quorum_epoch &&
               old.transcript.member_index == share.transcript.member_index;
    })};
    // Only this process's successful journal-backed signing path calls here.
    // A retry keeps the exact original bytes and never creates a new vote.
    if (existing == cached.end() && cached.size() < pq::ACTIVE_QUORUMS) cached.push_back(share);
}

void CChainLocksHandler::MaybeRelayLocalChainLockShares()
{
    const uint64_t generation{GetShareAdmissionGeneration()};
    CurrentSigningContextsPtr observed;
    {
        LOCK(m_collector_mutex);
        observed = m_current_signing_contexts;
    }
    const auto contexts{GetPublishedCurrentSigningContexts(generation)};
    if (!contexts || !IsCurrentSigningSource(contexts->source) ||
        !IsPQRelayPlanForActiveIdentity(contexts->relay_plan)) {
        LOCK(m_share_lifecycle_mutex);
        {
            LOCK(m_collector_mutex);
            // Do not retire a replacement published after the initial read.
            if (m_current_signing_contexts != observed) return;
            m_share_relay_fallback.Reset();
            for (auto& shares : m_local_journaled_shares) shares.clear();
        }
        if (pqQuorumConnectionOverlay) pqQuorumConnectionOverlay->ClearChainLockFallback();
        return;
    }
    std::array<std::vector<pq::ChainLockShare>, CurrentSigningContexts::MAX_VARIANTS> local;
    {
        LOCK(m_collector_mutex);
        if (m_current_signing_contexts != contexts || !m_share_relay_fallback.Key() ||
            m_share_relay_fallback.Key()->collector_generation != m_collector_generation) return;
        bool complete{false};
        bool own_share{false};
        for (std::size_t i{0}; i < contexts->count; ++i) {
            complete = complete || (m_collectors[i] && m_collectors[i]->IsComplete());
            own_share = own_share || !m_local_journaled_shares[i].empty();
        }
        if (complete || own_share) {
            (void)m_share_relay_fallback.Advance(
                TicksSinceEpoch<std::chrono::seconds>(SteadyClock::now()), complete);
        }
        if (complete) {
            for (auto& shares : m_local_journaled_shares) shares.clear();
        } else if (!m_share_relay_fallback.Members().empty()) {
            local = m_local_journaled_shares;
        }
    }
    // Both connection establishment and the send gate use this mutable plan;
    // immutable collector contexts and generations remain untouched.
    ApplyCurrentChainLockRelayPlan(contexts);
    for (std::size_t i{0}; i < contexts->count; ++i) {
        for (const auto& share : local[i]) {
            const auto statement{share.GetStatement()};
            if (!IsNEVMReadyForLocalSigning(statement.height, statement.block_hash)) return;
            RelayChainLockShare(share, contexts, i, generation, {}, /*fallback_only=*/true);
        }
    }
}

static void QueueChainLockShare(CConnman& connman, CNode& node, const pq::CompactChainLockShare& share,
                                const uint256& other_statement, const uint256& roster_id, uint8_t leaf,
                                bool fallback_only, bool forwarded)
{
    const CNetMsgMaker maker{node.GetCommonVersion()};
    bool pair_known{false};
    CSerializedNetMsg message;
    if (node.OfferDescriptorShare(other_statement, roster_id, share, fallback_only, leaf, &pair_known)) {
        const auto warm{pq::DescriptorChainLockShare::FromFull(share)};
        message = pair_known ? maker.Make(NetMsgType::PQCLSHARE, warm)
                             : maker.Make(NetMsgType::PQCLSHARE, warm, share.authenticated_signature.inner.front());
    } else {
        message = maker.Make(NetMsgType::PQCLSHARE, share);
    }
    message.m_forwarded_chainlock_share = forwarded;
    connman.PushMessage(&node, std::move(message));
}

void CChainLocksHandler::MaybeRelayDeferredChainLockShares(CNode& peer)
{
    const auto now{SteadyClock::now()};
    if (peer.fPauseSend || peer.fDisconnect || !peer.HasDeferredShares(now)) return;
    const uint256 identity{peer.GetVerifiedProRegTxHash()};
    const auto generation{GetShareAdmissionGeneration()};
    const auto contexts{GetPublishedCurrentSigningContexts(generation)};
    if (!contexts || !IsPQRelayPlanForActiveIdentity(contexts->relay_plan) ||
        !contexts->relay_plan->authorized_recipients.contains(identity) ||
        !contexts->relay_plan->relay_members.contains(identity) || !IsCurrentSigningSource(contexts->source)) return;
    LOCK(m_share_lifecycle_mutex);
    if (!IsShareAdmissionGenerationCurrent(generation)) return;
    {
        LOCK(cs_main);
        if (IsPaymentAuditPresealActive()) return;
    }
    // Ordinary block and control traffic was already scheduled on this pass.
    // Read at most one wire batch, taking turns across both live statements.
    for (size_t i{0}; i < pq::MAX_LIVE_SHARE_BATCH && !peer.fPauseSend && !peer.fDisconnect; ++i) {
        pq::ChainLockShareRef ref;
        if (!peer.TakeDeferredShare(identity, now, ref)) break;
        const auto current{contexts->Find(ref.statement_logical_id)};
        if (!current || peer.HasSharePossession(ref)) continue;
        const auto variant{current->variant_index};
        const auto& prepared{contexts->prepared_contexts[variant]};
        if (!prepared) continue;
        std::optional<pq::CompactChainLockShare> share;
        {
            LOCK(m_collector_mutex);
            if (m_current_signing_contexts != contexts) return;
            if (m_collectors[variant]) share = m_collectors[variant]->GetVerifiedShare(ref);
        }
        if (!share) continue;
        const auto signer{ref.GetSignerPosition()};
        assert(signer);
        const auto& roster{prepared->Rosters()[signer->quorum_slot].descriptor};
        const auto leaf{pq::ChainLockLeafIndex(prepared->Schedule(), roster.epoch, prepared->Statement().height)};
        if (leaf && peer.GetVerifiedProRegTxHash() == identity) {
            QueueChainLockShare(m_connman, peer, *share, contexts->OtherStatementId(variant),
                                pq::GetRelayRosterId(prepared->GenesisHash(), roster), *leaf,
                                /*fallback_only=*/false, /*forwarded=*/true);
        }
    }
}

void CChainLocksHandler::RelayChainLockShare(
    const pq::ChainLockShare& share,
    CurrentSigningContextsPtr signing_contexts,
    std::size_t variant_index,
    uint64_t admission_generation,
    uint256 excluded_identity,
    bool fallback_only)
{
    if (!signing_contexts ||
        !IsCurrentSigningSource(signing_contexts->source)) {
        return;
    }
    LOCK(m_share_lifecycle_mutex);
    if (!IsShareAdmissionGenerationCurrent(admission_generation)) return;
    if (variant_index >= signing_contexts->count ||
        share.GetStatement() !=
            signing_contexts->statements[variant_index]) {
        return;
    }
    {
        LOCK(cs_main);
        if (IsPaymentAuditPresealActive() || (fallback_only && IsBTCCPresealActive())) return;
    }
    PQQuorumConnectionSet fallback_members;
    {
        LOCK(m_collector_mutex);
        if (m_current_signing_contexts != signing_contexts ||
            !m_collectors[variant_index] ||
            m_collectors[variant_index]->GetStatement() !=
                share.GetStatement()) {
            return;
        }
        if (fallback_only && signing_contexts->relay_plan &&
            share.transcript.member_pro_tx_hash == signing_contexts->relay_plan->local_pro_tx_hash &&
            m_share_relay_fallback.Key() &&
            m_share_relay_fallback.Key()->collector_generation == m_collector_generation &&
            m_share_relay_fallback.Key()->admission_generation == admission_generation) {
            fallback_members = m_share_relay_fallback.Members();
        }
    }
    const auto& relay_plan{signing_contexts->relay_plan};
    if (!IsPQRelayPlanForActiveIdentity(relay_plan)) return;
    const auto& prepared_context{
        signing_contexts->prepared_contexts[variant_index]};
    const auto compact{prepared_context
        ? pq::BuildCompactChainLockShare(share, *prepared_context)
        : std::nullopt};
    if (!compact) return;
    const auto position{compact->GetSignerPosition()};
    assert(position);
    const auto roster_id{pq::GetRelayRosterId(prepared_context->GenesisHash(),
                                              prepared_context->Rosters()[position->quorum_slot].descriptor)};
    const auto leaf{pq::ChainLockLeafIndex(prepared_context->Schedule(), share.transcript.quorum_epoch, prepared_context->Statement().height)};
    if (!leaf) return;
    const bool forwarded{share.transcript.member_pro_tx_hash != relay_plan->local_pro_tx_hash};
    const auto other_statement{signing_contexts->OtherStatementId(variant_index)};
    PQRelayIdentityGate relay_gate{excluded_identity};
    bool saw_paused{false};
    const auto visit = [&](CNode* node, bool defer_paused) {
        if (!IsShareAdmissionGenerationCurrent(admission_generation)) return;
        if (node == nullptr || node->fDisconnect ||
            node->GetCommonVersion() < PQ_MNAUTH_PROTO_VERSION) return;
        // Prefer a healthy connection to the same authenticated identity.
        const bool paused{node->fPauseSend};
        if (paused && !defer_paused) {
            saw_paused = true;
            return;
        }
        // For the initiating side, receiving and verifying the response proves
        // both parties have authenticated. A responder's COMPLETE only means
        // its response was queued; the remote side may still be verifying it.
        if (fallback_only && (node->IsInboundConn() ||
            node->GetMNAuthPending().phase != CMNAuthPendingPhase::COMPLETE)) return;
        const uint256 identity{node->GetVerifiedProRegTxHash()};
        if (!relay_gate.Admit(identity, relay_plan->authorized_recipients.contains(identity),
                              fallback_only ? fallback_members.contains(identity) : relay_plan->relay_members.contains(identity))) return;
        if (node->HasSharePossession(*compact)) return;
        if (paused) {
            // Only a forwarder needs a deferred row. The original signer retries
            // its own journaled shares. Neither case consumes a repair credit.
            node->DeferForwardedShare(identity, other_statement, *compact, SteadyClock::now());
            return;
        }
        QueueChainLockShare(m_connman, *node, *compact, other_statement, roster_id, *leaf, fallback_only, forwarded);
    };
    m_connman.ForEachNode([&](CNode* node) { visit(node, /*defer_paused=*/false); });
    if (forwarded && saw_paused) {
        m_connman.ForEachNode([&](CNode* node) { visit(node, /*defer_paused=*/true); });
    }
}

// SYSCOIN: Authentication can finish before deferred or buffered execution.
// Keep this gate local to signing; recovery still needs incoming certificates.
bool CChainLocksHandler::IsNEVMReadyForLocalSigning(
    int32_t target_height, const uint256& target_hash) const
{
    AssertLockNotHeld(cs_main);
    const int64_t start{m_chainman.GetConsensus().nNEVMStartBlock};
    if (target_height < 0 || target_hash.IsNull() || start < 0) return false;
    const auto ready = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        const CBlockIndex* target{m_chainman.ActiveChain()[target_height]};
        if (!target || target->GetBlockHash() != target_hash ||
            m_chainman.HasPendingNEVMStartupPair()) return false;
        // Match ConnectBlock's existing regtest-only NEVM-disabled profile.
        if (target_height < start || (fRegTest && !fNEVMConnection)) return true;
        // Reuse the active-branch replay, payload-repair and prefix-recovery
        // gates. An authenticated marker is not a completed execution replay.
        return fNEVMConnection && m_chainman.PrepareNEVMBlockProduction();
    };
    {
        LOCK(cs_main);
        if (!ready()) return false;
        if (target_height < start || (fRegTest && !fNEVMConnection)) return true;
    }

    // Read the executed pair without flushing: existing recovery owns execution
    // and reconciliation of rejected batches. A missing subscriber leaves zero.
    // Do not retain this observation across signing attempts or engine restarts.
    uint64_t count{0};
    uint256 applied_hash;
    std::string error;
    GetMainSignals().NotifyGetNEVMBlockInfo(count, applied_hash, error);
    if (!error.empty() || applied_hash.IsNull()) return false;

    LOCK(cs_main);
    if (!ready()) return false;
    const CBlockIndex* tip{m_chainman.ActiveTip()};
    // Bound the count before converting it to a Core height. Coverage includes
    // the target itself; a later executed descendant on this branch also works.
    if (!tip || count < static_cast<uint64_t>(target_height - start + 1) ||
        count > static_cast<uint64_t>(int64_t{tip->nHeight} - start + 1)) {
        return false;
    }
    const int32_t applied_height{
        static_cast<int32_t>(start + static_cast<int64_t>(count) - 1)};
    const CBlockIndex* applied{m_chainman.ActiveChain()[applied_height]};
    return applied && applied->GetBlockHash() == applied_hash;
}

void CChainLocksHandler::MaybeCreateAndSignChainLock()
{
    // SYSCOIN: Pause local production until Core reaches Geth's applied
    // startup pair; certificate verification and acquisition remain open.
    if (m_chainman.HasPendingNEVMStartupPair()) return;
    const uint64_t admission_generation{GetShareAdmissionGeneration()};
    if (admission_generation == 0 || !fMasternodeMode ||
        !m_signer_journal ||
        !m_signer_journal->IsHealthy() || !masternodeSync.IsSynced()) {
        return;
    }
    {
        LOCK(cs_main);
        // Authentication closes the pre-seal. Local signing additionally waits
        // for execution at the target-specific gate below.
        if (IsBTCCPresealActive() ||
            IsPaymentAuditPresealActive()) return;
    }
    TRY_LOCK(m_share_signing_mutex, signing_lock);
    if (!signing_lock) return;

    uint256 local_pro_tx_hash;
    uint32_t global_key_version{0};
    pq::GlobalPublicKey global_public_key{};
    CService service;
    if (!GetActiveMasternodeIdentity(local_pro_tx_hash, global_key_version,
                                     global_public_key, service)) {
        return;
    }

    // Identity initialization can lag persisted-certificate restoration. Do
    // not sign until the current durable winner has populated its independent
    // accepted row, closing the fsync-before-journal-record crash window.
    if (!ReconcileSignerJournal(local_pro_tx_hash) ||
        !InitializeSignerStartupTip(local_pro_tx_hash)) {
        return;
    }

    auto contexts{GetPublishedCurrentSigningContexts(
        admission_generation)};
    if (!contexts) return;

    std::optional<CurrentSigningContext> current;
    const auto existing_branch_lock{m_signer_journal->GetBranchLock(
        m_genesis_hash, local_pro_tx_hash,
        contexts->statements[0].height)};
    if (!m_signer_journal->IsHealthy()) return;
    if (existing_branch_lock) {
        for (std::size_t i{0}; i < contexts->count; ++i) {
            const auto& statement{contexts->statements[i]};
            if (existing_branch_lock->block_hash == statement.block_hash &&
                existing_branch_lock->statement_hash ==
                    pq::GetLogicalChainLockId(m_genesis_hash, statement)) {
                current = contexts->Find(contexts->statements[i]);
                break;
            }
        }
        // A same-height durable vote may only resume its exact canonical
        // variant. Backend recovery must never turn an earlier KEEP into a
        // second ADVANCE vote (or vice versa).
        if (!current) return;
    } else {
        for (std::size_t i{0}; i < contexts->count; ++i) {
            if (contexts->statements[i].btcc_advance ==
                pq::BTCCAdvance::ADVANCE) {
                if (CheckBTCHeaderSigningPolicy(contexts->statements[i])) {
                    current = contexts->Find(contexts->statements[i]);
                }
                break;
            }
        }
    }
    if (!current) {
        for (std::size_t i{0}; i < contexts->count; ++i) {
            if (contexts->statements[i].btcc_advance ==
                pq::BTCCAdvance::KEEP) {
                current = contexts->Find(contexts->statements[i]);
                break;
            }
        }
    }
    if (!current) return;

    pq::PreparedChainLockContextPtr signing_context;
    uint64_t collector_generation{0};
    {
        LOCK(m_collector_mutex);
        if (m_current_signing_contexts != contexts ||
            current->variant_index >= contexts->count) {
            return;
        }
        pq::ChainLockCollector* collector{
            m_collectors[current->variant_index].get()};
        if (collector == nullptr) return;
        signing_context = collector->GetPreparedContext();
        collector_generation = m_collector_generation;
    }
    if (!signing_context ||
        signing_context->Statement() != current->statement) {
        return;
    }
    const auto& statement{signing_context->Statement()};
    const auto& rosters{signing_context->Rosters()};
    const uint8_t authorization_mask{
        signing_context->AuthorizationMask()};
    const auto has_exact_collector = [&]() {
        LOCK(m_collector_mutex);
        return m_collector_generation == collector_generation &&
               m_current_signing_contexts == contexts &&
               current->variant_index < contexts->count &&
               m_collectors[current->variant_index] != nullptr &&
               m_collectors[current->variant_index]->GetStatement() ==
                   statement &&
               m_collectors[current->variant_index]
                       ->GetPreparedContext() == signing_context;
    };
    const auto local_preseals_clear = [this]() {
        LOCK(cs_main);
        return !IsBTCCPresealActive() &&
               !IsPaymentAuditPresealActive();
    };
    const auto exact_signing_capability_is_current = [&]() {
        return !m_chainman.HasPendingNEVMStartupPair() &&
               IsShareAdmissionGenerationCurrent(admission_generation) &&
               has_exact_collector() &&
               local_preseals_clear() &&
               IsCurrentSigningSource(contexts->source);
    };
    const auto execution_and_capability_are_current = [&]()
        EXCLUSIVE_LOCKS_REQUIRED(!cs_main) {
        // The engine query can wait behind an import. Recheck local capability
        // afterwards, without holding validation or collector locks over IPC.
        return IsNEVMReadyForLocalSigning(statement.height, statement.block_hash) &&
               exact_signing_capability_is_current();
    };

    // Bitcoin policy checks deliberately run without cs_main and can span
    // several bounded RPC calls. A concurrent Syscoin reorg invalidates both
    // approval and fallback; never let either path reserve a stale key slot.
    if (!execution_and_capability_are_current()) return;
    if (!ConsumeStartupChainLockSlots(
            *signing_context, contexts->source,
            local_pro_tx_hash)) {
        return;
    }

    bool local_member{false};
    for (std::size_t slot{0}; slot < rosters.size(); ++slot) {
        if ((authorization_mask & (uint8_t{1} << slot)) == 0) {
            continue;
        }
        local_member = std::any_of(
            rosters[slot].members.begin(),
            rosters[slot].members.end(),
            [&](const pq::FrozenQuorumMember& member) {
                return member.pro_tx_hash == local_pro_tx_hash &&
                       member.eligible && member.child_root.has_value();
            });
        if (local_member) break;
    }
    if (!local_member) return;

    pq::ChainLockShareSigner signer{
        m_genesis_hash, local_pro_tx_hash,
        m_config->chainlock_schedule, *m_signer_journal};
    const PQSignerBranchLock candidate_branch_lock{
        statement.height,
        statement.block_hash,
        pq::GetLogicalChainLockId(m_genesis_hash, statement)};
    for (std::size_t slot{0}; slot < rosters.size(); ++slot) {
        if ((authorization_mask & (uint8_t{1} << slot)) == 0) {
            continue;
        }
        const auto& roster{rosters[slot]};
        for (std::size_t member_index{0};
             member_index < roster.members.size(); ++member_index) {
            const auto& member{roster.members[member_index]};
            if (member.pro_tx_hash != local_pro_tx_hash || !member.eligible ||
                !member.child_root) {
                continue;
            }
            if (!exact_signing_capability_is_current()) return;
            auto signing_material{GetActiveMasternodeChildSigningMaterial(
                m_genesis_hash, local_pro_tx_hash, *member.child_root)};
            if (!signing_material) {
                LogPrint(BCLog::CHAINLOCKS,
                         "CChainLocksHandler::%s -- committed scheduled-WOTS child "
                         "key cache is unavailable for epoch %u\n",
                         __func__, roster.descriptor.epoch);
                continue;
            }
            // Material derivation can span a capability transition. Recheck
            // before consulting or consuming durable signer-journal state.
            if (!exact_signing_capability_is_current()) return;
            m_chainlock_relay_cache.RememberLocal(
                m_genesis_hash, roster.descriptor, static_cast<uint16_t>(member_index),
                signing_material->key_proof, *signing_material->epoch_tree);
            const auto expected_branch_lock{m_signer_journal->GetBranchLock(
                m_genesis_hash, local_pro_tx_hash,
                candidate_branch_lock.height)};
            if (!m_signer_journal->IsHealthy()) return;
            if (expected_branch_lock &&
                candidate_branch_lock != *expected_branch_lock) {
                return;
            }
            pq::ChainLockSigningError signing_error{
                pq::ChainLockSigningError::NONE};
            // Roster reveals and recovery ranges are signer policy, not a
            // verifier dependency. Recheck them after material derivation and
            // immediately before the one-time journal reservation.
            if (!CheckBTCHeaderSigningPolicy(statement)) return;
            if (!execution_and_capability_are_current() ||
                !IsActiveMasternodeChildSigningMaterialCurrent(
                    local_pro_tx_hash, *signing_material)) {
                return;
            }
            auto signed_share{signer.Sign(
                *signing_context,
                static_cast<uint8_t>(slot),
                static_cast<uint16_t>(member_index),
                *signing_material->active_key_manager, *signing_material->epoch_tree,
                signing_material->key_proof,
                expected_branch_lock,
                &signing_error)};
            if (!signed_share.share) {
                if (signing_error !=
                        pq::ChainLockSigningError::JOURNAL_CONSUMED &&
                    signing_error !=
                        pq::ChainLockSigningError::JOURNAL_CONFLICT) {
                    LogPrint(BCLog::CHAINLOCKS,
                             "CChainLocksHandler::%s -- scheduled-WOTS share signing "
                             "failed for epoch %u, error=%u\n",
                             __func__, roster.descriptor.epoch,
                             static_cast<uint8_t>(signing_error));
                }
                continue;
            }

            // The expensive signing operation may span a reorg. Burned slots
            // are never refunded, but stale signatures are never announced.
            if (!execution_and_capability_are_current() ||
                !IsActiveMasternodeChildSigningMaterialCurrent(
                    local_pro_tx_hash, *signing_material)) {
                return;
            }

            auto collection{CollectChainLockShare(
                *signed_share.share, contexts,
                current->variant_index,
                admission_generation)};
            if (collection.stale) return;
            if (collection.result == pq::ShareCollectionResult::ACCEPTED ||
                collection.result == pq::ShareCollectionResult::DUPLICATE) {
                RememberLocalChainLockShare(*signed_share.share, contexts,
                    current->variant_index, admission_generation);
            }
            if (collection.result !=
                pq::ShareCollectionResult::ACCEPTED) {
                // A peer can receive our first share before its private
                // scheduler has published the matching capability. Journal
                // replay is deterministic, so periodically re-announce only
                // our own exact duplicate; remote duplicates never relay.
                if (ShouldRetryLocalChainLockShareRelay(
                        signed_share.replayed, collection.result)) {
                    if (!execution_and_capability_are_current()) return;
                    RelayChainLockShare(
                        *signed_share.share, contexts,
                        current->variant_index,
                        admission_generation);
                }
                continue;
            }
            // Collection verifies outside the collector lock. Authorize the
            // local announcement at the exact still-published capability and
            // preseal state, rather than relying on the pre-collection fence.
            if (!exact_signing_capability_is_current()) return;
            LogPrint(BCLog::CHAINLOCKS,
                     "CChainLocksHandler::%s -- signed and collected PQ ChainLock share "
                     "height=%d epoch=%u proTxHash=%s logicalid=%s replayed=%d\n",
                     __func__, statement.height, roster.descriptor.epoch,
                     local_pro_tx_hash.ToString(),
                     pq::GetLogicalChainLockId(m_genesis_hash, statement).ToString(),
                     signed_share.replayed);
            if (gArgs.IsArgSet("-pqchainlocktestfixture")) {
                // Public test evidence binds the journal's signed hash to
                // the exact statement accepted by the production collector.
                CDataStream fixture_share{SER_NETWORK, PROTOCOL_VERSION};
                fixture_share << *signed_share.share;
                LogPrint(BCLog::CHAINLOCKS,
                         "PQ fixture collected local share=%s\n", HexStr(fixture_share));
            }
            MaybeCapturePaymentAuditResponse(
                *signed_share.share, signing_context->RostersPtr(),
                admission_generation);
            if (!execution_and_capability_are_current()) return;
            RelayChainLockShare(
                *signed_share.share, contexts,
                current->variant_index, admission_generation);
            if (!IsShareAdmissionGenerationCurrent(admission_generation)) {
                return;
            }
            if (collection.finalized) {
                LOCK(m_share_lifecycle_mutex);
                if (!IsShareAdmissionGenerationCurrent(
                        admission_generation)) {
                    return;
                }
                BlockValidationState state;
                (void)ProcessCollectedChainLock(
                    *collection.finalized, state);
                return;
            }
        }
    }
}

void CChainLocksHandler::MaybeCreateAndSignPaymentAudit()
{
    // SYSCOIN: Startup pairing gates only new local signatures, preserving
    // the recovery certificate traffic needed to reconnect Core's suffix.
    if (m_chainman.HasPendingNEVMStartupPair()) return;
    const uint64_t admission_generation{GetShareAdmissionGeneration()};
    if (admission_generation == 0 || !fMasternodeMode ||
        !m_signer_journal ||
        !m_signer_journal->IsHealthy() || !masternodeSync.IsSynced()) {
        return;
    }
    {
        LOCK(cs_main);
        if (IsPaymentAuditPresealActive()) return;
    }
    TRY_LOCK(m_share_signing_mutex, signing_lock);
    if (!signing_lock) return;

    uint256 local_pro_tx_hash;
    uint32_t global_key_version{0};
    pq::GlobalPublicKey global_public_key{};
    CService service;
    if (!GetActiveMasternodeIdentity(local_pro_tx_hash, global_key_version,
                                     global_public_key, service) ||
        !ReconcileSignerJournal(local_pro_tx_hash) ||
        !InitializeSignerStartupTip(local_pro_tx_hash) ||
        !PreparePaymentAuditSigningRuntime()) {
        return;
    }

    std::optional<pq::PaymentAuditStatement> statement;
    pq::PreparedPaymentAuditContextPtr signing_context;
    pq::QuorumBitmap reporter_observed_members{};
    pq::FrozenQuorumRostersPtr rosters;
    std::shared_ptr<const PQRelayPlan> relay_plan;
    std::optional<LocalPaymentAuditFinalization> finalization_to_process;
    uint64_t runtime_generation{0};
    uint8_t authorization_mask{0};
    const auto now{GetTime<std::chrono::microseconds>()};
    {
        LOCK(m_payment_audit_mutex);
        if (!m_payment_audit_runtime ||
            !m_payment_audit_runtime->collector ||
            !m_payment_audit_runtime->statement ||
            !m_payment_audit_runtime->seal_chainlock ||
            !m_payment_audit_runtime->signing_rosters ||
            !m_payment_audit_runtime->relay_plan) {
            return;
        }
        runtime_generation = m_payment_audit_runtime_generation;
        if (m_payment_audit_runtime->finalized) {
            if (m_payment_audit_runtime
                    ->finalization_attempt_in_flight ||
                !IsPaymentAuditFinalizationRetryDue(
                    now, m_payment_audit_runtime
                             ->finalization_last_attempt)) {
                return;
            }
            m_payment_audit_runtime->finalization_last_attempt = now;
            m_payment_audit_runtime->finalization_attempt_in_flight = true;
            finalization_to_process =
                m_payment_audit_runtime->finalized;
        } else {
            signing_context = m_payment_audit_runtime->collector
                                  ->GetPreparedContext();
            if (!signing_context) return;
            statement = signing_context->Statement();
            reporter_observed_members =
                m_payment_audit_runtime->selected_row
                    .locally_observed_members;
            rosters = signing_context->RostersPtr();
            relay_plan = m_payment_audit_runtime->relay_plan;
            authorization_mask =
                signing_context->AuthorizationMask();
        }
    }
    if (finalization_to_process) {
        LOCK(m_share_lifecycle_mutex);
        if (!IsShareAdmissionGenerationCurrent(admission_generation)) {
            FinishPaymentAuditFinalizationAttempt(
                *finalization_to_process);
            return;
        }
        if (!IsCurrentPaymentAuditStatement(
                finalization_to_process->proof->Certificate().statement)) {
            FinishPaymentAuditFinalizationAttempt(
                *finalization_to_process);
            return;
        }
        SubmitPaymentAuditFinalizationAttempt(*finalization_to_process);
        return;
    }
    if (!statement || !signing_context || !rosters || !relay_plan ||
        !pq::IsSigningRosterAuthorizationMask(authorization_mask) ||
        !IsCurrentPaymentAuditStatement(*statement)) {
        return;
    }

    bool local_member{false};
    for (std::size_t slot{0}; slot < rosters->size(); ++slot) {
        if ((authorization_mask & (uint8_t{1} << slot)) == 0) continue;
        local_member = std::any_of(
            (*rosters)[slot].members.begin(),
            (*rosters)[slot].members.end(),
            [&](const pq::FrozenQuorumMember& member) {
                return member.pro_tx_hash == local_pro_tx_hash &&
                       member.eligible && member.child_root.has_value();
            });
        if (local_member) break;
    }
    if (!local_member) return;

    const auto& seal_statement{statement->seal_statement};
    const PQSignerBranchLock seal_lock{
        seal_statement.height,
        seal_statement.block_hash,
        pq::GetLogicalChainLockId(m_genesis_hash, seal_statement)};
    const auto retained_seal{ResolvePaymentAuditSealRecord(
        *m_store, m_genesis_hash, seal_statement)};
    if (!retained_seal ||
        retained_seal->metadata.logical_id != seal_lock.statement_hash ||
        retained_seal->metadata.statement != seal_statement ||
        !ReconcileSignerJournal(local_pro_tx_hash,
                                retained_seal->metadata)) {
        return;
    }
    const auto expected_accepted_certificate{
        m_signer_journal->GetAcceptedCertificate(
            m_genesis_hash, local_pro_tx_hash, seal_lock.height)};
    if (!m_signer_journal->IsHealthy() ||
        !expected_accepted_certificate ||
        *expected_accepted_certificate != seal_lock) {
        return;
    }
    const auto has_exact_open_runtime = [&]() {
        LOCK(m_payment_audit_mutex);
        return m_payment_audit_runtime_generation == runtime_generation &&
               m_payment_audit_runtime &&
               m_payment_audit_runtime->collector &&
               m_payment_audit_runtime->collector->GetPreparedContext() ==
                   signing_context &&
               m_payment_audit_runtime->statement == statement &&
               !m_payment_audit_runtime->finalized;
    };
    if (!IsNEVMReadyForLocalSigning(seal_statement.height, seal_statement.block_hash) ||
        !IsCurrentPaymentAuditStatement(*statement) ||
        !IsShareAdmissionGenerationCurrent(admission_generation) ||
        !has_exact_open_runtime() ||
        !ConsumeStartupPaymentAuditSlots(
            *signing_context, local_pro_tx_hash)) {
        return;
    }

    pq::PaymentAuditShareSigner signer{
        m_genesis_hash, local_pro_tx_hash,
        pq::PaymentAuditScheduleConfig{m_config->chainlock_schedule,
                                       m_config->btcc_schedule},
        *m_signer_journal};
    for (std::size_t slot{0}; slot < rosters->size(); ++slot) {
        if ((authorization_mask & (uint8_t{1} << slot)) == 0) continue;
        const auto& roster{(*rosters)[slot]};
        for (std::size_t member_index{0};
             member_index < roster.members.size(); ++member_index) {
            const auto& member{roster.members[member_index]};
            if (member.pro_tx_hash != local_pro_tx_hash || !member.eligible ||
                !member.child_root) {
                continue;
            }
            auto signing_material{GetActiveMasternodeChildSigningMaterial(
                m_genesis_hash, local_pro_tx_hash, *member.child_root)};
            if (!signing_material) {
                LogPrint(BCLog::CHAINLOCKS,
                         "CChainLocksHandler::%s -- committed scheduled-WOTS child "
                         "key cache is unavailable for payment-audit epoch "
                         "%u\n",
                         __func__, roster.descriptor.epoch);
                continue;
            }
            if (!IsCurrentPaymentAuditStatement(*statement)) return;
            // Each child signature is expensive enough for Bitcoin to reorg
            // between local roster slots. Recheck the exact K/H+37 view
            // immediately before consuming every audit key use.
            if (!CheckPaymentAuditSeedSigningPolicy(*statement)) return;

            pq::ChainLockSigningError signing_error{
                pq::ChainLockSigningError::NONE};
            if (!IsNEVMReadyForLocalSigning(seal_statement.height, seal_statement.block_hash) ||
                !IsCurrentPaymentAuditStatement(*statement) ||
                m_chainman.HasPendingNEVMStartupPair() ||
                !IsShareAdmissionGenerationCurrent(admission_generation) ||
                !has_exact_open_runtime() ||
                !IsActiveMasternodeChildSigningMaterialCurrent(
                    local_pro_tx_hash, *signing_material)) {
                return;
            }
            auto signed_share{signer.Sign(
                *signing_context, reporter_observed_members,
                static_cast<uint8_t>(slot),
                static_cast<uint16_t>(member_index),
                *signing_material->active_key_manager, *signing_material->epoch_tree,
                signing_material->key_proof,
                expected_accepted_certificate, &signing_error)};
            if (!signed_share.share) {
                if (signing_error !=
                        pq::ChainLockSigningError::JOURNAL_CONSUMED &&
                    signing_error !=
                        pq::ChainLockSigningError::JOURNAL_CONFLICT) {
                    LogPrint(BCLog::CHAINLOCKS,
                             "CChainLocksHandler::%s -- payment-audit scheduled-WOTS "
                             "share signing failed for epoch %u, error=%u\n",
                             __func__, roster.descriptor.epoch,
                             static_cast<uint8_t>(signing_error));
                }
                continue;
            }
            if (!IsNEVMReadyForLocalSigning(seal_statement.height, seal_statement.block_hash) ||
                m_chainman.HasPendingNEVMStartupPair() ||
                !IsCurrentPaymentAuditStatement(*statement) ||
                !IsActiveMasternodeChildSigningMaterialCurrent(
                    local_pro_tx_hash, *signing_material)) {
                return;
            }

            auto collection{CollectPaymentAuditShare(
                *signed_share.share, *statement, admission_generation,
                runtime_generation)};
            if (collection.stale || collection.closed) return;
            // The five-second scheduler also retries our durable shares:
            // peers can miss the first relay before authentication or runtime
            // publication. Only an accepted exact journal replay may repeat.
            if (!ShouldRelayLocalPaymentAuditShare(
                    signed_share.replayed, collection.result,
                    collection.accepted_duplicate)) {
                continue;
            }
            if (!IsNEVMReadyForLocalSigning(seal_statement.height, seal_statement.block_hash) ||
                m_chainman.HasPendingNEVMStartupPair() ||
                !HasExactPaymentAuditRuntime(
                    runtime_generation, *statement, signing_context,
                    relay_plan) ||
                !IsCurrentPaymentAuditStatement(*statement)) {
                if (collection.finalized) {
                    FinishPaymentAuditFinalizationAttempt(
                        *collection.finalized);
                }
                return;
            }
            RelayPaymentAuditShare(
                *signed_share.share, signing_context, relay_plan,
                runtime_generation, admission_generation);
            if (!IsShareAdmissionGenerationCurrent(admission_generation)) {
                if (collection.finalized) {
                    FinishPaymentAuditFinalizationAttempt(
                        *collection.finalized);
                }
                return;
            }
            if (collection.finalized) {
                LOCK(m_share_lifecycle_mutex);
                if (!IsShareAdmissionGenerationCurrent(
                        admission_generation)) {
                    FinishPaymentAuditFinalizationAttempt(
                        *collection.finalized);
                    return;
                }
                SubmitPaymentAuditFinalizationAttempt(
                    *collection.finalized);
                return;
            }
        }
    }
}

void CChainLocksHandler::EnforceBestChainLock()
{
    if (!m_enforced.load()) return;
    if (!m_store || !m_config) return;
    const auto record{m_store->GetBestRecord()};
    if (!record) {
        // No PQ finality exists before the first durable winner. Ordinary PoW
        // still selects the active branch; only refresh snapshot retention.
        MaybeReleaseFinalitySnapshotPublicationRetention();
        return;
    }
    uint256 threshold_attested_witness;
    {
        LOCK(m_persisted_mutex);
        threshold_attested_witness =
            m_threshold_attested_enforcement_witness;
    }
    const CBlockIndex* best{nullptr};
    const CBlockIndex* finalized_predecessor{nullptr};
    ChainLockEnforcementProvenance provenance{
        ChainLockEnforcementProvenance::EXACT_LOCAL};
    {
        LOCK(cs_main);
        const auto& statement{record->metadata.statement};
        best = m_chainman.m_blockman.LookupBlockIndex(statement.block_hash);
        if (best == nullptr || best->nHeight != statement.height) return;
        finalized_predecessor = best->GetAncestor(
            statement.previous_chainlock_height);
        if (finalized_predecessor == nullptr ||
            finalized_predecessor->GetBlockHash() !=
                statement.previous_chainlock_hash) {
            return;
        }
        if (m_chainman.IsSnapshotActive() &&
            !m_chainman.IsSnapshotValidated()) {
            return;
        }
        if (!HasChainLockTargetValidationCached(
                *best, statement.previous_chainlock_height,
                HistoricalIndexValidationMode::FULL_FINALITY)) {
            const uint256 witness_id{record->metadata.witness_id};
            // An active ancestor needs no reconnect. Match EnforceBlock's
            // pruning exception without admitting a bodyless branch switch.
            const bool already_active{m_chainman.ActiveChain().Contains(best)};
            if (witness_id.IsNull() ||
                threshold_attested_witness != witness_id ||
                !m_chainman.IsBaseBlockSyncComplete() ||
                (m_chainman.IsSnapshotActive() &&
                 !m_chainman.IsSnapshotValidated()) ||
                statement.previous_chainlock_height <
                    m_config->activation_predecessor_height ||
                statement.previous_chainlock_height >= statement.height ||
                (best->nStatus & BLOCK_FAILED_MASK) ||
                (!already_active && (best->nStatus & BLOCK_HAVE_DATA) == 0) ||
                best->IsAssumedValid() ||
                !best->IsValid(BLOCK_VALID_SCRIPTS) ||
                !HasFullReceiptIndexProvenance(*best)) {
                return;
            }
            const auto indexed_btcc{IndexedBTCCReceiptState(*best)};
            const auto indexed_audit{IndexedPaymentAuditReceiptState(*best)};
            pq::BTCCValidationError btcc_error{
                pq::BTCCValidationError::NONE};
            if (ClassifyHistoricalReceiptIndexRangeCached(
                    *finalized_predecessor,
                    statement.previous_chainlock_height) !=
                    PaymentAuditContextStatus::READY ||
                ClassifyHistoricalReceiptIndexRangeCached(
                    *best, statement.previous_chainlock_height + 1) !=
                    PaymentAuditContextStatus::READY ||
                !indexed_btcc ||
                *indexed_btcc != statement.btcc_receipt_state ||
                !indexed_audit ||
                *indexed_audit != statement.payment_audit_receipt_state ||
                best->pqPaymentProbationStateHash !=
                    statement.payment_probation_state_hash ||
                !pq::ValidateBTCCursorTransition(
                    m_config->btcc_schedule, *best,
                    statement.previous_btcc_cursor,
                    statement.accepted_btcc_cursor,
                    statement.btcc_advance, &btcc_error)) {
                return;
            }
            const auto retained_predecessor{m_store->GetByHeight(
                statement.previous_chainlock_height)};
            if (retained_predecessor &&
                (retained_predecessor->statement.block_hash !=
                     statement.previous_chainlock_hash ||
                 retained_predecessor->statement.accepted_btcc_cursor !=
                     statement.previous_btcc_cursor)) {
                return;
            }
            provenance = ChainLockEnforcementProvenance::
                VERIFIED_DURABLE_CERTIFICATE;
        }
    }
    if (!m_chainman.ActiveChainstate().EnforceBestChainLock(
            best, finalized_predecessor, provenance)) {
        return;
    }
    const bool enforced_on_active{WITH_LOCK(cs_main, {
        const CBlockIndex* tip{m_chainman.ActiveTip()};
        return tip != nullptr && tip->nHeight >= best->nHeight &&
               tip->GetAncestor(best->nHeight) == best;
    })};
    if (enforced_on_active) {
        LOCK(m_persisted_mutex);
        m_persisted_best_auth_pending = false;
    }
    MaybeReleaseFinalitySnapshotPublicationRetention();
}

// SYSCOIN: Replay the accepted boundary even without a new block or ChainLock,
// including after Geth restarts. A missing acknowledgement only defers delivery.
void CChainLocksHandler::MaybePublishNEVMFinality()
{
    if (!fNEVMConnection || !m_enforced.load() || !m_store ||
        !m_chainman.IsPQParticipationAllowed() || m_chainman.m_interrupt) {
        return;
    }
    std::string command;
    {
        LOCK(cs_main);
        if (m_chainman.HasPendingNEVMStartupPair() ||
            m_chainman.HasPendingNEVMPayloadRepair() ||
            HasNEVMReplayObligation() || HasPendingPQHistoryAuthentication()) {
            return;
        }
        const auto best{m_store->GetBestRecord()};
        if (!best) return;
        const auto& statement{best->metadata.statement};
        const CBlockIndex* target{
            m_chainman.m_blockman.LookupBlockIndex(statement.block_hash)};
        const int64_t start{m_chainman.GetConsensus().nNEVMStartBlock};
        if (target == nullptr || target->nHeight != statement.height ||
            target->nHeight < start || !target->IsValid(BLOCK_VALID_SCRIPTS) ||
            target->IsAssumedValid() || !m_chainman.ActiveChain().Contains(target)) {
            return;
        }
        // Match the existing NEVM delivery height. Geth acknowledges only if
        // that height is executed and its canonical stored SYS pair matches.
        command = "finality-v1:" +
            std::to_string(int64_t{target->nHeight} - start + 1) + ":" +
            target->GetBlockHash().GetHex();
    }
    // Never hold validation or finality locks while waiting for the engine.
    bool response{false};
    GetMainSignals().NotifyNEVMComms(command, response);
}

void CChainLocksHandler::NotifyHeaderTip(const CBlockIndex*)
{
    // Validation callbacks must not import or enforce finality synchronously:
    // ActivateBestChain can wait for this queue while holding its chainstate
    // mutex. The private PQ scheduler performs both operations every five
    // seconds without participating in that lock cycle.
    CheckActiveState();
    (void)RevalidatePendingBTCCReceiptDependency();
    (void)RevalidatePendingPaymentAuditReceiptDependency();
}

void CChainLocksHandler::UpdatedBlockTip(const CBlockIndex*, bool)
{
    RevokeReorgedHistoricalSyncAuthorization();
    CheckActiveState();
    (void)RevalidatePendingBTCCReceiptDependency();
    (void)RevalidatePendingPaymentAuditReceiptDependency();
}

void CChainLocksHandler::CheckActiveState()
{
    bool configured{false};
    bool pending{false};
    bool verification_available{false};
    while (true) {
        const ShareAdmissionGate::Observation observation{
            m_share_admission_gate.Observe()};
        configured =
            m_store != nullptr && m_payment_audit_store != nullptr &&
            m_payment_audit_staging_store != nullptr &&
            m_payment_audit_store->IsHealthy() &&
            m_payment_audit_staging_store->IsHealthy();
        const bool operational{AreChainLocksEnabled()};
        pending = IsPersistedChainLockPending();
        verification_available = IsChainLockVerificationAvailable();
        if (m_share_admission_gate.TryPublishEnabled(
                observation, verification_available && operational &&
                    !m_historical_sync_reauthentication_pending.load() &&
                    !m_btcc_preseal_repair_pending.load())) {
            break;
        }
    }

    // A kill switch or deferred NEVM replay may stop producing new finality,
    // but neither may make an already durable Syscoin decision reversible.
    // The pre-seal gates signing and Geth delivery above; base ChainLock
    // enforcement starts immediately so a PoW fork cannot strand the seal on
    // an incompatible branch while Geth is offline.
    const bool enforce{m_chainman.IsPQParticipationAllowed() &&
        ShouldEnforceDurableChainLock(
            configured, pending, HasNEVMReplayObligation())};
    m_enforced.store(enforce);
    // SYSCOIN: Backend health can fail without passing through the share
    // gate's permanent-failure path. Publish that transition through the same
    // generation gate as certificate durability and handler lifecycle.
    {
        // Serialize this observation with revocation; a stale health evaluation
        // must not reopen GC after the pending transition closed its gate.
        LOCK(cs_main);
        (void)m_auxiliary_history_gc_auth_gate.SetHealthy(
            deterministicMNManager && configured && verification_available &&
                enforce && !m_historical_sync_reauthentication_pending.load() &&
                !m_btcc_preseal_repair_pending.load(),
            [this] { return RevokeAuxiliaryHistoryGCAuthorization(); });
    }
}

bool CChainLocksHandler::GetCLSIGFromPeers()
{
    if (!IsChainLockVerificationAvailable()) return false;
    const CNetMsgMaker maker{PROTOCOL_VERSION};
    const CConnman::NodesSnapshot nodes{m_connman, FullyConnectedOnly};
    for (CNode* node : nodes.Nodes()) {
        m_connman.PushMessage(node, maker.Make(NetMsgType::GETCLSIG));
    }
    return true;
}

bool CChainLocksHandler::HasChainLock(int32_t height,
                                      const uint256& block_hash) const
{
    return m_enforced.load() && m_store &&
           m_store->HasChainLock(height, block_hash);
}

bool CChainLocksHandler::HasConflictingChainLock(
    int32_t height, const uint256& block_hash) const
{
    return m_enforced.load() && m_store &&
           m_store->HasConflictingChainLock(height, block_hash);
}

bool AreChainLocksEnabled()
{
    return sporkManager != nullptr &&
           sporkManager->IsSporkActive(SPORK_19_CHAINLOCKS_ENABLED);
}

bool ShouldVerifyChainLockCertificate(
    bool configured_and_healthy, bool persisted_import_pending,
    bool persistence_failed) noexcept
{
    // The operational spork controls production, not recovery of an exact
    // certificate already required to authenticate locally indexed history.
    return configured_and_healthy && !persisted_import_pending &&
           !persistence_failed;
}

bool ShouldAttemptPersistedChainLockImport(
    bool participation_allowed, bool configured_for_verification) noexcept
{
    // Import is what clears the pending state, so it cannot use the normal
    // verification-availability gate that pending import intentionally closes.
    return participation_allowed && configured_for_verification;
}

bool ShouldExposeDurableFinalityRecoveryMetadata(
    bool configured, bool persistence_available,
    bool persistence_failed) noexcept
{
    // PreparePQActivationHandoff deliberately quarantines a persisted pin
    // before ReplayBlocks. Recovery of journal-authorizing metadata must not
    // depend on the live participation flag that replay itself precedes.
    return configured && persistence_available && !persistence_failed;
}

bool ShouldEnforceDurableChainLock(
    bool configured, bool persisted_import_pending,
    bool btcc_preseal_active) noexcept
{
    // A pre-seal is an execution/readiness obligation, not permission to
    // reverse a fully verified and fsynced Syscoin finality decision.
    (void)btcc_preseal_active;
    return configured && !persisted_import_pending;
}

bool DisconnectCrossesDurableChainLockFloor(
    int32_t disconnect_height, int32_t active_floor_height,
    bool floor_descends_from_disconnect) noexcept
{
    return disconnect_height >= 0 &&
           active_floor_height >= disconnect_height &&
           floor_descends_from_disconnect;
}

bool IsDurableChainLockCandidateCompatible(
    int32_t candidate_height, int32_t durable_target_height,
    bool candidate_descends_target,
    bool target_descends_candidate) noexcept
{
    if (candidate_height < 0 || durable_target_height < 0) return false;
    return candidate_height >= durable_target_height
        ? candidate_descends_target
        : target_descends_candidate;
}

bool IsBTCCPresealCoveredByDurableWinner(
    int32_t marker_height, int32_t winner_height,
    bool winner_descends_marker) noexcept
{
    return marker_height >= 0 && winner_height >= marker_height &&
           winner_descends_marker;
}

} // namespace llmq
