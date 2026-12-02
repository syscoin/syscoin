// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_chainlock_collector.h>
#include <llmq/pq_chainlock_test_fixture.h>
#include <llmq/pq_chainlock_relay.h>
#include <llmq/pq_payment_audit_collector.h>
#include <llmq/pq_payment_audit_verify.h>
#include <llmq/pq_quorum_builder.h>
#include <llmq/quorums_chainlocks.h>

#include <chain.h>
#include <net_processing.h>
#include <streams.h>
#include <support/cleanse.h>
#include <test/pq_test_util.h>
#include <test/util/setup_common.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

using namespace llmq::pq;

namespace {

constexpr int32_t TARGET_HEIGHT{2810};
constexpr int32_t PREVIOUS_CHAINLOCK_HEIGHT{2805};
constexpr int32_t EPOCH_ORIGIN{1440};
constexpr int32_t BTCC_CANDIDATE_ORIGIN{2305};
constexpr uint32_t SNAPSHOT_LAG{144};
constexpr std::size_t MAX_TEST_WORKERS{8};
constexpr uint8_t AUTHORIZATION_MASK{0b0111};
constexpr std::size_t CHILD_KEY_COUNT{
    2 * ACTIVE_QUORUMS * QUORUM_MIN_VALID};

uint256 NonNullHash(uint64_t value, uint64_t salt = 0)
{
    uint256 hash;
    for (std::size_t byte{0}; byte < sizeof(value); ++byte) {
        hash.begin()[byte] = static_cast<uint8_t>(value >> (8 * byte));
        hash.begin()[8 + byte] =
            static_cast<uint8_t>(salt >> (8 * byte));
    }
    if (hash.IsNull()) hash.begin()[0] = 1;
    return hash;
}

RosterBeaconSeed ReadySeed(uint32_t epoch)
{
    RosterBeaconSeed seed;
    seed.state = RosterBeaconState::READY;
    seed.epoch = epoch;
    seed.anchor_cursor = BTCCursor{
        10'000 + static_cast<int32_t>(epoch),
        NonNullHash(100'000 + epoch), NonNullHash(200'000 + epoch)};
    seed.anchor_btc_height = 800'000 + static_cast<int32_t>(epoch);
    seed.future_btc_hash = NonNullHash(300'000 + epoch);
    return seed;
}

ActiveRosterBeaconBundle ReadyBundle(uint32_t first_epoch)
{
    ActiveRosterBeaconBundle bundle;
    for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        bundle.seeds[slot] =
            ReadySeed(first_epoch + static_cast<uint32_t>(slot));
    }
    return bundle;
}

void BindRecoverySource(ActiveRosterBeaconBundle& bundle)
{
    bundle.recovery_authority_source.normal_beacon =
        bundle.seeds.back();
}

CKeyID KeyId(uint64_t value)
{
    CKeyID key;
    for (std::size_t byte{0}; byte < sizeof(value); ++byte) {
        key.begin()[byte] = static_cast<uint8_t>(value >> (8 * byte));
    }
    key.begin()[key.size() - 1] = 0xa5;
    return key;
}

CDeterministicMNCPtr Member(std::size_t member_index)
{
    auto dmn{std::make_shared<CDeterministicMN>(member_index + 1)};
    dmn->proTxHash = NonNullHash(10'000 + member_index);
    dmn->collateralOutpoint = COutPoint(
        NonNullHash(20'000 + member_index),
        static_cast<uint32_t>(member_index + 1));

    auto state{std::make_shared<CDeterministicMNState>()};
    state->keyIDOwner = KeyId(30'000 + member_index);
    state->nRegisteredHeight = 100;
    state->pqOwnerKey = llmq::pq::test::FixtureEnrolledOwner(dmn->proTxHash, state->nRegisteredHeight);
    state->UpdateConfirmedHash(
        dmn->proTxHash, NonNullHash(40'000 + member_index));
    dmn->pdmnState = std::move(state);
    return dmn;
}

CDeterministicMNList Snapshot(int32_t height, const uint256& block_hash)
{
    CDeterministicMNList snapshot{
        block_hash, height, static_cast<uint32_t>(QUORUM_SIZE)};
    for (std::size_t member{0}; member < QUORUM_SIZE; ++member) {
        snapshot.AddMN(Member(member), /*fBumpTotalCount=*/false);
    }
    return snapshot;
}

struct IndexChain {
    std::vector<uint256> hashes;
    std::vector<CBlockIndex> indices;

    explicit IndexChain(int32_t tip_height)
        : hashes(static_cast<std::size_t>(tip_height) + 1),
          indices(static_cast<std::size_t>(tip_height) + 1)
    {
        for (int32_t height{0}; height <= tip_height; ++height) {
            hashes[height] = NonNullHash(static_cast<uint64_t>(height) + 1);
            indices[height].nHeight = height;
            indices[height].phashBlock = &hashes[height];
            indices[height].pprev =
                height == 0 ? nullptr : &indices[height - 1];
            indices[height].BuildSkip();
        }
    }

    const CBlockIndex& Tip() const { return indices.back(); }
};

QuorumBuildConfig BuildConfig()
{
    QuorumBuildConfig config;
    config.schedule.epoch_origin = EPOCH_ORIGIN;
    config.roster_snapshot_lag_blocks = SNAPSHOT_LAG;
    config.registration_cutoff_blocks = SNAPSHOT_LAG;
    config.future_horizon_epochs = 8;
    return config;
}

std::size_t TestWorkerCount()
{
    const std::size_t available{
        std::max(1U, std::thread::hardware_concurrency())};
    return std::min(MAX_TEST_WORKERS, available);
}

// Preserve jthread's exception-safe join behavior on supported libc++ releases
// that do not provide jthread.
class WorkerJoinGuard
{
public:
    explicit WorkerJoinGuard(std::vector<std::thread>& workers) : m_workers{workers}
    {
    }

    ~WorkerJoinGuard()
    {
        for (std::thread& worker : m_workers) {
            if (worker.joinable()) worker.join();
        }
    }

private:
    std::vector<std::thread>& m_workers;
};

template <typename Function>
bool ParallelFor(std::size_t count, Function&& function)
{
    std::atomic_size_t next{0};
    std::atomic_bool success{true};
    {
        std::vector<std::thread> workers;
        WorkerJoinGuard join_guard{workers};
        const std::size_t worker_count{
            std::min(count, TestWorkerCount())};
        workers.reserve(worker_count);
        for (std::size_t worker{0}; worker < worker_count; ++worker) {
            workers.emplace_back([&] {
                while (success.load(std::memory_order_relaxed)) {
                    const std::size_t index{
                        next.fetch_add(1, std::memory_order_relaxed)};
                    if (index >= count) return;
                    try {
                        if (!function(index)) {
                            success.store(false, std::memory_order_relaxed);
                        }
                    } catch (...) {
                        success.store(false, std::memory_order_relaxed);
                    }
                }
            });
        }
    }
    return success.load(std::memory_order_relaxed);
}

void FillKeySeed(std::size_t key_index,
                 test::HiddenTestKey::Hash& seed)
{
    const uint64_t seed_index{static_cast<uint64_t>(key_index) + 1};
    for (std::size_t byte{0}; byte < seed.size(); ++byte) {
        const unsigned int shift{static_cast<unsigned int>((byte % 8) * 8)};
        seed[byte] = static_cast<unsigned char>(
            (seed_index >> shift) ^ (0x5dU + 37U * byte));
    }
}

std::size_t ChildKeyIndex(uint32_t epoch, std::size_t member_index)
{
    return static_cast<std::size_t>(epoch) * QUORUM_MIN_VALID + member_index;
}

uint64_t AuthorizationDiscriminator(uint32_t epoch, std::size_t member_index)
{
    return (static_cast<uint64_t>(epoch) << 32) |
           static_cast<uint64_t>(member_index + 1);
}

struct FullDimensionFixture {
    uint256 genesis_hash{NonNullHash(90'001)};
    QuorumBuildConfig config{BuildConfig()};
    std::unique_ptr<IndexChain> chain{
        std::make_unique<IndexChain>(TARGET_HEIGHT)};
    std::vector<ChildPublicKey> public_keys{
        CHILD_KEY_COUNT};
    std::vector<std::optional<test::HiddenTestKey>> secret_keys{
        CHILD_KEY_COUNT};
    std::map<uint256, std::size_t> member_indices;
    FrozenQuorumRostersPtr rosters;
    ChainLockStatement statement;
    RosterAuthorizationVerificationContext authorization;
    std::vector<ChainLockShare> shares;
};

std::optional<uint32_t> EpochForSnapshot(
    const FullDimensionFixture& fixture, int32_t snapshot_height)
{
    for (uint32_t epoch{0}; epoch < 2 * ACTIVE_QUORUMS; ++epoch) {
        const auto expected{RegistrationCutoffHeight(
            fixture.config.schedule, epoch, SNAPSHOT_LAG)};
        if (expected && *expected == snapshot_height) return epoch;
    }
    return std::nullopt;
}

test::SyntheticChildAuthorization MakeAuthorization(
    const FullDimensionFixture& fixture, const uint256& pro_tx_hash,
    uint32_t epoch, std::size_t member_index)
{
    const std::size_t key_index{ChildKeyIndex(epoch, member_index)};
    return test::MakeSyntheticChildAuthorization(
        fixture.genesis_hash, pro_tx_hash, epoch,
        fixture.public_keys[key_index],
        AuthorizationDiscriminator(epoch, member_index));
}

OperatorKeyState MakeOperatorState(
    const FullDimensionFixture& fixture, const uint256& pro_tx_hash,
    uint32_t epoch, int32_t snapshot_height, std::size_t member_index)
{
    const auto view{DeriveOperatorKeyScheduleView(
        fixture.config.schedule, snapshot_height,
        fixture.config.registration_cutoff_blocks,
        fixture.config.future_horizon_epochs)};
    if (!view) return {};

    auto authorization = [&] {
        if (member_index < QUORUM_MIN_VALID) {
            return MakeAuthorization(
                fixture, pro_tx_hash, epoch, member_index);
        }
        ChildPublicKey public_key{};
        const uint256 material{NonNullHash(
            static_cast<uint64_t>(epoch) * QUORUM_SIZE + member_index + 1,
            0x524f4f54)};
        std::copy(material.begin(), material.end(), public_key.begin());
        return test::MakeSyntheticChildAuthorization(
            fixture.genesis_hash, pro_tx_hash, epoch, public_key,
            AuthorizationDiscriminator(epoch, member_index));
    }();
    const uint32_t key_version{epoch + 1};
    const std::size_t key_index{
        static_cast<std::size_t>(epoch) * QUORUM_SIZE + member_index};
    authorization.record.global_key_version = key_version;

    OperatorKeyState state{OperatorKeyState::ForOperator(pro_tx_hash)};
    state.has_global_key = 1;
    state.global_key_active = 1;
    state.global_key.key_version = key_version;
    state.global_key.public_key[0] = 1;
    state.global_key.public_key[1] = static_cast<uint8_t>(key_index);
    state.global_key.public_key[2] = static_cast<uint8_t>(key_index >> 8);
    state.global_key.child_key_commitment =
        authorization.record.commitment;
    state.global_key.activated_height = 1;
    state.schedule_initialized = 1;
    state.schedule = OperatorKeyScheduleState::FromView(*view);
    state.frozen_child_roots.push_back(std::move(authorization.record));
    return state;
}

bool GenerateMemberKeys(
    FullDimensionFixture& fixture,
    std::size_t key_epochs = ACTIVE_QUORUMS + 1)
{
    BOOST_TEST_MESSAGE("PQ integration member key generation: through " << key_epochs * QUORUM_MIN_VALID << " keys");
    if (key_epochs * QUORUM_MIN_VALID > CHILD_KEY_COUNT) return false;
    for (std::size_t member{0}; member < QUORUM_MIN_VALID; ++member) {
        fixture.member_indices.emplace(NonNullHash(10'000 + member), member);
    }
    return ParallelFor(key_epochs * QUORUM_MIN_VALID, [&](std::size_t key_index) {
        if (fixture.secret_keys[key_index]) return true;
        test::HiddenTestKey::Hash seed{};
        FillKeySeed(key_index, seed);
        auto secret_key{test::HiddenTestKey::Create(fixture.genesis_hash, NonNullHash(10'000 + key_index % QUORUM_MIN_VALID),
            static_cast<uint32_t>(key_index / QUORUM_MIN_VALID), seed)};
        memory_cleanse(seed.data(), seed.size());
        if (!secret_key) return false;
        fixture.public_keys[key_index] = secret_key->epoch_tree.Root();
        fixture.secret_keys[key_index] = std::move(*secret_key);
        return true;
    });
}

bool BuildRostersAndStatement(FullDimensionFixture& fixture, bool initialize = false)
{
    QuorumBuildError build_error{QuorumBuildError::NONE};
    const int32_t target_height{fixture.chain->Tip().nHeight};
    const auto active_epochs{
        ActiveEpochsAtHeight(fixture.config.schedule, target_height)};
    if (!active_epochs || active_epochs->front().epoch == 0) return false;
    auto beacon_bundle{ReadyBundle(active_epochs->front().epoch)};
    if (initialize) {
        const auto anchor{BTCCursor{target_height, fixture.chain->Tip().GetBlockHash(),
                                    NonNullHash(90'010)}};
        auto shared{ReadySeed(active_epochs->back().epoch)};
        shared.anchor_cursor = anchor;
        for (auto& seed : beacon_bundle.seeds) {
            const uint32_t epoch{seed.epoch};
            seed = shared;
            seed.epoch = epoch;
        }
    }
    BindRecoverySource(beacon_bundle);
    const QuorumSnapshotLookup snapshot_lookup{
        [&](const CBlockIndex& snapshot_index)
            -> std::optional<QuorumSnapshotState> {
            const auto epoch{
                EpochForSnapshot(fixture, snapshot_index.nHeight)};
            if (!epoch) return std::nullopt;

            QuorumSnapshotState snapshot_state;
            snapshot_state.deterministic_mns = Snapshot(
                snapshot_index.nHeight, snapshot_index.GetBlockHash());
            auto operator_states{
                std::make_shared<std::vector<OperatorKeyState>>()};
            operator_states->reserve(QUORUM_SIZE);
            for (std::size_t member{0}; member < QUORUM_SIZE; ++member) {
                const uint256 pro_tx_hash{NonNullHash(10'000 + member)};
                auto state{MakeOperatorState(
                    fixture, pro_tx_hash, *epoch, snapshot_index.nHeight,
                    member)};
                if (!state.IsStructurallyValid()) return std::nullopt;
                operator_states->push_back(std::move(state));
            }
            snapshot_state.operator_key_states =
                std::move(operator_states);
            return snapshot_state;
        }};
    const auto roster_cache{FrozenQuorumRosterCache::Create(
        fixture.genesis_hash, fixture.config, snapshot_lookup,
        /*cache_results=*/false)};
    if (!roster_cache) return false;
    const auto canonical_roster_set{
        roster_cache->GetVerifiedActiveNoPublish(
            target_height, fixture.chain->Tip(), beacon_bundle,
            &build_error)};
    if (!canonical_roster_set || build_error != QuorumBuildError::NONE) {
        return false;
    }
    fixture.rosters = canonical_roster_set->RostersPtr();

    for (const auto& roster : *fixture.rosters) {
        if (roster.descriptor.valid_count != QUORUM_SIZE ||
            CountSet(roster.descriptor.valid_members) != QUORUM_SIZE ||
            std::count_if(
                roster.members.begin(), roster.members.end(),
                [](const FrozenQuorumMember& member) {
                    return !member.pro_tx_hash.IsNull();
                }) != static_cast<std::ptrdiff_t>(QUORUM_SIZE) ||
            std::count_if(
                roster.members.begin(), roster.members.end(),
                [](const FrozenQuorumMember& member) {
                    return member.eligible && member.child_root.has_value();
                }) != static_cast<std::ptrdiff_t>(QUORUM_SIZE)) {
            return false;
        }
    }

    fixture.statement = {};
    fixture.authorization = {};
    fixture.statement.height = target_height;
    fixture.statement.block_hash = fixture.chain->Tip().GetBlockHash();
    fixture.statement.previous_chainlock_height =
        initialize ? BTCC_CANDIDATE_ORIGIN - 1 : PREVIOUS_CHAINLOCK_HEIGHT;
    fixture.statement.previous_chainlock_hash = initialize
        ? fixture.chain->indices[BTCC_CANDIDATE_ORIGIN - 1].GetBlockHash()
        : NonNullHash(90'002);
    fixture.statement.payment_probation_state_hash = NonNullHash(90'003);
    fixture.statement.roster_beacons.active = beacon_bundle;
    fixture.statement.roster_beacons.next.epoch =
        beacon_bundle.seeds.back().epoch + 1;
    fixture.authorization.predecessor_height =
        fixture.statement.previous_chainlock_height;
    fixture.authorization.predecessor_block_hash =
        fixture.statement.previous_chainlock_hash;
    fixture.authorization.reset_policy = RosterResetVerificationPolicy{
        fixture.config.schedule,
        BTCCScheduleConfig{.candidate_origin = BTCC_CANDIDATE_ORIGIN},
        BTCC_CANDIDATE_ORIGIN - 1};
    if (initialize) {
        fixture.statement.roster_transition = RosterAuthorizationTransitionKind::INITIALIZE;
        fixture.statement.accepted_btcc_cursor = beacon_bundle.seeds.back().anchor_cursor;
        fixture.statement.btcc_advance = BTCCAdvance::ADVANCE;
        fixture.authorization.admission = RosterAuthorizationAdmission::INITIALIZE;
    } else {
        RosterBeaconWindow previous_window;
        previous_window.active = ReadyBundle(active_epochs->front().epoch - 1);
        previous_window.next = ReadySeed(active_epochs->back().epoch);
        previous_window.active.recovery_authority_source = beacon_bundle.recovery_authority_source;
        fixture.statement.roster_authorization_base = {
            fixture.statement.previous_chainlock_height,
            fixture.statement.previous_chainlock_hash,
            NonNullHash(90'005)};
        fixture.authorization.authorization_base = fixture.statement.roster_authorization_base;
        fixture.authorization.previous = RosterAuthorizationPriorState{
            NonNullHash(90'004), previous_window};
        fixture.statement.roster_transition = RosterAuthorizationTransitionKind::ROTATE;
        fixture.authorization.normal_input = test::MakeSyntheticNormalRosterAuthorizationInput(
            fixture.statement, *fixture.authorization.previous);
    }
    RosterAuthorizationTransition transition;
    transition.kind = fixture.statement.roster_transition;
    transition.target_height = fixture.statement.height;
    transition.target_block_hash = fixture.statement.block_hash;
    transition.predecessor_height =
        fixture.statement.previous_chainlock_height;
    transition.predecessor_block_hash =
        fixture.statement.previous_chainlock_hash;
    transition.authorization_base =
        fixture.statement.roster_authorization_base;
    transition.previous = fixture.authorization.previous;
    transition.new_window = fixture.statement.roster_beacons;
    const auto authorization_hash{
        GetRosterAuthorizationStateHash(fixture.genesis_hash, transition)};
    if (!authorization_hash) return false;
    fixture.statement.roster_authorization_state_hash =
        *authorization_hash;
    std::array<QuorumDescriptor, ACTIVE_QUORUMS> descriptors;
    for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        descriptors[slot] = (*fixture.rosters)[slot].descriptor;
    }
    fixture.statement.quorum_context_hash = GetQuorumContextHash(
        fixture.genesis_hash, fixture.statement.height,
        fixture.statement.block_hash, descriptors);
    if (!fixture.statement.IsStructurallyValid()) return false;
    ChainLockVerificationError verification_error{
        ChainLockVerificationError::NONE};
    auto roster_set{VerifiedRosterSet::Create(
        fixture.genesis_hash, fixture.rosters, &verification_error)};
    return roster_set && PreparedChainLockContext::Create(
        fixture.config.schedule, fixture.statement, std::move(roster_set),
        fixture.authorization, &verification_error);
}

bool BuildAndSignShares(FullDimensionFixture& fixture)
{
    BOOST_TEST_MESSAGE("PQ integration ChainLock share signing: " << FINAL_SIGNATURE_COUNT << " shares");
    struct SignerPosition {
        std::size_t quorum_slot{0};
        uint16_t member_index{0};
        std::size_t operator_index{0};
        std::size_t key_index{0};
    };

    auto positions{std::make_unique<std::vector<SignerPosition>>()};
    positions->reserve(FINAL_SIGNATURE_COUNT);
    for (std::size_t slot{0}; slot < REQUIRED_QUORUMS; ++slot) {
        std::size_t selected{0};
        const auto& roster{(*fixture.rosters)[slot]};
        for (std::size_t member{0};
             member < QUORUM_SIZE && selected < QUORUM_THRESHOLD;
            ++member) {
            const auto member_position{fixture.member_indices.find(
                roster.members[member].pro_tx_hash)};
            if (member_position == fixture.member_indices.end() ||
                !roster.members[member].eligible ||
                !roster.members[member].child_root) {
                continue;
            }
            positions->push_back(SignerPosition{
                slot, static_cast<uint16_t>(member),
                member_position->second,
                ChildKeyIndex(roster.descriptor.epoch,
                              member_position->second)});
            ++selected;
        }
        if (selected != QUORUM_THRESHOLD) return false;
    }
    if (positions->size() != FINAL_SIGNATURE_COUNT) return false;

    fixture.shares.resize(FINAL_SIGNATURE_COUNT);
    FinalChainLock shell;
    shell.statement = fixture.statement;
    return ParallelFor(FINAL_SIGNATURE_COUNT, [&](std::size_t index) {
        const auto& position{(*positions)[index]};
        const auto& roster{(*fixture.rosters)[position.quorum_slot]};
        const auto& member{roster.members[position.member_index]};
        auto& share{fixture.shares[index]};
        share.transcript = BuildChainLockShareTranscript(
            shell, roster.descriptor, position.member_index,
            member.pro_tx_hash);
        auto authorization{MakeAuthorization(
            fixture, member.pro_tx_hash, roster.descriptor.epoch,
            position.operator_index)};
        authorization.record.global_key_version =
            roster.descriptor.epoch + 1;
        if (!member.child_root ||
            *member.child_root != authorization.record) {
            return false;
        }
        const auto& key = fixture.secret_keys[position.key_index];
        return key && key->SignForRoster(fixture.genesis_hash, roster,
            fixture.config.schedule, share.transcript,
            authorization.proof.siblings, share.authenticated_signature);
    });
}

std::optional<PaymentAuditStatement> BuildPaymentAuditStatement(
    const FullDimensionFixture& fixture, const FinalChainLock& seal)
{
    if (!fixture.rosters || !seal.IsStructurallyValid()) {
        return std::nullopt;
    }
    const auto& subject{
        (*fixture.rosters)[REQUIRED_QUORUMS - 1].descriptor};
    const PaymentAuditScheduleConfig schedule{
        fixture.config.schedule,
        BTCCScheduleConfig{.candidate_origin = BTCC_CANDIDATE_ORIGIN}};
    const auto audit_schedule{
        BuildPaymentAuditEpochSchedule(schedule, subject.epoch)};
    if (!audit_schedule || audit_schedule->seal_height != seal.statement.height) {
        return std::nullopt;
    }
    PaymentAuditCommitment commitment;
    commitment.seed.epoch = subject.epoch;
    commitment.seed.anchor = PaymentAuditSeedPoint{
        audit_schedule->anchor_height, NonNullHash(91'001),
        BTCCursor{audit_schedule->anchor_height, NonNullHash(91'002),
                  NonNullHash(91'003)},
        BTCCAdvance::ADVANCE};
    commitment.seed.anchor_btc_height = 800'000;
    commitment.seed.future_btc_height =
        800'000 + PAYMENT_AUDIT_FUTURE_BTC_HEIGHT_DELTA;
    commitment.seed.future_btc_hash = NonNullHash(91'004);
    commitment.selected_row = 0;
    commitment.response_height = audit_schedule->rows[0].response_height;
    commitment.deadline_height = audit_schedule->rows[0].deadline_height;
    commitment.response_chainlock_logical_id = NonNullHash(91'004);
    commitment.response_advance = BTCCAdvance::ADVANCE;
    commitment.seal_height = seal.statement.height;
    commitment.subject_epoch = subject.epoch;
    commitment.subject_quorum_base_hash = subject.base_hash;
    commitment.subject_descriptor_hash =
        GetPaymentAuditDescriptorHash(fixture.genesis_hash, subject);
    commitment.subject_valid_members = subject.valid_members;
    commitment.previous_probation_state_hash =
        seal.statement.payment_probation_state_hash;

    PaymentAuditStatement statement{commitment, seal.statement};
    if (!statement.IsStructurallyValid()) return std::nullopt;
    return statement;
}

bool BuildAndSignPaymentAuditShares(
    const FullDimensionFixture& fixture,
    const PaymentAuditStatement& statement,
    std::vector<PaymentAuditShare>& shares)
{
    BOOST_TEST_MESSAGE("PQ integration payment audit share signing: " << PAYMENT_AUDIT_SIGNATURE_COUNT << " shares");
    if (!fixture.rosters || !statement.IsStructurallyValid()) return false;
    shares.clear();
    shares.resize(PAYMENT_AUDIT_SIGNATURE_COUNT);

    struct SignerPosition {
        std::size_t quorum_slot{0};
        uint16_t member_index{0};
        std::size_t operator_index{0};
        std::size_t key_index{0};
    };
    auto positions{std::make_unique<std::vector<SignerPosition>>()};
    positions->reserve(PAYMENT_AUDIT_SIGNATURE_COUNT);
    for (std::size_t slot{0}; slot < REQUIRED_QUORUMS; ++slot) {
        std::size_t selected{0};
        const auto& roster{(*fixture.rosters)[slot]};
        for (std::size_t member{0};
             member < QUORUM_SIZE && selected < QUORUM_THRESHOLD;
             ++member) {
            const auto position{fixture.member_indices.find(
                roster.members[member].pro_tx_hash)};
            if (position == fixture.member_indices.end() ||
                !roster.members[member].eligible ||
                !roster.members[member].child_root) {
                continue;
            }
            positions->push_back(SignerPosition{
                slot, static_cast<uint16_t>(member), position->second,
                ChildKeyIndex(roster.descriptor.epoch,
                              position->second)});
            ++selected;
        }
        if (selected != QUORUM_THRESHOLD) return false;
    }
    if (positions->size() != PAYMENT_AUDIT_SIGNATURE_COUNT) return false;

    return ParallelFor(PAYMENT_AUDIT_SIGNATURE_COUNT,
                       [&](std::size_t index) {
        const auto& position{(*positions)[index]};
        const auto& roster{(*fixture.rosters)[position.quorum_slot]};
        const auto& member{roster.members[position.member_index]};
        auto& share{shares[index]};
        share.transcript = BuildPaymentAuditShareTranscript(
            statement, statement.commitment.subject_valid_members,
            roster.descriptor, position.member_index,
            member.pro_tx_hash);
        auto authorization{MakeAuthorization(
            fixture, member.pro_tx_hash, roster.descriptor.epoch,
            position.operator_index)};
        authorization.record.global_key_version =
            roster.descriptor.epoch + 1;
        if (!member.child_root ||
            *member.child_root != authorization.record) {
            return false;
        }
        const auto& key = fixture.secret_keys[position.key_index];
        return key && key->SignForRoster(fixture.genesis_hash, roster,
            PaymentAuditScheduleConfig{fixture.config.schedule, BTCCScheduleConfig{.candidate_origin = BTCC_CANDIDATE_ORIGIN}}, share.transcript,
            authorization.proof.siblings, share.authenticated_signature);
    });
}

std::unique_ptr<FullDimensionFixture> MakeFullDimensionFixture()
{
    auto fixture{std::make_unique<FullDimensionFixture>()};
    if (!GenerateMemberKeys(*fixture) ||
        !BuildRostersAndStatement(*fixture) ||
        !BuildAndSignShares(*fixture)) {
        return nullptr;
    }
    return fixture;
}

void CheckPinnedRequestLifetime(const ChainLockRelayCache& cache, const ChainLockAnnouncement& offer)
{
    using namespace std::chrono_literals;
    using Priority = ChainLockRequestTracker::SourcePriority;
    ChainLockRequestTracker tracker;
    constexpr NodeId first{20};
    constexpr NodeId next{21};

    BOOST_REQUIRE(tracker.Announce(first, offer.logical_id, Priority::INBOUND, false, {}, 0, &offer));
    BOOST_REQUIRE(tracker.Request(first, 100us, 200us));
    auto snapshot{cache.Snapshot()};
    std::weak_ptr<const ChainLockRelaySnapshot> pinned{snapshot};
    const auto first_data{tracker.PrepareDataRequest(first, offer.logical_id, std::move(snapshot))};
    BOOST_REQUIRE(first_data && first_data->encoding == ChainLockDataRequest::COMPACT);
    BOOST_CHECK(!pinned.expired());

    std::vector<ChainLockRequestTracker::InFlight> expired;
    BOOST_CHECK(!tracker.Request(next, 200us, 300us, &expired));
    BOOST_REQUIRE_EQUAL(expired.size(), 1U);
    BOOST_CHECK(!expired.front().relay_snapshot);
    BOOST_CHECK(pinned.expired());
    BOOST_CHECK(!tracker.TakeCancelled(first, offer.logical_id, 200us, false));
    BOOST_CHECK(tracker.TakeCancelled(first, offer.logical_id, 200us, true));
    BOOST_CHECK(!tracker.TakeCancelled(first, offer.logical_id, 200us, true));

    // Promotion keeps the exact download, its request ID and its pinned decoder.
    snapshot = cache.Snapshot();
    pinned = snapshot;
    BOOST_REQUIRE(tracker.Announce(next, offer.logical_id, Priority::OUTBOUND, false, {}, 0, &offer));
    BOOST_REQUIRE(tracker.Request(next, 200us, 400us));
    const auto next_data{tracker.PrepareDataRequest(next, offer.logical_id, std::move(snapshot))};
    BOOST_REQUIRE(next_data && next_data->encoding == ChainLockDataRequest::COMPACT);
    BOOST_REQUIRE(tracker.Announce(next, offer.logical_id, Priority::OUTBOUND, true, {}, 0, &offer));
    BOOST_CHECK(!tracker.Request(next, 201us, 401us));
    {
        const auto active{tracker.GetRequest(next)};
        BOOST_REQUIRE(active && active->required);
        BOOST_CHECK_EQUAL(active->attempt_id, next_data->attempt_id);
        BOOST_CHECK(active->expiry == 400us);
        BOOST_REQUIRE(!pinned.expired());
        BOOST_CHECK(active->relay_snapshot == pinned.lock());
    }
    BOOST_CHECK(!tracker.HasCancelled(next, 201us));

    // A different dependency releases the decoder but permits exactly one late compact reply.
    const uint256 displaced_by{23};
    BOOST_REQUIRE(tracker.Announce(next, displaced_by, Priority::OUTBOUND, true));
    BOOST_REQUIRE(tracker.Request(next, 202us, 402us));
    BOOST_CHECK(pinned.expired());
    BOOST_CHECK(!tracker.RelaySnapshot(next, offer.logical_id));
    BOOST_CHECK(tracker.TakeCancelled(next, offer.logical_id, 203us, true, &offer.witness_id));
    BOOST_CHECK(!tracker.TakeCancelled(next, offer.logical_id, 203us, true, &offer.witness_id));

    // Preserve a sole expired FULL response even though a warm decoder is now available.
    // Conversely, a cold retry of a compact download must tolerate the old compact body.
    for (const bool initially_compact : {false, true}) {
        ChainLockRequestTracker single;
        BOOST_REQUIRE(single.Announce(first, offer.logical_id, Priority::OUTBOUND, true, {}, 0, &offer));
        BOOST_REQUIRE(single.Request(first, 100us, 200us));
        const auto old{single.PrepareDataRequest(first, offer.logical_id, initially_compact ? cache.Snapshot() : nullptr)};
        BOOST_REQUIRE(old && old->IsCompact() == initially_compact);
        single.Forget(offer.logical_id);
        BOOST_REQUIRE(single.Announce(first, offer.logical_id, Priority::OUTBOUND, true, {}, 0, &offer));
        BOOST_REQUIRE(single.Request(first, 250us, 350us));
        const auto reissue{single.PrepareDataRequest(first, offer.logical_id, initially_compact ? nullptr : cache.Snapshot())};
        BOOST_REQUIRE(reissue && reissue->encoding == ChainLockDataRequest::FULL);
        if (initially_compact) {
            BOOST_CHECK(single.TakeCancelled(first, offer.logical_id, 260us, true, &offer.witness_id));
            BOOST_CHECK(!single.TakeCancelled(first, offer.logical_id, 261us, true, &offer.witness_id));
            BOOST_CHECK_EQUAL(single.GetRequest(first)->attempt_id, reissue->attempt_id);
        }
        single.ReceivedResponse(first, offer.logical_id);
        BOOST_CHECK(!single.GetRequest(first));
    }

    // At capacity, three expired full requests must not displace the only
    // compact request for these exact same signer and witness bytes.
    ChainLockRequestTracker retries;
    std::vector<ChainLockDataRequest> attempts;
    for (size_t i{0}; i < ChainLockRequestTracker::MAX_CANCELLED_PER_PEER; ++i) {
        BOOST_REQUIRE(retries.Announce(first, offer.logical_id, Priority::OUTBOUND, true, {}, 0, &offer));
        BOOST_REQUIRE(retries.Request(first, 100us + i * 1us, 200us + i * 1us));
        const auto data{retries.PrepareDataRequest(first, offer.logical_id, i == 0 ? cache.Snapshot() : nullptr)};
        BOOST_REQUIRE(data);
        BOOST_CHECK_EQUAL(data->encoding, i == 0 ? ChainLockDataRequest::COMPACT : ChainLockDataRequest::FULL);
        attempts.push_back(*data);
        retries.Forget(offer.logical_id);
    }
    BOOST_REQUIRE(retries.Announce(first, offer.logical_id, Priority::OUTBOUND, true, {}, 0, &offer));
    BOOST_REQUIRE(retries.Request(first, 250us, 350us));
    const auto live{retries.PrepareDataRequest(first, offer.logical_id, cache.Snapshot())};
    BOOST_REQUIRE(live && live->encoding == ChainLockDataRequest::COMPACT);
    // A retained full reply may beat the new compact reply on the same stream.
    BOOST_CHECK(retries.TakeCancelled(first, offer.logical_id, 259us, false, &offer.witness_id));
    BOOST_CHECK_EQUAL(retries.GetRequest(first)->attempt_id, live->attempt_id);
    BOOST_CHECK(retries.ReceivedUnavailable(first, attempts.front(), 260us));
    BOOST_CHECK(!retries.ReceivedUnavailable(first, attempts.at(1), 261us));
    BOOST_REQUIRE(retries.GetRequest(first));
    BOOST_CHECK_EQUAL(retries.GetRequest(first)->attempt_id, live->attempt_id);
}

void CheckCompactRelay(const FullDimensionFixture& fixture, const VerifiedRosterSetPtr& rosters,
                       const FinalChainLock& full, const PreparedChainLockContext& context,
                       ChainLockRelayCache& receiver,
                       FinalChainLock& altered)
{
    const auto& schedule{fixture.config.schedule};
    ChainLockRelayCache sender;
    receiver.SetRosters(rosters);
    const auto cold_snapshot{receiver.Snapshot()};
    BOOST_REQUIRE(cold_snapshot);
    const auto cold{cold_snapshot->Availability()};
    const auto announcement{ChainLockAnnouncement::FromFull(
        full, full.GetLogicalId(fixture.genesis_hash), full.GetWitnessId(fixture.genesis_hash))};
    BOOST_REQUIRE(announcement.IsStructurallyValid());
    BOOST_CHECK(!cold_snapshot->Covers(announcement));
    // The sender needs only the stored certificate, even before either cache has a descriptor.
    auto compact{CompactFinalChainLock::FromFull(full, full.signer_bitmaps)};
    BOOST_REQUIRE(compact);
    BOOST_CHECK(!cold_snapshot->Expand(schedule, *compact, altered));
    std::shared_ptr<const ChainLockRelaySnapshot> missing_snapshot;

    for (std::size_t index{0}; index < fixture.shares.size(); ++index) {
        const auto& share{fixture.shares[index]};
        const auto& transcript{share.transcript};
        const auto slot{transcript.quorum_epoch - rosters->Rosters().front().descriptor.epoch};
        BOOST_REQUIRE_LT(slot, ACTIVE_QUORUMS);
        const auto member{transcript.member_index};
        const auto& roster{rosters->Rosters()[slot].descriptor};
        const auto& id{cold.roster_ids[slot]};
        const auto& secret{fixture.secret_keys[ChildKeyIndex(
            transcript.quorum_epoch, fixture.member_indices.at(transcript.member_pro_tx_hash))]};
        BOOST_REQUIRE(secret);
        sender.RememberLocal(fixture.genesis_hash, roster, member,
                             ChildKeyProof{secret->epoch_tree.Root(), share.authenticated_signature.outer},
                             secret->epoch_tree);
        if (index == 0) {
            // The first signer can produce its descriptor before the new roster is installed.
            BOOST_CHECK(!sender.Get(id, member));
            sender.SetRosters(rosters);
        }
        const auto descriptor{sender.Get(id, member)};
        BOOST_REQUIRE(descriptor);
        if (index == 0) {
            BOOST_CHECK(receiver.Accept(NonNullHash(987'001), member, *descriptor) ==
                        RelayDescriptorAdmission::INACTIVE);
            BOOST_CHECK(receiver.Accept(id, QUORUM_SIZE, *descriptor) == RelayDescriptorAdmission::INVALID);
            BOOST_CHECK(receiver.Accept(cold.roster_ids[1], member, *descriptor) ==
                        RelayDescriptorAdmission::INVALID);
            auto bad{*descriptor};
            bad.outer.front().begin()[0] ^= 1;
            BOOST_CHECK(receiver.Accept(id, member, bad) == RelayDescriptorAdmission::INVALID);
            bad = *descriptor;
            bad.pairs.back().back() ^= 1;
            BOOST_CHECK(receiver.Accept(id, member, bad) == RelayDescriptorAdmission::INVALID);
            BOOST_CHECK(receiver.Availability() == cold);
        }
        if (index + 1 == fixture.shares.size()) {
            missing_snapshot = receiver.Snapshot();
            BOOST_REQUIRE(missing_snapshot);
            BOOST_CHECK(!missing_snapshot->Covers(announcement));
            BOOST_CHECK(!missing_snapshot->Expand(schedule, *compact, altered));
        }
        BOOST_REQUIRE(receiver.Accept(id, member, *descriptor) == RelayDescriptorAdmission::ACCEPTED);
        if (index == 0) {
            auto duplicate{*descriptor};
            duplicate.pairs.front().front() ^= 1;
            BOOST_CHECK(receiver.Accept(id, member, duplicate) == RelayDescriptorAdmission::ALREADY_KNOWN);
            BOOST_CHECK(receiver.Get(id, member) == descriptor);
        }
    }
    const auto warm_snapshot{receiver.Snapshot(&announcement, &schedule)};
    BOOST_REQUIRE(warm_snapshot);
    const auto warm{warm_snapshot->Availability()};
    BOOST_REQUIRE(warm.members == full.signer_bitmaps);
    BOOST_CHECK(warm_snapshot->NeededSiblings(full.signer_bitmaps) == full.signer_bitmaps);
    // An in-flight request retains exactly the entries it advertised, even as fresh ones arrive.
    BOOST_REQUIRE(missing_snapshot);
    const auto& last_signer{fixture.shares.back().transcript};
    const auto last_slot{last_signer.quorum_epoch - rosters->Rosters().front().descriptor.epoch};
    BOOST_CHECK(!IsQuorumMemberSet(missing_snapshot->Availability().members[last_slot], last_signer.member_index));
    BOOST_CHECK(!missing_snapshot->Expand(schedule, *compact, altered));
    BOOST_CHECK(cold_snapshot->Availability() == cold);
    BOOST_CHECK(warm_snapshot->Covers(announcement));
    CheckPinnedRequestLifetime(receiver, announcement);
    BOOST_CHECK(!missing_snapshot->Covers(announcement));
    auto wrong_context{*compact};
    wrong_context.statement.block_hash.begin()[0] ^= 1;
    BOOST_CHECK(!warm_snapshot->Expand(schedule, wrong_context, altered));
    auto wrong_manifest{announcement};
    wrong_manifest.quorum_context_hash.begin()[0] ^= 1;
    BOOST_CHECK(!warm_snapshot->Covers(wrong_manifest));

    // A different witness for the same logical ID can require a different member.
    auto different_signers{announcement};
    auto& bitmap{different_signers.signer_bitmaps[last_slot]};
    size_t uncached{0};
    while (uncached < QUORUM_SIZE && IsQuorumMemberSet(bitmap, uncached)) ++uncached;
    BOOST_REQUIRE_LT(uncached, QUORUM_SIZE);
    bitmap[last_signer.member_index / 8] ^= uint8_t{1} << (last_signer.member_index % 8);
    SetQuorumMember(bitmap, uncached);
    different_signers.witness_id = NonNullHash(987'002);
    BOOST_REQUIRE(different_signers.IsStructurallyValid());
    BOOST_CHECK(!warm_snapshot->Covers(different_signers));

    DataStream stream;
    stream << *compact;
    auto wire{ReadCompactFinalChainLock(stream, stream.size(), full.signer_bitmaps)};
    BOOST_REQUIRE(warm_snapshot->Expand(schedule, wire, altered));
    BOOST_CHECK(altered == full);
    BOOST_CHECK(altered.GetWitnessId(fixture.genesis_hash) == full.GetWitnessId(fixture.genesis_hash));

    BOOST_CHECK(receiver.Availability().pair_members == ChainLockSignerBitmaps{});
    receiver.RememberVerifiedCertificate(full, context);
    const auto paired_snapshot{receiver.Snapshot(&announcement, &schedule)};
    BOOST_REQUIRE(paired_snapshot);
    BOOST_CHECK(paired_snapshot->NeededSiblings(full.signer_bitmaps) == ChainLockSignerBitmaps{});
    const auto body_only{CompactFinalChainLock::FromFull(full)};
    BOOST_REQUIRE(body_only);
    BOOST_REQUIRE(paired_snapshot->Expand(schedule, *body_only, altered));
    BOOST_CHECK(altered == full);

    auto bad_sibling{wire};
    bad_sibling.siblings.front().back() ^= 1;
    BOOST_REQUIRE(warm_snapshot->Expand(schedule, bad_sibling, altered));
    BOOST_CHECK(altered.GetWitnessId(fixture.genesis_hash) != announcement.witness_id);
    auto sibling_checks{PrepareFinalChainLockVerification(altered, context)};
    BOOST_REQUIRE(sibling_checks);
    BOOST_CHECK(!sibling_checks->checks.front()());
    wire.signatures.front().back() ^= 1;
    BOOST_REQUIRE(warm_snapshot->Expand(schedule, wire, altered));
    auto body_checks{PrepareFinalChainLockVerification(altered, context)};
    BOOST_REQUIRE(body_checks);
    BOOST_CHECK(!body_checks->checks.front()());
    BOOST_CHECK(altered.GetLogicalId(fixture.genesis_hash) == full.GetLogicalId(fixture.genesis_hash));
    BOOST_CHECK(altered.GetWitnessId(fixture.genesis_hash) != full.GetWitnessId(fixture.genesis_hash));
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_chainlock_integration_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(full_dimension_builder_collector_wire_and_verifier)
{
    auto fixture{MakeFullDimensionFixture()};
    BOOST_REQUIRE(fixture);
    BOOST_TEST_MESSAGE("PQ integration initial fixture: complete");
    BOOST_REQUIRE(fixture->rosters);
    BOOST_REQUIRE_EQUAL(fixture->shares.size(), FINAL_SIGNATURE_COUNT);

    ShareCollectionError collection_error{ShareCollectionError::NONE};
    ChainLockVerificationError context_error{
        ChainLockVerificationError::NONE};
    auto roster_set{VerifiedRosterSet::Create(
        fixture->genesis_hash, fixture->rosters, &context_error)};
    BOOST_REQUIRE(roster_set);
    auto prepared_context{PreparedChainLockContext::Create(
        fixture->config.schedule, fixture->statement, roster_set,
        fixture->authorization, &context_error)};
    BOOST_REQUIRE(prepared_context);
    auto collector{ChainLockCollector::Create(
        std::move(prepared_context), &collection_error)};
    BOOST_REQUIRE(collector);
    BOOST_CHECK(collection_error == ShareCollectionError::NONE);
    const auto collector_context{collector->GetPreparedContext()};
    BOOST_REQUIRE(collector_context);

    // Deliver every non-completing share in reverse order so finalization must
    // derive canonical slot/member order rather than preserving arrival order.
    for (std::size_t arrival{FINAL_SIGNATURE_COUNT - 1}; arrival > 0;
         --arrival) {
        const std::size_t index{arrival - 1};
        BOOST_REQUIRE(
            collector->AddVerifiedShare(
                fixture->shares[index], &collection_error) ==
            ShareCollectionResult::ACCEPTED);
        BOOST_REQUIRE(collection_error == ShareCollectionError::NONE);
    }
    BOOST_CHECK(!collector->IsComplete());
    BOOST_CHECK(!collector->FinalizeCollection());
    const auto incomplete_counts{collector->ShareCounts()};
    BOOST_CHECK_EQUAL(incomplete_counts[0], QUORUM_THRESHOLD);
    BOOST_CHECK_EQUAL(incomplete_counts[1], QUORUM_THRESHOLD);
    BOOST_CHECK_EQUAL(incomplete_counts[2], QUORUM_THRESHOLD - 1);
    BOOST_CHECK_EQUAL(incomplete_counts[3], 0U);

    BOOST_REQUIRE(
        collector->AddVerifiedShare(
            fixture->shares.back(), &collection_error) ==
        ShareCollectionResult::ACCEPTED);
    BOOST_REQUIRE(collection_error == ShareCollectionError::NONE);
    BOOST_REQUIRE(collector->IsComplete());

    const auto collected_final{collector->FinalizeCollection()};
    BOOST_REQUIRE(collected_final);
    const auto* final{&collected_final->Certificate()};
    BOOST_CHECK(collected_final->ContextPtr() == collector_context);
    BOOST_CHECK(
        llmq::SelectFinalChainLockVerificationPath(
            collected_final.get(), &collected_final->Certificate(),
            fixture->genesis_hash, fixture->config.schedule,
            collector_context->RosterSetPtr(), AUTHORIZATION_MASK,
            /*local_live_admission=*/true,
            /*admission_generation_current=*/true,
            /*collector_generation_current=*/true) ==
        llmq::FinalChainLockVerificationPath::COLLECTED);
    BOOST_REQUIRE(final->IsStructurallyValid());
    BOOST_CHECK_EQUAL(final->selected_quorum_mask, 0b0111);
    BOOST_CHECK_EQUAL(final->signatures.size(), FINAL_SIGNATURE_COUNT);
    for (std::size_t slot{0}; slot < REQUIRED_QUORUMS; ++slot) {
        BOOST_CHECK_EQUAL(
            CountSet(final->signer_bitmaps[slot]), QUORUM_THRESHOLD);
    }
    BOOST_CHECK_EQUAL(CountSet(final->signer_bitmaps[3]), 0U);
    for (std::size_t index{0}; index < FINAL_SIGNATURE_COUNT; ++index) {
        BOOST_CHECK(
            final->signatures[index] ==
            fixture->shares[index].authenticated_signature);
    }

    DataStream encoded;
    encoded << *final;
    BOOST_REQUIRE_EQUAL(encoded.size(), FinalChainLock::WIRE_SIZE);
    auto decoded{ReadFinalChainLock(encoded, FinalChainLock::WIRE_SIZE)};
    BOOST_CHECK(encoded.empty());
    BOOST_CHECK(decoded == *final);

    const auto retained_certificate{
        std::make_shared<const FinalChainLock>(decoded)};
    VerifiedRosterAuthorizationBaseView retained{
        /*state_revision=*/1,
        FinalChainLockRecordMetadata{
            decoded.GetLogicalId(fixture->genesis_hash),
            decoded.GetWitnessId(fixture->genesis_hash),
            decoded.statement},
        retained_certificate, collector_context};
    BOOST_CHECK(llmq::CanReuseRetainedChainLockVerification(
        retained, decoded, *collector_context,
        fixture->genesis_hash, fixture->config.schedule));

    auto wrong_witness{retained};
    wrong_witness.metadata.witness_id = NonNullHash(900'010);
    BOOST_CHECK(!llmq::CanReuseRetainedChainLockVerification(
        wrong_witness, decoded, *collector_context,
        fixture->genesis_hash, fixture->config.schedule));

    const auto changed_mask_context{
        ChainLockStoreTestContextFactory::Create(
            fixture->config.schedule, decoded.statement,
            collector_context->RosterSetPtr(), /*authorization_mask=*/0b1111)};
    BOOST_REQUIRE(changed_mask_context);
    BOOST_CHECK(!llmq::CanReuseRetainedChainLockVerification(
        retained, decoded, *changed_mask_context,
        fixture->genesis_hash, fixture->config.schedule));

    const auto changed_roster_context{
        ChainLockStoreTestContextFactory::Create(
            fixture->config.schedule, decoded.statement,
            ChainLockStoreTestContextFactory::CreateRosterSet(
                fixture->genesis_hash), AUTHORIZATION_MASK)};
    BOOST_REQUIRE(changed_roster_context);
    BOOST_CHECK(!llmq::CanReuseRetainedChainLockVerification(
        retained, decoded, *changed_roster_context,
        fixture->genesis_hash, fixture->config.schedule));

    auto changed_certificate{decoded};
    changed_certificate.signatures.front().body.front() ^= uint8_t{1};
    BOOST_CHECK(!llmq::CanReuseRetainedChainLockVerification(
        retained, changed_certificate, *collector_context,
        fixture->genesis_hash, fixture->config.schedule));

    const auto full_path = [&](const FinalChainLock* certificate,
                               const uint256& genesis_hash,
                               const ChainLockScheduleConfig& schedule,
                               const VerifiedRosterSetPtr& roster_set,
                               uint8_t authorization_mask,
                               bool local_live_admission,
                               bool admission_generation_current,
                               bool collector_generation_current) {
        return llmq::SelectFinalChainLockVerificationPath(
                   collected_final.get(), certificate, genesis_hash,
                   schedule, roster_set, authorization_mask,
                   local_live_admission, admission_generation_current,
                   collector_generation_current) ==
            llmq::FinalChainLockVerificationPath::FULL;
    };
    BOOST_CHECK(full_path(
        &decoded, fixture->genesis_hash, fixture->config.schedule,
        collector_context->RosterSetPtr(), AUTHORIZATION_MASK,
        true, true, true));
    BOOST_CHECK(full_path(
        &collected_final->Certificate(), NonNullHash(900'001),
        fixture->config.schedule, collector_context->RosterSetPtr(),
        AUTHORIZATION_MASK, true, true, true));
    auto different_schedule{fixture->config.schedule};
    ++different_schedule.epoch_origin;
    BOOST_CHECK(full_path(
        &collected_final->Certificate(), fixture->genesis_hash,
        different_schedule, collector_context->RosterSetPtr(),
        AUTHORIZATION_MASK, true, true, true));
    ChainLockVerificationError detached_error{
        ChainLockVerificationError::NONE};
    const auto detached_roster_set{VerifiedRosterSet::Create(
        fixture->genesis_hash, collector_context->RostersPtr(),
        &detached_error)};
    BOOST_REQUIRE(detached_roster_set);
    BOOST_CHECK(detached_error == ChainLockVerificationError::NONE);
    BOOST_CHECK(detached_roster_set != collector_context->RosterSetPtr());
    BOOST_CHECK(full_path(
        &collected_final->Certificate(), fixture->genesis_hash,
        fixture->config.schedule, detached_roster_set,
        AUTHORIZATION_MASK, true, true, true));
    BOOST_CHECK(full_path(
        &collected_final->Certificate(), fixture->genesis_hash,
        fixture->config.schedule, collector_context->RosterSetPtr(),
        0b1111, true, true, true));
    BOOST_CHECK(full_path(
        &collected_final->Certificate(), fixture->genesis_hash,
        fixture->config.schedule, collector_context->RosterSetPtr(),
        AUTHORIZATION_MASK, false, true, true));
    BOOST_CHECK(full_path(
        &collected_final->Certificate(), fixture->genesis_hash,
        fixture->config.schedule, collector_context->RosterSetPtr(),
        AUTHORIZATION_MASK, true, false, true));
    BOOST_CHECK(full_path(
        &collected_final->Certificate(), fixture->genesis_hash,
        fixture->config.schedule, collector_context->RosterSetPtr(),
        AUTHORIZATION_MASK, true, true, false));

    ChainLockVerificationError verification_error{
        ChainLockVerificationError::NONE};
    ChainLockVerifier verifier{/*worker_threads=*/TestWorkerCount()};
    auto prepared_final{PrepareFinalChainLockVerification(
        decoded, *collector_context, &verification_error)};
    BOOST_REQUIRE(prepared_final);
    BOOST_TEST_MESSAGE("PQ integration ChainLock verification: valid then corrupted certificate");
    BOOST_CHECK(verifier.VerifyChecks(std::move(prepared_final->checks)));
    BOOST_CHECK(verification_error == ChainLockVerificationError::NONE);
    ChainLockRelayCache receiver_cache;
    FinalChainLock corrupted;
    CheckCompactRelay(*fixture, roster_set, decoded, *collector_context, receiver_cache, corrupted);
    const auto requested_snapshot{receiver_cache.Snapshot()};
    BOOST_REQUIRE(requested_snapshot);
    const auto warm_availability{requested_snapshot->Availability()};
    const auto first_member{fixture->shares.front().transcript.member_index};
    const auto old_id{warm_availability.roster_ids.front()};
    const auto stale_descriptor{receiver_cache.Get(old_id, first_member)};
    BOOST_REQUIRE(stale_descriptor);
    receiver_cache.SetRosters(detached_roster_set);
    BOOST_CHECK(receiver_cache.Availability() == warm_availability);
    BOOST_CHECK(full_path(
        &corrupted, fixture->genesis_hash, fixture->config.schedule,
        collector_context->RosterSetPtr(), AUTHORIZATION_MASK,
        true, true, true));
    verification_error = ChainLockVerificationError::NONE;
    auto prepared_corrupted{PrepareFinalChainLockVerification(
        corrupted, *collector_context, &verification_error)};
    BOOST_REQUIRE(prepared_corrupted);
    BOOST_CHECK(!verifier.VerifyChecks(
        std::move(prepared_corrupted->checks)));

    const auto expected_audit_schedule{BuildPaymentAuditEpochSchedule(
        PaymentAuditScheduleConfig{
            fixture->config.schedule,
            BTCCScheduleConfig{.candidate_origin = BTCC_CANDIDATE_ORIGIN}},
        (*fixture->rosters)[REQUIRED_QUORUMS - 1].descriptor.epoch)};
    BOOST_REQUIRE(expected_audit_schedule);
    BOOST_REQUIRE_EQUAL(
        expected_audit_schedule->seal_height, final->statement.height);
    const auto audit_statement{
        BuildPaymentAuditStatement(*fixture, *final)};
    BOOST_REQUIRE(audit_statement);
    std::vector<PaymentAuditShare> audit_shares;
    BOOST_REQUIRE(BuildAndSignPaymentAuditShares(
        *fixture, *audit_statement, audit_shares));
    BOOST_REQUIRE_EQUAL(audit_shares.size(),
                        PAYMENT_AUDIT_SIGNATURE_COUNT);

    const PaymentAuditScheduleConfig audit_config{
        fixture->config.schedule,
        BTCCScheduleConfig{.candidate_origin = BTCC_CANDIDATE_ORIGIN}};
    PaymentAuditVerificationError audit_context_error{
        PaymentAuditVerificationError::NONE};
    auto prepared_audit_context{PreparedPaymentAuditContext::Create(
        audit_config, *audit_statement, *final,
        collector_context->RosterSetPtr(), fixture->authorization,
        &audit_context_error)};
    BOOST_REQUIRE(prepared_audit_context);
    auto audit_collector{PaymentAuditCollector::Create(
        std::move(prepared_audit_context), &collection_error)};
    BOOST_REQUIRE(audit_collector);
    BOOST_CHECK(collection_error == ShareCollectionError::NONE);
    const auto audit_collector_context{
        audit_collector->GetPreparedContext()};
    BOOST_REQUIRE(audit_collector_context);
    for (std::size_t arrival{PAYMENT_AUDIT_SIGNATURE_COUNT - 1};
         arrival > 0; --arrival) {
        const std::size_t index{arrival - 1};
        BOOST_REQUIRE(
            audit_collector->AddVerifiedShare(
                audit_shares[index], &collection_error) ==
            ShareCollectionResult::ACCEPTED);
        BOOST_REQUIRE(collection_error == ShareCollectionError::NONE);
    }
    BOOST_CHECK(!audit_collector->IsComplete());
    BOOST_CHECK(!audit_collector->FinalizeCollection());
    const auto incomplete_audit_counts{audit_collector->ShareCounts()};
    BOOST_CHECK_EQUAL(incomplete_audit_counts[0], QUORUM_THRESHOLD);
    BOOST_CHECK_EQUAL(incomplete_audit_counts[1], QUORUM_THRESHOLD);
    BOOST_CHECK_EQUAL(incomplete_audit_counts[2],
                      QUORUM_THRESHOLD - 1);
    BOOST_CHECK_EQUAL(incomplete_audit_counts[3], 0U);

    auto final_audit_reservation{
        audit_collector->ReserveShareVerification(
            audit_shares.back(), &collection_error)};
    BOOST_REQUIRE(final_audit_reservation);
    BOOST_REQUIRE(collection_error == ShareCollectionError::NONE);
    BOOST_CHECK(!audit_collector->IsComplete());
    BOOST_CHECK(!audit_collector->FinalizeCollection());
    PaymentAuditCollector::VerifyReservedShare(*final_audit_reservation);
    BOOST_CHECK(!audit_collector->IsComplete());
    BOOST_CHECK(!audit_collector->FinalizeCollection());
    BOOST_REQUIRE(audit_collector->CompleteShareVerification(
                      std::move(*final_audit_reservation),
                      &collection_error) ==
                  ShareCollectionResult::ACCEPTED);
    BOOST_REQUIRE(collection_error == ShareCollectionError::NONE);
    const auto collected_audit{audit_collector->FinalizeCollection()};
    BOOST_REQUIRE(collected_audit);
    const auto* final_audit{&collected_audit->Certificate()};
    BOOST_CHECK(collected_audit->ContextPtr() == audit_collector_context);
    const PaymentAuditScheduleConfig audit_schedule{
        fixture->config.schedule,
        BTCCScheduleConfig{.candidate_origin = BTCC_CANDIDATE_ORIGIN}};
    BOOST_CHECK(
        llmq::SelectFinalPaymentAuditVerificationPath(
            collected_audit.get(), &collected_audit->Certificate(),
            fixture->genesis_hash, audit_schedule,
            audit_collector_context->RosterSetPtr(), AUTHORIZATION_MASK,
            /*local_live_admission=*/true,
            /*admission_generation_current=*/true,
            /*runtime_generation_current=*/true,
            /*roster_source_generation_current=*/true) ==
        llmq::FinalPaymentAuditVerificationPath::COLLECTED);
    BOOST_CHECK(llmq::IsPaymentAuditVerificationPathAuthorized(
        /*local_certificate=*/true,
        llmq::FinalPaymentAuditVerificationPath::COLLECTED));
    const auto stale_local_path{
        llmq::SelectFinalPaymentAuditVerificationPath(
            collected_audit.get(), &collected_audit->Certificate(),
            fixture->genesis_hash, audit_schedule,
            audit_collector_context->RosterSetPtr(), AUTHORIZATION_MASK,
            /*local_live_admission=*/true,
            /*admission_generation_current=*/true,
            /*runtime_generation_current=*/false,
            /*roster_source_generation_current=*/true)};
    BOOST_CHECK(stale_local_path ==
                llmq::FinalPaymentAuditVerificationPath::FULL);
    BOOST_CHECK(!llmq::IsPaymentAuditVerificationPathAuthorized(
        /*local_certificate=*/true, stale_local_path));
    BOOST_CHECK(llmq::IsPaymentAuditVerificationPathAuthorized(
        /*local_certificate=*/false, stale_local_path));
    BOOST_REQUIRE(final_audit->IsStructurallyValid());
    BOOST_CHECK_EQUAL(final_audit->selected_quorum_mask, 0b0111);
    BOOST_CHECK_EQUAL(final_audit->report_witnesses.size(),
                      PAYMENT_AUDIT_SIGNATURE_COUNT);

    DataStream encoded_audit;
    encoded_audit << *final_audit;
    BOOST_REQUIRE_EQUAL(encoded_audit.size(),
                        FinalPaymentAudit::WIRE_SIZE);
    FinalPaymentAudit decoded_audit;
    encoded_audit >> decoded_audit;
    BOOST_CHECK(encoded_audit.empty());
    BOOST_CHECK(decoded_audit == *final_audit);

    const auto full_audit_path = [&](
                                     const FinalPaymentAudit* certificate,
                                     const uint256& genesis_hash,
                                     const PaymentAuditScheduleConfig& schedule,
                                     const VerifiedRosterSetPtr& roster_set,
                                     uint8_t authorization_mask,
                                     bool local_live_admission,
                                     bool admission_generation_current,
                                     bool runtime_generation_current,
                                     bool roster_source_generation_current) {
        return llmq::SelectFinalPaymentAuditVerificationPath(
                   collected_audit.get(), certificate, genesis_hash,
                   schedule, roster_set, authorization_mask,
                   local_live_admission, admission_generation_current,
                   runtime_generation_current,
                   roster_source_generation_current) ==
               llmq::FinalPaymentAuditVerificationPath::FULL;
    };
    BOOST_CHECK(full_audit_path(
        &decoded_audit, fixture->genesis_hash, audit_schedule,
        audit_collector_context->RosterSetPtr(), AUTHORIZATION_MASK,
        true, true, true, true));
    BOOST_CHECK(full_audit_path(
        &collected_audit->Certificate(), NonNullHash(900'002),
        audit_schedule, audit_collector_context->RosterSetPtr(),
        AUTHORIZATION_MASK, true, true, true, true));
    auto different_audit_schedule{audit_schedule};
    ++different_audit_schedule.btcc.candidate_origin;
    BOOST_CHECK(full_audit_path(
        &collected_audit->Certificate(), fixture->genesis_hash,
        different_audit_schedule,
        audit_collector_context->RosterSetPtr(), AUTHORIZATION_MASK,
        true, true, true, true));
    ChainLockVerificationError detached_audit_error{
        ChainLockVerificationError::NONE};
    const auto detached_audit_roster_set{VerifiedRosterSet::Create(
        fixture->genesis_hash, audit_collector_context->RostersPtr(),
        &detached_audit_error)};
    BOOST_REQUIRE(detached_audit_roster_set);
    BOOST_CHECK(detached_audit_error ==
                ChainLockVerificationError::NONE);
    BOOST_CHECK(detached_audit_roster_set !=
                audit_collector_context->RosterSetPtr());
    BOOST_CHECK(full_audit_path(
        &collected_audit->Certificate(), fixture->genesis_hash,
        audit_schedule, detached_audit_roster_set, AUTHORIZATION_MASK,
        true, true, true, true));
    BOOST_CHECK(full_audit_path(
        &collected_audit->Certificate(), fixture->genesis_hash,
        audit_schedule, audit_collector_context->RosterSetPtr(), 0b1111,
        true, true, true, true));
    BOOST_CHECK(full_audit_path(
        &collected_audit->Certificate(), fixture->genesis_hash,
        audit_schedule, audit_collector_context->RosterSetPtr(),
        AUTHORIZATION_MASK, false, true, true, true));
    BOOST_CHECK(full_audit_path(
        &collected_audit->Certificate(), fixture->genesis_hash,
        audit_schedule, audit_collector_context->RosterSetPtr(),
        AUTHORIZATION_MASK, true, false, true, true));
    BOOST_CHECK(full_audit_path(
        &collected_audit->Certificate(), fixture->genesis_hash,
        audit_schedule, audit_collector_context->RosterSetPtr(),
        AUTHORIZATION_MASK, true, true, false, true));
    BOOST_CHECK(full_audit_path(
        &collected_audit->Certificate(), fixture->genesis_hash,
        audit_schedule, audit_collector_context->RosterSetPtr(),
        AUTHORIZATION_MASK, true, true, true, false));

    PaymentAuditVerificationError audit_error{
        PaymentAuditVerificationError::INVALID_ARGUMENT};
    auto prepared_audit{PrepareFinalPaymentAuditVerification(
        audit_schedule, decoded_audit,
        audit_collector_context->RosterSetPtr(), fixture->authorization,
        &audit_error)};
    BOOST_REQUIRE(prepared_audit);
    BOOST_TEST_MESSAGE("PQ integration payment audit verification: valid then corrupted certificate");
    BOOST_CHECK(verifier.VerifyChecks(std::move(prepared_audit->checks)));
    BOOST_CHECK(audit_error == PaymentAuditVerificationError::NONE);
    auto corrupted_audit{decoded_audit};
    corrupted_audit.report_witnesses.front()
        .authenticated_signature.body.front() ^= uint8_t{1};
    BOOST_CHECK(full_audit_path(
        &corrupted_audit, fixture->genesis_hash, audit_schedule,
        audit_collector_context->RosterSetPtr(), AUTHORIZATION_MASK,
        true, true, true, true));
    audit_error = PaymentAuditVerificationError::NONE;
    auto prepared_corrupted_audit{PrepareFinalPaymentAuditVerification(
        audit_schedule, corrupted_audit,
        audit_collector_context->RosterSetPtr(), fixture->authorization,
        &audit_error)};
    BOOST_REQUIRE(prepared_corrupted_audit);
    BOOST_CHECK(!verifier.VerifyChecks(
        std::move(prepared_corrupted_audit->checks)));

    // Reuse the expensive keys already generated above. A later first winner
    // uses epochs 4..7, so only epochs 5..7 need new keys. This exercises the
    // real 801-signature wire/verifier path without another full fixture run.
    constexpr int32_t LATER_INITIALIZATION_TARGET{3465};
    constexpr int32_t ACTIVATION_PREDECESSOR{BTCC_CANDIDATE_ORIGIN - 1};
    BOOST_REQUIRE(GenerateMemberKeys(*fixture, 2 * ACTIVE_QUORUMS));
    fixture->chain = std::make_unique<IndexChain>(LATER_INITIALIZATION_TARGET);
    BOOST_REQUIRE(BuildRostersAndStatement(*fixture, /*initialize=*/true));
    BOOST_CHECK_EQUAL(fixture->statement.height, LATER_INITIALIZATION_TARGET);
    BOOST_CHECK_EQUAL(fixture->statement.previous_chainlock_height, ACTIVATION_PREDECESSOR);
    BOOST_CHECK(fixture->statement.roster_authorization_base.IsNull());
    BOOST_CHECK(fixture->statement.btcc_receipt_state == BTCCReceiptState{});
    BOOST_CHECK_EQUAL(fixture->rosters->front().descriptor.epoch, 4U);
    BOOST_CHECK_EQUAL(fixture->rosters->back().descriptor.epoch, 7U);
    BOOST_REQUIRE(BuildAndSignShares(*fixture));
    auto later_roster_set{VerifiedRosterSet::Create(
        fixture->genesis_hash, fixture->rosters, &context_error)};
    BOOST_REQUIRE(later_roster_set);
    // Shift the original four-epoch window by one. Three identical rosters move slots.
    auto shifted{std::make_shared<FrozenQuorumRosters>()};
    std::copy(roster_set->Rosters().begin() + 1, roster_set->Rosters().end(), shifted->begin());
    shifted->back() = later_roster_set->Rosters()[1];
    const auto shifted_roster_set{VerifiedRosterSet::Create(fixture->genesis_hash, shifted, &context_error)};
    BOOST_REQUIRE(shifted_roster_set);
    receiver_cache.SetRosters(shifted_roster_set);
    const auto shifted_availability{receiver_cache.Availability()};
    for (std::size_t slot{0}; slot + 1 < ACTIVE_QUORUMS; ++slot) {
        BOOST_CHECK(shifted_availability.roster_ids[slot] == warm_availability.roster_ids[slot + 1]);
        BOOST_CHECK(shifted_availability.members[slot] == warm_availability.members[slot + 1]);
    }
    BOOST_CHECK_EQUAL(CountSet(shifted_availability.members.back()), 0U);
    receiver_cache.SetRosters(later_roster_set);
    const auto later_snapshot{receiver_cache.Snapshot()};
    BOOST_REQUIRE(later_snapshot);
    const auto delayed_response{CompactFinalChainLock::FromFull(decoded, requested_snapshot->NeededSiblings(decoded.signer_bitmaps))};
    BOOST_REQUIRE(delayed_response);
    FinalChainLock restored;
    BOOST_CHECK(!later_snapshot->Expand(fixture->config.schedule, *delayed_response, restored));
    BOOST_CHECK(!receiver_cache.Get(old_id, first_member));
    BOOST_CHECK(receiver_cache.Accept(old_id, first_member, *stale_descriptor) == RelayDescriptorAdmission::INACTIVE);
    const auto old_announcement{ChainLockAnnouncement::FromFull(
        decoded, decoded.GetLogicalId(fixture->genesis_hash), decoded.GetWitnessId(fixture->genesis_hash))};
    BOOST_CHECK(!later_snapshot->Covers(old_announcement));
    BOOST_CHECK(requested_snapshot->Covers(old_announcement));
    receiver_cache.SetRosters(nullptr);
    BOOST_CHECK(!receiver_cache.Snapshot());
    BOOST_CHECK(receiver_cache.Availability() == ChainLockRelayAvailability{});
    BOOST_CHECK(requested_snapshot->Availability() == warm_availability);
    BOOST_REQUIRE(requested_snapshot->Expand(fixture->config.schedule, *delayed_response, restored));
    BOOST_CHECK(restored == decoded);
    BOOST_CHECK(restored.GetWitnessId(fixture->genesis_hash) == decoded.GetWitnessId(fixture->genesis_hash));
    auto later_context{PreparedChainLockContext::Create(
        fixture->config.schedule, fixture->statement, later_roster_set,
        fixture->authorization, &context_error)};
    BOOST_REQUIRE(later_context);
    BOOST_CHECK_EQUAL(later_context->AuthorizationMask(), 0b1111);
    auto later_collector{ChainLockCollector::Create(later_context, &collection_error)};
    BOOST_REQUIRE(later_collector);
    for (std::size_t index{0}; index < fixture->shares.size(); ++index) {
        BOOST_REQUIRE(later_collector->AddVerifiedShare(
            fixture->shares[index], &collection_error) == ShareCollectionResult::ACCEPTED);
        BOOST_CHECK_EQUAL(later_collector->IsComplete(), index + 1 == FINAL_SIGNATURE_COUNT);
    }
    const auto later_collected{later_collector->FinalizeCollection()};
    BOOST_REQUIRE(later_collected);
    DataStream later_encoded;
    later_encoded << later_collected->Certificate();
    BOOST_REQUIRE_EQUAL(later_encoded.size(), FinalChainLock::WIRE_SIZE);
    const auto later_decoded{ReadFinalChainLock(later_encoded, FinalChainLock::WIRE_SIZE)};
    BOOST_CHECK(later_encoded.empty());
    BOOST_CHECK_EQUAL(later_decoded.signatures.size(), FINAL_SIGNATURE_COUNT);
    BOOST_CHECK(later_decoded == later_collected->Certificate());

    // Independent receivers rebuild the frozen rosters and authorization;
    // neither gets the collector's verified capability or signature cache.
    BOOST_TEST_MESSAGE("PQ integration initialization receiver verification: 2 receivers");
    for (unsigned receiver{0}; receiver < 2; ++receiver) {
        BOOST_REQUIRE(BuildRostersAndStatement(*fixture, /*initialize=*/true));
        BOOST_CHECK(fixture->statement == later_decoded.statement);
        const auto receiver_rosters{VerifiedRosterSet::Create(
            fixture->genesis_hash, fixture->rosters, &context_error)};
        BOOST_REQUIRE(receiver_rosters);
        const auto receiver_context{PreparedChainLockContext::Create(
            fixture->config.schedule, later_decoded.statement, receiver_rosters,
            fixture->authorization, &context_error)};
        BOOST_REQUIRE(receiver_context);
        auto prepared_later{PrepareFinalChainLockVerification(
            later_decoded, *receiver_context, &verification_error)};
        BOOST_REQUIRE(prepared_later);
        ChainLockVerifier receiver_verifier{TestWorkerCount()};
        BOOST_CHECK(receiver_verifier.VerifyChecks(std::move(prepared_later->checks)));
    }
    BOOST_TEST_MESSAGE("PQ integration full-dimension scenario: complete");
}

BOOST_AUTO_TEST_SUITE_END()
