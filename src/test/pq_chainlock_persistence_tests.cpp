// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_chainlock_persistence.h>
#include <llmq/pq_roster_beacon.h>
#include <test/pq_test_util.h>

#include <chain.h>
#include <chainparams.h>
#include <hash.h>
#include <node/blockstorage.h>
#include <test/util/setup_common.h>
#include <util/signalinterrupt.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <boost/test/unit_test.hpp>

using namespace llmq::pq;

namespace llmq::pq {

class HistoricalSyncBoundaryPersistenceTestAccess {
public:
    static bool Persist(
        PQChainLockPersistence& persistence, const FinalChainLock& chainlock,
        const PreparedChainLockContextPtr& context,
        const HistoricalSyncBoundary& boundary, uint64_t revision,
        const std::optional<FinalChainLockRecordMetadata>& covering = std::nullopt,
        ChainLockPersistenceError* error = nullptr)
    {
        return persistence.PersistHistoricalSyncBoundary(
            chainlock, context, boundary, revision, covering, nullptr, error);
    }

    static bool Invalidate(PQChainLockPersistence& persistence,
                           const uint256& identity, uint64_t revision,
                           ChainLockPersistenceError* error = nullptr)
    {
        return persistence.InvalidateHistoricalSyncBoundary(identity, revision, error);
    }

    static bool PersistBootstrap(
        PQChainLockPersistence& persistence, const FinalChainLock& chainlock,
        const PreparedChainLockContextPtr& context,
        const HistoricalSyncBoundary& boundary, uint64_t revision,
        ChainLockPersistenceError* error = nullptr,
        RecoveryUniverseCapsulePtr recovery_universe = nullptr)
    {
        return persistence.PersistHistoricalSyncBootstrap(chainlock, context,
            boundary, revision, std::move(recovery_universe), error);
    }

    static bool InvalidateBootstrap(PQChainLockPersistence& persistence,
                                   const uint256& identity, uint64_t revision,
                                   ChainLockPersistenceError* error = nullptr)
    {
        return persistence.InvalidateHistoricalSyncBootstrap(identity, revision, error);
    }

    static bool RetireBootstrap(PQChainLockPersistence& persistence,
                                const uint256& identity, uint64_t revision,
                                const FinalChainLockRecordMetadata& covering,
                                ChainLockPersistenceError* error = nullptr)
    {
        return persistence.RetireCoveredHistoricalSyncBootstrap(identity, revision, covering, error);
    }

    static void FailNextHistoricalWrite(PQChainLockPersistence& persistence)
    {
        persistence.FailNextHistoricalSyncWriteForTesting();
    }

    static VerifiedHistoricalSyncSuccessor SuccessorProof(
        HistoricalSyncBoundary boundary, uint256 candidate_logical_id,
        std::optional<RosterRecoveryPrecommit> precommit, uint64_t revision,
        uint256 bootstrap_identity = {}, std::array<uint256, 2> covered_serving = {})
    {
        return VerifiedHistoricalSyncSuccessor{
            std::move(boundary), std::move(candidate_logical_id),
            std::move(precommit), revision, std::move(bootstrap_identity), std::move(covered_serving)};
    }

    static bool PersistSuccessor(
        PQChainLockPersistence& persistence, const FinalChainLock& chainlock,
        const PreparedChainLockContextPtr& context,
        const VerifiedHistoricalSyncSuccessor& proof,
        ChainLockPersistenceError* error = nullptr,
        bool catchup = true,
        const std::optional<BTCCCursorReconciliationProof>& reconciliation = std::nullopt)
    {
        return persistence.PersistBestAfterHistoricalSync(chainlock, context, proof,
            error, std::nullopt, nullptr, reconciliation, std::nullopt, nullptr, catchup);
    }
};

class PaymentAuditSealContextCapsuleTestAccess {
public:
    static PaymentAuditSealContextCapsule Make(
        const uint256& genesis_hash,
        const ChainLockFinalityStoreConfig& config,
        uint32_t epoch,
        const FinalChainLock& seal,
        uint8_t authorization_mask)
    {
        const PaymentAuditScheduleConfig schedule_config{
            config.chainlock_schedule, config.btcc_schedule};
        const auto schedule{
            BuildPaymentAuditEpochSchedule(schedule_config, epoch)};
        BOOST_REQUIRE(schedule);
        BOOST_REQUIRE_EQUAL(schedule->seal_height,
                            seal.statement.height);
        PaymentAuditSealContextCapsule capsule{
            epoch, schedule->carrier_end_height_exclusive,
            FinalChainLockRecordMetadata{
                seal.GetLogicalId(genesis_hash),
                seal.GetWitnessId(genesis_hash), seal.statement},
            authorization_mask};
        BOOST_REQUIRE(capsule.IsInternallyConsistent(
            genesis_hash, config));
        return capsule;
    }
};

} // namespace llmq::pq

namespace {

uint256 NonNullHash(uint64_t value)
{
    uint256 hash;
    for (std::size_t byte{0}; byte < sizeof(value); ++byte) {
        hash.begin()[byte] = static_cast<uint8_t>(value >> (8 * byte));
    }
    if (hash.IsNull()) hash.begin()[0] = 1;
    return hash;
}

void SetFirstMembers(QuorumBitmap& bitmap, std::size_t count)
{
    for (std::size_t member{0}; member < count; ++member) {
        bitmap[member / 8] |=
            static_cast<uint8_t>(uint8_t{1} << (member % 8));
    }
}

PreparedChainLockContextPtr MakeStatementBoundDurableContext(
    const uint256& genesis_hash,
    const ChainLockScheduleConfig& schedule,
    FinalChainLock& chainlock)
{
    auto rosters{std::make_unique<FrozenQuorumRosters>()};
    std::array<QuorumDescriptor, ACTIVE_QUORUMS> descriptors;
    std::vector<test::AuthorizedEpochKey> signers;
    signers.reserve(FINAL_SIGNATURE_COUNT);
    for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        auto& roster{(*rosters)[slot]};
        auto& descriptor{roster.descriptor};
        descriptor.epoch = chainlock.statement.roster_beacons.active
                               .seeds[slot].epoch;
        descriptor.base_height = static_cast<int32_t>(slot + 1);
        descriptor.snapshot_height = static_cast<int32_t>(slot);
        descriptor.base_hash = NonNullHash(61'000 + slot);
        descriptor.snapshot_hash = NonNullHash(62'000 + slot);
        const auto beacon_hash{GetRosterBeaconCommitmentHash(
            genesis_hash,
            chainlock.statement.roster_beacons.active.seeds[slot])};
        BOOST_REQUIRE(beacon_hash);
        descriptor.roster_beacon_hash = *beacon_hash;
        descriptor.valid_count = QUORUM_MIN_VALID;
        SetFirstMembers(descriptor.valid_members, QUORUM_MIN_VALID);

        for (std::size_t member{0}; member < QUORUM_SIZE; ++member) {
            auto& frozen{roster.members[member]};
            frozen.pro_tx_hash = NonNullHash(
                63'000 + slot * QUORUM_SIZE + member);
            frozen.eligible = member < QUORUM_MIN_VALID;
            if (!frozen.eligible) continue;

            ChildPublicKey public_key{};
            const uint64_t identity{1 + slot * QUORUM_SIZE + member};
            public_key[0] = 0xc1;
            for (std::size_t byte{0}; byte < sizeof(identity); ++byte) {
                public_key[1 + byte] =
                    static_cast<uint8_t>(identity >> (8 * byte));
            }
            if (chainlock.SignatureOffset(slot, member).has_value()) {
                const auto leaf = ChainLockLeafIndex(schedule, descriptor.epoch, chainlock.statement.height);
                BOOST_REQUIRE(leaf);
                auto key = test::AuthorizedEpochKey::Create(genesis_hash, frozen.pro_tx_hash,
                    descriptor.epoch, identity);
                frozen.child_root = key.authorization.record;
                signers.emplace_back(std::move(key));
            } else {
                frozen.child_root = test::MakeSyntheticChildAuthorization(
                    genesis_hash, frozen.pro_tx_hash, descriptor.epoch, public_key, identity).record;
            }
        }
        descriptor.member_root =
            ComputeQuorumMemberRoot(genesis_hash, roster);
        descriptor.child_key_root =
            ComputeQuorumChildKeyRoot(genesis_hash, roster);
        descriptors[slot] = descriptor;
    }
    BOOST_REQUIRE_EQUAL(signers.size(), FINAL_SIGNATURE_COUNT);
    chainlock.statement.quorum_context_hash = GetQuorumContextHash(
        genesis_hash, chainlock.statement.height,
        chainlock.statement.block_hash, descriptors);
    std::size_t index = 0;
    for (const auto& roster : *rosters) {
        const auto slot = &roster - rosters->data();
        for (uint16_t member = 0; member < QUORUM_SIZE; ++member) {
            if (!chainlock.SignatureOffset(slot, member).has_value()) continue;
            const auto transcript = BuildChainLockShareTranscript(chainlock, roster.descriptor,
                member, roster.members[member].pro_tx_hash);
            chainlock.signatures[index] = signers.at(index).Sign(genesis_hash, roster, schedule, transcript);
            ++index;
        }
    }
    ChainLockVerificationError error{ChainLockVerificationError::NONE};
    auto roster_set{ChainLockStoreTestContextFactory::CreateCanonicalRosterSet(
        genesis_hash, FrozenQuorumRostersPtr{std::move(rosters)}, &error)};
    BOOST_REQUIRE(roster_set);
    return ChainLockStoreTestContextFactory::Create(
        schedule, chainlock.statement, std::move(roster_set),
        GetNormalRosterAuthorizationMask(chainlock.statement.roster_transition).value_or(0b1111));
}

RosterBeaconSeed MakeInitializationPendingSeed(
    uint32_t newest_epoch,
    uint64_t salt,
    int32_t anchor_height = 870)
{
    RosterBeaconSeed seed;
    seed.anchor_kind = RosterBeaconAnchorKind::NORMAL;
    seed.state = RosterBeaconState::PENDING;
    seed.epoch = newest_epoch;
    seed.anchor_cursor = BTCCursor{
        anchor_height, NonNullHash(700'000 + salt),
        NonNullHash(710'000 + salt)};
    seed.anchor_btc_height = 900'000 + static_cast<int32_t>(salt);
    BOOST_REQUIRE(seed.IsStructurallyValid());
    return seed;
}

RosterBeaconWindow MakeRecoveryWindow(
    const RecoveryRosterAuthoritySource& source,
    uint32_t newest_epoch)
{
    const auto window{MakeRecoveryRosterBeaconWindow(
        source, newest_epoch)};
    BOOST_REQUIRE(window);
    return *window;
}

RosterBeaconWindow MakeInitializationWindow(
    const RosterBeaconSeed& pending,
    uint64_t salt)
{
    BOOST_REQUIRE(pending.anchor_kind == RosterBeaconAnchorKind::NORMAL);
    BOOST_REQUIRE(pending.epoch >= ACTIVE_QUORUMS - 1);
    RosterBeaconWindow window;
    const uint256 future_hash{NonNullHash(720'000 + salt)};
    for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        auto& seed{window.active.seeds[slot]};
        seed = pending;
        seed.state = RosterBeaconState::READY;
        seed.epoch = pending.epoch - (ACTIVE_QUORUMS - 1) + slot;
        seed.future_btc_hash = future_hash;
    }
    window.active.recovery_authority_source.normal_beacon =
        window.active.seeds.back();
    window.next.epoch = pending.epoch + 1;
    BOOST_REQUIRE(IsInitialNormalRosterBeaconWindow(window));
    return window;
}

RosterBeaconWindow MakeNormalWindow()
{
    RosterBeaconWindow window;
    const auto pending{MakeInitializationPendingSeed(3, 900'000)};
    const uint256 future_hash{NonNullHash(1'620'001)};
    for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        auto& seed{window.active.seeds[slot]};
        seed = pending;
        seed.anchor_kind = RosterBeaconAnchorKind::NORMAL;
        seed.state = RosterBeaconState::READY;
        seed.epoch = slot;
        seed.future_btc_hash = future_hash;
    }
    window.active.recovery_authority_source.normal_beacon =
        window.active.seeds.back();
    window.next.epoch = ACTIVE_QUORUMS;
    BOOST_REQUIRE(window.IsStructurallyValid());
    return window;
}

RecoveryUniverseCapsulePtr MakePersistenceRecoveryUniverse(
    const uint256& genesis_hash,
    const RecoveryRosterAuthoritySource& source)
{
    if (source.IsNull() || !source.IsStructurallyValid()) return nullptr;
    std::vector<RecoveryUniverseMember> members;
    members.reserve(QUORUM_SIZE);
    for (std::size_t index{0}; index < QUORUM_SIZE; ++index) {
        members.push_back(RecoveryUniverseMember{
            NonNullHash(8'000'000 + index),
            NonNullHash(8'100'000 + index),
            COutPoint{NonNullHash(8'200'000 + index),
                      static_cast<uint32_t>(index)}});
    }
    std::sort(members.begin(), members.end(),
              [](const auto& left, const auto& right) {
                  return left.pro_tx_hash < right.pro_tx_hash;
              });
    const int32_t snapshot_height{
        source.normal_beacon.anchor_cursor.sys_height - 1};
    const uint256 snapshot_hash{NonNullHash(
        8'300'000 + source.normal_beacon.epoch)};
    const uint256 source_id{
        GetRecoveryUniverseSourceId(genesis_hash, source)};
    const uint256 members_hash{
        GetRecoveryUniverseMembersHash(genesis_hash, members)};
    const uint256 capsule_id{GetRecoveryUniverseCapsuleId(
        genesis_hash, source, snapshot_height, snapshot_hash,
        members_hash, members.size())};
    BOOST_REQUIRE(!source_id.IsNull());
    BOOST_REQUIRE(!members_hash.IsNull());
    BOOST_REQUIRE(!capsule_id.IsNull());

    DataStream stream{SER_DISK};
    stream << RECOVERY_UNIVERSE_CAPSULE_VERSION << genesis_hash << source
           << snapshot_height << snapshot_hash << source_id
           << static_cast<uint32_t>(members.size());
    for (const auto& member : members) stream << member;
    stream << members_hash << capsule_id;
    const auto encoded{std::vector<uint8_t>{
        UCharCast(stream.data()), UCharCast(stream.data() + stream.size())}};
    const auto capsule{
        RecoveryUniverseCapsule::DecodeTrustedPersistence(encoded)};
    BOOST_REQUIRE(capsule);
    return std::make_shared<const RecoveryUniverseCapsule>(*capsule);
}

RosterRecoveryPrecommit MakeInitializationPrecommit(
    uint64_t salt,
    int32_t anchor_height = 865,
    uint32_t epoch = ACTIVE_QUORUMS - 1)
{
    RosterRecoveryPrecommit precommit;
    precommit.pending_seed =
        MakeInitializationPendingSeed(epoch, salt, anchor_height);
    BOOST_REQUIRE(precommit.IsStructurallyValid());
    return precommit;
}

FinalChainLock MakeChainLock(int32_t height,
                             int32_t previous_height,
                             const uint256& previous_hash,
                             uint64_t salt)
{
    FinalChainLock chainlock;
    chainlock.statement.height = height;
    chainlock.statement.block_hash = NonNullHash(10000 + salt);
    chainlock.statement.previous_chainlock_height = previous_height;
    chainlock.statement.previous_chainlock_hash = previous_hash;
    chainlock.statement.quorum_context_hash = NonNullHash(20000 + salt);
    chainlock.statement.roster_transition =
        RosterAuthorizationTransitionKind::KEEP;
    chainlock.statement.roster_beacons = MakeNormalWindow();
    chainlock.statement.roster_authorization_state_hash =
        NonNullHash(25'000 + salt);
    if (previous_height >= 0) {
        chainlock.statement.roster_authorization_base = {
            previous_height, previous_hash,
            NonNullHash(26'000 + salt)};
    }
    chainlock.statement.payment_probation_state_hash = NonNullHash(30'000);
    chainlock.selected_quorum_mask = 0b0111;
    chainlock.signatures.resize(FINAL_SIGNATURE_COUNT, llmq::pq::test::PlaceholderShare());
    for (std::size_t slot{0}; slot < REQUIRED_QUORUMS; ++slot) {
        SetFirstMembers(chainlock.signer_bitmaps[slot], QUORUM_THRESHOLD);
    }
    chainlock.signatures.front().body[2] = static_cast<uint8_t>(salt);
    return chainlock;
}

void SetInitializationTransition(
    FinalChainLock& chainlock,
    const RosterRecoveryPrecommit& precommit,
    const uint256& genesis_hash,
    uint64_t salt)
{
    chainlock.statement.block_hash =
        precommit.pending_seed.anchor_cursor.sys_hash;
    chainlock.statement.accepted_btcc_cursor =
        precommit.pending_seed.anchor_cursor;
    chainlock.statement.btcc_advance = BTCCAdvance::ADVANCE;
    chainlock.statement.roster_transition =
        RosterAuthorizationTransitionKind::INITIALIZE;
    chainlock.statement.roster_authorization_base = {};
    chainlock.statement.roster_beacons =
        MakeInitializationWindow(precommit.pending_seed, salt);
    (void)genesis_hash;
    chainlock.statement.roster_authorization_state_hash =
        NonNullHash(730'000 + salt);
}

void SetExactRosterAuthorizationStateHash(
    FinalChainLock& chainlock,
    const uint256& genesis_hash,
    const FinalChainLock* prior = nullptr)
{
    RosterAuthorizationTransition transition;
    transition.kind = chainlock.statement.roster_transition;
    transition.target_height = chainlock.statement.height;
    transition.target_block_hash = chainlock.statement.block_hash;
    transition.predecessor_height =
        chainlock.statement.previous_chainlock_height;
    transition.predecessor_block_hash =
        chainlock.statement.previous_chainlock_hash;
    if (prior) {
        chainlock.statement.roster_authorization_base = {
            prior->statement.height, prior->statement.block_hash,
            prior->GetLogicalId(genesis_hash)};
    }
    transition.authorization_base =
        chainlock.statement.roster_authorization_base;
    transition.new_window = chainlock.statement.roster_beacons;
    if (prior) {
        transition.previous = RosterAuthorizationPriorState{
            prior->statement.roster_authorization_state_hash,
            prior->statement.roster_beacons};
    }
    const auto state_hash{
        GetRosterAuthorizationStateHash(genesis_hash, transition)};
    BOOST_REQUIRE(state_hash);
    chainlock.statement.roster_authorization_state_hash = *state_hash;
}

void SetExactInitialization(
    FinalChainLock& chainlock,
    const uint256& genesis_hash,
    uint64_t salt)
{
    auto precommit{MakeInitializationPrecommit(
        salt, chainlock.statement.height)};
    precommit.pending_seed.anchor_cursor.sys_hash =
        chainlock.statement.block_hash;
    precommit.pending_seed.anchor_cursor.btc_hash =
        NonNullHash(42'100'000 + salt);
    BOOST_REQUIRE(precommit.IsStructurallyValid());
    SetInitializationTransition(chainlock, precommit, genesis_hash, salt);
    SetExactRosterAuthorizationStateHash(chainlock, genesis_hash);
    BOOST_REQUIRE(chainlock.IsStructurallyValid());
}

void SetExactContinuation(FinalChainLock& chainlock,
                          const uint256& genesis_hash,
                          const FinalChainLock& prior)
{
    if (chainlock.statement.accepted_btcc_cursor.IsNull() &&
        !prior.statement.accepted_btcc_cursor.IsNull()) {
        chainlock.statement.previous_btcc_cursor =
            prior.statement.accepted_btcc_cursor;
        chainlock.statement.accepted_btcc_cursor =
            prior.statement.accepted_btcc_cursor;
    }
    chainlock.statement.roster_transition =
        RosterAuthorizationTransitionKind::KEEP;
    chainlock.statement.roster_beacons =
        prior.statement.roster_beacons;
    SetExactRosterAuthorizationStateHash(
        chainlock, genesis_hash, &prior);
    BOOST_REQUIRE(chainlock.IsStructurallyValid());
}

HistoricalSyncBoundary MakeHistoricalSyncBoundary(
    const uint256& genesis, const ChainLockFinalityStoreConfig& config,
    const FinalChainLock& chainlock)
{
    HistoricalSyncBoundary result;
    result.carrier_height = chainlock.statement.height + config.btcc_schedule.nevm_injection_lag;
    result.carrier_hash = NonNullHash(9'800'000 + result.carrier_height);
    result.receipt.chainlock_target_height = chainlock.statement.height;
    result.receipt.chainlock_target_hash = chainlock.statement.block_hash;
    result.receipt.chainlock_logical_id = chainlock.GetLogicalId(genesis);
    result.receipt.accepted_cursor = chainlock.statement.accepted_btcc_cursor;
    result.coverage_height = result.carrier_height;
    result.coverage_hash = result.carrier_hash;
    result.receipt_state.cursor = result.receipt.accepted_cursor;
    result.receipt_state.cumulative_hash = NonNullHash(9'900'000 + result.carrier_height);
    result.receipt_state.latest_chainlock_target_height = chainlock.statement.height;
    result.receipt_state.latest_receipt_carrier_height = result.carrier_height;
    result.probation_state_hash = chainlock.statement.payment_probation_state_hash;
    BOOST_REQUIRE(result.IsStructurallyValid());
    return result;
}

RecoveryRosterAuthoritySource RecoverySourceFromPrior(
    const FinalChainLock& prior)
{
    const auto& source{prior.statement.roster_beacons.active
                           .recovery_authority_source};
    BOOST_REQUIRE(!source.IsNull());
    return source;
}

void SetExactRecoveryTransitionFromPrior(
    FinalChainLock& chainlock,
    const uint256& genesis_hash,
    const FinalChainLock& prior,
    uint32_t newest_epoch)
{
    chainlock.statement.previous_btcc_cursor =
        prior.statement.accepted_btcc_cursor;
    chainlock.statement.accepted_btcc_cursor =
        prior.statement.accepted_btcc_cursor;
    chainlock.statement.btcc_advance = BTCCAdvance::KEEP;
    chainlock.statement.roster_transition =
        RosterAuthorizationTransitionKind::RECOVER;
    chainlock.statement.roster_beacons = MakeRecoveryWindow(
        RecoverySourceFromPrior(prior), newest_epoch);
    SetExactRosterAuthorizationStateHash(
        chainlock, genesis_hash, &prior);
    BOOST_REQUIRE(chainlock.IsStructurallyValid());
}

// The seals in these disk tests span a roster boundary. Construct their
// actual four signing epochs before deriving the durable context and proofs.
void SetScheduledSealWindow(FinalChainLock& seal, const uint256& genesis,
                            const ChainLockScheduleConfig& schedule, const FinalChainLock& prior)
{
    SetExactContinuation(seal, genesis, prior);
    const auto active = ActiveEpochsAtHeight(schedule, seal.statement.height);
    BOOST_REQUIRE(active);
    auto& window = seal.statement.roster_beacons;
    if (active->back().epoch == window.active.seeds.back().epoch) return;
    BOOST_REQUIRE_EQUAL(active->back().epoch, window.next.epoch);
    BOOST_REQUIRE(window.next.state == RosterBeaconState::PENDING);
    for (std::size_t slot = 0; slot + 1 < ACTIVE_QUORUMS; ++slot) {
        window.active.seeds[slot] = window.active.seeds[slot + 1];
    }
    auto ready = window.next;
    ready.state = RosterBeaconState::READY;
    ready.future_btc_hash = NonNullHash(630'000 + ready.epoch);
    window.active.seeds.back() = ready;
    // Observe the next epoch in the same rotation, as the live transition permits.
    ++window.next.epoch;
    seal.statement.roster_transition = RosterAuthorizationTransitionKind::ROTATE;
    SetExactRosterAuthorizationStateHash(seal, genesis, &prior);
}

void SetExactPostRecoveryRotation(FinalChainLock& chainlock,
                                  const uint256& genesis_hash,
                                  const FinalChainLock& prior)
{
    SetExactContinuation(chainlock, genesis_hash, prior);
    auto& window{chainlock.statement.roster_beacons};
    for (std::size_t slot{0}; slot + 1 < ACTIVE_QUORUMS; ++slot) {
        window.active.seeds[slot] = window.active.seeds[slot + 1];
    }
    auto normal_seed{prior.statement.roster_beacons.next};
    if (normal_seed.state == RosterBeaconState::PENDING) {
        normal_seed.state = RosterBeaconState::READY;
        normal_seed.future_btc_hash = NonNullHash(630'000);
    }
    BOOST_REQUIRE(normal_seed.IsReady());
    window.active.seeds.back() = std::move(normal_seed);
    window.next = {};
    window.next.epoch = window.active.seeds.back().epoch + 1;
    window.next.readiness_group_floor_plus_one =
        window.active.seeds.back().readiness_group_floor_plus_one;
    chainlock.statement.roster_transition =
        RosterAuthorizationTransitionKind::ROTATE;
    SetExactRosterAuthorizationStateHash(
        chainlock, genesis_hash, &prior);
    BOOST_REQUIRE(chainlock.IsStructurallyValid());
    BOOST_REQUIRE(HasRecoveryRosterBeacon(window));
    BOOST_REQUIRE(!IsRecoveryRosterBeaconWindow(window));
}

void SetExactRecoveryObservation(FinalChainLock& chainlock,
                                 const uint256& genesis_hash,
                                 const FinalChainLock& prior)
{
    SetExactContinuation(chainlock, genesis_hash, prior);
    auto& next{chainlock.statement.roster_beacons.next};
    BOOST_REQUIRE(next.state == RosterBeaconState::EMPTY);
    const auto source{RecoverySourceFromPrior(prior).normal_beacon};
    next.state = RosterBeaconState::PENDING;
    next.anchor_cursor = source.anchor_cursor;
    next.anchor_btc_height = source.anchor_btc_height;
    chainlock.statement.roster_transition =
        RosterAuthorizationTransitionKind::OBSERVE;
    SetExactRosterAuthorizationStateHash(
        chainlock, genesis_hash, &prior);
    BOOST_REQUIRE(chainlock.IsStructurallyValid());
}

ChainLockFinalityStoreConfig MakeConfig()
{
    ChainLockFinalityStoreConfig config;
    config.chainlock_schedule = *MakeChainLockScheduleConfig(0);
    config.btcc_schedule.candidate_origin = 865;
    config.activation_predecessor_height = 864;
    return config;
}

BTCCCursorReconciliationProof MakeReconciliationProof(
    const FinalChainLock& durable, uint64_t salt)
{
    BTCCCursorReconciliationProof proof;
    proof.carrier_height =
        durable.statement.accepted_btcc_cursor.sys_height +
        static_cast<int32_t>(PQ_BTCC_NEVM_LAG);
    proof.carrier_hash = NonNullHash(90'000 + salt);
    proof.carrier_parent_hash = NonNullHash(91'000 + salt);
    proof.skipped_cursor = durable.statement.accepted_btcc_cursor;
    proof.previous_receipt_state = durable.statement.btcc_receipt_state;
    proof.current_receipt_state = durable.statement.btcc_receipt_state;
    return proof;
}

ChainLockFinalityStoreConfig MakePaymentAuditConfig()
{
    auto config{MakeConfig()};
    config.btcc_schedule.candidate_origin = 865;
    return config;
}

DBParams DiskParams(const fs::path& path, bool wipe = false)
{
    return DBParams{
        .path = path,
        .cache_bytes = 4U << 20,
        .wipe_data = wipe,
    };
}

DBParams MemoryParams(const fs::path& path)
{
    return DBParams{
        .path = path,
        .cache_bytes = 4U << 20,
        .memory_only = true,
    };
}

struct RawDiskKey {
    uint8_t type{0};

    SERIALIZE_METHODS(RawDiskKey, obj) { READWRITE(obj.type); }
};

struct RawAuthorizationBaseKey {
    uint8_t type{PQ_CHAINLOCK_PERSISTENCE_AUTHORIZATION_BASE_KEY};
    uint256 logical_id;

    SERIALIZE_METHODS(RawAuthorizationBaseKey, obj)
    {
        READWRITE(obj.type, obj.logical_id);
    }
};

struct RawDiskRecord {
    uint16_t version{1};
    uint256 schema_hash;
    uint256 logical_id;
    uint256 witness_id;
    FinalChainLock chainlock;
    std::vector<uint8_t> roster_context;
    uint256 checksum;

    SERIALIZE_METHODS(RawDiskRecord, obj)
    {
        READWRITE(obj.version, obj.schema_hash, obj.logical_id,
                  obj.witness_id, obj.chainlock, obj.roster_context,
                  obj.checksum);
    }
};

struct RawHistoricalSyncRecord {
    uint16_t version{1};
    HistoricalSyncBoundary boundary;
    std::vector<unsigned char> certificate;
    uint256 checksum;

    SERIALIZE_METHODS(RawHistoricalSyncRecord, obj)
    {
        READWRITE(obj.version, obj.boundary, obj.certificate, obj.checksum);
    }
};

uint256 GetRawDiskRecordChecksum(const RawDiskRecord& record)
{
    static constexpr std::string_view domain{
        "SYS_PQ_CHAINLOCK_PERSISTENCE_RECORD_V1"};
    HashWriter writer{SER_GETHASH, 0};
    writer.write(AsBytes(Span{domain.data(), domain.size()}));
    writer << record.schema_hash << record.logical_id << record.witness_id
           << record.chainlock << record.roster_context;
    return writer.GetHash();
}

struct RawRecoveryUniverseKey {
    uint8_t type{PQ_CHAINLOCK_PERSISTENCE_RECOVERY_UNIVERSE_KEY};
    uint256 source_id;

    SERIALIZE_METHODS(RawRecoveryUniverseKey, obj)
    {
        READWRITE(obj.type, obj.source_id);
    }
};

struct RawRecoveryUniverseRecord {
    uint16_t version{1};
    uint256 schema_hash;
    uint256 source_id;
    std::vector<uint8_t> encoded_capsule;
    uint256 checksum;

    SERIALIZE_METHODS(RawRecoveryUniverseRecord, obj)
    {
        READWRITE(obj.version, obj.schema_hash, obj.source_id,
                  obj.encoded_capsule, obj.checksum);
    }
};

uint256 GetRawRecoveryUniverseChecksum(
    const RawRecoveryUniverseRecord& record)
{
    static constexpr std::string_view domain{
        "SYS_PQ_RECOVERY_UNIVERSE_RECORD_V1"};
    HashWriter writer{SER_GETHASH, 0};
    writer.write(AsBytes(Span{domain.data(), domain.size()}));
    writer << record.schema_hash << record.source_id
           << record.encoded_capsule;
    return writer.GetHash();
}

RawRecoveryUniverseRecord MakeRawRecoveryUniverseRecord(
    const uint256& schema_hash,
    const RecoveryUniverseCapsulePtr& capsule)
{
    BOOST_REQUIRE(capsule);
    RawRecoveryUniverseRecord record;
    record.schema_hash = schema_hash;
    record.source_id = capsule->SourceId();
    record.encoded_capsule = capsule->Encode();
    record.checksum = GetRawRecoveryUniverseChecksum(record);
    return record;
}

struct RawTruncatedBTCCPresealMarker {
    uint16_t version{1};
    uint256 schema_hash;
    int32_t carrier_height{-1};
    uint256 carrier_hash;
    uint256 checksum;

    SERIALIZE_METHODS(RawTruncatedBTCCPresealMarker, obj)
    {
        READWRITE(obj.version, obj.schema_hash, obj.carrier_height,
                  obj.carrier_hash, obj.checksum);
    }
};

struct RawBTCCPresealMarkerV1 {
    uint16_t version{1};
    uint256 schema_hash;
    int32_t earliest_carrier_height{-1};
    uint256 earliest_carrier_hash;
    BTCCReceiptState predecessor_receipt_state;
    int32_t terminal_carrier_height{-1};
    uint256 terminal_carrier_hash;
    BTCCReceiptState terminal_parent_receipt_state;
    BTCCReceipt terminal_receipt;
    uint64_t revision{0};
    uint256 checksum;

    SERIALIZE_METHODS(RawBTCCPresealMarkerV1, obj)
    {
        READWRITE(obj.version, obj.schema_hash,
                  obj.earliest_carrier_height,
                  obj.earliest_carrier_hash,
                  obj.predecessor_receipt_state,
                  obj.terminal_carrier_height,
                  obj.terminal_carrier_hash,
                  obj.terminal_parent_receipt_state,
                  obj.terminal_receipt,
                  obj.revision, obj.checksum);
    }
};

struct RawReceiptArchiveRosterAuthorizationV1 {
    uint16_t version{1};
    uint256 schema_hash;
    uint256 owner_logical_id;
    uint256 owner_witness_id;
    ChainLockStatement owner_statement;
    uint256 covering_logical_id;
    uint256 covering_witness_id;
    uint256 predecessor_logical_id;
    uint256 predecessor_witness_id;
    ChainLockStatement predecessor_statement;
    uint256 checksum;

    SERIALIZE_METHODS(RawReceiptArchiveRosterAuthorizationV1, obj)
    {
        READWRITE(obj.version, obj.schema_hash, obj.owner_logical_id,
                  obj.owner_witness_id, obj.owner_statement,
                  obj.covering_logical_id, obj.covering_witness_id,
                  obj.predecessor_logical_id,
                  obj.predecessor_witness_id,
                  obj.predecessor_statement, obj.checksum);
    }
};

struct RawPaymentAuditSealContextV1 {
    uint16_t version{1};
    uint256 schema_hash;
    uint32_t epoch{0};
    int32_t carrier_end_height_exclusive{-1};
    uint256 seal_logical_id;
    uint256 seal_witness_id;
    ChainLockStatement seal_statement;
    uint8_t authorization_mask{0};
    uint256 checksum;

    template <typename Stream>
    void Serialize(Stream& stream) const
    {
        ::SerializeMany(
            stream, version, schema_hash, epoch,
            carrier_end_height_exclusive, seal_logical_id,
            seal_witness_id, seal_statement, authorization_mask,
            checksum);
    }

    template <typename Stream>
    void Unserialize(Stream& stream)
    {
        ::UnserializeMany(
            stream, version, schema_hash, epoch,
            carrier_end_height_exclusive, seal_logical_id,
            seal_witness_id, seal_statement, authorization_mask,
            checksum);
    }
};

BTCCPresealMarker MakePresealMarker(int32_t earliest_height,
                                    int32_t terminal_height,
                                    uint64_t revision,
                                    uint64_t salt)
{
    BTCCReceipt receipt;
    receipt.chainlock_target_height = terminal_height - PQ_BTCC_NEVM_LAG;
    receipt.chainlock_target_hash = NonNullHash(100000 + salt);
    receipt.chainlock_logical_id = NonNullHash(200000 + salt);
    receipt.accepted_cursor = BTCCursor{
        receipt.chainlock_target_height, receipt.chainlock_target_hash,
        NonNullHash(300000 + salt)};
    BOOST_REQUIRE(receipt.IsStructurallyValid());
    const uint256 earliest_hash{NonNullHash(400000 + salt)};
    BTCCReceiptState terminal_parent;
    if (terminal_height > earliest_height) {
        const int32_t previous_target{
            earliest_height - static_cast<int32_t>(PQ_BTCC_NEVM_LAG)};
        terminal_parent = BTCCReceiptState{
            BTCCursor{previous_target, NonNullHash(410000 + salt),
                       NonNullHash(420000 + salt)},
            NonNullHash(430000 + salt), previous_target,
            earliest_height};
        BOOST_REQUIRE(terminal_parent.IsStructurallyValid());
    }
    return BTCCPresealMarker{
        earliest_height, earliest_hash, BTCCReceiptState{}, terminal_height,
        terminal_height == earliest_height
            ? earliest_hash
            : NonNullHash(500000 + salt),
        terminal_parent, receipt, revision};
}

BTCCPresealMarker MakeKeepPresealMarker(uint64_t revision,
                                        uint64_t salt)
{
    constexpr int32_t PREVIOUS_TARGET{865};
    constexpr int32_t PREVIOUS_CARRIER{875};
    constexpr int32_t TARGET{875};
    constexpr int32_t CARRIER{885};
    const BTCCursor cursor{
        PREVIOUS_TARGET, NonNullHash(510'000 + salt),
        NonNullHash(520'000 + salt)};
    const BTCCReceiptState predecessor{
        cursor, NonNullHash(530'000 + salt), PREVIOUS_TARGET,
        PREVIOUS_CARRIER};
    BOOST_REQUIRE(predecessor.IsStructurallyValid());

    BTCCReceipt receipt;
    receipt.chainlock_target_height = TARGET;
    receipt.chainlock_target_hash = NonNullHash(540'000 + salt);
    receipt.chainlock_logical_id = NonNullHash(550'000 + salt);
    receipt.accepted_cursor = cursor;
    BOOST_REQUIRE(receipt.IsStructurallyValid());
    return BTCCPresealMarker{
        CARRIER, NonNullHash(560'000 + salt), predecessor,
        CARRIER, NonNullHash(560'000 + salt), predecessor,
        receipt, revision};
}

BTCCPresealMarker MakeLateInitialPresealMarker(uint64_t revision,
                                               uint64_t salt)
{
    constexpr int32_t INITIAL_TARGET{865};
    constexpr int32_t LATE_CARRIER{885};
    BTCCReceipt receipt;
    receipt.chainlock_target_height = INITIAL_TARGET;
    receipt.chainlock_target_hash = NonNullHash(565'000 + salt);
    receipt.chainlock_logical_id = NonNullHash(566'000 + salt);
    receipt.accepted_cursor = BTCCursor{
        INITIAL_TARGET, receipt.chainlock_target_hash,
        NonNullHash(567'000 + salt)};
    BOOST_REQUIRE(receipt.IsStructurallyValid());
    return BTCCPresealMarker{
        LATE_CARRIER, NonNullHash(568'000 + salt), BTCCReceiptState{},
        LATE_CARRIER, NonNullHash(568'000 + salt), BTCCReceiptState{},
        receipt, revision};
}

BTCCPresealMarker MakeAdvanceThenKeepPresealMarker(uint64_t revision,
                                                   uint64_t salt)
{
    constexpr int32_t PREDECESSOR_TARGET{855};
    constexpr int32_t PREDECESSOR_CARRIER{865};
    constexpr int32_t ADVANCE_TARGET{865};
    constexpr int32_t ADVANCE_CARRIER{875};
    constexpr int32_t KEEP_TARGET{875};
    constexpr int32_t KEEP_CARRIER{885};
    const BTCCReceiptState predecessor{
        BTCCursor{PREDECESSOR_TARGET, NonNullHash(570'000 + salt),
                   NonNullHash(580'000 + salt)},
        NonNullHash(590'000 + salt), PREDECESSOR_TARGET,
        PREDECESSOR_CARRIER};
    const BTCCursor advanced_cursor{
        ADVANCE_TARGET, NonNullHash(600'000 + salt),
        NonNullHash(610'000 + salt)};
    const BTCCReceiptState terminal_parent{
        advanced_cursor, NonNullHash(620'000 + salt), ADVANCE_TARGET,
        ADVANCE_CARRIER};
    BOOST_REQUIRE(predecessor.IsStructurallyValid());
    BOOST_REQUIRE(terminal_parent.IsStructurallyValid());
    BOOST_REQUIRE(IsDurableBTCCReceiptStateMonotonic(
        predecessor, terminal_parent));

    BTCCReceipt receipt;
    receipt.chainlock_target_height = KEEP_TARGET;
    receipt.chainlock_target_hash = NonNullHash(630'000 + salt);
    receipt.chainlock_logical_id = NonNullHash(640'000 + salt);
    receipt.accepted_cursor = advanced_cursor;
    BOOST_REQUIRE(receipt.IsStructurallyValid());
    return BTCCPresealMarker{
        ADVANCE_CARRIER, NonNullHash(650'000 + salt), predecessor,
        KEEP_CARRIER, NonNullHash(660'000 + salt), terminal_parent,
        receipt, revision};
}

PaymentAuditPresealMarker MakePaymentAuditPresealMarker(
    const ChainLockFinalityStoreConfig& config,
    uint32_t epoch,
    uint64_t revision,
    uint64_t salt)
{
    const PaymentAuditScheduleConfig schedule_config{
        config.chainlock_schedule, config.btcc_schedule};
    const auto schedule{
        BuildPaymentAuditEpochSchedule(schedule_config, epoch)};
    BOOST_REQUIRE(schedule);

    PaymentAuditReceipt receipt;
    receipt.has_audit = 1;
    receipt.epoch = epoch;
    receipt.seal_height = schedule->seal_height;
    receipt.seal_block_hash = NonNullHash(600'000 + salt);
    receipt.carrier_height = schedule->carrier_start_height;
    receipt.audit_logical_id = NonNullHash(610'000 + salt);
    receipt.audit_witness_id = NonNullHash(620'000 + salt);
    receipt.commitment_hash = NonNullHash(630'000 + salt);
    receipt.result_hash = NonNullHash(640'000 + salt);
    receipt.next_probation_state_hash = NonNullHash(650'000 + salt);
    receipt.subject_roster_beacon =
        MakeInitializationPendingSeed(epoch, 680'000 + salt);
    receipt.subject_roster_beacon.state = RosterBeaconState::READY;
    receipt.subject_roster_beacon.future_btc_hash =
        NonNullHash(690'000 + salt);
    BOOST_REQUIRE(receipt.IsStructurallyValid());

    return PaymentAuditPresealMarker{
        receipt.carrier_height,
        NonNullHash(660'000 + salt),
        PaymentAuditReceiptState{},
        NonNullHash(670'000 + salt),
        receipt.carrier_height,
        NonNullHash(660'000 + salt),
        receipt,
        revision};
}

struct DurableBTCCIndexState {
    uint256 block_hash;
    uint256 btcp_prev;
    BTCCReceiptState receipt_state;
    uint32_t status{0};
};

DurableBTCCIndexState WriteDurableBTCCIndexState(const fs::path& path)
{
    CBlockHeader header;
    header.nVersion = 1;
    header.nTime = 1;
    header.nBits = 1;
    header.nNonce = 1;
    CBlockIndex target{header};
    const uint256 block_hash{header.GetHash()};
    target.phashBlock = &block_hash;
    target.nHeight = 870;
    target.btcpPrevCommitment = NonNullHash(8701);
    target.pqBTCCReceiptCursorHeight = target.nHeight;
    target.pqBTCCReceiptCursorSysHash = block_hash;
    target.pqBTCCReceiptCursorBTCHash = target.btcpPrevCommitment;
    target.pqBTCCReceiptStateHash = NonNullHash(8702);
    target.pqBTCCReceiptLatestTargetHeight = target.nHeight;
    target.pqBTCCReceiptLatestCarrierHeight =
        target.nHeight + static_cast<int32_t>(PQ_BTCC_NEVM_LAG);

    kernel::BlockTreeDB db{DiskParams(path, /*wipe=*/true)};
    {
        LOCK(cs_main);
        target.nStatus = BLOCK_VALID_SCRIPTS |
                         BLOCK_PQ_BTCC_INDEX_VALIDATED;
        BOOST_REQUIRE(db.WriteBatchSync({}, 0, {&target}));
    }
    return DurableBTCCIndexState{
        block_hash, target.btcpPrevCommitment,
        BTCCReceiptState{
            BTCCursor{target.pqBTCCReceiptCursorHeight,
                       target.pqBTCCReceiptCursorSysHash,
                       target.pqBTCCReceiptCursorBTCHash},
            target.pqBTCCReceiptStateHash,
            target.pqBTCCReceiptLatestTargetHeight,
            target.pqBTCCReceiptLatestCarrierHeight},
        BLOCK_VALID_SCRIPTS | BLOCK_PQ_BTCC_INDEX_VALIDATED};
}

DurableBTCCIndexState LoadDurableBTCCIndexState(const fs::path& path,
                                                const uint256& target_hash)
{
    kernel::BlockTreeDB db{DiskParams(path)};
    node::BlockMap loaded;
    const auto insert_index{[&](const uint256& hash) -> CBlockIndex* {
        if (hash.IsNull()) return nullptr;
        auto [it, inserted]{loaded.try_emplace(hash)};
        if (inserted) it->second.phashBlock = &it->first;
        return &it->second;
    }};
    util::SignalInterrupt interrupt;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(db.LoadBlockIndexGuts(
            Params().GetConsensus(), insert_index, interrupt));
    }
    const auto found{loaded.find(target_hash)};
    BOOST_REQUIRE(found != loaded.end());
    const CBlockIndex& target{found->second};
    const uint32_t status{WITH_LOCK(cs_main, return target.nStatus)};
    return DurableBTCCIndexState{
        target.GetBlockHash(), target.btcpPrevCommitment,
        BTCCReceiptState{
            BTCCursor{target.pqBTCCReceiptCursorHeight,
                       target.pqBTCCReceiptCursorSysHash,
                       target.pqBTCCReceiptCursorBTCHash},
            target.pqBTCCReceiptStateHash,
            target.pqBTCCReceiptLatestTargetHeight,
            target.pqBTCCReceiptLatestCarrierHeight},
        status};
}

FinalChainLock MakeBTCCWinner(const DurableBTCCIndexState& index_state,
                              const ChainLockFinalityStoreConfig& config,
                              uint64_t salt)
{
    const auto predecessor{NextEligibleChainLockTargetHeight(
        config.chainlock_schedule, config.activation_predecessor_height)};
    BOOST_REQUIRE(predecessor);
    auto winner{MakeChainLock(
        870, *predecessor, NonNullHash(*predecessor), salt)};
    winner.statement.block_hash = index_state.block_hash;
    winner.statement.accepted_btcc_cursor = index_state.receipt_state.cursor;
    winner.statement.btcc_advance = BTCCAdvance::ADVANCE;
    winner.statement.btcc_receipt_state = index_state.receipt_state;
    BOOST_REQUIRE(winner.IsStructurallyValid());
    return winner;
}

using ProductionPQChainLockPersistence =
    llmq::pq::PQChainLockPersistence;

class UnusedFinalityContext final : public ChainLockFinalityContext {
public:
    std::optional<ChainLockCandidateContext> PrepareCandidate(
        const ChainLockCandidateContextRequest&) const override
    {
        return std::nullopt;
    }

    std::optional<ChainLockCandidateContext> RecheckCandidate(
        const ChainLockCandidateContextRequest&,
        const ChainLockCandidateContext&) const override
    {
        return std::nullopt;
    }

    AcceptedBranchRelation QueryAcceptedBranch(
        int32_t, const uint256&, int32_t,
        const uint256&) const override
    {
        return AcceptedBranchRelation::UNKNOWN;
    }
};

/** Keep legacy state-machine fixtures focused while exercising the new seam. */
class PersistenceHarness final {
public:
    PersistenceHarness(DBParams db_params,
                       uint256 genesis_hash,
                       ChainLockFinalityStoreConfig config)
        : m_genesis_hash{std::move(genesis_hash)},
          m_config{std::move(config)},
          m_persistence{std::move(db_params), m_genesis_hash, m_config}
    {
    }

    [[nodiscard]] PreparedChainLockContextPtr Context(
        const FinalChainLock& chainlock) const
    {
        return ChainLockStoreTestContextFactory::CreateDurable(
            m_genesis_hash, m_config.chainlock_schedule,
            chainlock.statement);
    }

    [[nodiscard]] bool HasBest() const { return m_persistence.HasBest(); }
    [[nodiscard]] auto GetFinalityState() const
    {
        return m_persistence.GetFinalityState();
    }
    [[nodiscard]] auto LoadBest() const { return m_persistence.LoadBest(); }
    [[nodiscard]] auto LoadUnsealedBTCC() const
    {
        return m_persistence.LoadUnsealedBTCC();
    }
    [[nodiscard]] auto LoadAuthorizationBases() const
    {
        return m_persistence.LoadAuthorizationBases();
    }
    [[nodiscard]] auto LoadAuthorizationBase(
        const uint256& logical_id) const
    {
        return m_persistence.LoadAuthorizationBase(logical_id);
    }
    [[nodiscard]] auto LoadRecoveryRosterRetentionDependencies() const
    {
        return m_persistence
            .LoadRecoveryRosterRetentionDependencies();
    }
    [[nodiscard]] bool HasCatchupMarker() const
    {
        return m_persistence.HasCatchupMarker();
    }
    [[nodiscard]] auto LoadBTCCPresealState() const
    {
        return m_persistence.LoadBTCCPresealState();
    }
    [[nodiscard]] auto LoadPaymentAuditPresealState() const
    {
        return m_persistence.LoadPaymentAuditPresealState();
    }
    [[nodiscard]] auto LoadRosterRecoveryPrecommit() const
    {
        return m_persistence.LoadRosterRecoveryPrecommit();
    }
    [[nodiscard]] auto LoadPaymentAuditSealContext() const
    {
        return m_persistence.LoadPaymentAuditSealContext();
    }
    [[nodiscard]] auto LoadRecoveryUniverse(
        const RecoveryRosterAuthoritySource& source) const
    {
        return m_persistence.LoadRecoveryUniverse(
            GetRecoveryUniverseSourceId(m_genesis_hash, source));
    }

    [[nodiscard]] bool PersistBest(
        const FinalChainLock& chainlock,
        ChainLockPersistenceError* error = nullptr,
        std::optional<PaymentAuditSealContextCapsule> seal = std::nullopt)
    {
        return m_persistence.PersistBest(
            chainlock, Context(chainlock), error, std::move(seal),
            RecoveryUniverse(chainlock));
    }
    [[nodiscard]] bool PersistBestWithContext(
        const FinalChainLock& chainlock,
        const PreparedChainLockContextPtr& context,
        ChainLockPersistenceError* error = nullptr)
    {
        return m_persistence.PersistBest(
            chainlock, context, error);
    }
    [[nodiscard]] bool PersistBestCoveringReceiptArchive(
        const FinalChainLock& chainlock,
        const ReceiptArchiveRosterAuthorization& authorization,
        ChainLockPersistenceError* error = nullptr,
        std::optional<PaymentAuditSealContextCapsule> seal = std::nullopt)
    {
        return m_persistence.PersistBestCoveringReceiptArchive(
            chainlock, Context(chainlock), authorization, error,
            std::move(seal), RecoveryUniverse(chainlock));
    }
    [[nodiscard]] bool PersistBestCoveringReceiptArchiveWithContext(
        const FinalChainLock& chainlock,
        const PreparedChainLockContextPtr& context,
        const ReceiptArchiveRosterAuthorization& authorization,
        ChainLockPersistenceError* error,
        std::optional<PaymentAuditSealContextCapsule> seal)
    {
        return m_persistence.PersistBestCoveringReceiptArchive(
            chainlock, context, authorization, error,
            std::move(seal));
    }
    [[nodiscard]] bool PersistUnsealedBTCC(
        const FinalChainLock& chainlock,
        ChainLockPersistenceError* error = nullptr)
    {
        return m_persistence.PersistUnsealedBTCC(
            chainlock, Context(chainlock), error,
            RecoveryUniverse(chainlock));
    }
    [[nodiscard]] bool PersistVerifiedAuthorizationBase(
        const FinalChainLock& chainlock,
        ChainLockPersistenceError* error = nullptr)
    {
        return m_persistence.PersistVerifiedAuthorizationBase(
            chainlock, Context(chainlock), error,
            RecoveryUniverse(chainlock));
    }
    [[nodiscard]] bool PersistAuthorizedUnsealedBTCC(
        const FinalChainLock& chainlock,
        const ReceiptArchiveRosterAuthorization& authorization,
        ChainLockPersistenceError* error = nullptr)
    {
        return m_persistence.PersistAuthorizedUnsealedBTCC(
            chainlock, Context(chainlock), authorization, error,
            RecoveryUniverse(chainlock));
    }
    [[nodiscard]] bool PersistCatchupBest(
        const FinalChainLock& chainlock,
        ChainLockPersistenceError* error = nullptr,
        const std::optional<BTCCCursorReconciliationProof>& reconciliation =
            std::nullopt,
        const ReceiptArchiveRosterAuthorization* authorization = nullptr,
        std::optional<PaymentAuditSealContextCapsule> seal = std::nullopt)
    {
        return m_persistence.PersistCatchupBest(
            chainlock, Context(chainlock), error, reconciliation,
            authorization, std::move(seal),
            RecoveryUniverse(chainlock));
    }
    [[nodiscard]] bool PersistCatchupBestWithContext(
        const FinalChainLock& chainlock,
        const PreparedChainLockContextPtr& context,
        ChainLockPersistenceError* error,
        std::optional<PaymentAuditSealContextCapsule> seal)
    {
        return m_persistence.PersistCatchupBest(
            chainlock, context, error, std::nullopt,
            /*authorization=*/nullptr, std::move(seal));
    }
    [[nodiscard]] bool PersistInitializedBest(
        const FinalChainLock& chainlock,
        ChainLockPersistenceError* error = nullptr,
        const VerifiedRecoveryResetPersistenceCapability* reset = nullptr,
        std::optional<PaymentAuditSealContextCapsule> seal = std::nullopt)
    {
        return m_persistence.PersistInitializedBest(
            chainlock, Context(chainlock), error, reset,
            std::move(seal), RecoveryUniverse(chainlock));
    }
    [[nodiscard]] bool PersistRecoveryCatchupBest(
        const FinalChainLock& chainlock,
        ChainLockPersistenceError* error = nullptr,
        const std::optional<BTCCCursorReconciliationProof>& reconciliation =
            std::nullopt,
        const ReceiptArchiveRosterAuthorization* authorization = nullptr,
        const VerifiedRecoveryResetPersistenceCapability* reset = nullptr,
        std::optional<PaymentAuditSealContextCapsule> seal = std::nullopt)
    {
        return m_persistence.PersistRecoveryCatchupBest(
            chainlock, Context(chainlock), error, reconciliation,
            authorization, reset, std::move(seal),
            RecoveryUniverse(chainlock));
    }

    [[nodiscard]] bool PersistRosterRecoveryPrecommit(
        const RosterRecoveryPrecommit& precommit,
        ChainLockPersistenceError* error = nullptr)
    {
        return m_persistence.PersistRosterRecoveryPrecommit(precommit, error);
    }
    [[nodiscard]] bool ReplaceRosterRecoveryPrecommit(
        const RosterRecoveryPrecommit& expected,
        const RosterRecoveryPrecommit& replacement,
        ChainLockPersistenceError* error = nullptr)
    {
        return m_persistence.ReplaceRosterRecoveryPrecommit(
            expected, replacement, error);
    }
    [[nodiscard]] bool AdvanceRosterRecoveryPrecommit(
        const RosterRecoveryPrecommit& expected,
        const RosterRecoveryPrecommit& replacement,
        ChainLockPersistenceError* error = nullptr)
    {
        return m_persistence.AdvanceRosterRecoveryPrecommit(
            expected, replacement, error);
    }
    [[nodiscard]] bool PersistBTCCPresealState(
        const BTCCPresealState& state,
        ChainLockPersistenceError* error = nullptr)
    {
        return m_persistence.PersistBTCCPresealState(state, error);
    }
    [[nodiscard]] bool ClearBTCCPresealState(
        ChainLockPersistenceError* error = nullptr)
    {
        return m_persistence.ClearBTCCPresealState(error);
    }
    [[nodiscard]] bool PersistPaymentAuditPresealState(
        const PaymentAuditPresealState& state,
        ChainLockPersistenceError* error = nullptr)
    {
        return m_persistence.PersistPaymentAuditPresealState(state, error);
    }
    [[nodiscard]] bool ClearPaymentAuditPresealState(
        ChainLockPersistenceError* error = nullptr)
    {
        return m_persistence.ClearPaymentAuditPresealState(error);
    }

private:
    [[nodiscard]] RecoveryUniverseCapsulePtr RecoveryUniverse(
        const FinalChainLock& chainlock) const
    {
        return MakePersistenceRecoveryUniverse(
            m_genesis_hash,
            chainlock.statement.roster_beacons.active
                .recovery_authority_source);
    }

    uint256 m_genesis_hash;
    ChainLockFinalityStoreConfig m_config;
    ProductionPQChainLockPersistence m_persistence;
};

} // namespace

#define PQChainLockPersistence PersistenceHarness

BOOST_FIXTURE_TEST_SUITE(pq_chainlock_persistence_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(incomplete_audit_cursor_requires_reindex)
{
    const fs::path path{m_path_root / "pqcl_incomplete_audit_index"};
    CBlockHeader header;
    header.nVersion = 1;
    header.nTime = 1;
    header.nBits = 1;
    header.nNonce = 1;
    CBlockIndex target{header};
    const uint256 block_hash{header.GetHash()};
    target.phashBlock = &block_hash;
    target.nHeight = 900;
    target.pqPaymentAuditReceiptCursorHeight = 900;
    target.pqPaymentAuditReceiptCursorEpoch = 3;
    target.pqPaymentAuditReceiptCursorSealHash = NonNullHash(9001);
    target.pqPaymentAuditReceiptCursorLogicalId = NonNullHash(9002);
    target.pqPaymentAuditReceiptStateHash = NonNullHash(9003);
    target.pqPaymentProbationStateHash = NonNullHash(9004);
    BOOST_REQUIRE(target.pqPaymentAuditReceiptCursorWitnessId.IsNull());

    {
        kernel::BlockTreeDB db{DiskParams(path, /*wipe=*/true)};
        LOCK(cs_main);
        target.nStatus = BLOCK_VALID_SCRIPTS;
        BOOST_REQUIRE(db.WriteBatchSync({}, 0, {&target}));
    }

    kernel::BlockTreeDB db{DiskParams(path)};
    node::BlockMap loaded;
    const auto insert_index{[&](const uint256& hash) -> CBlockIndex* {
        if (hash.IsNull()) return nullptr;
        auto [it, inserted]{loaded.try_emplace(hash)};
        if (inserted) it->second.phashBlock = &it->first;
        return &it->second;
    }};
    util::SignalInterrupt interrupt;
    LOCK(cs_main);
    BOOST_CHECK(!db.LoadBlockIndexGuts(
        Params().GetConsensus(), insert_index, interrupt));
}

BOOST_AUTO_TEST_CASE(empty_database_initializes_fixed_schema)
{
    PQChainLockPersistence persistence{
        MemoryParams(m_path_root / "pqcl_empty"), NonNullHash(1),
        MakeConfig()};
    BOOST_CHECK(!persistence.HasBest());
    BOOST_CHECK(!persistence.LoadBest());
    const auto state{persistence.GetFinalityState()};
    BOOST_CHECK_EQUAL(state.certificate_revision, 0U);
    BOOST_CHECK(!state.best);
    BOOST_CHECK(!state.unsealed_btcc);
}

BOOST_AUTO_TEST_CASE(historical_sync_boundaries_preserve_provenance_and_fallback)
{
    const fs::path path{m_path_root / "pqcl_historical_sync_boundary"};
    const uint256 genesis{NonNullHash(9'700'001)};
    const auto config{MakeConfig()};
    auto first{MakeChainLock(865, config.activation_predecessor_height,
                            NonNullHash(config.activation_predecessor_height), 9'700'002)};
    SetExactInitialization(first, genesis, 9'700'002);
    auto second{MakeChainLock(885, 880, NonNullHash(880), 9'700'003)};
    SetExactContinuation(second, genesis, first);
    auto third{MakeChainLock(905, 900, NonNullHash(900), 9'700'004)};
    SetExactContinuation(third, genesis, second);
    const auto context = [&](const FinalChainLock& chainlock) {
        return ChainLockStoreTestContextFactory::CreateDurable(
            genesis, config.chainlock_schedule, chainlock.statement);
    };
    const auto first_boundary{MakeHistoricalSyncBoundary(genesis, config, first)};
    const auto second_boundary{MakeHistoricalSyncBoundary(genesis, config, second)};
    const auto third_boundary{MakeHistoricalSyncBoundary(genesis, config, third)};
    uint256 first_identity;
    uint256 second_identity;
    {
        ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
        uint64_t revision{99};
        BOOST_CHECK(persistence.LoadHistoricalSyncBoundaries(&revision).empty());
        BOOST_CHECK_EQUAL(revision, 0U);
        // A statement-shaped context alone cannot establish historical authority.
        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Persist(
            persistence, first, context(first), first_boundary, revision));
        for (const auto* chainlock : {&first, &second, &third}) {
            BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(
                *chainlock, context(*chainlock), nullptr,
                MakePersistenceRecoveryUniverse(genesis,
                    chainlock->statement.roster_beacons.active.recovery_authority_source)));
        }
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Persist(
            persistence, first, context(first), first_boundary, revision));
        auto retained{persistence.LoadHistoricalSyncBoundaries(&revision)};
        BOOST_REQUIRE_EQUAL(retained.size(), 1U);
        first_identity = retained[0].record.RecordIdentity();
        BOOST_CHECK(!persistence.HasBest());
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Persist(
            persistence, second, context(second), second_boundary, revision));
        retained = persistence.LoadHistoricalSyncBoundaries(&revision);
        BOOST_REQUIRE_EQUAL(retained.size(), 2U);
        second_identity = retained[0].record.RecordIdentity();
        BOOST_CHECK(retained[0].record.ChainLock() == second);
        BOOST_CHECK(retained[1].record.ChainLock() == first);
        BOOST_CHECK(retained[1].record.RecordIdentity() == first_identity);
        ChainLockPersistenceError stale_error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Persist(
            persistence, second, context(second), second_boundary, revision - 1,
            std::nullopt, &stale_error));
        BOOST_CHECK(stale_error == ChainLockPersistenceError::HEIGHT_CONFLICT);
        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Invalidate(
            persistence, second_identity, revision - 1, &stale_error));
        BOOST_CHECK(stale_error == ChainLockPersistenceError::HEIGHT_CONFLICT);
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Persist(
            persistence, second, context(second), second_boundary, revision));
        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Persist(
            persistence, third, context(third), third_boundary, revision));
        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Invalidate(
            persistence, second_identity, revision - 1));
        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Invalidate(
            persistence, NonNullHash(9'700'009), revision));
        auto wrong{second_boundary};
        wrong.receipt.chainlock_logical_id = NonNullHash(9'700'010);
        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Persist(
            persistence, second, context(second), wrong, revision));
        BOOST_CHECK_EQUAL(persistence.LoadAuthorizationBases().size(), 3U);
        for (std::size_t index{0}; index < VERIFIED_AUTHORIZATION_BASE_CAPACITY; ++index) {
            auto unrelated{MakeChainLock(
                865, config.activation_predecessor_height,
                NonNullHash(config.activation_predecessor_height), 10'000'000 + index)};
            SetExactInitialization(unrelated, genesis, 10'000'000 + index);
            auto recent{MakeChainLock(925, 920, NonNullHash(920), 11'000'000 + index)};
            SetExactContinuation(recent, genesis, unrelated);
            BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(
                recent, context(recent), nullptr,
                MakePersistenceRecoveryUniverse(genesis,
                    recent.statement.roster_beacons.active.recovery_authority_source)));
        }
        BOOST_CHECK(!persistence.LoadAuthorizationBase(first.GetLogicalId(genesis)));
        BOOST_CHECK(!persistence.LoadAuthorizationBase(second.GetLogicalId(genesis)));
        BOOST_REQUIRE(persistence.OldestAuthorizationBaseHeight());
        BOOST_CHECK_EQUAL(*persistence.OldestAuthorizationBaseHeight(), first.statement.height);
        BOOST_CHECK(persistence.LoadRecoveryUniverse(GetRecoveryUniverseSourceId(
            genesis, first.statement.roster_beacons.active.recovery_authority_source)));
    }
    {
        ProductionPQChainLockPersistence reopened{DiskParams(path), genesis, config};
        uint64_t revision;
        auto retained{reopened.LoadHistoricalSyncBoundaries(&revision)};
        BOOST_REQUIRE_EQUAL(retained.size(), 2U);
        BOOST_CHECK(retained[0].record.RecordIdentity() == second_identity);
        BOOST_CHECK(retained[1].record.RecordIdentity() == first_identity);
        BOOST_CHECK(!reopened.HasBest());
        BOOST_CHECK_EQUAL(reopened.LoadAuthorizationBases().size(),
                          VERIFIED_AUTHORIZATION_BASE_CAPACITY);
        BOOST_CHECK(!reopened.LoadAuthorizationBase(first.GetLogicalId(genesis)));
        BOOST_CHECK(reopened.LoadRecoveryUniverse(GetRecoveryUniverseSourceId(
            genesis, first.statement.roster_beacons.active.recovery_authority_source)));
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Invalidate(
            reopened, second_identity, revision));
        retained = reopened.LoadHistoricalSyncBoundaries(&revision);
        BOOST_REQUIRE_EQUAL(retained.size(), 1U);
        BOOST_CHECK(retained[0].record.RecordIdentity() == first_identity);
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Invalidate(
            reopened, first_identity, revision));
        BOOST_CHECK(reopened.LoadHistoricalSyncBoundaries().empty());
        BOOST_CHECK(!reopened.LoadRecoveryUniverse(GetRecoveryUniverseSourceId(
            genesis, first.statement.roster_beacons.active.recovery_authority_source)));
        BOOST_REQUIRE(reopened.OldestAuthorizationBaseHeight());
        BOOST_CHECK_EQUAL(*reopened.OldestAuthorizationBaseHeight(), 925);
    }
}

BOOST_AUTO_TEST_CASE(historical_sync_handoff_requires_replacement_carrier_coverage)
{
    const fs::path path{m_path_root / "pqcl_historical_sync_handoff"};
    const uint256 genesis{NonNullHash(12'000'001)};
    const auto config{MakeConfig()};
    auto first{MakeChainLock(865, config.activation_predecessor_height,
                            NonNullHash(config.activation_predecessor_height), 12'000'002)};
    SetExactInitialization(first, genesis, 12'000'002);
    auto second{MakeChainLock(885, 880, NonNullHash(880), 12'000'003)};
    SetExactContinuation(second, genesis, first);
    auto third{MakeChainLock(905, 900, NonNullHash(900), 12'000'004)};
    SetExactContinuation(third, genesis, second);
    const auto context = [&](const FinalChainLock& chainlock) {
        return ChainLockStoreTestContextFactory::CreateDurable(
            genesis, config.chainlock_schedule, chainlock.statement);
    };
    ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
    for (const auto* chainlock : {&first, &second, &third}) {
        BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(
            *chainlock, context(*chainlock), nullptr,
            MakePersistenceRecoveryUniverse(genesis,
                chainlock->statement.roster_beacons.active.recovery_authority_source)));
    }
    uint64_t revision{0};
    BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Persist(
        persistence, first, context(first), MakeHistoricalSyncBoundary(genesis, config, first), revision));
    (void)persistence.LoadHistoricalSyncBoundaries(&revision);
    BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Persist(
        persistence, second, context(second), MakeHistoricalSyncBoundary(genesis, config, second), revision));
    (void)persistence.LoadHistoricalSyncBoundaries(&revision);
    auto replacement{MakeHistoricalSyncBoundary(genesis, config, third)};
    const FinalChainLockRecordMetadata fake_cover{
        third.GetLogicalId(genesis), third.GetWitnessId(genesis), third.statement};
    BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Persist(
        persistence, third, context(third), replacement, revision, fake_cover));
    BOOST_REQUIRE(persistence.PersistBest(second, context(second)));
    const auto second_best{persistence.GetFinalityState().best};
    BOOST_REQUIRE(second_best);
    replacement.durable_prior = second_best->AuthorizationBase();
    // B's target is not its receipt carrier: accepting B cannot retire A.
    BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Persist(
        persistence, third, context(third), replacement, revision, second_best));
    BOOST_REQUIRE(persistence.PersistBest(third, context(third)));
    const auto third_best{persistence.GetFinalityState().best};
    BOOST_REQUIRE(third_best);
    replacement.durable_prior = third_best->AuthorizationBase();
    BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Persist(
        persistence, third, context(third), replacement, revision, second_best));
    BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Persist(
        persistence, third, context(third), replacement, revision, third_best));
    const auto retained{persistence.LoadHistoricalSyncBoundaries()};
    BOOST_REQUIRE_EQUAL(retained.size(), 2U);
    BOOST_CHECK(retained[0].record.ChainLock() == third);
    BOOST_CHECK(retained[1].record.ChainLock() == second);
    BOOST_CHECK(persistence.GetFinalityState().best == third_best);
}

BOOST_AUTO_TEST_CASE(historical_bootstrap_ordinary_coverage_retires_only_the_local_role)
{
    const uint256 genesis{NonNullHash(12'100'001)};
    const auto config{MakeConfig()};
    auto base{MakeChainLock(865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 12'100'002)};
    SetExactInitialization(base, genesis, 12'100'002);
    auto second{MakeChainLock(885, 880, NonNullHash(880), 12'100'003)};
    SetExactContinuation(second, genesis, base);
    auto third{MakeChainLock(905, 900, NonNullHash(900), 12'100'004)};
    SetExactContinuation(third, genesis, second);
    const auto context = [&](const FinalChainLock& candidate) {
        return ChainLockStoreTestContextFactory::CreateDurable(genesis, config.chainlock_schedule, candidate.statement);
    };
    const auto universe{MakePersistenceRecoveryUniverse(genesis,
        base.statement.roster_beacons.active.recovery_authority_source)};
    for (const bool equal_base : {true, false}) {
        const fs::path path{m_path_root / (equal_base ? "pqcl_retire_equal_base" : "pqcl_retire_older_base")};
        const auto& prior{equal_base ? base : second};
        std::array<uint256, 2> protected_ids;
        uint256 bootstrap_identity;
        HistoricalSyncBoundary boundary;
        FinalChainLockRecordMetadata covering;
        {
            ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
            for (const auto* candidate : {&base, &second, &third}) {
                BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(*candidate, context(*candidate), nullptr, universe));
            }
            uint64_t revision{0};
            for (const auto* serving : {equal_base ? &base : &second, equal_base ? &second : &third}) {
                BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Persist(persistence,
                    *serving, context(*serving), MakeHistoricalSyncBoundary(genesis, config, *serving), revision));
                (void)persistence.LoadHistoricalSyncBoundaries(&revision);
            }
            BOOST_REQUIRE(equal_base
                ? persistence.PersistInitializedBest(prior, context(prior), nullptr, nullptr, std::nullopt, universe)
                : persistence.PersistBest(prior, context(prior)));
            boundary = MakeHistoricalSyncBoundary(genesis, config, base);
            boundary.coverage_height = 930;
            boundary.coverage_hash = NonNullHash(12'100'005);
            boundary.durable_prior = persistence.GetFinalityState().best->AuthorizationBase();
            BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::PersistBootstrap(
                persistence, base, context(base), boundary, revision));
            bootstrap_identity = persistence.LoadHistoricalSyncBootstrap(&revision)->record.RecordIdentity();
            const auto serving{persistence.LoadHistoricalSyncBoundaries()};
            BOOST_REQUIRE_EQUAL(serving.size(), 2U);
            for (std::size_t i{0}; i < serving.size(); ++i) protected_ids[i] = serving[i].record.RecordIdentity();
            ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
            BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::RetireBootstrap(
                persistence, bootstrap_identity, revision, *persistence.GetFinalityState().best, &error));
            BOOST_CHECK(error == ChainLockPersistenceError::HEIGHT_CONFLICT);
            auto candidate{MakeChainLock(930, 925, NonNullHash(925), 12'100'006)};
            candidate.statement.block_hash = boundary.coverage_hash;
            candidate.statement.btcc_receipt_state = boundary.receipt_state;
            SetExactContinuation(candidate, genesis, prior);
            BOOST_REQUIRE(persistence.PersistBest(candidate, context(candidate)));
            covering = *persistence.GetFinalityState().best;
            BOOST_REQUIRE(persistence.LoadHistoricalSyncBootstrap());
            for (unsigned mutation{0}; mutation < 3; ++mutation) {
                auto expected{covering};
                if (mutation == 2) expected.witness_id = NonNullHash(12'100'007);
                BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::RetireBootstrap(
                    persistence, mutation == 0 ? NonNullHash(12'100'008) : bootstrap_identity,
                    mutation == 1 ? revision - 1 : revision, expected));
                BOOST_CHECK(persistence.IsHistoricalSyncRecordCurrent(boundary, bootstrap_identity));
            }
            auto newer{MakeChainLock(935, 930, candidate.statement.block_hash, 12'100'009)};
            newer.statement.btcc_receipt_state = boundary.receipt_state;
            SetExactContinuation(newer, genesis, candidate);
            BOOST_REQUIRE(persistence.PersistBest(newer, context(newer)));
            uint64_t unchanged_revision{0};
            BOOST_REQUIRE(persistence.LoadHistoricalSyncBootstrap(&unchanged_revision));
            BOOST_CHECK_EQUAL(unchanged_revision, revision);
            BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::RetireBootstrap(
                persistence, bootstrap_identity, revision, covering));
            covering = *persistence.GetFinalityState().best;
        }
        {
            // The serving roles, not redundant seed archive rows, must keep
            // the ordinary winner's exact authorization dependency intact.
            CDBWrapper raw{DiskParams(path)};
            for (const auto* candidate : {&base, &second, &third}) {
                BOOST_REQUIRE(raw.Erase(RawAuthorizationBaseKey{
                    PQ_CHAINLOCK_PERSISTENCE_AUTHORIZATION_BASE_KEY, candidate->GetLogicalId(genesis)}, /*fSync=*/true));
            }
        }
        {
            ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
            uint64_t revision{0};
            BOOST_REQUIRE(persistence.LoadHistoricalSyncBootstrap(&revision));
            if (!equal_base) {
                ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
                BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::RetireBootstrap(
                    persistence, bootstrap_identity, revision, covering, &error));
                BOOST_CHECK(error == ChainLockPersistenceError::HEIGHT_CONFLICT);
                BOOST_CHECK(persistence.IsHistoricalSyncRecordCurrent(boundary, bootstrap_identity));
                const auto prior_best{persistence.LoadBest()->ChainLock()};
                auto advanced{MakeChainLock(940, 935, prior_best.statement.block_hash, 12'100'010)};
                SetExactContinuation(advanced, genesis, prior_best);
                advanced.statement.btcc_receipt_state = MakeHistoricalSyncBoundary(genesis, config, third).receipt_state;
                BOOST_REQUIRE(persistence.PersistBest(advanced, context(advanced)));
                covering = *persistence.GetFinalityState().best;
            }
            HistoricalSyncBoundaryPersistenceTestAccess::FailNextHistoricalWrite(persistence);
            ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
            BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::RetireBootstrap(
                persistence, bootstrap_identity, revision, covering, &error));
            BOOST_CHECK(error == ChainLockPersistenceError::IO_FAILURE);
            uint64_t failed_revision{0};
            BOOST_REQUIRE(persistence.LoadHistoricalSyncBootstrap(&failed_revision));
            BOOST_CHECK_EQUAL(failed_revision, revision);
            BOOST_CHECK(persistence.LoadHistoricalSyncBootstrap()->record.RecordIdentity() == bootstrap_identity);
            BOOST_CHECK(persistence.GetFinalityState().best == covering);
            const auto serving{persistence.LoadHistoricalSyncBoundaries()};
            BOOST_REQUIRE_EQUAL(serving.size(), 2U);
            for (std::size_t i{0}; i < serving.size(); ++i) BOOST_CHECK(serving[i].record.RecordIdentity() == protected_ids[i]);
        }
        {
            ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
            uint64_t revision{0};
            BOOST_REQUIRE(persistence.LoadHistoricalSyncBootstrap(&revision));
            const auto finality{persistence.GetFinalityState()};
            const auto recovery_precommit{persistence.LoadRosterRecoveryPrecommit()};
            BOOST_CHECK_EQUAL(*persistence.OldestAuthorizationBaseHeight(), base.statement.height);
            BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::RetireBootstrap(
                persistence, bootstrap_identity, revision, covering));
            BOOST_CHECK(!persistence.LoadHistoricalSyncBootstrap());
            BOOST_CHECK(!persistence.IsHistoricalSyncRecordCurrent(boundary, bootstrap_identity));
            BOOST_CHECK(persistence.GetFinalityState().best == finality.best);
            BOOST_CHECK(persistence.GetFinalityState().unsealed_btcc == finality.unsealed_btcc);
            BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == recovery_precommit);
            BOOST_CHECK_EQUAL(*persistence.OldestAuthorizationBaseHeight(), equal_base ? 865 : 885);
            const auto serving{persistence.LoadHistoricalSyncBoundaries(&revision)};
            BOOST_REQUIRE_EQUAL(serving.size(), 2U);
            for (std::size_t i{0}; i < serving.size(); ++i) {
                BOOST_CHECK(serving[i].record.RecordIdentity() == protected_ids[i]);
                BOOST_CHECK(persistence.IsHistoricalSyncRecordCurrent(serving[i].boundary, protected_ids[i]));
            }
        }
        ProductionPQChainLockPersistence reopened{DiskParams(path), genesis, config};
        BOOST_CHECK(!reopened.LoadHistoricalSyncBootstrap());
        BOOST_CHECK(reopened.GetFinalityState().best == covering);
        const auto serving{reopened.LoadHistoricalSyncBoundaries()};
        BOOST_REQUIRE_EQUAL(serving.size(), 2U);
        for (std::size_t i{0}; i < serving.size(); ++i) BOOST_CHECK(serving[i].record.RecordIdentity() == protected_ids[i]);
    }
}

BOOST_AUTO_TEST_CASE(historical_bootstrap_replaces_across_restarts_and_promotes_exact_successor)
{
    const uint256 genesis{NonNullHash(12'200'001)};
    const auto config{MakeConfig()};
    std::vector<FinalChainLock> history;
    history.push_back(MakeChainLock(865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 12'200'002));
    SetExactInitialization(history.back(), genesis, 12'200'002);
    for (int32_t height{885}; height <= 1025; height += 20) {
        auto next{MakeChainLock(height, height - 5, NonNullHash(height - 5),
                                12'200'000 + height)};
        SetExactContinuation(next, genesis, history.back());
        history.push_back(std::move(next));
    }
    const auto context = [&](const FinalChainLock& certificate) {
        return ChainLockStoreTestContextFactory::CreateDurable(
            genesis, config.chainlock_schedule, certificate.statement);
    };
    const auto universe{MakePersistenceRecoveryUniverse(genesis,
        history.front().statement.roster_beacons.active.recovery_authority_source)};
    const auto metadata = [&](const FinalChainLock& certificate) {
        return FinalChainLockRecordMetadata{certificate.GetLogicalId(genesis),
            certificate.GetWitnessId(genesis), certificate.statement};
    };
    for (unsigned mode{0}; mode < 4; ++mode) {
        BOOST_TEST_CONTEXT("bootstrap restart mode=" << mode) {
            const bool returning{mode >= 2};
            const bool catchup{mode != 3};
            const std::optional<RosterRecoveryPrecommit> precommit{
                mode == 1 ? std::optional{MakeInitializationPrecommit(12'200'010)} : std::nullopt};
            const fs::path path{m_path_root / fs::PathFromString(
                strprintf("pqcl_replaceable_bootstrap_%u", mode))};
            std::optional<FinalChainLockRecordMetadata> durable;
            std::array<uint256, 2> serving_ids;
            {
                ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
                if (precommit) BOOST_REQUIRE(persistence.PersistRosterRecoveryPrecommit(*precommit));
                uint64_t revision{0};
                for (std::size_t index{0}; index < 2; ++index) {
                    const auto& base{history[index]};
                    BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(
                        base, context(base), nullptr, universe));
                    BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Persist(
                        persistence, base, context(base),
                        MakeHistoricalSyncBoundary(genesis, config, base), revision));
                    (void)persistence.LoadHistoricalSyncBoundaries(&revision);
                }
                if (returning) BOOST_REQUIRE(persistence.PersistBest(history[1], context(history[1])));
                durable = persistence.GetFinalityState().best;
                const auto serving{persistence.LoadHistoricalSyncBoundaries()};
                BOOST_REQUIRE_EQUAL(serving.size(), 2U);
                for (std::size_t slot{0}; slot < 2; ++slot) serving_ids[slot] = serving[slot].record.RecordIdentity();
            }
            {
                CDBWrapper raw{DiskParams(path)};
                for (std::size_t index{0}; index < 2; ++index) {
                    BOOST_REQUIRE(raw.Erase(RawAuthorizationBaseKey{
                        PQ_CHAINLOCK_PERSISTENCE_AUTHORIZATION_BASE_KEY,
                        history[index].GetLogicalId(genesis)}, /*fSync=*/true));
                }
            }
            std::optional<HistoricalSyncBoundary> previous_boundary;
            uint256 previous_identity;
            for (std::size_t index{2}; index < 6; ++index) {
                const auto& base{history[index]};
                {
                    ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
                    uint64_t revision{0};
                    const auto restored{persistence.LoadHistoricalSyncBootstrap(&revision)};
                    BOOST_CHECK(static_cast<bool>(restored) == previous_boundary.has_value());
                    if (restored) {
                        BOOST_CHECK(restored->record.RecordIdentity() == previous_identity);
                        BOOST_CHECK(restored->boundary == *previous_boundary);
                    }
                    BOOST_CHECK(persistence.LoadAuthorizationBases().empty());
                    BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(base, context(base), nullptr, universe));
                    auto boundary{MakeHistoricalSyncBoundary(genesis, config, base)};
                    boundary.durable_prior = durable ? durable->AuthorizationBase() : RosterAuthorizationBaseIdentity{};
                    auto wrong_prior{boundary};
                    wrong_prior.durable_prior = returning ? RosterAuthorizationBaseIdentity{} : metadata(history[0]).AuthorizationBase();
                    BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistBootstrap(
                        persistence, base, context(base), wrong_prior, revision));
                    ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
                    BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistBootstrap(
                        persistence, base, context(base), boundary, revision - 1, &error));
                    BOOST_CHECK(error == ChainLockPersistenceError::HEIGHT_CONFLICT);
                    BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::PersistBootstrap(
                        persistence, base, context(base), boundary, revision));
                    auto saved{persistence.LoadHistoricalSyncBootstrap(&revision)};
                    BOOST_REQUIRE(saved);
                    const uint64_t saved_revision{revision};
                    BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::PersistBootstrap(
                        persistence, base, context(base), boundary, revision));
                    (void)persistence.LoadHistoricalSyncBootstrap(&revision);
                    BOOST_CHECK_EQUAL(revision, saved_revision);
                    boundary.coverage_height += 5;
                    boundary.coverage_hash = NonNullHash(12'220'000 + boundary.coverage_height);
                    BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::PersistBootstrap(
                        persistence, base, context(base), boundary, revision));
                    const auto original{saved->boundary};
                    saved = persistence.LoadHistoricalSyncBootstrap(&revision);
                    BOOST_REQUIRE(saved);
                    BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistBootstrap(
                        persistence, base, context(base), original, revision, &error));
                    BOOST_CHECK(error == ChainLockPersistenceError::STALE_HEIGHT);
                    if (previous_boundary) {
                        BOOST_CHECK(!persistence.IsHistoricalSyncRecordCurrent(*previous_boundary, previous_identity));
                        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::InvalidateBootstrap(
                            persistence, previous_identity, revision));
                    }
                    BOOST_CHECK(persistence.IsHistoricalSyncRecordCurrent(boundary, saved->record.RecordIdentity()));
                    const auto serving{persistence.LoadHistoricalSyncBoundaries()};
                    BOOST_REQUIRE_EQUAL(serving.size(), 2U);
                    for (std::size_t slot{0}; slot < 2; ++slot) {
                        BOOST_CHECK(serving[slot].record.RecordIdentity() == serving_ids[slot]);
                        BOOST_CHECK(persistence.IsHistoricalSyncRecordCurrent(serving[slot].boundary, serving_ids[slot]));
                    }
                    BOOST_CHECK(persistence.GetFinalityState().best == durable);
                    BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == precommit);
                    BOOST_REQUIRE(persistence.OldestAuthorizationBaseHeight());
                    BOOST_CHECK_EQUAL(*persistence.OldestAuthorizationBaseHeight(), 865);
                    previous_boundary = saved->boundary;
                    previous_identity = saved->record.RecordIdentity();
                }
                // Seeded ordinary bytes are removed before restart. The real
                // imported B must survive solely in its dedicated local role.
                CDBWrapper raw{DiskParams(path)};
                BOOST_REQUIRE(raw.Erase(RawAuthorizationBaseKey{
                    PQ_CHAINLOCK_PERSISTENCE_AUTHORIZATION_BASE_KEY,
                    base.GetLogicalId(genesis)}, /*fSync=*/true));
            }
            const auto& base{history[5]};
            const auto& successor{history[6]};
            RosterAuthorizationVerificationContext authorization;
            authorization.admission = RosterAuthorizationAdmission::LIVE;
            authorization.authorization_base = successor.statement.roster_authorization_base;
            authorization.previous = RosterAuthorizationPriorState{
                base.statement.roster_authorization_state_hash, base.statement.roster_beacons};
            const auto successor_context{ChainLockStoreTestContextFactory::Create(
                config.chainlock_schedule, successor.statement, context(successor)->RosterSetPtr(), 0b1111, authorization)};
            uint256 promoted_identity;
            {
                ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
                uint64_t revision{0};
                const auto imported{persistence.LoadHistoricalSyncBootstrap(&revision)};
                BOOST_REQUIRE(imported);
                BOOST_CHECK(!persistence.PersistBest(successor, successor_context));
                BOOST_CHECK(!persistence.PersistUnsealedBTCC(successor, successor_context));
                for (unsigned mutation{0}; mutation < 7; ++mutation) {
                    auto boundary{imported->boundary};
                    auto identity{previous_identity};
                    auto covered{serving_ids};
                    auto expected_precommit{precommit};
                    auto candidate_id{successor.GetLogicalId(genesis)};
                    uint64_t expected_revision{revision};
                    if (mutation == 0) ++expected_revision;
                    if (mutation == 1) identity = NonNullHash(12'230'001);
                    if (mutation == 2) covered[0] = NonNullHash(12'230'002);
                    if (mutation == 3) covered[1] = NonNullHash(12'230'003);
                    if (mutation == 4) candidate_id = NonNullHash(12'230'004);
                    if (mutation == 5) expected_precommit = MakeInitializationPrecommit(12'230'005);
                    if (mutation == 6) boundary.coverage_hash = NonNullHash(12'230'006);
                    const auto bad{HistoricalSyncBoundaryPersistenceTestAccess::SuccessorProof(
                        boundary, candidate_id, expected_precommit, expected_revision, identity, covered)};
                    BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
                        persistence, successor, successor_context, bad, nullptr, catchup));
                    BOOST_CHECK(persistence.GetFinalityState().best == durable);
                    BOOST_REQUIRE(persistence.LoadHistoricalSyncBootstrap());
                    BOOST_CHECK(persistence.LoadHistoricalSyncBootstrap()->record.RecordIdentity() == previous_identity);
                }
                const auto proof{HistoricalSyncBoundaryPersistenceTestAccess::SuccessorProof(
                    imported->boundary, successor.GetLogicalId(genesis), precommit,
                    revision, previous_identity, serving_ids)};
                for (unsigned mutation{0}; mutation < 4; ++mutation) {
                    auto wrong{authorization};
                    if (mutation == 0) wrong.previous.reset();
                    if (mutation == 1) wrong.authorization_base.logical_id = NonNullHash(12'230'007);
                    if (mutation == 2) wrong.admission = RosterAuthorizationAdmission::POW_HISTORY;
                    if (mutation == 3) wrong.admission = RosterAuthorizationAdmission::TRUSTED_PERSISTENCE;
                    const auto wrong_context{ChainLockStoreTestContextFactory::Create(
                        config.chainlock_schedule, successor.statement,
                        successor_context->RosterSetPtr(), 0b1111, wrong)};
                    BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
                        persistence, successor, wrong_context, proof, nullptr, catchup));
                }
                auto too_early{MakeChainLock(imported->boundary.coverage_height,
                    imported->boundary.coverage_height - 5,
                    NonNullHash(imported->boundary.coverage_height - 5), 12'230'008)};
                SetExactContinuation(too_early, genesis, base);
                const auto early_context{ChainLockStoreTestContextFactory::Create(
                    config.chainlock_schedule, too_early.statement,
                    successor_context->RosterSetPtr(), 0b1111, authorization)};
                const auto early_proof{HistoricalSyncBoundaryPersistenceTestAccess::SuccessorProof(
                    imported->boundary, too_early.GetLogicalId(genesis), precommit,
                    revision, previous_identity, serving_ids)};
                BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
                    persistence, too_early, early_context, early_proof, nullptr, catchup));
                BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
                    persistence, successor, successor_context, proof, nullptr, catchup));
                BOOST_CHECK(!persistence.LoadHistoricalSyncBootstrap());
                BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());
                BOOST_REQUIRE(persistence.LoadBest());
                BOOST_CHECK(persistence.LoadBest()->ChainLock() == successor);
                BOOST_CHECK(persistence.HasCatchupMarker() == catchup);
                BOOST_CHECK(persistence.IsHistoricalSyncRecordCurrent(imported->boundary, previous_identity));
                auto different_boundary{imported->boundary};
                different_boundary.coverage_hash = NonNullHash(12'230'009);
                BOOST_CHECK(!persistence.IsHistoricalSyncRecordCurrent(different_boundary, previous_identity));
                const auto serving{persistence.LoadHistoricalSyncBoundaries(&revision)};
                BOOST_REQUIRE_EQUAL(serving.size(), 2U);
                BOOST_CHECK(serving[0].record.ChainLock() == base);
                promoted_identity = serving[0].record.RecordIdentity();
                BOOST_CHECK(promoted_identity != previous_identity);
                BOOST_CHECK(persistence.IsHistoricalSyncRecordCurrent(serving[0].boundary, promoted_identity));
                BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
                    persistence, successor, successor_context, proof, nullptr, catchup));
                BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Invalidate(
                    persistence, promoted_identity, revision));
            }
            {
                ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
                BOOST_REQUIRE(persistence.LoadBest());
                BOOST_CHECK(persistence.LoadBest()->ChainLock() == successor);
                BOOST_CHECK(!persistence.LoadHistoricalSyncBootstrap());
                BOOST_CHECK(!persistence.LoadAuthorizationBase(base.GetLogicalId(genesis)));
                uint64_t revision{0};
                const auto serving{persistence.LoadHistoricalSyncBoundaries(&revision)};
                BOOST_REQUIRE_EQUAL(serving.size(), 2U);
                BOOST_CHECK(serving[0].record.RecordIdentity() == promoted_identity);
                for (std::size_t index{7}; index < history.size(); ++index) {
                    const auto& next{history[index]};
                    BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(next, context(next), nullptr, universe));
                    auto boundary{MakeHistoricalSyncBoundary(genesis, config, next)};
                    boundary.durable_prior = metadata(successor).AuthorizationBase();
                    BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::PersistBootstrap(
                        persistence, next, context(next), boundary, revision));
                    const auto staged{persistence.LoadHistoricalSyncBootstrap(&revision)};
                    BOOST_REQUIRE(staged);
                    BOOST_CHECK(persistence.GetFinalityState().best == std::optional{metadata(successor)});
                    BOOST_CHECK(persistence.LoadHistoricalSyncBoundaries()[0].record.RecordIdentity() == promoted_identity);
                }
                const auto staged{persistence.LoadHistoricalSyncBootstrap()};
                BOOST_REQUIRE(staged);
                BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::InvalidateBootstrap(
                    persistence, staged->record.RecordIdentity(), revision - 1));
                BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::InvalidateBootstrap(
                    persistence, staged->record.RecordIdentity(), revision));
                BOOST_CHECK(!persistence.LoadHistoricalSyncBootstrap());
                BOOST_CHECK(!persistence.IsHistoricalSyncRecordCurrent(
                    staged->boundary, staged->record.RecordIdentity()));
                BOOST_CHECK(persistence.LoadBest()->ChainLock() == successor);
                auto covering{MakeChainLock(1040, 1035, NonNullHash(1035), 12'230'010)};
                SetExactContinuation(covering, genesis, successor);
                BOOST_REQUIRE(persistence.PersistBest(covering, context(covering)));
                (void)persistence.LoadHistoricalSyncBoundaries(&revision);
                BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Invalidate(
                    persistence, promoted_identity, revision));
                BOOST_CHECK(!persistence.IsHistoricalSyncRecordCurrent(*previous_boundary, previous_identity));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(historical_bootstrap_successor_rejects_changed_durable_prior)
{
    const uint256 genesis{NonNullHash(12'240'001)};
    const auto config{MakeConfig()};
    auto first{MakeChainLock(865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 12'240'002)};
    SetExactInitialization(first, genesis, 12'240'002);
    auto prior{MakeChainLock(885, 880, NonNullHash(880), 12'240'003)};
    SetExactContinuation(prior, genesis, first);
    auto imported{MakeChainLock(905, 900, NonNullHash(900), 12'240'004)};
    SetExactContinuation(imported, genesis, prior);
    auto candidate{MakeChainLock(925, 920, NonNullHash(920), 12'240'005)};
    SetExactContinuation(candidate, genesis, imported);
    const auto context = [&](const FinalChainLock& certificate) {
        return ChainLockStoreTestContextFactory::CreateDurable(
            genesis, config.chainlock_schedule, certificate.statement);
    };
    const auto universe{MakePersistenceRecoveryUniverse(genesis,
        first.statement.roster_beacons.active.recovery_authority_source)};
    ProductionPQChainLockPersistence persistence{
        MemoryParams(m_path_root / "pqcl_bootstrap_prior_changed"), genesis, config};
    BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(first, context(first), nullptr, universe));
    BOOST_REQUIRE(persistence.PersistBest(prior, context(prior)));
    BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(imported, context(imported), nullptr, universe));
    auto boundary{MakeHistoricalSyncBoundary(genesis, config, imported)};
    boundary.durable_prior = persistence.GetFinalityState().best->AuthorizationBase();
    BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::PersistBootstrap(
        persistence, imported, context(imported), boundary, 0));
    uint64_t revision{0};
    const auto staged{persistence.LoadHistoricalSyncBootstrap(&revision)};
    BOOST_REQUIRE(staged);
    const auto proof{HistoricalSyncBoundaryPersistenceTestAccess::SuccessorProof(
        boundary, candidate.GetLogicalId(genesis), std::nullopt, revision,
        staged->record.RecordIdentity())};
    RosterAuthorizationVerificationContext authorization;
    authorization.admission = RosterAuthorizationAdmission::LIVE;
    authorization.authorization_base = candidate.statement.roster_authorization_base;
    authorization.previous = RosterAuthorizationPriorState{
        imported.statement.roster_authorization_state_hash, imported.statement.roster_beacons};
    const auto candidate_context{ChainLockStoreTestContextFactory::Create(
        config.chainlock_schedule, candidate.statement, context(candidate)->RosterSetPtr(), 0b1111, authorization)};
    auto advanced{MakeChainLock(895, 890, NonNullHash(890), 12'240'006)};
    SetExactContinuation(advanced, genesis, prior);
    BOOST_REQUIRE(persistence.PersistBest(advanced, context(advanced)));
    uint64_t unchanged_revision{0};
    BOOST_REQUIRE(persistence.LoadHistoricalSyncBootstrap(&unchanged_revision));
    BOOST_CHECK_EQUAL(unchanged_revision, revision);
    BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
        persistence, candidate, candidate_context, proof));
    BOOST_CHECK(persistence.LoadBest()->ChainLock() == advanced);
    BOOST_CHECK(persistence.LoadHistoricalSyncBootstrap()->record.RecordIdentity() == staged->record.RecordIdentity());
}

BOOST_AUTO_TEST_CASE(historical_bootstrap_promotion_preserves_the_unsealed_fallback_base)
{
    const uint256 genesis{NonNullHash(12'250'001)};
    const auto config{MakeConfig()};
    const fs::path path{m_path_root / "pqcl_bootstrap_unsealed_fallback"};
    auto first{MakeChainLock(865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 12'250'002)};
    SetExactInitialization(first, genesis, 12'250'002);
    auto current{MakeChainLock(885, 880, NonNullHash(880), 12'250'003)};
    SetExactContinuation(current, genesis, first);
    auto imported{MakeChainLock(905, 900, NonNullHash(900), 12'250'004)};
    SetExactContinuation(imported, genesis, current);
    auto unsealed{MakeChainLock(925, 920, NonNullHash(920), 12'250'005)};
    SetExactContinuation(unsealed, genesis, first);
    auto successor{MakeChainLock(930, 925, unsealed.statement.block_hash, 12'250'006)};
    SetExactContinuation(successor, genesis, imported);
    const auto context = [&](const FinalChainLock& certificate) {
        return ChainLockStoreTestContextFactory::CreateDurable(
            genesis, config.chainlock_schedule, certificate.statement);
    };
    const auto universe{MakePersistenceRecoveryUniverse(genesis,
        first.statement.roster_beacons.active.recovery_authority_source)};
    std::array<uint256, 2> covered;
    {
        ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
        uint64_t revision{0};
        for (const auto* base : {&first, &current}) {
            BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(*base, context(*base), nullptr, universe));
            BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Persist(persistence,
                *base, context(*base), MakeHistoricalSyncBoundary(genesis, config, *base), revision));
            (void)persistence.LoadHistoricalSyncBoundaries(&revision);
        }
        BOOST_REQUIRE(persistence.PersistBest(unsealed, context(unsealed)));
        BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(imported, context(imported), nullptr, universe));
        auto boundary{MakeHistoricalSyncBoundary(genesis, config, imported)};
        boundary.durable_prior = persistence.GetFinalityState().best->AuthorizationBase();
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::PersistBootstrap(
            persistence, imported, context(imported), boundary, revision));
        const auto serving{persistence.LoadHistoricalSyncBoundaries()};
        BOOST_REQUIRE_EQUAL(serving.size(), 2U);
        for (std::size_t slot{0}; slot < 2; ++slot) covered[slot] = serving[slot].record.RecordIdentity();
    }
    {
        CDBWrapper raw{DiskParams(path)};
        for (const auto* base : {&first, &current, &imported}) {
            BOOST_REQUIRE(raw.Erase(RawAuthorizationBaseKey{
                PQ_CHAINLOCK_PERSISTENCE_AUTHORIZATION_BASE_KEY,
                base->GetLogicalId(genesis)}, /*fSync=*/true));
        }
    }
    {
        ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
        uint64_t revision{0};
        const auto staged{persistence.LoadHistoricalSyncBootstrap(&revision)};
        BOOST_REQUIRE(staged);
        RosterAuthorizationVerificationContext authorization;
        authorization.admission = RosterAuthorizationAdmission::LIVE;
        authorization.authorization_base = successor.statement.roster_authorization_base;
        authorization.previous = RosterAuthorizationPriorState{
            imported.statement.roster_authorization_state_hash, imported.statement.roster_beacons};
        const auto successor_context{ChainLockStoreTestContextFactory::Create(
            config.chainlock_schedule, successor.statement, context(successor)->RosterSetPtr(), 0b1111, authorization)};
        const auto proof{HistoricalSyncBoundaryPersistenceTestAccess::SuccessorProof(
            staged->boundary, successor.GetLogicalId(genesis), std::nullopt,
            revision, staged->record.RecordIdentity(), covered)};
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
            persistence, successor, successor_context, proof, nullptr, /*catchup=*/false));
        const auto serving{persistence.LoadHistoricalSyncBoundaries(&revision)};
        BOOST_REQUIRE_EQUAL(serving.size(), 2U);
        BOOST_CHECK(serving[0].record.ChainLock() == imported);
        BOOST_CHECK(serving[1].record.ChainLock() == first);
        BOOST_CHECK(serving[1].record.RecordIdentity() == covered[1]);
        BOOST_REQUIRE(persistence.LoadUnsealedBTCC());
        BOOST_CHECK(persistence.LoadUnsealedBTCC()->ChainLock() == unsealed);
        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Invalidate(
            persistence, covered[1], revision));
    }
    ProductionPQChainLockPersistence reopened{DiskParams(path), genesis, config};
    BOOST_REQUIRE(reopened.LoadBest());
    BOOST_CHECK(reopened.LoadBest()->ChainLock() == successor);
    BOOST_REQUIRE(reopened.LoadUnsealedBTCC());
    BOOST_CHECK(reopened.LoadUnsealedBTCC()->ChainLock() == unsealed);
    uint64_t revision{0};
    (void)reopened.LoadHistoricalSyncBoundaries(&revision);
    BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Invalidate(reopened, covered[1], revision));
    auto covering{MakeChainLock(940, 935, NonNullHash(935), 12'250'007)};
    SetExactContinuation(covering, genesis, successor);
    BOOST_REQUIRE(reopened.PersistBest(covering, context(covering)));
    BOOST_CHECK(!reopened.LoadUnsealedBTCC());
    BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Invalidate(reopened, covered[1], revision));
}

BOOST_AUTO_TEST_CASE(historical_bootstrap_capsule_ownership_is_replaceable_and_restart_exact)
{
    const uint256 genesis{NonNullHash(12'300'001)};
    const auto config{MakeConfig()};
    const fs::path path{m_path_root / "pqcl_bootstrap_capsule_ownership"};
    uint256 previous_source;
    uint256 previous_identity;
    std::optional<HistoricalSyncBoundary> previous_boundary;
    for (unsigned index{0}; index < 4; ++index) {
        auto initializer{MakeChainLock(865, config.activation_predecessor_height,
            NonNullHash(config.activation_predecessor_height), 12'300'010 + index)};
        SetExactInitialization(initializer, genesis, 12'300'010 + index);
        const int32_t height{885 + static_cast<int32_t>(index) * 20};
        auto base{MakeChainLock(height, height - 5, NonNullHash(height - 5), 12'300'020 + index)};
        SetExactContinuation(base, genesis, initializer);
        const auto context{ChainLockStoreTestContextFactory::CreateDurable(
            genesis, config.chainlock_schedule, base.statement)};
        const auto universe{MakePersistenceRecoveryUniverse(genesis,
            base.statement.roster_beacons.active.recovery_authority_source)};
        BOOST_REQUIRE(universe);
        BOOST_CHECK(universe->SourceId() != previous_source);
        {
            ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
            uint64_t revision{0};
            const auto restored{persistence.LoadHistoricalSyncBootstrap(&revision)};
            BOOST_CHECK(static_cast<bool>(restored) == previous_boundary.has_value());
            if (restored) {
                BOOST_CHECK(restored->record.RecordIdentity() == previous_identity);
                BOOST_CHECK(persistence.IsHistoricalSyncRecordCurrent(*previous_boundary, previous_identity));
                BOOST_CHECK(persistence.LoadRecoveryUniverse(previous_source));
            }
            BOOST_CHECK(persistence.LoadAuthorizationBases().empty());
            BOOST_CHECK(persistence.LoadHistoricalSyncBoundaries().empty());
            BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(base, context, nullptr, universe));
            const auto boundary{MakeHistoricalSyncBoundary(genesis, config, base)};
            BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::PersistBootstrap(
                persistence, base, context, boundary, revision));
            const auto saved{persistence.LoadHistoricalSyncBootstrap(&revision)};
            BOOST_REQUIRE(saved);
            if (previous_boundary) {
                BOOST_CHECK(!persistence.LoadRecoveryUniverse(previous_source));
                BOOST_CHECK(!persistence.IsHistoricalSyncRecordCurrent(*previous_boundary, previous_identity));
            }
            BOOST_CHECK(persistence.LoadRecoveryUniverse(universe->SourceId()));
            BOOST_CHECK(!persistence.HasBest());
            BOOST_REQUIRE(persistence.OldestAuthorizationBaseHeight());
            BOOST_CHECK_EQUAL(*persistence.OldestAuthorizationBaseHeight(), height);
            previous_source = universe->SourceId();
            previous_identity = saved->record.RecordIdentity();
            previous_boundary = boundary;
        }
        CDBWrapper raw{DiskParams(path)};
        BOOST_REQUIRE(raw.Erase(RawAuthorizationBaseKey{
            PQ_CHAINLOCK_PERSISTENCE_AUTHORIZATION_BASE_KEY,
            base.GetLogicalId(genesis)}, /*fSync=*/true));
    }
    {
        ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
        uint64_t revision{0};
        BOOST_REQUIRE(persistence.LoadHistoricalSyncBootstrap(&revision));
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::InvalidateBootstrap(
            persistence, previous_identity, revision));
        BOOST_CHECK(!persistence.IsHistoricalSyncRecordCurrent(*previous_boundary, previous_identity));
        BOOST_CHECK(!persistence.LoadRecoveryUniverse(previous_source));
        BOOST_CHECK(!persistence.OldestAuthorizationBaseHeight());
    }
    ProductionPQChainLockPersistence reopened{DiskParams(path), genesis, config};
    BOOST_CHECK(!reopened.LoadHistoricalSyncBootstrap());
    BOOST_CHECK(reopened.LoadHistoricalSyncBoundaries().empty());
    BOOST_CHECK(!reopened.HasBest());
}

BOOST_AUTO_TEST_CASE(historical_bootstrap_role_corruption_fails_closed)
{
    const uint256 genesis{NonNullHash(12'400'001)};
    const auto config{MakeConfig()};
    auto base{MakeChainLock(865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 12'400'002)};
    SetExactInitialization(base, genesis, 12'400'002);
    const auto context{ChainLockStoreTestContextFactory::CreateDurable(
        genesis, config.chainlock_schedule, base.statement)};
    const auto universe{MakePersistenceRecoveryUniverse(genesis,
        base.statement.roster_beacons.active.recovery_authority_source)};
    for (unsigned mutation{0}; mutation < 4; ++mutation) {
        const fs::path path{m_path_root / fs::PathFromString(
            strprintf("pqcl_bootstrap_role_corrupt_%u", mutation))};
        {
            ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
            BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(base, context, nullptr, universe));
            BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::PersistBootstrap(
                persistence, base, context, MakeHistoricalSyncBoundary(genesis, config, base), 0));
        }
        {
            CDBWrapper raw{DiskParams(path)};
            BOOST_REQUIRE(raw.Erase(RawAuthorizationBaseKey{
                PQ_CHAINLOCK_PERSISTENCE_AUTHORIZATION_BASE_KEY,
                base.GetLogicalId(genesis)}, /*fSync=*/true));
            const RawDiskKey key{PQ_CHAINLOCK_PERSISTENCE_HISTORICAL_SYNC_BOOTSTRAP_KEY};
            RawHistoricalSyncRecord record;
            BOOST_REQUIRE(raw.Read(key, record));
            if (mutation == 0) {
                record.checksum = NonNullHash(12'400'010);
                BOOST_REQUIRE(raw.Write(key, record, /*fSync=*/true));
            } else if (mutation == 1) {
                record.certificate.pop_back();
                BOOST_REQUIRE(raw.Write(key, record, /*fSync=*/true));
            } else if (mutation == 2) {
                BOOST_REQUIRE(raw.Erase(key, /*fSync=*/true));
                BOOST_REQUIRE(raw.Write(RawDiskKey{PQ_CHAINLOCK_PERSISTENCE_HISTORICAL_SYNC_KEY},
                                         record, /*fSync=*/true));
            } else {
                // Removing the only source capsule must not turn the staged
                // certificate into an unvalidated restart authority.
                BOOST_REQUIRE(raw.Erase(RawRecoveryUniverseKey{
                    PQ_CHAINLOCK_PERSISTENCE_RECOVERY_UNIVERSE_KEY,
                    universe->SourceId()}, /*fSync=*/true));
            }
        }
        BOOST_CHECK_THROW(ProductionPQChainLockPersistence(DiskParams(path), genesis, config), std::runtime_error);
    }
}

BOOST_AUTO_TEST_CASE(historical_sync_successor_consumes_only_exact_obsolete_initializer)
{
    const fs::path path{m_path_root / "pqcl_historical_initializer_handoff"};
    const uint256 genesis{NonNullHash(12'500'001)};
    const auto config{MakeConfig()};
    const auto staged{MakeInitializationPrecommit(12'500'002)};
    auto base{MakeChainLock(865, config.activation_predecessor_height,
                           NonNullHash(config.activation_predecessor_height), 12'500'003)};
    SetExactInitialization(base, genesis, 12'500'003);
    auto successor{MakeChainLock(885, 880, NonNullHash(880), 12'500'004)};
    SetExactContinuation(successor, genesis, base);
    const auto base_context{ChainLockStoreTestContextFactory::CreateDurable(
        genesis, config.chainlock_schedule, base.statement)};
    const auto successor_rosters{ChainLockStoreTestContextFactory::CreateDurable(
        genesis, config.chainlock_schedule, successor.statement)->RosterSetPtr()};
    RosterAuthorizationVerificationContext authorization;
    authorization.admission = RosterAuthorizationAdmission::LIVE;
    authorization.authorization_base = successor.statement.roster_authorization_base;
    authorization.previous = RosterAuthorizationPriorState{
        base.statement.roster_authorization_state_hash, base.statement.roster_beacons};
    const auto context = [&](const FinalChainLock& candidate,
                             const RosterAuthorizationVerificationContext& auth) {
        return ChainLockStoreTestContextFactory::Create(
            config.chainlock_schedule, candidate.statement, successor_rosters,
            0b1111, auth);
    };
    const auto boundary{MakeHistoricalSyncBoundary(genesis, config, base)};
    {
        ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistRosterRecoveryPrecommit(staged));
        BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(
            base, base_context, nullptr, MakePersistenceRecoveryUniverse(genesis,
                base.statement.roster_beacons.active.recovery_authority_source)));
        const auto absent_boundary_proof{HistoricalSyncBoundaryPersistenceTestAccess::SuccessorProof(
            boundary, successor.GetLogicalId(genesis), staged, 0)};
        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
            persistence, successor, context(successor, authorization), absent_boundary_proof));
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Persist(
            persistence, base, base_context, boundary, 0));
        uint64_t revision{0};
        BOOST_REQUIRE_EQUAL(persistence.LoadHistoricalSyncBoundaries(&revision).size(), 1U);
        BOOST_CHECK(!persistence.HasBest());
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == staged);
        const auto proof{HistoricalSyncBoundaryPersistenceTestAccess::SuccessorProof(
            boundary, successor.GetLogicalId(genesis), staged, revision)};
        const auto successor_context{context(successor, authorization)};
        // Neither merely importing B nor the ordinary unscoped writer can
        // retire an initializer. Only the publication-scoped successor can.
        BOOST_CHECK(!persistence.PersistBest(successor, successor_context));
        for (unsigned mutation{0}; mutation < 6; ++mutation) {
            auto wrong_boundary{boundary};
            auto wrong_precommit{staged};
            auto wrong_id{successor.GetLogicalId(genesis)};
            uint64_t wrong_revision{revision};
            if (mutation == 0) {
                wrong_boundary.carrier_hash = NonNullHash(12'500'010);
                wrong_boundary.coverage_hash = wrong_boundary.carrier_hash;
            }
            if (mutation == 1) {
                wrong_boundary.coverage_height += 5;
                wrong_boundary.coverage_hash = NonNullHash(12'500'011);
            }
            if (mutation == 2) wrong_id = NonNullHash(12'500'012);
            if (mutation == 3) ++wrong_precommit.pending_seed.anchor_btc_height;
            if (mutation == 4) ++wrong_revision;
            if (mutation == 5) wrong_boundary.durable_prior = successor.statement.roster_authorization_base;
            BOOST_REQUIRE(wrong_boundary.IsStructurallyValid());
            const auto wrong{HistoricalSyncBoundaryPersistenceTestAccess::SuccessorProof(
                wrong_boundary, wrong_id, wrong_precommit, wrong_revision)};
            BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
                persistence, successor, successor_context, wrong));
            BOOST_CHECK(!persistence.HasBest());
            BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == staged);
        }
        for (unsigned mutation{0}; mutation < 4; ++mutation) {
            auto wrong{authorization};
            if (mutation == 0) wrong.authorization_base.logical_id = NonNullHash(12'500'013);
            if (mutation == 1) wrong.previous.reset();
            if (mutation == 2) wrong.admission = RosterAuthorizationAdmission::TRUSTED_PERSISTENCE;
            if (mutation == 3) wrong.admission = RosterAuthorizationAdmission::POW_HISTORY;
            BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
                persistence, successor, context(successor, wrong), proof));
            BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == staged);
        }
        auto too_early{MakeChainLock(boundary.coverage_height, base.statement.height,
                                    base.statement.block_hash, 12'500'015)};
        SetExactContinuation(too_early, genesis, base);
        const auto too_early_proof{HistoricalSyncBoundaryPersistenceTestAccess::SuccessorProof(
            boundary, too_early.GetLogicalId(genesis), staged, revision)};
        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
            persistence, too_early, context(too_early, authorization), too_early_proof));
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
            persistence, successor, successor_context, proof));
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(persistence.LoadBest()->ChainLock() == successor);
        BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());
        BOOST_CHECK(persistence.HasCatchupMarker());
        BOOST_CHECK(persistence.PersistBest(successor, successor_context));
        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
            persistence, successor, successor_context, proof));
    }
    {
        // The seam seeded B through the ordinary archive to create its disk
        // bytes. A real historical import has only the dedicated B record.
        CDBWrapper raw{DiskParams(path)};
        BOOST_REQUIRE(raw.Erase(RawAuthorizationBaseKey{
            PQ_CHAINLOCK_PERSISTENCE_AUTHORIZATION_BASE_KEY,
            base.GetLogicalId(genesis)}, /*fSync=*/true));
    }
    {
        ProductionPQChainLockPersistence reopened{DiskParams(path), genesis, config};
        BOOST_REQUIRE(reopened.LoadBest());
        BOOST_CHECK(reopened.LoadBest()->ChainLock() == successor);
        BOOST_CHECK(!reopened.LoadRosterRecoveryPrecommit());
        BOOST_CHECK(reopened.HasCatchupMarker());
        BOOST_CHECK(!reopened.LoadAuthorizationBase(base.GetLogicalId(genesis)));
        BOOST_REQUIRE_EQUAL(reopened.LoadHistoricalSyncBoundaries().size(), 1U);
        BOOST_CHECK(reopened.LoadHistoricalSyncBoundaries()[0].record.ChainLock() == base);
        uint64_t revision{0};
        auto retained{reopened.LoadHistoricalSyncBoundaries(&revision)};
        const auto base_identity{retained.front().record.RecordIdentity()};
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Invalidate(
            reopened, base_identity, revision, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::HEIGHT_CONFLICT);

        auto intermediate{MakeChainLock(875, 870, NonNullHash(870), 12'500'016)};
        SetExactContinuation(intermediate, genesis, base);
        const auto intermediate_context{ChainLockStoreTestContextFactory::CreateDurable(
            genesis, config.chainlock_schedule, intermediate.statement)};
        BOOST_REQUIRE(reopened.PersistVerifiedAuthorizationBase(
            intermediate, intermediate_context, nullptr, MakePersistenceRecoveryUniverse(genesis,
                intermediate.statement.roster_beacons.active.recovery_authority_source)));
        const auto durable{reopened.GetFinalityState().best};
        BOOST_REQUIRE(durable);
        auto intermediate_boundary{MakeHistoricalSyncBoundary(genesis, config, intermediate)};
        intermediate_boundary.durable_prior = durable->AuthorizationBase();
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Persist(
            reopened, intermediate, intermediate_context, intermediate_boundary, revision));
        retained = reopened.LoadHistoricalSyncBoundaries(&revision);
        BOOST_REQUIRE_EQUAL(retained.size(), 2U);
        BOOST_CHECK(retained.back().record.RecordIdentity() == base_identity);

        auto successor_boundary{MakeHistoricalSyncBoundary(genesis, config, successor)};
        successor_boundary.durable_prior = durable->AuthorizationBase();
        BOOST_REQUIRE_EQUAL(durable->statement.height, intermediate_boundary.carrier_height);
        // C covers B1's carrier, but C still names B0. Rotating to C/B1 must
        // not erase the sole B0 dependency and make the next restart fail.
        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Persist(
            reopened, successor, context(successor, authorization), successor_boundary,
            revision, durable, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::HEIGHT_CONFLICT);
        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Invalidate(
            reopened, base_identity, revision, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::HEIGHT_CONFLICT);
        uint64_t unchanged_revision{0};
        const auto unchanged{reopened.LoadHistoricalSyncBoundaries(&unchanged_revision)};
        BOOST_CHECK_EQUAL(unchanged_revision, revision);
        BOOST_REQUIRE_EQUAL(unchanged.size(), 2U);
        BOOST_CHECK(unchanged.back().record.RecordIdentity() == base_identity);
        BOOST_CHECK(reopened.GetFinalityState().best == durable);
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Invalidate(
            reopened, retained.front().record.RecordIdentity(), revision));
        BOOST_REQUIRE_EQUAL(reopened.LoadHistoricalSyncBoundaries().size(), 1U);
        BOOST_CHECK(reopened.LoadHistoricalSyncBoundaries().front().record.RecordIdentity() == base_identity);
    }
    {
        ProductionPQChainLockPersistence reopened{DiskParams(path), genesis, config};
        BOOST_REQUIRE(reopened.LoadBest());
        BOOST_CHECK(reopened.LoadBest()->ChainLock() == successor);
        BOOST_CHECK(!reopened.LoadAuthorizationBase(base.GetLogicalId(genesis)));
    }
    const fs::path wrong_path{m_path_root / "pqcl_wrong_historical_dependency"};
    auto wrong_base{MakeChainLock(865, config.activation_predecessor_height,
                                 NonNullHash(config.activation_predecessor_height), 12'500'020)};
    SetExactInitialization(wrong_base, genesis, 12'500'020);
    const auto wrong_context{ChainLockStoreTestContextFactory::CreateDurable(
        genesis, config.chainlock_schedule, wrong_base.statement)};
    {
        ProductionPQChainLockPersistence wrong{DiskParams(wrong_path), genesis, config};
        BOOST_REQUIRE(wrong.PersistVerifiedAuthorizationBase(
            wrong_base, wrong_context, nullptr, MakePersistenceRecoveryUniverse(genesis,
                wrong_base.statement.roster_beacons.active.recovery_authority_source)));
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Persist(
            wrong, wrong_base, wrong_context,
            MakeHistoricalSyncBoundary(genesis, config, wrong_base), 0));
    }
    {
        CDBWrapper raw_wrong{DiskParams(wrong_path)};
        CDBWrapper raw{DiskParams(path)};
        const RawDiskKey key{PQ_CHAINLOCK_PERSISTENCE_HISTORICAL_SYNC_KEY};
        RawHistoricalSyncRecord wrong;
        BOOST_REQUIRE(raw_wrong.Read(key, wrong));
        BOOST_REQUIRE(raw.Write(key, wrong, /*fSync=*/true));
    }
    BOOST_CHECK_EXCEPTION(
        ProductionPQChainLockPersistence(DiskParams(path), genesis, config),
        std::runtime_error, [](const std::runtime_error& error) {
            return std::string{error.what()} ==
                "missing live PQ ChainLock authorization-base record";
        });
}

BOOST_AUTO_TEST_CASE(historical_sync_context_is_rejected_by_ordinary_writers)
{
    const uint256 genesis{NonNullHash(12'600'001)};
    const auto config{MakeConfig()};
    auto base{MakeChainLock(865, config.activation_predecessor_height,
                           NonNullHash(config.activation_predecessor_height), 12'600'002)};
    SetExactInitialization(base, genesis, 12'600'002);
    const auto ordinary{ChainLockStoreTestContextFactory::CreateDurable(
        genesis, config.chainlock_schedule, base.statement)};
    RosterAuthorizationVerificationContext authorization;
    authorization.admission = RosterAuthorizationAdmission::POW_HISTORY;
    const auto historical{ChainLockStoreTestContextFactory::Create(
        config.chainlock_schedule, base.statement, ordinary->RosterSetPtr(), 0b1111, authorization)};
    ProductionPQChainLockPersistence persistence{
        MemoryParams(m_path_root / "pqcl_historical_no_upgrade"), genesis, config};
    ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
    BOOST_CHECK(!persistence.PersistInitializedBest(base, historical, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    BOOST_CHECK(!persistence.PersistVerifiedAuthorizationBase(base, historical, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    BOOST_CHECK(!persistence.PersistUnsealedBTCC(base, historical, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    auto successor{MakeChainLock(885, 880, NonNullHash(880), 12'600'003)};
    SetExactContinuation(successor, genesis, base);
    const auto historical_successor{ChainLockStoreTestContextFactory::Create(
        config.chainlock_schedule, successor.statement, ordinary->RosterSetPtr(), 0b1111, authorization)};
    BOOST_CHECK(!persistence.PersistBest(successor, historical_successor, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    BOOST_CHECK(!persistence.PersistCatchupBest(successor, historical_successor, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    BOOST_CHECK(!persistence.HasBest());
    BOOST_CHECK(!persistence.LoadUnsealedBTCC());
    BOOST_CHECK(persistence.LoadAuthorizationBases().empty());
}

BOOST_AUTO_TEST_CASE(historical_sync_corruption_fails_closed)
{
    const uint256 genesis{NonNullHash(13'000'001)};
    const auto config{MakeConfig()};
    auto chainlock{MakeChainLock(865, config.activation_predecessor_height,
                                NonNullHash(config.activation_predecessor_height), 13'000'002)};
    SetExactInitialization(chainlock, genesis, 13'000'002);
    const auto context{ChainLockStoreTestContextFactory::CreateDurable(
        genesis, config.chainlock_schedule, chainlock.statement)};
    for (unsigned mutation{0}; mutation < 4; ++mutation) {
        const fs::path path{m_path_root / fs::PathFromString(
            strprintf("pqcl_historical_sync_corrupt_%u", mutation))};
        {
            ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
            BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(
                chainlock, context, nullptr, MakePersistenceRecoveryUniverse(genesis,
                    chainlock.statement.roster_beacons.active.recovery_authority_source)));
            BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Persist(
                persistence, chainlock, context,
                MakeHistoricalSyncBoundary(genesis, config, chainlock), 0));
        }
        {
            CDBWrapper raw{DiskParams(path)};
            const RawDiskKey key{PQ_CHAINLOCK_PERSISTENCE_HISTORICAL_SYNC_KEY};
            RawHistoricalSyncRecord disk;
            BOOST_REQUIRE(raw.Read(key, disk));
            RawDiskRecord certificate;
            CDataStream stream{disk.certificate, SER_DISK, 0};
            stream >> certificate;
            BOOST_REQUIRE(stream.empty());
            if (mutation == 0) {
                disk.checksum = NonNullHash(13'000'010);
            } else {
                if (mutation == 1) disk.boundary.receipt.chainlock_target_hash = NonNullHash(13'000'011);
                if (mutation == 2) --disk.boundary.coverage_height;
                if (mutation == 3) disk.certificate.pop_back();
                CHashWriter writer{SER_GETHASH, 0};
                writer << std::string{"SYS_PQ_HISTORICAL_SYNC_RECORD_V1"}
                       << certificate.schema_hash << disk.version
                       << disk.boundary << certificate.checksum;
                disk.checksum = writer.GetHash();
            }
            BOOST_REQUIRE(raw.Write(key, disk, /*fSync=*/true));
        }
        BOOST_CHECK_THROW(
            ProductionPQChainLockPersistence(DiskParams(path), genesis, config),
            std::runtime_error);
    }
}

BOOST_AUTO_TEST_CASE(recovery_roster_retention_dependency_is_group_exact)
{
    const uint256 genesis{NonNullHash(4'090'000)};
    const auto config{MakeConfig()};
    auto initialized{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 4'090'001)};
    SetExactInitialization(initialized, genesis, 4'090'001);

    const auto recovery_target{CanonicalRosterRecoveryTargetHeight(
        config.chainlock_schedule, config.btcc_schedule, /*epoch=*/7)};
    BOOST_REQUIRE(recovery_target);
    auto recovered{MakeChainLock(
        *recovery_target,
        *recovery_target - static_cast<int32_t>(PQ_CL_PERIOD),
        NonNullHash(*recovery_target - PQ_CL_PERIOD), 4'090'002)};
    SetExactRecoveryTransitionFromPrior(
        recovered, genesis, initialized, /*newest_epoch=*/7);

    std::optional<RecoveryRosterRetentionDependency> dependency;
    BOOST_REQUIRE(GetRecoveryRosterRetentionDependency(
        recovered.statement, dependency));
    BOOST_REQUIRE(dependency);
    const RecoveryRosterRetentionDependency expected{
        recovered.statement.height, /*first_epoch=*/4};
    BOOST_CHECK(*dependency == expected);

    auto mixed{recovered.statement};
    mixed.roster_beacons.active.seeds.front().epoch = 8;
    BOOST_CHECK(!GetRecoveryRosterRetentionDependency(mixed, dependency));
    BOOST_CHECK(!dependency);

    BOOST_REQUIRE(GetRecoveryRosterRetentionDependency(
        initialized.statement, dependency));
    BOOST_CHECK(!dependency);
}

BOOST_AUTO_TEST_CASE(
    recovery_universe_is_required_and_restarts_through_o1_lookup)
{
    const uint256 genesis{NonNullHash(4'100'000)};
    const auto config{MakeConfig()};
    const fs::path path{m_path_root / "pqcl_recovery_universe_required"};
    auto chainlock{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 4'100'001)};
    SetExactInitialization(chainlock, genesis, 4'100'001);
    const auto context{ChainLockStoreTestContextFactory::CreateDurable(
        genesis, config.chainlock_schedule, chainlock.statement)};
    BOOST_REQUIRE(context);
    const auto capsule{MakePersistenceRecoveryUniverse(
        genesis, chainlock.statement.roster_beacons.active
                     .recovery_authority_source)};
    BOOST_REQUIRE(capsule);

    auto other{chainlock};
    SetExactInitialization(other, genesis, 4'100'002);
    const auto wrong_capsule{MakePersistenceRecoveryUniverse(
        genesis, other.statement.roster_beacons.active
                     .recovery_authority_source)};
    BOOST_REQUIRE(wrong_capsule);
    BOOST_REQUIRE(wrong_capsule->SourceId() != capsule->SourceId());

    {
        ProductionPQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.PersistInitializedBest(
            chainlock, context, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_CHECK(!persistence.HasBest());
        BOOST_CHECK(!persistence.LoadRecoveryUniverse(capsule->SourceId()));

        BOOST_CHECK(!persistence.PersistInitializedBest(
            chainlock, context, &error,
            /*verified_reset=*/nullptr, std::nullopt, wrong_capsule));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_CHECK(!persistence.HasBest());

        BOOST_REQUIRE(persistence.PersistInitializedBest(
            chainlock, context, &error,
            /*verified_reset=*/nullptr, std::nullopt, capsule));
        const auto loaded{
            persistence.LoadRecoveryUniverse(capsule->SourceId())};
        BOOST_REQUIRE(loaded);
        BOOST_CHECK(*loaded == *capsule);
    }

    ProductionPQChainLockPersistence reopened{
        DiskParams(path), genesis, config};
    const auto loaded{reopened.LoadRecoveryUniverse(capsule->SourceId())};
    BOOST_REQUIRE(loaded);
    BOOST_CHECK(*loaded == *capsule);
    BOOST_REQUIRE(reopened.LoadBest());
}

BOOST_AUTO_TEST_CASE(recovery_universe_corruption_fails_closed)
{
    enum class Mutation : uint8_t {
        MISSING,
        INNER_CORRUPT_WITH_VALID_OUTER_CHECKSUM,
        KEY_SOURCE_MISMATCH,
        ORPHAN,
    };
    const std::array mutations{
        Mutation::MISSING,
        Mutation::INNER_CORRUPT_WITH_VALID_OUTER_CHECKSUM,
        Mutation::KEY_SOURCE_MISMATCH,
        Mutation::ORPHAN};
    const uint256 genesis{NonNullHash(4'110'000)};
    const auto config{MakeConfig()};

    for (std::size_t index{0}; index < mutations.size(); ++index) {
        const fs::path path{m_path_root / fs::PathFromString(
            strprintf("pqcl_recovery_universe_corrupt_%u", index))};
        auto chainlock{MakeChainLock(
            865, config.activation_predecessor_height,
            NonNullHash(config.activation_predecessor_height),
            4'110'001 + index)};
        SetExactInitialization(chainlock, genesis, 4'110'001 + index);
        const auto context{ChainLockStoreTestContextFactory::CreateDurable(
            genesis, config.chainlock_schedule, chainlock.statement)};
        const auto capsule{MakePersistenceRecoveryUniverse(
            genesis, chainlock.statement.roster_beacons.active
                         .recovery_authority_source)};
        BOOST_REQUIRE(context);
        BOOST_REQUIRE(capsule);
        {
            ProductionPQChainLockPersistence persistence{
                DiskParams(path), genesis, config};
            BOOST_REQUIRE(persistence.PersistInitializedBest(
                chainlock, context, nullptr,
                /*verified_reset=*/nullptr, std::nullopt, capsule));
        }

        {
            CDBWrapper raw{DiskParams(path)};
            const RawRecoveryUniverseKey universe_key{
                PQ_CHAINLOCK_PERSISTENCE_RECOVERY_UNIVERSE_KEY,
                capsule->SourceId()};
            RawRecoveryUniverseRecord universe;
            BOOST_REQUIRE(raw.Read(universe_key, universe));
            switch (mutations[index]) {
            case Mutation::MISSING:
                BOOST_REQUIRE(raw.Erase(universe_key, true));
                break;
            case Mutation::INNER_CORRUPT_WITH_VALID_OUTER_CHECKSUM:
                BOOST_REQUIRE(!universe.encoded_capsule.empty());
                universe.encoded_capsule.back() ^= 1;
                universe.checksum =
                    GetRawRecoveryUniverseChecksum(universe);
                BOOST_REQUIRE(raw.Write(universe_key, universe, true));
                break;
            case Mutation::KEY_SOURCE_MISMATCH:
                BOOST_REQUIRE(raw.Erase(universe_key));
                BOOST_REQUIRE(raw.Write(
                    RawRecoveryUniverseKey{
                        PQ_CHAINLOCK_PERSISTENCE_RECOVERY_UNIVERSE_KEY,
                        NonNullHash(4'119'999)},
                    universe, true));
                break;
            case Mutation::ORPHAN:
            {
                auto orphan_source{
                    chainlock.statement.roster_beacons.active
                        .recovery_authority_source};
                orphan_source.normal_beacon.future_btc_hash =
                    NonNullHash(4'119'998);
                const auto orphan_capsule{MakePersistenceRecoveryUniverse(
                    genesis, orphan_source)};
                BOOST_REQUIRE(orphan_capsule);
                const auto orphan_record{MakeRawRecoveryUniverseRecord(
                    universe.schema_hash, orphan_capsule)};
                BOOST_REQUIRE(raw.Write(
                    RawRecoveryUniverseKey{
                        PQ_CHAINLOCK_PERSISTENCE_RECOVERY_UNIVERSE_KEY,
                        orphan_capsule->SourceId()},
                    orphan_record, true));
                break;
            }
            }
        }
        BOOST_TEST_CONTEXT("mutation=" << static_cast<unsigned>(index)) {
            BOOST_CHECK_THROW(
                ProductionPQChainLockPersistence(
                    DiskParams(path), genesis, config),
                std::runtime_error);
        }
    }
}

BOOST_AUTO_TEST_CASE(recovery_universe_namespace_is_hard_bounded)
{
    const uint256 genesis{NonNullHash(4'120'000)};
    const auto config{MakeConfig()};
    const fs::path path{m_path_root / "pqcl_recovery_universe_overcap"};
    auto chainlock{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 4'120'001)};
    SetExactInitialization(chainlock, genesis, 4'120'001);
    const auto context{ChainLockStoreTestContextFactory::CreateDurable(
        genesis, config.chainlock_schedule, chainlock.statement)};
    const auto first_capsule{MakePersistenceRecoveryUniverse(
        genesis, chainlock.statement.roster_beacons.active
                     .recovery_authority_source)};
    BOOST_REQUIRE(context);
    BOOST_REQUIRE(first_capsule);
    {
        ProductionPQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(
            chainlock, context, nullptr,
            /*verified_reset=*/nullptr, std::nullopt, first_capsule));
    }

    {
        CDBWrapper raw{DiskParams(path)};
        RawDiskRecord best;
        BOOST_REQUIRE(raw.Read(
            RawDiskKey{PQ_CHAINLOCK_PERSISTENCE_BEST_KEY}, best));
        auto source{first_capsule->Source()};
        for (std::size_t index{1};
             index <= RECOVERY_UNIVERSE_DURABLE_OWNER_CAPACITY; ++index) {
            source.normal_beacon.future_btc_hash =
                NonNullHash(4'121'000 + index);
            BOOST_REQUIRE(source.IsStructurallyValid());
            const auto capsule{
                MakePersistenceRecoveryUniverse(genesis, source)};
            const auto record{
                MakeRawRecoveryUniverseRecord(best.schema_hash, capsule)};
            BOOST_REQUIRE(raw.Write(
                RawRecoveryUniverseKey{
                    PQ_CHAINLOCK_PERSISTENCE_RECOVERY_UNIVERSE_KEY,
                    capsule->SourceId()},
                record,
                index == RECOVERY_UNIVERSE_DURABLE_OWNER_CAPACITY));
        }
    }
    BOOST_CHECK_THROW(
        ProductionPQChainLockPersistence(
            DiskParams(path), genesis, config),
        std::runtime_error);
}

BOOST_AUTO_TEST_CASE(
    recovery_universe_eviction_is_atomic_with_last_owner)
{
    const uint256 genesis{NonNullHash(4'130'000)};
    const auto config{MakeConfig()};
    const fs::path path{m_path_root / "pqcl_recovery_universe_eviction"};
    std::vector<RecoveryRosterAuthoritySource> sources;
    sources.reserve(VERIFIED_AUTHORIZATION_BASE_CAPACITY + 1);
    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        for (std::size_t index{0};
             index <= VERIFIED_AUTHORIZATION_BASE_CAPACITY; ++index) {
            auto chainlock{MakeChainLock(
                865, config.activation_predecessor_height,
                NonNullHash(config.activation_predecessor_height),
                4'130'001 + index)};
            SetExactInitialization(
                chainlock, genesis, 4'130'001 + index);
            sources.push_back(
                chainlock.statement.roster_beacons.active
                    .recovery_authority_source);
            BOOST_REQUIRE(
                persistence.PersistVerifiedAuthorizationBase(chainlock));
        }
        const auto bases{persistence.LoadAuthorizationBases()};
        BOOST_REQUIRE_EQUAL(
            bases.size(), VERIFIED_AUTHORIZATION_BASE_CAPACITY);
        std::size_t missing{0};
        for (const auto& source : sources) {
            if (!persistence.LoadRecoveryUniverse(source)) ++missing;
        }
        BOOST_CHECK_EQUAL(missing, 1U);
    }

    PQChainLockPersistence reopened{DiskParams(path), genesis, config};
    BOOST_REQUIRE_EQUAL(reopened.LoadAuthorizationBases().size(),
                        VERIFIED_AUTHORIZATION_BASE_CAPACITY);
    std::size_t missing{0};
    for (const auto& source : sources) {
        if (!reopened.LoadRecoveryUniverse(source)) ++missing;
    }
    BOOST_CHECK_EQUAL(missing, 1U);
}

BOOST_AUTO_TEST_CASE(authorization_base_exact_lookup_survives_restart)
{
    const fs::path path{m_path_root / "pqcl_authorization_base_lookup"};
    const uint256 genesis{NonNullHash(820)};
    const auto config{MakeConfig()};
    auto base{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 820)};
    SetExactInitialization(base, genesis, 820);
    BOOST_REQUIRE(base.IsStructurallyValid());
    const uint256 logical_id{base.GetLogicalId(genesis)};

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(base));
        const auto exact{persistence.LoadAuthorizationBase(logical_id)};
        BOOST_REQUIRE(exact);
        BOOST_CHECK(*exact == base);
        BOOST_CHECK(!persistence.LoadAuthorizationBase(NonNullHash(821)));
        const auto dependencies{
            persistence
                .LoadRecoveryRosterRetentionDependencies()};
        BOOST_REQUIRE(dependencies);
        BOOST_CHECK(dependencies->empty());

        auto precommit{MakeInitializationPrecommit(
            820, base.statement.height)};
        precommit.pending_seed.anchor_cursor.sys_hash =
            base.statement.block_hash;
        precommit.pending_seed.anchor_cursor.btc_hash =
            NonNullHash(42'100'000 + 820);
        BOOST_REQUIRE(precommit.IsStructurallyValid());
        BOOST_REQUIRE(
            persistence.PersistRosterRecoveryPrecommit(precommit));
        BOOST_REQUIRE(persistence.PersistInitializedBest(base));
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(*persistence.LoadBest() == base);
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(logical_id));
        BOOST_CHECK(*persistence.LoadAuthorizationBase(logical_id) == base);
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(*persistence.LoadBest() == base);
        const auto exact{persistence.LoadAuthorizationBase(logical_id)};
        BOOST_REQUIRE(exact);
        BOOST_CHECK(*exact == base);
        const auto dependencies{
            persistence
                .LoadRecoveryRosterRetentionDependencies()};
        BOOST_REQUIRE(dependencies);
        BOOST_CHECK(dependencies->empty());
    }
}

BOOST_AUTO_TEST_CASE(
    authorization_base_capacity_retains_incoming_referenced_base)
{
    const fs::path path{
        m_path_root / "pqcl_authorization_base_referenced_capacity"};
    const uint256 genesis{NonNullHash(822)};
    const auto config{MakeConfig()};
    auto referenced{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 822)};
    SetExactInitialization(referenced, genesis, 822);

    uint256 oldest_unprotected_id;
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(
            persistence.PersistVerifiedAuthorizationBase(referenced));
        for (std::size_t index{0};
             index + 1 < VERIFIED_AUTHORIZATION_BASE_CAPACITY;
             ++index) {
            const int32_t height{
                870 + static_cast<int32_t>(index * PQ_CL_PERIOD)};
            auto retained{MakeChainLock(
                height, height - static_cast<int32_t>(PQ_CL_PERIOD),
                NonNullHash(8'220'000 + index), 8'230'000 + index)};
            SetExactContinuation(retained, genesis, referenced);
            if (index == 0) {
                oldest_unprotected_id = retained.GetLogicalId(genesis);
            }
            BOOST_REQUIRE(
                persistence.PersistVerifiedAuthorizationBase(retained));
        }
        BOOST_REQUIRE_EQUAL(
            persistence.LoadAuthorizationBases().size(),
            VERIFIED_AUTHORIZATION_BASE_CAPACITY);

        const int32_t incoming_height{
            870 + static_cast<int32_t>(
                      VERIFIED_AUTHORIZATION_BASE_CAPACITY * PQ_CL_PERIOD)};
        auto incoming{MakeChainLock(
            incoming_height,
            incoming_height - static_cast<int32_t>(PQ_CL_PERIOD),
            NonNullHash(8'240'000), 8'240'001)};
        SetExactContinuation(incoming, genesis, referenced);
        BOOST_REQUIRE(
            persistence.PersistVerifiedAuthorizationBase(incoming));

        BOOST_CHECK_EQUAL(
            persistence.LoadAuthorizationBases().size(),
            VERIFIED_AUTHORIZATION_BASE_CAPACITY);
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            referenced.GetLogicalId(genesis)));
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            incoming.GetLogicalId(genesis)));
        BOOST_CHECK(
            !persistence.LoadAuthorizationBase(oldest_unprotected_id));
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_CHECK_EQUAL(
            persistence.LoadAuthorizationBases().size(),
            VERIFIED_AUTHORIZATION_BASE_CAPACITY);
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            referenced.GetLogicalId(genesis)));
        BOOST_CHECK(
            !persistence.LoadAuthorizationBase(oldest_unprotected_id));
    }
}

BOOST_AUTO_TEST_CASE(
    recovery_source_base_survives_repeated_capacity_eviction_and_restart)
{
    const fs::path path{
        m_path_root / "pqcl_recovery_source_capacity_restart"};
    const uint256 genesis{NonNullHash(8'250)};
    const auto config{MakeConfig()};
    auto source{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 8'250)};
    SetExactInitialization(source, genesis, 8'250);
    const uint256 source_logical_id{source.GetLogicalId(genesis)};
    uint256 newest_logical_id;

    const uint32_t final_newest_epoch{
        static_cast<uint32_t>(
            ACTIVE_QUORUMS - 1 +
            (VERIFIED_AUTHORIZATION_BASE_CAPACITY + 8) *
                ACTIVE_QUORUMS)};
    const auto final_target{CanonicalRosterRecoveryTargetHeight(
        config.chainlock_schedule, config.btcc_schedule,
        final_newest_epoch)};
    BOOST_REQUIRE(final_target);

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(source));
        const int32_t retention_best_height{
            *final_target + 10 * static_cast<int32_t>(PQ_CL_PERIOD)};
        auto retention_best{MakeChainLock(
            retention_best_height,
            retention_best_height - static_cast<int32_t>(PQ_CL_PERIOD),
            NonNullHash(retention_best_height -
                        static_cast<int32_t>(PQ_CL_PERIOD)),
            8'250'999)};
        SetExactContinuation(retention_best, genesis, source);
        BOOST_REQUIRE(persistence.PersistBest(retention_best));
        for (std::size_t index{1};
             index <= VERIFIED_AUTHORIZATION_BASE_CAPACITY + 8;
             ++index) {
            const uint32_t newest_epoch{
                static_cast<uint32_t>(ACTIVE_QUORUMS - 1 +
                                      index * ACTIVE_QUORUMS)};
            const auto target{CanonicalRosterRecoveryTargetHeight(
                config.chainlock_schedule, config.btcc_schedule,
                newest_epoch)};
            BOOST_REQUIRE(target);
            auto recovery{MakeChainLock(
                *target, *target - static_cast<int32_t>(PQ_CL_PERIOD),
                NonNullHash(8'300'000 + index), 8'400'000 + index)};
            SetExactRecoveryTransitionFromPrior(
                recovery, genesis, source, newest_epoch);
            BOOST_REQUIRE(
                persistence.PersistVerifiedAuthorizationBase(recovery));
            newest_logical_id = recovery.GetLogicalId(genesis);
            BOOST_REQUIRE(
                persistence.LoadAuthorizationBase(source_logical_id));
        }
        BOOST_CHECK_EQUAL(
            persistence.LoadAuthorizationBases().size(),
            VERIFIED_AUTHORIZATION_BASE_CAPACITY);
        BOOST_REQUIRE(
            persistence.LoadAuthorizationBase(newest_logical_id));
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_CHECK_EQUAL(
            persistence.LoadAuthorizationBases().size(),
            VERIFIED_AUTHORIZATION_BASE_CAPACITY);
        const auto retained_source{
            persistence.LoadAuthorizationBase(source_logical_id)};
        BOOST_REQUIRE(retained_source);
        BOOST_CHECK(*retained_source == source);
        BOOST_REQUIRE(
            persistence.LoadAuthorizationBase(newest_logical_id));
    }
}

BOOST_AUTO_TEST_CASE(
    payment_audit_window_owner_pins_objective_base_until_expiry)
{
    const fs::path path{
        m_path_root / "pqcl_payment_audit_window_owner_capacity"};
    const uint256 genesis{NonNullHash(8'251)};
    const auto config{MakePaymentAuditConfig()};
    const PaymentAuditScheduleConfig schedule_config{
        config.chainlock_schedule, config.btcc_schedule};
    const auto schedule{
        BuildPaymentAuditEpochSchedule(schedule_config, /*epoch=*/3)};
    BOOST_REQUIRE(schedule);

    auto objective_base{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 8'251)};
    SetExactInitialization(objective_base, genesis, 8'251);
    const uint256 objective_base_id{
        objective_base.GetLogicalId(genesis)};
    std::optional<FinalChainLock> window_owner;
    FinalChainLock new_base;

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis,
                                           config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(objective_base));
        auto intermediate{MakeChainLock(
            870, objective_base.statement.height,
            objective_base.statement.block_hash, 8'251'001)};
        SetExactContinuation(intermediate, genesis, objective_base);
        BOOST_REQUIRE(persistence.PersistBest(intermediate));
        auto live_best{MakeChainLock(
            875, intermediate.statement.height,
            intermediate.statement.block_hash, 8'251'002)};
        SetExactContinuation(live_best, genesis, intermediate);
        BOOST_REQUIRE(persistence.PersistBest(live_best));
        for (std::size_t index{0};
             index + 2 < VERIFIED_AUTHORIZATION_BASE_CAPACITY;
             ++index) {
            const int32_t height{
                870 + static_cast<int32_t>(index * PQ_CL_PERIOD)};
            auto retained{MakeChainLock(
                height, height - static_cast<int32_t>(PQ_CL_PERIOD),
                NonNullHash(8'251'000 + index), 8'252'000 + index)};
            SetExactContinuation(retained, genesis, objective_base);
            if (height ==
                static_cast<int32_t>(
                    config.chainlock_schedule.epoch_blocks) * 5) {
                window_owner = retained;
            }
            BOOST_REQUIRE(
                persistence.PersistVerifiedAuthorizationBase(retained));
        }
        BOOST_REQUIRE(window_owner);
        BOOST_REQUIRE_EQUAL(
            *PaymentAuditProtectionCarrierEnd(
                schedule_config, window_owner->statement.height),
            schedule->carrier_end_height_exclusive);
        BOOST_REQUIRE_EQUAL(
            persistence.LoadAuthorizationBases().size(),
            VERIFIED_AUTHORIZATION_BASE_CAPACITY);

        const int32_t new_base_height{
            schedule->carrier_end_height_exclusive -
            2 * static_cast<int32_t>(PQ_CL_PERIOD)};
        new_base = MakeChainLock(
            new_base_height,
            new_base_height - static_cast<int32_t>(PQ_CL_PERIOD),
            NonNullHash(8'252'999), 8'253'000);
        SetExactContinuation(new_base, genesis, objective_base);
        ChainLockPersistenceError persistence_error{
            ChainLockPersistenceError::NONE};
        BOOST_REQUIRE_MESSAGE(
            persistence.PersistVerifiedAuthorizationBase(
                new_base, &persistence_error),
            "failed to retain post-seal base: " <<
                static_cast<int>(persistence_error));

        auto late{MakeChainLock(
            schedule->carrier_end_height_exclusive -
                static_cast<int32_t>(PQ_CL_PERIOD),
            new_base.statement.height, new_base.statement.block_hash,
            8'253'001)};
        SetExactContinuation(late, genesis, new_base);
        BOOST_REQUIRE(
            persistence.PersistVerifiedAuthorizationBase(late));
        BOOST_REQUIRE(
            persistence.LoadAuthorizationBase(objective_base_id));
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            window_owner->GetLogicalId(genesis)));
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis,
                                           config};
        BOOST_REQUIRE(
            persistence.LoadAuthorizationBase(objective_base_id));
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            window_owner->GetLogicalId(genesis)));

        const int32_t future_height{
            schedule->carrier_end_height_exclusive +
            static_cast<int32_t>(PQ_CL_PERIOD)};
        auto future_authorization{MakeChainLock(
            future_height,
            future_height - static_cast<int32_t>(PQ_CL_PERIOD),
            NonNullHash(future_height -
                        static_cast<int32_t>(PQ_CL_PERIOD)),
            8'253'999)};
        SetExactContinuation(
            future_authorization, genesis, new_base);
        BOOST_REQUIRE(
            persistence.PersistVerifiedAuthorizationBase(
                future_authorization));
        BOOST_REQUIRE(
            persistence.LoadAuthorizationBase(objective_base_id));
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            window_owner->GetLogicalId(genesis)));

        auto expiry_best{MakeChainLock(
            schedule->carrier_end_height_exclusive,
            schedule->carrier_end_height_exclusive -
                static_cast<int32_t>(PQ_CL_PERIOD),
            NonNullHash(schedule->carrier_end_height_exclusive -
                        static_cast<int32_t>(PQ_CL_PERIOD)),
            8'254'000)};
        SetExactContinuation(expiry_best, genesis, new_base);
        BOOST_REQUIRE(persistence.PersistBest(expiry_best));

        for (std::size_t index{0};
             index < VERIFIED_AUTHORIZATION_BASE_CAPACITY + 4;
             ++index) {
            auto retained{MakeChainLock(
                schedule->carrier_end_height_exclusive -
                    static_cast<int32_t>(PQ_CL_PERIOD),
                schedule->carrier_end_height_exclusive -
                    2 * static_cast<int32_t>(PQ_CL_PERIOD),
                NonNullHash(8'254'000 + index), 8'255'000 + index)};
            BOOST_REQUIRE(
                persistence.PersistVerifiedAuthorizationBase(retained));
        }
        BOOST_CHECK(
            !persistence.LoadAuthorizationBase(objective_base_id));
        BOOST_CHECK(!persistence.LoadAuthorizationBase(
            window_owner->GetLogicalId(genesis)));
        BOOST_CHECK_EQUAL(
            persistence.LoadAuthorizationBases().size(),
            VERIFIED_AUTHORIZATION_BASE_CAPACITY);
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis,
                                           config};
        BOOST_CHECK(
            !persistence.LoadAuthorizationBase(objective_base_id));
        BOOST_CHECK(!persistence.LoadAuthorizationBase(
            window_owner->GetLogicalId(genesis)));
    }
}

BOOST_AUTO_TEST_CASE(
    best_capacity_retains_previous_and_disappearing_unsealed_bases)
{
    const fs::path path{
        m_path_root / "pqcl_best_dual_base_capacity"};
    const uint256 genesis{NonNullHash(823)};
    const auto config{MakeConfig()};

    auto initialized{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 823)};
    SetExactInitialization(initialized, genesis, 823);
    auto intermediate{MakeChainLock(
        870, initialized.statement.height,
        initialized.statement.block_hash, 824)};
    SetExactContinuation(intermediate, genesis, initialized);
    auto boundary{MakeChainLock(
        875, intermediate.statement.height,
        intermediate.statement.block_hash, 825)};
    SetExactContinuation(boundary, genesis, intermediate);
    auto previous_best{MakeChainLock(
        880, boundary.statement.height,
        boundary.statement.block_hash, 826)};
    SetExactContinuation(previous_best, genesis, boundary);

    auto winner{MakeChainLock(
        885, previous_best.statement.height,
        previous_best.statement.block_hash, 828)};
    winner.statement.previous_btcc_cursor =
        previous_best.statement.accepted_btcc_cursor;
    winner.statement.accepted_btcc_cursor =
        previous_best.statement.accepted_btcc_cursor;
    winner.statement.btcc_advance = BTCCAdvance::KEEP;
    winner.statement.btcc_receipt_state = BTCCReceiptState{
        boundary.statement.accepted_btcc_cursor,
        NonNullHash(8'260'000), boundary.statement.height,
        winner.statement.height};
    SetExactContinuation(winner, genesis, boundary);

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(initialized));
        BOOST_REQUIRE(persistence.PersistBest(intermediate));
        BOOST_REQUIRE(persistence.PersistBest(boundary));
        BOOST_REQUIRE(persistence.PersistBest(previous_best));
        BOOST_REQUIRE(persistence.LoadUnsealedBTCC());
        BOOST_CHECK(*persistence.LoadUnsealedBTCC() == boundary);

        for (std::size_t index{0};
             index + 3 < VERIFIED_AUTHORIZATION_BASE_CAPACITY;
             ++index) {
            auto retained{MakeChainLock(
                870, initialized.statement.height,
                NonNullHash(8'270'000 + index), 8'280'000 + index)};
            ChainLockPersistenceError error{
                ChainLockPersistenceError::NONE};
            BOOST_REQUIRE_MESSAGE(
                persistence.PersistVerifiedAuthorizationBase(
                    retained, &error),
                "authorization-base index " << index << ", error "
                                              << static_cast<int>(error));
        }
        BOOST_REQUIRE_EQUAL(
            persistence.LoadAuthorizationBases().size(),
            VERIFIED_AUTHORIZATION_BASE_CAPACITY);
        BOOST_CHECK(!persistence.LoadAuthorizationBase(
            previous_best.GetLogicalId(genesis)));
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            boundary.GetLogicalId(genesis)));

        BOOST_REQUIRE(persistence.PersistBest(winner));
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(*persistence.LoadBest() == winner);
        BOOST_REQUIRE(persistence.LoadUnsealedBTCC());
        BOOST_CHECK(*persistence.LoadUnsealedBTCC() == winner);
        BOOST_CHECK_EQUAL(
            persistence.LoadAuthorizationBases().size(),
            VERIFIED_AUTHORIZATION_BASE_CAPACITY);
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            previous_best.GetLogicalId(genesis)));
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            boundary.GetLogicalId(genesis)));
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(*persistence.LoadBest() == winner);
        BOOST_REQUIRE(persistence.LoadUnsealedBTCC());
        BOOST_CHECK(*persistence.LoadUnsealedBTCC() == winner);
        BOOST_CHECK_EQUAL(
            persistence.LoadAuthorizationBases().size(),
            VERIFIED_AUTHORIZATION_BASE_CAPACITY);
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            previous_best.GetLogicalId(genesis)));
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            boundary.GetLogicalId(genesis)));
    }
}

BOOST_AUTO_TEST_CASE(roster_recovery_precommit_is_canonical_and_durable)
{
    const fs::path path{m_path_root / "pqcl_roster_recovery_precommit"};
    const uint256 genesis{NonNullHash(81)};
    const auto config{MakeConfig()};
    const auto staged{MakeInitializationPrecommit(1)};

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());

        auto ready_first{staged};
        ready_first.pending_seed.state = RosterBeaconState::READY;
        ready_first.pending_seed.future_btc_hash = NonNullHash(798'999);
        BOOST_REQUIRE(ready_first.IsStructurallyValid());
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.PersistRosterRecoveryPrecommit(
            ready_first, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);

        BOOST_REQUIRE(
            persistence.PersistRosterRecoveryPrecommit(staged));
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == staged);
        BOOST_CHECK(persistence.PersistRosterRecoveryPrecommit(staged));

        auto conflict{staged};
        conflict.pending_seed.anchor_btc_height++;
        BOOST_REQUIRE(conflict.IsStructurallyValid());
        error = ChainLockPersistenceError::NONE;
        BOOST_CHECK(!persistence.PersistRosterRecoveryPrecommit(
            conflict, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::HEIGHT_CONFLICT);
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == staged);

        auto resolved{staged};
        resolved.pending_seed.state = RosterBeaconState::READY;
        resolved.pending_seed.future_btc_hash = NonNullHash(799'001);
        BOOST_REQUIRE(resolved.IsStructurallyValid());
        BOOST_REQUIRE(
            persistence.PersistRosterRecoveryPrecommit(resolved));
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == resolved);
        BOOST_CHECK(persistence.PersistRosterRecoveryPrecommit(resolved));

        auto different_resolution{resolved};
        different_resolution.pending_seed.future_btc_hash =
            NonNullHash(799'002);
        BOOST_REQUIRE(different_resolution.IsStructurallyValid());
        BOOST_CHECK(!persistence.PersistRosterRecoveryPrecommit(
            different_resolution, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::HEIGHT_CONFLICT);
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == resolved);
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        const auto resolved{persistence.LoadRosterRecoveryPrecommit()};
        BOOST_REQUIRE(resolved);
        BOOST_CHECK(resolved->pending_seed.IsReady());
        BOOST_CHECK(resolved->pending_seed.future_btc_hash ==
                    NonNullHash(799'001));
        BOOST_CHECK(persistence.PersistRosterRecoveryPrecommit(*resolved));
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == resolved);
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit());
    }

    auto invalid{staged};
    invalid.pending_seed.epoch = 4;
    BOOST_CHECK(!invalid.IsStructurallyValid());
    invalid = staged;
    invalid.pending_seed.anchor_kind = RosterBeaconAnchorKind::RECOVERY;
    BOOST_CHECK(!invalid.IsStructurallyValid());

    auto initialize{MakeInitializationPrecommit(2)};
    BOOST_CHECK(initialize.IsStructurallyValid());
    BOOST_CHECK_EQUAL(initialize.version,
                      ROSTER_RECOVERY_PRECOMMIT_VERSION);
    auto stale_version{initialize};
    --stale_version.version;
    BOOST_CHECK(!stale_version.IsStructurallyValid());
    auto initialize_with_recovery_seed{initialize};
    initialize_with_recovery_seed.pending_seed.anchor_kind =
        RosterBeaconAnchorKind::RECOVERY;
    BOOST_CHECK(!initialize_with_recovery_seed.IsStructurallyValid());
    {
        PQChainLockPersistence persistence{
            MemoryParams(path / "stale_precommit_version"),
            genesis, config};
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.PersistRosterRecoveryPrecommit(
            stale_version, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());
    }

    auto wrong_epoch{staged};
    wrong_epoch.pending_seed.epoch = 7;
    BOOST_REQUIRE(wrong_epoch.IsStructurallyValid());
    {
        PQChainLockPersistence persistence{
            MemoryParams(path / "wrong_epoch"), genesis, config};
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.PersistRosterRecoveryPrecommit(
            wrong_epoch, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    }

    auto later_joint_target{staged};
    later_joint_target.pending_seed.anchor_cursor.sys_height = 880;
    later_joint_target.pending_seed.anchor_cursor.sys_hash =
        NonNullHash(880);
    later_joint_target.pending_seed.anchor_cursor.btc_hash =
        NonNullHash(881);
    BOOST_REQUIRE(later_joint_target.IsStructurallyValid());
    {
        PQChainLockPersistence persistence{
            MemoryParams(path / "noncanonical_target"), genesis, config};
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.PersistRosterRecoveryPrecommit(
            later_joint_target, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    }

    auto off_target_config{config};
    off_target_config.btcc_schedule.candidate_origin = 0;
    off_target_config.activation_predecessor_height = -1;
    const auto off_target{MakeInitializationPrecommit(
        2, /*anchor_height=*/0)};
    {
        PQChainLockPersistence persistence{
            MemoryParams(path / "off_target"), genesis,
            off_target_config};
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.PersistRosterRecoveryPrecommit(
            off_target, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    }
}

BOOST_AUTO_TEST_CASE(roster_recovery_precommit_replacement_is_exact_cas)
{
    const fs::path path{m_path_root / "pqcl_roster_recovery_replace"};
    const uint256 genesis{NonNullHash(811)};
    const auto config{MakeConfig()};
    const auto staged{MakeInitializationPrecommit(811)};

    auto same_slot{staged};
    same_slot.pending_seed.anchor_cursor.sys_hash = NonNullHash(812);
    same_slot.pending_seed.anchor_cursor.btc_hash = NonNullHash(813);
    same_slot.pending_seed.anchor_btc_height++;
    BOOST_REQUIRE(same_slot.IsStructurallyValid());

    auto stale_expected{staged};
    stale_expected.pending_seed.anchor_btc_height++;
    BOOST_REQUIRE(stale_expected.IsStructurallyValid());

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistRosterRecoveryPrecommit(staged));

        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.ReplaceRosterRecoveryPrecommit(
            stale_expected, same_slot, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::HEIGHT_CONFLICT);
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == staged);

        BOOST_REQUIRE(persistence.ReplaceRosterRecoveryPrecommit(
            staged, same_slot));
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == same_slot);
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == same_slot);

        auto ready{same_slot};
        ready.pending_seed.state = RosterBeaconState::READY;
        ready.pending_seed.future_btc_hash = NonNullHash(814);
        BOOST_REQUIRE(ready.IsStructurallyValid());
        BOOST_REQUIRE(persistence.PersistRosterRecoveryPrecommit(ready));

        auto ready_same_slot_retarget{same_slot};
        ready_same_slot_retarget.pending_seed.anchor_cursor.sys_hash =
            NonNullHash(815);
        ready_same_slot_retarget.pending_seed.anchor_cursor.btc_hash =
            NonNullHash(816);
        BOOST_REQUIRE(ready_same_slot_retarget.IsStructurallyValid());
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.ReplaceRosterRecoveryPrecommit(
            ready, ready_same_slot_retarget, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == ready);

        const auto later{MakeInitializationPrecommit(
            817, /*anchor_height=*/2'025, /*epoch=*/7)};
        BOOST_CHECK(!persistence.ReplaceRosterRecoveryPrecommit(
            ready, later, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == ready);

        BOOST_CHECK(!persistence.ReplaceRosterRecoveryPrecommit(
            ready, same_slot, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        const auto ready{persistence.LoadRosterRecoveryPrecommit()};
        BOOST_REQUIRE(ready);
        BOOST_CHECK(ready->pending_seed.IsReady());
        BOOST_CHECK_EQUAL(ready->pending_seed.epoch,
                          ACTIVE_QUORUMS - 1);
    }
}

BOOST_AUTO_TEST_CASE(initialization_precommit_advances_durably_without_reusing_round)
{
    const fs::path path{m_path_root / "pqcl_initialization_advance"};
    const uint256 genesis{NonNullHash(818)};
    const auto config{MakeConfig()};
    const auto first{MakeInitializationPrecommit(818)};
    auto ready{first};
    ready.pending_seed.state = RosterBeaconState::READY;
    ready.pending_seed.future_btc_hash = NonNullHash(819);
    const auto later{MakeInitializationPrecommit(820, 2'025, 7)};
    const auto newest{MakeInitializationPrecommit(821, 3'175, 11)};
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistRosterRecoveryPrecommit(first));
        BOOST_REQUIRE(persistence.PersistRosterRecoveryPrecommit(ready));
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.LoadRosterRecoveryPrecommit() == ready);
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.AdvanceRosterRecoveryPrecommit(
            first, later, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::HEIGHT_CONFLICT);
        BOOST_CHECK(!persistence.AdvanceRosterRecoveryPrecommit(
            ready, first, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        auto noncanonical{later};
        noncanonical.pending_seed.anchor_cursor.sys_height += 10;
        BOOST_CHECK(!persistence.AdvanceRosterRecoveryPrecommit(
            ready, noncanonical, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        auto ready_later{later};
        ready_later.pending_seed.state = RosterBeaconState::READY;
        ready_later.pending_seed.future_btc_hash = NonNullHash(822);
        BOOST_CHECK(!persistence.AdvanceRosterRecoveryPrecommit(
            ready, ready_later, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == ready);
        BOOST_REQUIRE(persistence.AdvanceRosterRecoveryPrecommit(ready, later));
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.LoadRosterRecoveryPrecommit() == later);
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.AdvanceRosterRecoveryPrecommit(
            ready, newest, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::HEIGHT_CONFLICT);
        BOOST_CHECK(!persistence.AdvanceRosterRecoveryPrecommit(
            later, first, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_REQUIRE(persistence.AdvanceRosterRecoveryPrecommit(later, newest));
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == newest);
    }
}

BOOST_AUTO_TEST_CASE(late_initialization_winner_reopens_and_closes_bootstrap)
{
    const fs::path path{m_path_root / "pqcl_late_initialization_winner"};
    const uint256 genesis{NonNullHash(823)};
    const auto config{MakeConfig()};
    const auto staged{MakeInitializationPrecommit(824, 2'025, 7)};
    auto initialized{MakeChainLock(
        2'025, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 823)};
    SetInitializationTransition(initialized, staged, genesis, 824);
    SetExactRosterAuthorizationStateHash(initialized, genesis);
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistRosterRecoveryPrecommit(staged));
        BOOST_REQUIRE(persistence.PersistInitializedBest(initialized));
        BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(*persistence.LoadBest() == initialized);
        const auto later{MakeInitializationPrecommit(825, 3'175, 11)};
        BOOST_CHECK(!persistence.PersistRosterRecoveryPrecommit(later));
        BOOST_CHECK(!persistence.AdvanceRosterRecoveryPrecommit(staged, later));
    }
}

BOOST_AUTO_TEST_CASE(initialized_best_atomically_consumes_recovery_precommit)
{
    const fs::path path{m_path_root / "pqcl_roster_initialize"};
    const uint256 genesis{NonNullHash(82)};
    auto config{MakeConfig()};
    config.btcc_schedule.candidate_origin = 865;
    auto staged{MakeInitializationPrecommit(
        3, /*anchor_height=*/865)};
    auto initialized{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 82)};
    SetInitializationTransition(initialized, staged, genesis, 3);
    SetExactRosterAuthorizationStateHash(initialized, genesis);
    BOOST_REQUIRE(initialized.IsStructurallyValid());

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(
            persistence.PersistRosterRecoveryPrecommit(staged));
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.PersistBest(initialized, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == staged);

        auto bypass{initialized};
        bypass.statement.roster_transition =
            RosterAuthorizationTransitionKind::KEEP;
        BOOST_CHECK(!persistence.PersistBest(bypass, &error));
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == staged);

        auto wrong_target_hash{initialized};
        wrong_target_hash.statement.block_hash = NonNullHash(999'990);
        BOOST_REQUIRE(wrong_target_hash.IsStructurallyValid());
        BOOST_CHECK(!persistence.PersistInitializedBest(
            wrong_target_hash, &error));
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == staged);

        auto mismatched{initialized};
        mismatched.statement.roster_beacons.active.seeds.back()
            .future_btc_hash = NonNullHash(999'991);
        BOOST_REQUIRE(mismatched.IsStructurallyValid());
        BOOST_CHECK(!persistence.PersistInitializedBest(mismatched, &error));
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == staged);

        auto keep{initialized};
        keep.statement.btcc_advance = BTCCAdvance::KEEP;
        keep.statement.accepted_btcc_cursor = {};
        BOOST_REQUIRE(keep.IsStructurallyValid());
        BOOST_CHECK(!persistence.PersistInitializedBest(keep, &error));
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == staged);

        auto wrong_cursor{initialized};
        wrong_cursor.statement.accepted_btcc_cursor.btc_hash =
            NonNullHash(999'994);
        BOOST_REQUIRE(wrong_cursor.IsStructurallyValid());
        BOOST_CHECK(!persistence.PersistInitializedBest(
            wrong_cursor, &error));
        BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == staged);

        BOOST_REQUIRE(persistence.PersistInitializedBest(initialized));
        BOOST_CHECK(persistence.HasBest());
        BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());
        BOOST_CHECK(persistence.PersistInitializedBest(initialized));
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(*persistence.LoadBest() == initialized);
        BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());
        BOOST_CHECK(!persistence.PersistRosterRecoveryPrecommit(staged));
    }
}

BOOST_AUTO_TEST_CASE(
    initial_normal_rosters_roundtrip_with_exact_recovery_source)
{
    const fs::path path{
        m_path_root / "pqcl_initial_authority_worker_stack"};
    const uint256 genesis{NonNullHash(820)};
    const auto config{MakeConfig()};
    auto initialized{std::make_shared<FinalChainLock>(MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 820))};
    SetExactInitialization(*initialized, genesis, 820);
    const auto source{initialized->statement.roster_beacons.active
                          .recovery_authority_source};

    bool persisted{false};
    bool restarted{false};
    ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
    // Network workers have a smaller stack than the Boost test runner. Keep
    // both the write and startup-read paths safe on the real call shape.
    std::thread worker{[&] {
        {
            PQChainLockPersistence persistence{
                DiskParams(path), genesis, config};
            persisted = persistence.PersistInitializedBest(
                *initialized, &error);
        }
        if (!persisted) return;
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        const auto loaded{persistence.LoadBest()};
        restarted = loaded &&
            loaded->ChainLock().statement.roster_beacons.active
                    .recovery_authority_source == source;
    }};
    worker.join();

    BOOST_CHECK(error == ChainLockPersistenceError::NONE);
    BOOST_REQUIRE(persisted);
    BOOST_CHECK(restarted);
}

BOOST_AUTO_TEST_CASE(
    verified_recovery_persistence_does_not_require_local_precommit)
{
    const uint256 genesis{NonNullHash(84)};
    auto config{MakeConfig()};
    config.btcc_schedule.candidate_origin = 865;
    auto initialize_marker{MakeInitializationPrecommit(
        41, /*anchor_height=*/865)};
    auto initialized{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 841)};
    SetInitializationTransition(
        initialized, initialize_marker, genesis, 41);
    SetExactRosterAuthorizationStateHash(initialized, genesis);
    BOOST_REQUIRE(initialized.IsStructurallyValid());

    {
        PQChainLockPersistence persistence{
            MemoryParams(m_path_root / "pqcl_recovery_no_local_initialize"),
            genesis, config};
        BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());
        BOOST_REQUIRE(persistence.PersistInitializedBest(initialized));
        BOOST_CHECK(persistence.LoadBest() == initialized);
    }

    const auto catchup_target{CanonicalRosterRecoveryTargetHeight(
        config.chainlock_schedule, config.btcc_schedule, 7)};
    BOOST_REQUIRE(catchup_target);
    auto recovered{MakeChainLock(
        *catchup_target,
        *catchup_target - static_cast<int32_t>(PQ_CL_PERIOD),
        NonNullHash(*catchup_target - PQ_CL_PERIOD), 842)};
    SetExactRecoveryTransitionFromPrior(
        recovered, genesis, initialized, /*newest_epoch=*/7);
    BOOST_REQUIRE(recovered.IsStructurallyValid());
    {
        PQChainLockPersistence persistence{
            MemoryParams(m_path_root / "pqcl_recovery_no_local_catchup"),
            genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(initialized));
        BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());
        BOOST_REQUIRE(persistence.PersistRecoveryCatchupBest(recovered));
        BOOST_CHECK(persistence.LoadBest() == recovered);
    }
    {
        PQChainLockPersistence persistence{
            MemoryParams(m_path_root / "pqcl_recovery_empty_store"),
            genesis, config};
        BOOST_CHECK(!persistence.LoadBest());
        BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.PersistRecoveryCatchupBest(
            recovered, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_CHECK(!persistence.LoadBest());
    }
}

BOOST_AUTO_TEST_CASE(
    historical_sync_recovery_becomes_first_durable_winner_and_restarts)
{
    const uint256 genesis{NonNullHash(84'050)};
    const auto config{MakeConfig()};
    const auto staged{MakeInitializationPrecommit(84'051)};
    auto base{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 84'052)};
    SetExactInitialization(base, genesis, 84'052);
    const auto base_context{MakeStatementBoundDurableContext(
        genesis, config.chainlock_schedule, base)};
    BOOST_REQUIRE(base_context);
    const auto boundary{MakeHistoricalSyncBoundary(genesis, config, base)};
    BOOST_REQUIRE(boundary.durable_prior.IsNull());
    const auto universe{MakePersistenceRecoveryUniverse(
        genesis, RecoverySourceFromPrior(base))};
    BOOST_REQUIRE(universe);

    const auto recovery_target{CanonicalRosterRecoveryTargetHeight(
        config.chainlock_schedule, config.btcc_schedule, 7)};
    BOOST_REQUIRE(recovery_target);
    auto recovered{MakeChainLock(
        *recovery_target,
        *recovery_target - static_cast<int32_t>(PQ_CL_PERIOD),
        NonNullHash(*recovery_target - PQ_CL_PERIOD), 84'053)};
    SetExactRecoveryTransitionFromPrior(
        recovered, genesis, base, /*newest_epoch=*/7);
    const auto bound_rosters{MakeStatementBoundDurableContext(
        genesis, config.chainlock_schedule, recovered)};
    BOOST_REQUIRE(bound_rosters);
    RosterAuthorizationVerificationContext authorization;
    authorization.admission = RosterAuthorizationAdmission::RECOVER;
    authorization.predecessor_height =
        recovered.statement.previous_chainlock_height;
    authorization.predecessor_block_hash =
        recovered.statement.previous_chainlock_hash;
    authorization.authorization_base =
        recovered.statement.roster_authorization_base;
    authorization.reset_policy = RosterResetVerificationPolicy{
        config.chainlock_schedule, config.btcc_schedule,
        config.activation_predecessor_height};
    authorization.previous = RosterAuthorizationPriorState{
        base.statement.roster_authorization_state_hash,
        base.statement.roster_beacons};
    ChainLockVerificationError verification_error{ChainLockVerificationError::NONE};
    const auto recovery_context{PreparedChainLockContext::Create(
        config.chainlock_schedule, recovered.statement,
        bound_rosters->RosterSetPtr(), authorization, &verification_error)};
    BOOST_REQUIRE(recovery_context);
    BOOST_CHECK(verification_error == ChainLockVerificationError::NONE);
    const auto prepared{PrepareFinalChainLockVerification(
        recovered, *recovery_context, &verification_error)};
    BOOST_REQUIRE(prepared);
    BOOST_CHECK_EQUAL(prepared->checks.size(), FINAL_SIGNATURE_COUNT);

    for (const bool has_precommit : {false, true}) {
        BOOST_TEST_CONTEXT("obsolete initializer precommit=" << has_precommit) {
            const fs::path path{m_path_root / (has_precommit
                ? "pqcl_historical_first_recovery_with_precommit"
                : "pqcl_historical_first_recovery_without_precommit")};
            const std::optional<RosterRecoveryPrecommit> expected_precommit{
                has_precommit ? std::optional{staged} : std::nullopt};
            uint256 base_identity;
            {
                ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
                if (has_precommit) {
                    BOOST_REQUIRE(persistence.PersistRosterRecoveryPrecommit(staged));
                }
                BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(
                    base, base_context, nullptr, universe));
                BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::Persist(
                    persistence, base, base_context, boundary, 0));
                const auto retained{persistence.LoadHistoricalSyncBoundaries()};
                BOOST_REQUIRE_EQUAL(retained.size(), 1U);
                base_identity = retained.front().record.RecordIdentity();
                BOOST_CHECK(!persistence.HasBest());
                BOOST_CHECK(!persistence.HasCatchupMarker());
                BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == expected_precommit);
            }
            {
                // The archive only seeds the import seam. Remove it before
                // admission so RECOVER must resolve B from historical storage.
                CDBWrapper raw{DiskParams(path)};
                BOOST_REQUIRE(raw.Erase(RawAuthorizationBaseKey{
                    PQ_CHAINLOCK_PERSISTENCE_AUTHORIZATION_BASE_KEY,
                    base.GetLogicalId(genesis)}, /*fSync=*/true));
            }
            {
                ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
                uint64_t revision{0};
                const auto retained{persistence.LoadHistoricalSyncBoundaries(&revision)};
                BOOST_REQUIRE_EQUAL(retained.size(), 1U);
                BOOST_CHECK(retained.front().record.RecordIdentity() == base_identity);
                BOOST_CHECK(persistence.LoadAuthorizationBases().empty());
                const auto check_uncommitted = [&] {
                    BOOST_CHECK(!persistence.HasBest());
                    BOOST_CHECK(!persistence.LoadBest());
                    BOOST_CHECK(!persistence.LoadUnsealedBTCC());
                    BOOST_CHECK(!persistence.HasCatchupMarker());
                    BOOST_CHECK(persistence.LoadRosterRecoveryPrecommit() == expected_precommit);
                    uint64_t current_revision{0};
                    const auto current{persistence.LoadHistoricalSyncBoundaries(&current_revision)};
                    BOOST_REQUIRE_EQUAL(current.size(), 1U);
                    BOOST_CHECK_EQUAL(current_revision, revision);
                    BOOST_CHECK(current.front().boundary == boundary);
                    BOOST_CHECK(current.front().record.RecordIdentity() == base_identity);
                };
                check_uncommitted();
                const auto proof{HistoricalSyncBoundaryPersistenceTestAccess::SuccessorProof(
                    boundary, recovered.GetLogicalId(genesis), staged, revision)};
                const auto persist = [&](const FinalChainLock& candidate,
                                         const PreparedChainLockContextPtr& context) {
                    return has_precommit
                        ? HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
                              persistence, candidate, context, proof)
                        : persistence.PersistRecoveryCatchupBest(candidate, context);
                };
                auto bad_child_proof{recovered};
                bad_child_proof.signatures.front().key_proof.siblings.front() =
                    NonNullHash(84'054);
                auto invalid_proof = PrepareFinalChainLockVerification(
                    bad_child_proof, *recovery_context, &verification_error);
                BOOST_REQUIRE(invalid_proof);
                BOOST_CHECK(!VerifyScheduledShareChecks(std::move(invalid_proof->checks)));
                check_uncommitted();

                for (unsigned mutation{0}; mutation < 5; ++mutation) {
                    auto wrong{authorization};
                    if (mutation == 0) wrong.authorization_base.logical_id = NonNullHash(84'055);
                    if (mutation == 1) wrong.previous.reset();
                    if (mutation == 2) wrong.previous->state_hash = NonNullHash(84'056);
                    if (mutation == 3) wrong.admission = RosterAuthorizationAdmission::TRUSTED_PERSISTENCE;
                    if (mutation == 4) wrong.admission = RosterAuthorizationAdmission::POW_HISTORY;
                    const auto wrong_context{ChainLockStoreTestContextFactory::Create(
                        config.chainlock_schedule, recovered.statement,
                        bound_rosters->RosterSetPtr(), 0b1111, wrong)};
                    BOOST_CHECK(!persist(recovered, wrong_context));
                    check_uncommitted();
                }
                auto mismatched{recovered};
                mismatched.statement.block_hash = NonNullHash(84'057);
                BOOST_CHECK(!persist(mismatched, recovery_context));
                check_uncommitted();

                if (has_precommit) {
                    BOOST_CHECK(!persistence.PersistRecoveryCatchupBest(recovered, recovery_context));
                    check_uncommitted();
                    for (unsigned mutation{0}; mutation < 6; ++mutation) {
                        auto wrong_boundary{boundary};
                        auto wrong_precommit{staged};
                        auto wrong_id{recovered.GetLogicalId(genesis)};
                        uint64_t wrong_revision{revision};
                        if (mutation == 0) {
                            wrong_boundary.carrier_hash = NonNullHash(84'058);
                            wrong_boundary.coverage_hash = wrong_boundary.carrier_hash;
                        }
                        if (mutation == 1) {
                            wrong_boundary.coverage_height += 5;
                            wrong_boundary.coverage_hash = NonNullHash(84'059);
                        }
                        if (mutation == 2) wrong_id = NonNullHash(84'060);
                        if (mutation == 3) ++wrong_precommit.pending_seed.anchor_btc_height;
                        if (mutation == 4) ++wrong_revision;
                        if (mutation == 5) wrong_boundary.durable_prior = authorization.authorization_base;
                        BOOST_REQUIRE(wrong_boundary.IsStructurallyValid());
                        const auto wrong{HistoricalSyncBoundaryPersistenceTestAccess::SuccessorProof(
                            wrong_boundary, wrong_id, wrong_precommit, wrong_revision)};
                        BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
                            persistence, recovered, recovery_context, wrong));
                        check_uncommitted();
                    }
                }
                BOOST_REQUIRE(persist(recovered, recovery_context));
                const auto best{persistence.LoadBest()};
                BOOST_REQUIRE(best);
                BOOST_CHECK(best->ChainLock() == recovered);
                BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());
                BOOST_CHECK(persistence.HasCatchupMarker());
                BOOST_CHECK(persistence.LoadAuthorizationBases().empty());
                BOOST_CHECK(persistence.PersistRecoveryCatchupBest(recovered, recovery_context));
            }
            {
                ProductionPQChainLockPersistence reopened{DiskParams(path), genesis, config};
                const auto best{reopened.LoadBest()};
                BOOST_REQUIRE(best);
                BOOST_CHECK(best->ChainLock() == recovered);
                BOOST_CHECK(best->ChainLock().GetLogicalId(genesis) == recovered.GetLogicalId(genesis));
                BOOST_CHECK(best->ChainLock().GetWitnessId(genesis) == recovered.GetWitnessId(genesis));
                BOOST_CHECK(!reopened.LoadRosterRecoveryPrecommit());
                BOOST_CHECK(reopened.HasCatchupMarker());
                BOOST_CHECK(reopened.LoadAuthorizationBases().empty());
                uint64_t revision{0};
                const auto retained{reopened.LoadHistoricalSyncBoundaries(&revision)};
                BOOST_REQUIRE_EQUAL(retained.size(), 1U);
                BOOST_CHECK(retained.front().boundary == boundary);
                BOOST_CHECK(retained.front().record.RecordIdentity() == base_identity);
                BOOST_CHECK(retained.front().record.ChainLock() == base);
                const auto retained_universe{reopened.LoadRecoveryUniverse(universe->SourceId())};
                BOOST_REQUIRE(retained_universe);
                BOOST_CHECK(*retained_universe == *universe);
                const auto dependencies{reopened.LoadRecoveryRosterRetentionDependencies()};
                BOOST_REQUIRE(dependencies);
                BOOST_CHECK(std::find(dependencies->begin(), dependencies->end(),
                    RecoveryRosterRetentionDependency{recovered.statement.height, /*first_epoch=*/4}) !=
                    dependencies->end());

                RosterAuthorizationVerificationContext trusted_authorization;
                trusted_authorization.admission = RosterAuthorizationAdmission::TRUSTED_PERSISTENCE;
                trusted_authorization.predecessor_height = recovered.statement.previous_chainlock_height;
                trusted_authorization.predecessor_block_hash = recovered.statement.previous_chainlock_hash;
                const auto trusted{PreparedChainLockContext::CreateFromTrustedPersistence(
                    config.chainlock_schedule, recovered.statement,
                    best->RosterContext(), trusted_authorization, &verification_error)};
                BOOST_REQUIRE(trusted);
                const auto restarted{PrepareFinalChainLockVerification(
                    recovered, *trusted, &verification_error)};
                BOOST_REQUIRE(restarted);
                BOOST_CHECK_EQUAL(restarted->checks.size(), FINAL_SIGNATURE_COUNT);
                BOOST_CHECK(verification_error == ChainLockVerificationError::NONE);

                ChainLockPersistenceError persistence_error{ChainLockPersistenceError::NONE};
                BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::Invalidate(
                    reopened, base_identity, revision, &persistence_error));
                BOOST_CHECK(persistence_error == ChainLockPersistenceError::HEIGHT_CONFLICT);
                BOOST_CHECK(reopened.LoadBest()->ChainLock() == recovered);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(
    recovery_certificate_restart_uses_exact_trusted_roster_context)
{
    const uint256 genesis{NonNullHash(84'100)};
    const auto config{MakeConfig()};
    const fs::path path{m_path_root / "pqcl_recovery_trusted_restart"};
    auto initialized{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 84'101)};
    SetExactInitialization(initialized, genesis, 84'101);
    const auto initialized_context{MakeStatementBoundDurableContext(
        genesis, config.chainlock_schedule, initialized)};
    BOOST_REQUIRE(initialized_context);

    const auto recovery_target{CanonicalRosterRecoveryTargetHeight(
        config.chainlock_schedule, config.btcc_schedule, 7)};
    BOOST_REQUIRE(recovery_target);
    auto recovered{MakeChainLock(
        *recovery_target,
        *recovery_target - static_cast<int32_t>(PQ_CL_PERIOD),
        NonNullHash(*recovery_target - PQ_CL_PERIOD), 84'102)};
    SetExactRecoveryTransitionFromPrior(
        recovered, genesis, initialized, /*newest_epoch=*/7);
    const auto recovery_context{MakeStatementBoundDurableContext(
        genesis, config.chainlock_schedule, recovered)};
    BOOST_REQUIRE(recovery_context);
    BOOST_REQUIRE(recovered.IsStructurallyValid());

    {
        ProductionPQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(
            initialized, initialized_context, nullptr,
            /*verified_reset=*/nullptr, std::nullopt,
            MakePersistenceRecoveryUniverse(
                genesis, initialized.statement.roster_beacons.active
                             .recovery_authority_source)));
        BOOST_REQUIRE(persistence.PersistRecoveryCatchupBest(
            recovered, recovery_context, nullptr, std::nullopt, nullptr,
            /*verified_reset=*/nullptr, std::nullopt,
            MakePersistenceRecoveryUniverse(
                genesis, recovered.statement.roster_beacons.active
                             .recovery_authority_source)));
        const auto dependencies{
            persistence.LoadRecoveryRosterRetentionDependencies()};
        BOOST_REQUIRE(dependencies);
        BOOST_CHECK(std::find(
                        dependencies->begin(), dependencies->end(),
                        RecoveryRosterRetentionDependency{
                            recovered.statement.height,
                            /*first_epoch=*/4}) != dependencies->end());
    }

    ProductionPQChainLockPersistence persistence{
        DiskParams(path), genesis, config};
    const auto loaded{persistence.LoadBest()};
    BOOST_REQUIRE(loaded);
    BOOST_REQUIRE(loaded->ChainLock() == recovered);
    const auto restarted_dependencies{
        persistence.LoadRecoveryRosterRetentionDependencies()};
    BOOST_REQUIRE(restarted_dependencies);
    BOOST_CHECK(std::find(
                    restarted_dependencies->begin(),
                    restarted_dependencies->end(),
                    RecoveryRosterRetentionDependency{
                        recovered.statement.height,
                        /*first_epoch=*/4}) !=
                restarted_dependencies->end());

    RosterAuthorizationVerificationContext authorization;
    authorization.predecessor_height =
        recovered.statement.previous_chainlock_height;
    authorization.predecessor_block_hash =
        recovered.statement.previous_chainlock_hash;
    authorization.admission =
        RosterAuthorizationAdmission::TRUSTED_PERSISTENCE;
    ChainLockVerificationError error{ChainLockVerificationError::NONE};
    auto detached{VerifiedRosterSet::Create(
        genesis, loaded->RosterContext().RostersPtr(), &error)};
    BOOST_REQUIRE(detached);
    BOOST_CHECK(!PreparedChainLockContext::Create(
        config.chainlock_schedule, recovered.statement,
        std::move(detached), authorization, &error));
    BOOST_CHECK(error == ChainLockVerificationError::INVALID_ROSTER_BEACON);

    const auto trusted{PreparedChainLockContext::CreateFromTrustedPersistence(
        config.chainlock_schedule, recovered.statement,
        loaded->RosterContext(), authorization, &error)};
    BOOST_REQUIRE(trusted);
    BOOST_CHECK(error == ChainLockVerificationError::NONE);
    const auto prepared{
        PrepareFinalChainLockVerification(recovered, *trusted, &error)};
    BOOST_REQUIRE(prepared);
    BOOST_CHECK_EQUAL(prepared->checks.size(), FINAL_SIGNATURE_COUNT);
}

BOOST_AUTO_TEST_CASE(
    recovery_authorization_base_store_seam_persists_exact_capsule)
{
    const uint256 genesis{NonNullHash(84'200)};
    const auto config{MakeConfig()};
    const fs::path path{
        m_path_root / "pqcl_recovery_authorization_base_store_seam"};
    auto initialized{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 84'201)};
    SetExactInitialization(initialized, genesis, 84'201);
    const auto initialized_context{MakeStatementBoundDurableContext(
        genesis, config.chainlock_schedule, initialized)};
    BOOST_REQUIRE(initialized_context);

    const auto recovery_target{CanonicalRosterRecoveryTargetHeight(
        config.chainlock_schedule, config.btcc_schedule, 7)};
    BOOST_REQUIRE(recovery_target);
    auto recovered{MakeChainLock(
        *recovery_target,
        *recovery_target - static_cast<int32_t>(PQ_CL_PERIOD),
        NonNullHash(*recovery_target - PQ_CL_PERIOD), 84'202)};
    SetExactRecoveryTransitionFromPrior(
        recovered, genesis, initialized, /*newest_epoch=*/7);
    const auto recovery_context{MakeStatementBoundDurableContext(
        genesis, config.chainlock_schedule, recovered)};
    BOOST_REQUIRE(recovery_context);
    BOOST_REQUIRE(recovered.IsStructurallyValid());
    const auto recovery_capsule{MakePersistenceRecoveryUniverse(
        genesis, recovered.statement.roster_beacons.active
                     .recovery_authority_source)};
    BOOST_REQUIRE(recovery_capsule);
    const uint256 recovered_logical_id{recovered.GetLogicalId(genesis)};

    {
        ProductionPQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(
            initialized, initialized_context, nullptr,
            /*verified_reset=*/nullptr, std::nullopt,
            MakePersistenceRecoveryUniverse(
                genesis, initialized.statement.roster_beacons.active
                             .recovery_authority_source)));

        UnusedFinalityContext finality_context;
        std::size_t recovery_durable_calls{0};
        ChainLockFinalityStore store{
            genesis, config, finality_context, {}, {}, {}, {}, {}, {},
            [&](const FinalChainLock& chainlock,
                const PreparedChainLockContextPtr& context,
                const RecoveryUniverseCapsulePtr& capsule) {
                BOOST_CHECK(chainlock == recovered);
                BOOST_CHECK(context == recovery_context);
                BOOST_REQUIRE(capsule);
                BOOST_CHECK(capsule == recovery_capsule);
                ++recovery_durable_calls;
                return persistence.PersistVerifiedAuthorizationBase(
                    chainlock, context, nullptr, capsule);
            }};
        ChainLockFinalityError error{ChainLockFinalityError::NONE};
        BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
            recovered, /*signatures_valid=*/true, recovery_context,
            &error, recovery_capsule));
        BOOST_CHECK(error == ChainLockFinalityError::NONE);
        BOOST_CHECK_EQUAL(recovery_durable_calls, 1U);
        BOOST_CHECK(!store.GetBest());
        BOOST_REQUIRE(
            store.GetServableByLogicalId(recovered_logical_id));

        const auto durable{
            persistence.LoadAuthorizationBase(recovered_logical_id)};
        BOOST_REQUIRE(durable);
        BOOST_CHECK(durable->ChainLock() == recovered);
        const auto persisted_capsule{
            persistence.LoadRecoveryUniverse(
                recovery_capsule->SourceId())};
        BOOST_REQUIRE(persisted_capsule);
        BOOST_CHECK(*persisted_capsule == *recovery_capsule);
    }

    ProductionPQChainLockPersistence reopened{
        DiskParams(path), genesis, config};
    const auto durable{
        reopened.LoadAuthorizationBase(recovered_logical_id)};
    BOOST_REQUIRE(durable);
    const auto persisted_capsule{
        reopened.LoadRecoveryUniverse(recovery_capsule->SourceId())};
    BOOST_REQUIRE(persisted_capsule);
    BOOST_CHECK(*persisted_capsule == *recovery_capsule);

    RosterAuthorizationVerificationContext authorization;
    authorization.predecessor_height =
        recovered.statement.previous_chainlock_height;
    authorization.predecessor_block_hash =
        recovered.statement.previous_chainlock_hash;
    authorization.admission =
        RosterAuthorizationAdmission::TRUSTED_PERSISTENCE;
    ChainLockVerificationError verification_error{
        ChainLockVerificationError::NONE};
    const auto trusted{PreparedChainLockContext::CreateFromTrustedPersistence(
        config.chainlock_schedule, durable->ChainLock().statement,
        durable->RosterContext(), authorization, &verification_error)};
    BOOST_REQUIRE(trusted);
    BOOST_CHECK(verification_error == ChainLockVerificationError::NONE);

    UnusedFinalityContext finality_context;
    ChainLockFinalityStore restarted{
        genesis, config, finality_context};
    ChainLockFinalityError import_error{ChainLockFinalityError::NONE};
    BOOST_REQUIRE(restarted.AcceptPersistedRosterAuthorizationBase(
        durable->ChainLock(), /*signatures_valid=*/true, trusted,
        &import_error));
    BOOST_CHECK(import_error == ChainLockFinalityError::NONE);
    BOOST_CHECK(!restarted.GetBest());
    const auto servable{
        restarted.GetServableByLogicalId(recovered_logical_id)};
    BOOST_REQUIRE(servable);
    BOOST_CHECK(*servable == recovered);
}

BOOST_AUTO_TEST_CASE(corrupt_roster_recovery_precommit_fails_closed)
{
    const fs::path path{m_path_root / "pqcl_roster_recovery_corrupt"};
    const uint256 genesis{NonNullHash(84)};
    const auto config{MakeConfig()};
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
    }
    {
        CDBWrapper raw{DiskParams(path)};
        BOOST_REQUIRE(raw.Write(
            RawDiskKey{
                PQ_CHAINLOCK_PERSISTENCE_ROSTER_RECOVERY_PRECOMMIT_KEY},
            uint8_t{1}, true));
    }
    BOOST_CHECK_THROW(
        PQChainLockPersistence(DiskParams(path), genesis, config),
        std::runtime_error);
}

BOOST_AUTO_TEST_CASE(activation_predecessor_hash_is_not_configuration)
{
    const uint256 genesis{NonNullHash(64)};
    const auto config{MakeConfig()};
    auto branch_a{MakeChainLock(
        865, config.activation_predecessor_height, NonNullHash(8641), 64)};
    auto branch_b{MakeChainLock(
        865, config.activation_predecessor_height, NonNullHash(8642), 65)};
    SetExactInitialization(branch_a, genesis, 64);
    SetExactInitialization(branch_b, genesis, 65);
    const fs::path path_a{m_path_root / "pqcl_height_boundary_a"};
    const fs::path path_b{m_path_root / "pqcl_height_boundary_b"};

    {
        PQChainLockPersistence persistence{DiskParams(path_a), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(branch_a));
    }
    {
        PQChainLockPersistence persistence{DiskParams(path_a), genesis, config};
        const auto loaded{persistence.LoadBest()};
        BOOST_REQUIRE(loaded);
        BOOST_CHECK(*loaded == branch_a);
    }
    {
        PQChainLockPersistence persistence{DiskParams(path_b), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(branch_b));
    }
    {
        PQChainLockPersistence persistence{DiskParams(path_b), genesis, config};
        const auto loaded{persistence.LoadBest()};
        BOOST_REQUIRE(loaded);
        BOOST_CHECK(*loaded == branch_b);
    }
}

BOOST_AUTO_TEST_CASE(activation_predecessor_requires_valid_boundary_shape)
{
    const auto config{MakeConfig()};
    PQChainLockPersistence persistence{
        MemoryParams(m_path_root / "pqcl_height_boundary_shape"),
        NonNullHash(66), config};
    ChainLockPersistenceError error{ChainLockPersistenceError::NONE};

    const auto null_hash{
        MakeChainLock(865, config.activation_predecessor_height, {}, 66)};
    BOOST_CHECK(!persistence.PersistBest(null_hash, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);

    auto cursor_mismatch{MakeChainLock(
        865, config.activation_predecessor_height, NonNullHash(8643), 67)};
    cursor_mismatch.statement.previous_btcc_cursor = BTCCursor{
        860, NonNullHash(8601), NonNullHash(8602)};
    cursor_mismatch.statement.accepted_btcc_cursor =
        cursor_mismatch.statement.previous_btcc_cursor;
    BOOST_REQUIRE(cursor_mismatch.IsStructurallyValid());
    BOOST_CHECK(!persistence.PersistBest(cursor_mismatch, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);

    const int32_t earlier_predecessor{
        config.activation_predecessor_height -
        static_cast<int32_t>(config.chainlock_schedule.chainlock_period)};
    const auto earlier_target{NextEligibleChainLockTargetHeight(
        config.chainlock_schedule, earlier_predecessor)};
    BOOST_REQUIRE(earlier_target);
    const auto before_boundary{MakeChainLock(
        *earlier_target, earlier_predecessor,
        NonNullHash(earlier_predecessor), 68)};
    BOOST_REQUIRE(before_boundary.IsStructurallyValid());
    BOOST_CHECK(!persistence.PersistBest(before_boundary, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    BOOST_CHECK(!persistence.LoadBest());
}

BOOST_AUTO_TEST_CASE(roundtrip_survives_restart)
{
    const fs::path path{m_path_root / "pqcl_roundtrip"};
    const uint256 genesis{NonNullHash(2)};
    const auto config{MakeConfig()};
    auto chainlock{
        MakeChainLock(865, config.activation_predecessor_height,
                      NonNullHash(config.activation_predecessor_height), 1)};
    SetExactInitialization(chainlock, genesis, 1);
    auto next{MakeChainLock(
        870, chainlock.statement.height, chainlock.statement.block_hash, 2)};
    SetExactContinuation(next, genesis, chainlock);

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(chainlock));
        BOOST_REQUIRE(persistence.PersistBest(next));
        BOOST_REQUIRE(persistence.HasBest());
        const auto state{persistence.GetFinalityState()};
        BOOST_REQUIRE(state.best);
        BOOST_CHECK_EQUAL(state.certificate_revision, 2U);
        BOOST_CHECK(state.best->statement == next.statement);
    }
    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        const auto loaded{persistence.LoadBest()};
        BOOST_REQUIRE(loaded);
        BOOST_CHECK(*loaded == next);
        const auto state{persistence.GetFinalityState()};
        BOOST_REQUIRE(state.best);
        BOOST_CHECK_EQUAL(state.certificate_revision, 1U);
        BOOST_CHECK(state.best->logical_id == next.GetLogicalId(genesis));
        BOOST_CHECK(state.best->witness_id == next.GetWitnessId(genesis));
        BOOST_CHECK(state.best->statement == next.statement);
    }
}

BOOST_AUTO_TEST_CASE(stale_base_rebase_hashes_against_the_exact_retained_prior)
{
    const fs::path path{m_path_root / "pqcl_exact_stale_base_rebase"};
    const uint256 genesis{NonNullHash(2'001)};
    const auto config{MakeConfig()};

    auto base{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 2'001)};
    SetExactInitialization(base, genesis, 2'001);

    auto hidden{MakeChainLock(
        870, base.statement.height, base.statement.block_hash, 2'002)};
    SetExactContinuation(hidden, genesis, base);

    auto higher{MakeChainLock(
        875, hidden.statement.height, hidden.statement.block_hash, 2'003)};
    SetExactContinuation(higher, genesis, base);
    const RosterAuthorizationBaseIdentity base_identity{
        base.statement.height, base.statement.block_hash,
        base.GetLogicalId(genesis)};
    BOOST_REQUIRE(higher.statement.roster_authorization_base ==
                  base_identity);

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(base));
        BOOST_REQUIRE(persistence.PersistBest(hidden));
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            base.GetLogicalId(genesis)));
        BOOST_REQUIRE(persistence.PersistBest(higher));
        const auto best{persistence.LoadBest()};
        BOOST_REQUIRE(best);
        BOOST_CHECK(*best == higher);
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            base.GetLogicalId(genesis)));
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        const auto best{persistence.LoadBest()};
        BOOST_REQUIRE(best);
        BOOST_CHECK(*best == higher);
        const auto retained{
            persistence.LoadAuthorizationBase(base.GetLogicalId(genesis))};
        BOOST_REQUIRE(retained);
        BOOST_CHECK(*retained == base);
    }
}

BOOST_AUTO_TEST_CASE(
    receipt_archive_authorization_is_owner_bound_atomic_and_durable)
{
    const fs::path path{m_path_root / "pqcl_receipt_archive_authorization"};
    const uint256 genesis{NonNullHash(201)};
    auto config{MakeConfig()};
    config.btcc_schedule.candidate_origin = 880;
    config.activation_predecessor_height = 879;
    BOOST_REQUIRE(config.IsValid());

    auto predecessor{MakeChainLock(
        880, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 201)};
    SetExactInitialization(predecessor, genesis, 201);
    auto owner{MakeChainLock(
        895, 890, NonNullHash(890), 202)};
    SetExactContinuation(owner, genesis, predecessor);
    auto archive{MakeChainLock(
        890, 885, NonNullHash(885), 203)};
    archive.statement.accepted_btcc_cursor = BTCCursor{
        archive.statement.height, archive.statement.block_hash,
        NonNullHash(890'203)};
    archive.statement.btcc_advance = BTCCAdvance::ADVANCE;
    BOOST_REQUIRE(archive.IsStructurallyValid());

    ReceiptArchiveRosterAuthorization authorization;
    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(predecessor));
        BOOST_REQUIRE(persistence.PersistCatchupBest(owner));

        const auto state{persistence.GetFinalityState()};
        BOOST_REQUIRE(state.best);
        BOOST_REQUIRE(state.receipt_archive_authorization);
        authorization = *state.receipt_archive_authorization;
        BOOST_CHECK_EQUAL(state.certificate_revision, 2U);
        BOOST_CHECK(authorization.owner.logical_id ==
                    owner.GetLogicalId(genesis));
        BOOST_CHECK(authorization.owner.witness_id ==
                    owner.GetWitnessId(genesis));
        BOOST_CHECK(authorization.owner.statement == owner.statement);
        BOOST_CHECK(authorization.covering_logical_id ==
                    owner.GetLogicalId(genesis));
        BOOST_CHECK(authorization.covering_witness_id ==
                    owner.GetWitnessId(genesis));
        BOOST_CHECK(authorization.predecessor.logical_id ==
                    predecessor.GetLogicalId(genesis));
        BOOST_CHECK(authorization.predecessor.witness_id ==
                    predecessor.GetWitnessId(genesis));
        BOOST_CHECK(authorization.predecessor.statement ==
                    predecessor.statement);

        const auto before_rejections{persistence.GetFinalityState()};
        auto second_catchup{MakeChainLock(
            910, 905, NonNullHash(905), 204)};
        SetExactContinuation(second_catchup, genesis, owner);
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.PersistCatchupBest(
            second_catchup, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::HEIGHT_CONFLICT);
        BOOST_CHECK(persistence.GetFinalityState() == before_rejections);

        auto wrong_authorization{authorization};
        wrong_authorization.owner.logical_id = NonNullHash(205);
        BOOST_CHECK(!persistence.PersistAuthorizedUnsealedBTCC(
            archive, wrong_authorization, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_CHECK(persistence.GetFinalityState() == before_rejections);
    }

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        const auto restarted{persistence.GetFinalityState()};
        BOOST_REQUIRE(restarted.best);
        BOOST_REQUIRE(restarted.receipt_archive_authorization);
        BOOST_CHECK(*restarted.receipt_archive_authorization ==
                    authorization);
        BOOST_CHECK_EQUAL(restarted.certificate_revision, 1U);

        BOOST_REQUIRE(persistence.PersistAuthorizedUnsealedBTCC(
            archive, authorization));
        const auto consumed{persistence.GetFinalityState()};
        BOOST_REQUIRE(consumed.best);
        BOOST_REQUIRE(consumed.unsealed_btcc);
        BOOST_CHECK(!consumed.receipt_archive_authorization);
        BOOST_CHECK(consumed.best->statement == owner.statement);
        BOOST_CHECK(consumed.unsealed_btcc->logical_id ==
                    archive.GetLogicalId(genesis));
        BOOST_CHECK(consumed.unsealed_btcc->witness_id ==
                    archive.GetWitnessId(genesis));
        BOOST_CHECK(consumed.unsealed_btcc->statement == archive.statement);
        BOOST_CHECK_EQUAL(consumed.certificate_revision, 2U);
    }

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        const auto restarted{persistence.GetFinalityState()};
        BOOST_REQUIRE(restarted.best);
        BOOST_REQUIRE(restarted.unsealed_btcc);
        BOOST_CHECK(!restarted.receipt_archive_authorization);
        BOOST_CHECK(restarted.unsealed_btcc->statement == archive.statement);
    }
}

BOOST_AUTO_TEST_CASE(
    archive_learned_receipt_source_survives_replacement_and_restart)
{
    const fs::path path{
        m_path_root / "pqcl_archive_receipt_source_restart"};
    const uint256 genesis{NonNullHash(205)};
    auto config{MakeConfig()};
    config.btcc_schedule.candidate_origin = 880;
    config.activation_predecessor_height = 879;
    BOOST_REQUIRE(config.IsValid());

    auto predecessor{MakeChainLock(
        880, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 205)};
    SetExactInitialization(predecessor, genesis, 205);
    auto owner{MakeChainLock(895, 890, NonNullHash(890), 206)};
    SetExactContinuation(owner, genesis, predecessor);
    auto archive{MakeChainLock(890, 885, NonNullHash(885), 207)};
    archive.statement.accepted_btcc_cursor = BTCCursor{
        archive.statement.height, archive.statement.block_hash,
        NonNullHash(890'207)};
    archive.statement.btcc_advance = BTCCAdvance::ADVANCE;
    BOOST_REQUIRE(archive.IsStructurallyValid());

    ReceiptArchiveRosterAuthorization authorization;
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(predecessor));
        BOOST_REQUIRE(persistence.PersistCatchupBest(owner));
        const auto state{persistence.GetFinalityState()};
        BOOST_REQUIRE(state.receipt_archive_authorization);
        authorization = *state.receipt_archive_authorization;
        BOOST_REQUIRE(persistence.PersistAuthorizedUnsealedBTCC(
            archive, authorization));
        BOOST_CHECK(!persistence.LoadAuthorizationBase(
            archive.GetLogicalId(genesis)));
    }

    auto next_advance{MakeChainLock(
        900, owner.statement.height, owner.statement.block_hash, 208)};
    next_advance.statement.previous_btcc_cursor =
        owner.statement.accepted_btcc_cursor;
    next_advance.statement.accepted_btcc_cursor = BTCCursor{
        next_advance.statement.height, next_advance.statement.block_hash,
        NonNullHash(900'208)};
    next_advance.statement.btcc_advance = BTCCAdvance::ADVANCE;
    SetExactContinuation(next_advance, genesis, owner);

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.LoadUnsealedBTCC());
        BOOST_CHECK(*persistence.LoadUnsealedBTCC() == archive);
        BOOST_REQUIRE(persistence.PersistBest(next_advance));
        BOOST_REQUIRE(persistence.LoadUnsealedBTCC());
        BOOST_CHECK(*persistence.LoadUnsealedBTCC() == next_advance);
        const auto retained{persistence.LoadAuthorizationBase(
            archive.GetLogicalId(genesis))};
        BOOST_REQUIRE(retained);
        BOOST_CHECK(*retained == archive);
        BOOST_CHECK_LE(persistence.LoadAuthorizationBases().size(),
                       VERIFIED_AUTHORIZATION_BASE_CAPACITY);
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(*persistence.LoadBest() == next_advance);
        BOOST_REQUIRE(persistence.LoadUnsealedBTCC());
        BOOST_CHECK(*persistence.LoadUnsealedBTCC() == next_advance);
        const auto retained{persistence.LoadAuthorizationBase(
            archive.GetLogicalId(genesis))};
        BOOST_REQUIRE(retained);
        BOOST_CHECK(*retained == archive);
        BOOST_CHECK_LE(persistence.LoadAuthorizationBases().size(),
                       VERIFIED_AUTHORIZATION_BASE_CAPACITY);
    }
}

BOOST_AUTO_TEST_CASE(corrupt_receipt_archive_authorization_fails_closed)
{
    const fs::path path{
        m_path_root / "pqcl_receipt_archive_authorization_corrupt"};
    const uint256 genesis{NonNullHash(206)};
    const auto config{MakeConfig()};
    auto predecessor{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 206)};
    SetExactInitialization(predecessor, genesis, 206);
    auto owner{MakeChainLock(
        875, 870, NonNullHash(870), 207)};
    SetExactContinuation(owner, genesis, predecessor);
    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(predecessor));
        BOOST_REQUIRE(persistence.PersistCatchupBest(owner));
        BOOST_REQUIRE(
            persistence.GetFinalityState().receipt_archive_authorization);
    }
    {
        CDBWrapper raw{DiskParams(path)};
        RawReceiptArchiveRosterAuthorizationV1 authorization;
        const RawDiskKey key{
            PQ_CHAINLOCK_PERSISTENCE_RECEIPT_ARCHIVE_AUTHORIZATION_KEY};
        BOOST_REQUIRE(raw.Read(key, authorization));
        authorization.checksum.begin()[0] ^= 1;
        BOOST_REQUIRE(raw.Write(key, authorization, true));
    }
    BOOST_CHECK_THROW(
        PQChainLockPersistence(DiskParams(path), genesis, config),
        std::runtime_error);
}

BOOST_AUTO_TEST_CASE(
    covering_catchup_atomically_replaces_receipt_archive_authorization)
{
    const fs::path path{
        m_path_root / "pqcl_receipt_archive_covering_catchup"};
    const uint256 genesis{NonNullHash(213)};
    const auto config{MakeConfig()};
    auto predecessor{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 213)};
    SetExactInitialization(predecessor, genesis, 213);
    auto first_catchup{MakeChainLock(
        875, 870, NonNullHash(870), 214)};
    SetExactContinuation(first_catchup, genesis, predecessor);
    auto second_catchup{MakeChainLock(
        885, 880, NonNullHash(880), 215)};
    SetExactContinuation(second_catchup, genesis, first_catchup);

    ReceiptArchiveRosterAuthorization replacement;
    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(predecessor));
        BOOST_REQUIRE(persistence.PersistCatchupBest(first_catchup));
        const auto first_state{persistence.GetFinalityState()};
        BOOST_REQUIRE(first_state.receipt_archive_authorization);
        const auto first_authorization{
            *first_state.receipt_archive_authorization};

        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.PersistCatchupBest(
            second_catchup, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::HEIGHT_CONFLICT);
        BOOST_CHECK(persistence.GetFinalityState() == first_state);

        auto wrong_authorization{first_authorization};
        wrong_authorization.covering_witness_id = NonNullHash(216);
        BOOST_CHECK(!persistence.PersistCatchupBest(
            second_catchup, &error, std::nullopt,
            &wrong_authorization));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_CHECK(persistence.GetFinalityState() == first_state);

        BOOST_REQUIRE(persistence.PersistCatchupBest(
            second_catchup, &error, std::nullopt,
            &first_authorization));
        const auto replaced{persistence.GetFinalityState()};
        BOOST_REQUIRE(replaced.best);
        BOOST_REQUIRE(replaced.receipt_archive_authorization);
        BOOST_CHECK(replaced.best->statement == second_catchup.statement);
        replacement = *replaced.receipt_archive_authorization;
        BOOST_CHECK(replacement.owner.statement ==
                    second_catchup.statement);
        BOOST_CHECK(replacement.predecessor.statement ==
                    first_catchup.statement);
        BOOST_CHECK(replacement.covering_logical_id ==
                    second_catchup.GetLogicalId(genesis));
        BOOST_CHECK(replacement.covering_witness_id ==
                    second_catchup.GetWitnessId(genesis));
        BOOST_CHECK_EQUAL(replaced.certificate_revision, 3U);
    }

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        const auto restarted{persistence.GetFinalityState()};
        BOOST_REQUIRE(restarted.best);
        BOOST_REQUIRE(restarted.receipt_archive_authorization);
        BOOST_CHECK(restarted.best->statement == second_catchup.statement);
        BOOST_CHECK(*restarted.receipt_archive_authorization == replacement);
        BOOST_CHECK_EQUAL(restarted.certificate_revision, 1U);
    }
}

BOOST_AUTO_TEST_CASE(
    recovery_catchup_replaces_archive_authorization_without_precommit)
{
    const fs::path path{
        m_path_root / "pqcl_recovery_covering_receipt_archive"};
    const uint256 genesis{NonNullHash(217)};
    const auto config{MakeConfig()};
    auto predecessor{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 217)};
    SetExactInitialization(predecessor, genesis, 217);
    auto first_catchup{MakeChainLock(
        875, 870, NonNullHash(870), 218)};
    SetExactContinuation(first_catchup, genesis, predecessor);
    const auto recovery_target{CanonicalRosterRecoveryTargetHeight(
        config.chainlock_schedule, config.btcc_schedule, 7)};
    BOOST_REQUIRE(recovery_target);
    auto recovered{MakeChainLock(
        *recovery_target,
        *recovery_target - static_cast<int32_t>(PQ_CL_PERIOD),
        NonNullHash(*recovery_target - PQ_CL_PERIOD), 220)};
    SetExactRecoveryTransitionFromPrior(
        recovered, genesis, first_catchup, /*newest_epoch=*/7);
    BOOST_REQUIRE(recovered.IsStructurallyValid());

    ReceiptArchiveRosterAuthorization replacement;
    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(predecessor));
        BOOST_REQUIRE(persistence.PersistCatchupBest(first_catchup));
        const auto before{persistence.GetFinalityState()};
        BOOST_REQUIRE(before.receipt_archive_authorization);
        const auto authorization{*before.receipt_archive_authorization};
        BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());

        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.PersistRecoveryCatchupBest(
            recovered, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::HEIGHT_CONFLICT);
        BOOST_CHECK(persistence.GetFinalityState() == before);
        BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());

        auto wrong_authorization{authorization};
        wrong_authorization.covering_witness_id = NonNullHash(221);
        BOOST_CHECK(!persistence.PersistRecoveryCatchupBest(
            recovered, &error, std::nullopt, &wrong_authorization));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_CHECK(persistence.GetFinalityState() == before);
        BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());

        BOOST_REQUIRE(persistence.PersistRecoveryCatchupBest(
            recovered, &error, std::nullopt, &authorization));
        BOOST_CHECK(error == ChainLockPersistenceError::NONE);
        const auto resolved{persistence.GetFinalityState()};
        BOOST_REQUIRE(resolved.best);
        BOOST_REQUIRE(resolved.receipt_archive_authorization);
        BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());
        BOOST_CHECK(resolved.best->statement == recovered.statement);
        replacement = *resolved.receipt_archive_authorization;
        BOOST_CHECK(replacement.owner.statement == recovered.statement);
        BOOST_CHECK(replacement.predecessor.statement ==
                    first_catchup.statement);
    }

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(*persistence.LoadBest() == recovered);
        BOOST_CHECK(!persistence.LoadRosterRecoveryPrecommit());
        BOOST_REQUIRE(
            persistence.GetFinalityState().receipt_archive_authorization);
        BOOST_CHECK(
            *persistence.GetFinalityState().receipt_archive_authorization ==
            replacement);
    }
}

BOOST_AUTO_TEST_CASE(
    covering_best_rolls_and_atomically_retires_receipt_authorization)
{
    const fs::path path{
        m_path_root / "pqcl_receipt_archive_covering_best"};
    const uint256 genesis{NonNullHash(208)};
    const auto config{MakeConfig()};
    auto predecessor{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 208)};
    SetExactInitialization(predecessor, genesis, 208);
    auto owner{MakeChainLock(
        875, 870, NonNullHash(870), 209)};
    SetExactContinuation(owner, genesis, predecessor);
    auto live{MakeChainLock(
        880, owner.statement.height, owner.statement.block_hash, 210)};
    SetExactContinuation(live, genesis, owner);
    auto covering{MakeChainLock(
        885, live.statement.height, live.statement.block_hash, 211)};
    SetExactContinuation(covering, genesis, live);

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(predecessor));
        BOOST_REQUIRE(persistence.PersistCatchupBest(owner));
        BOOST_REQUIRE(persistence.PersistBest(live));

        const auto state{persistence.GetFinalityState()};
        BOOST_REQUIRE(state.receipt_archive_authorization);
        BOOST_CHECK(state.receipt_archive_authorization->owner.statement ==
                    owner.statement);
        BOOST_CHECK(
            state.receipt_archive_authorization->covering_logical_id ==
            live.GetLogicalId(genesis));
        BOOST_CHECK(
            state.receipt_archive_authorization->covering_witness_id ==
            live.GetWitnessId(genesis));
    }

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        const auto restarted{persistence.GetFinalityState()};
        BOOST_REQUIRE(restarted.receipt_archive_authorization);
        const auto authorization{
            *restarted.receipt_archive_authorization};
        BOOST_CHECK(authorization.covering_logical_id ==
                    live.GetLogicalId(genesis));
        BOOST_CHECK(authorization.covering_witness_id ==
                    live.GetWitnessId(genesis));

        auto wrong_authorization{authorization};
        wrong_authorization.covering_witness_id = NonNullHash(212);
        const auto before_rejection{persistence.GetFinalityState()};
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.PersistBestCoveringReceiptArchive(
            covering, wrong_authorization, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_CHECK(persistence.GetFinalityState() == before_rejection);

        BOOST_REQUIRE(persistence.PersistBestCoveringReceiptArchive(
            covering, authorization, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::NONE);
        const auto consumed{persistence.GetFinalityState()};
        BOOST_REQUIRE(consumed.best);
        BOOST_CHECK(consumed.best->statement == covering.statement);
        BOOST_CHECK(!consumed.receipt_archive_authorization);
        BOOST_REQUIRE(consumed.unsealed_btcc);
        BOOST_CHECK(consumed.unsealed_btcc->statement == covering.statement);
        BOOST_CHECK_EQUAL(consumed.certificate_revision, 2U);
    }

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        const auto restarted{persistence.GetFinalityState()};
        BOOST_REQUIRE(restarted.best);
        BOOST_CHECK(restarted.best->statement == covering.statement);
        BOOST_CHECK(!restarted.receipt_archive_authorization);
        BOOST_REQUIRE(restarted.unsealed_btcc);
        BOOST_CHECK(restarted.unsealed_btcc->statement == covering.statement);
    }
}

BOOST_AUTO_TEST_CASE(durable_record_view_is_coherent_and_idempotence_is_stable)
{
    const uint256 genesis{NonNullHash(61)};
    const auto config{MakeConfig()};
    PQChainLockPersistence persistence{
        MemoryParams(m_path_root / "pqcl_finality_view"), genesis, config};

    auto first{MakeChainLock(
        865, config.activation_predecessor_height, NonNullHash(config.activation_predecessor_height), 61)};
    SetExactInitialization(first, genesis, 61);
    BOOST_REQUIRE(persistence.PersistInitializedBest(first));
    const auto first_state{persistence.GetFinalityState()};
    BOOST_REQUIRE(first_state.best);
    BOOST_CHECK_EQUAL(first_state.certificate_revision, 1U);
    BOOST_REQUIRE(first_state.unsealed_btcc);
    BOOST_CHECK(*first_state.best == *first_state.unsealed_btcc);
    BOOST_CHECK(first_state.best->logical_id == first.GetLogicalId(genesis));
    BOOST_CHECK(first_state.best->witness_id == first.GetWitnessId(genesis));
    BOOST_CHECK(first_state.best->statement == first.statement);

    BOOST_REQUIRE(persistence.PersistInitializedBest(first));
    BOOST_CHECK(persistence.GetFinalityState() == first_state);
    auto conflict{first};
    conflict.statement.block_hash = NonNullHash(6100);
    BOOST_CHECK(!persistence.PersistBest(conflict));
    BOOST_CHECK(persistence.GetFinalityState() == first_state);

    auto advance{MakeChainLock(
        870, first.statement.height, first.statement.block_hash, 62)};
    advance.statement.accepted_btcc_cursor = BTCCursor{
        advance.statement.height, advance.statement.block_hash,
        NonNullHash(6200)};
    advance.statement.btcc_advance = BTCCAdvance::ADVANCE;
    SetExactContinuation(advance, genesis, first);
    BOOST_REQUIRE(persistence.PersistBest(advance));
    const auto advance_state{persistence.GetFinalityState()};
    BOOST_REQUIRE(advance_state.best);
    BOOST_REQUIRE(advance_state.unsealed_btcc);
    BOOST_CHECK_EQUAL(advance_state.certificate_revision, 2U);
    BOOST_CHECK(*first_state.unsealed_btcc ==
                *advance_state.unsealed_btcc);
    BOOST_CHECK(advance_state.best->logical_id ==
                advance.GetLogicalId(genesis));
    BOOST_CHECK(advance_state.best->witness_id ==
                advance.GetWitnessId(genesis));
    BOOST_CHECK(advance_state.best->statement == advance.statement);
}

BOOST_AUTO_TEST_CASE(unsealed_record_idempotence_preserves_certificate_revision)
{
    const fs::path path{m_path_root / "pqcl_unsealed_view"};
    const uint256 genesis{NonNullHash(63)};
    const auto config{MakeConfig()};
    auto archived{MakeChainLock(875, 870, NonNullHash(870), 63)};
    archived.statement.accepted_btcc_cursor = BTCCursor{
        archived.statement.height, archived.statement.block_hash,
        NonNullHash(6300)};
    archived.statement.btcc_advance = BTCCAdvance::ADVANCE;
    auto initialized{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 639)};
    SetExactInitialization(initialized, genesis, 639);
    auto intermediate{MakeChainLock(
        870, initialized.statement.height,
        initialized.statement.block_hash, 640)};
    SetExactContinuation(intermediate, genesis, initialized);
    auto authorization_boundary{MakeChainLock(
        875, intermediate.statement.height,
        intermediate.statement.block_hash, 641)};
    authorization_boundary.statement.btcc_receipt_state =
        BTCCReceiptState{
            initialized.statement.accepted_btcc_cursor,
            NonNullHash(630'001), initialized.statement.height,
            authorization_boundary.statement.height};
    SetExactContinuation(
        authorization_boundary, genesis, intermediate);
    archived = authorization_boundary;
    auto authorization_predecessor{MakeChainLock(
        880, authorization_boundary.statement.height,
        authorization_boundary.statement.block_hash, 642)};
    authorization_predecessor.statement.btcc_receipt_state =
        authorization_boundary.statement.btcc_receipt_state;
    SetExactContinuation(
        authorization_predecessor, genesis, authorization_boundary);
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(initialized));
        BOOST_REQUIRE(persistence.PersistBest(intermediate));
        BOOST_REQUIRE(persistence.PersistBest(
            authorization_boundary));
        BOOST_REQUIRE(persistence.PersistBest(
            authorization_predecessor));
        BOOST_REQUIRE(persistence.LoadUnsealedBTCC());
        BOOST_CHECK(*persistence.LoadUnsealedBTCC() == archived);
        BOOST_REQUIRE(persistence.PersistUnsealedBTCC(archived));

        const auto state{persistence.GetFinalityState()};
        BOOST_CHECK_EQUAL(state.certificate_revision, 4U);
        BOOST_REQUIRE(state.best);
        BOOST_CHECK(state.best->statement ==
                    authorization_predecessor.statement);
        BOOST_REQUIRE(state.unsealed_btcc);
        BOOST_CHECK(state.unsealed_btcc->logical_id ==
                    archived.GetLogicalId(genesis));
        BOOST_CHECK(state.unsealed_btcc->witness_id ==
                    archived.GetWitnessId(genesis));
        BOOST_CHECK(state.unsealed_btcc->statement == archived.statement);

        BOOST_REQUIRE(persistence.PersistUnsealedBTCC(archived));
        BOOST_CHECK(persistence.GetFinalityState() == state);
        auto conflict{archived};
        conflict.statement.block_hash = NonNullHash(6301);
        BOOST_CHECK(!persistence.PersistUnsealedBTCC(conflict));
        BOOST_CHECK(persistence.GetFinalityState() == state);
    }

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        const auto restarted{persistence.GetFinalityState()};
        BOOST_CHECK_EQUAL(restarted.certificate_revision, 1U);
        BOOST_REQUIRE(restarted.best);
        BOOST_CHECK(restarted.best->statement ==
                    authorization_predecessor.statement);
        BOOST_REQUIRE(restarted.unsealed_btcc);
        BOOST_CHECK(restarted.unsealed_btcc->logical_id ==
                    archived.GetLogicalId(genesis));
        BOOST_CHECK(restarted.unsealed_btcc->witness_id ==
                    archived.GetWitnessId(genesis));
        BOOST_CHECK(restarted.unsealed_btcc->statement ==
                    archived.statement);

        auto seal{MakeChainLock(
            885, authorization_predecessor.statement.height,
            authorization_predecessor.statement.block_hash, 64)};
        seal.statement.previous_btcc_cursor =
            authorization_predecessor.statement.accepted_btcc_cursor;
        seal.statement.accepted_btcc_cursor =
            archived.statement.accepted_btcc_cursor;
        seal.statement.btcc_advance = BTCCAdvance::KEEP;
        seal.statement.btcc_receipt_state = BTCCReceiptState{
            archived.statement.accepted_btcc_cursor, NonNullHash(6302),
            archived.statement.height, seal.statement.height};
        SetExactContinuation(
            seal, genesis, authorization_predecessor);
        BOOST_REQUIRE(persistence.PersistBest(seal));

        const auto sealed{persistence.GetFinalityState()};
        BOOST_CHECK_EQUAL(sealed.certificate_revision, 2U);
        BOOST_REQUIRE(sealed.best);
        BOOST_CHECK(sealed.best->logical_id == seal.GetLogicalId(genesis));
        BOOST_CHECK(sealed.best->witness_id == seal.GetWitnessId(genesis));
        BOOST_CHECK(sealed.best->statement == seal.statement);
        BOOST_REQUIRE(sealed.unsealed_btcc);
        BOOST_CHECK(sealed.unsealed_btcc->statement == seal.statement);
    }
}

BOOST_AUTO_TEST_CASE(
    recovery_unsealed_retains_exact_source_across_restart)
{
    const fs::path path{m_path_root / "pqcl_recovery_unsealed_source"};
    const uint256 genesis{NonNullHash(630)};
    const auto config{MakeConfig()};
    auto prior{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 629)};
    SetExactInitialization(prior, genesis, 629);
    const auto source{RecoverySourceFromPrior(prior)};

    const auto recovery_target{CanonicalRosterRecoveryTargetHeight(
        config.chainlock_schedule, config.btcc_schedule, 7)};
    BOOST_REQUIRE(recovery_target);
    auto recovered{MakeChainLock(
        *recovery_target,
        *recovery_target - static_cast<int32_t>(PQ_CL_PERIOD),
        NonNullHash(*recovery_target - PQ_CL_PERIOD), 630)};
    SetExactRecoveryTransitionFromPrior(
        recovered, genesis, prior, /*newest_epoch=*/7);
    const auto intermediate_height{NextEligibleChainLockTargetHeight(
        config.chainlock_schedule, *recovery_target)};
    BOOST_REQUIRE(intermediate_height);
    auto intermediate{MakeChainLock(
        *intermediate_height, recovered.statement.height,
        recovered.statement.block_hash, 631)};
    SetExactContinuation(intermediate, genesis, recovered);
    const auto archived_height{NextEligibleChainLockTargetHeight(
        config.chainlock_schedule, *intermediate_height)};
    BOOST_REQUIRE(archived_height);
    auto archived{MakeChainLock(
        *archived_height, intermediate.statement.height,
        intermediate.statement.block_hash, 632)};
    archived.statement.previous_btcc_cursor =
        intermediate.statement.accepted_btcc_cursor;
    archived.statement.accepted_btcc_cursor = BTCCursor{
        archived.statement.height, archived.statement.block_hash,
        NonNullHash(630'001)};
    archived.statement.btcc_advance = BTCCAdvance::ADVANCE;
    SetExactContinuation(archived, genesis, intermediate);
    BOOST_REQUIRE(archived.IsStructurallyValid());
    BOOST_REQUIRE(HasRecoveryRosterBeacon(
        archived.statement.roster_beacons));
    BOOST_CHECK(archived.statement.roster_beacons.active
                    .recovery_authority_source == source);

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_REQUIRE_MESSAGE(
            persistence.PersistUnsealedBTCC(archived, &error),
            "persistence error " << static_cast<int>(error));
        BOOST_CHECK(error == ChainLockPersistenceError::NONE);
    }

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.LoadUnsealedBTCC());
        BOOST_CHECK(*persistence.LoadUnsealedBTCC() == archived);
        BOOST_CHECK(persistence.LoadUnsealedBTCC()
                        ->ChainLock().statement.roster_beacons.active
                        .recovery_authority_source == source);
    }
}

BOOST_AUTO_TEST_CASE(
    mixed_recovery_rotation_retains_and_validates_exact_source)
{
    const fs::path path{m_path_root / "pqcl_mixed_recovery_source"};
    const uint256 genesis{NonNullHash(633)};
    const auto config{MakeConfig()};
    auto initialized{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 633)};
    SetExactInitialization(initialized, genesis, 633);

    const auto recovery_target{CanonicalRosterRecoveryTargetHeight(
        config.chainlock_schedule, config.btcc_schedule, 7)};
    BOOST_REQUIRE(recovery_target);
    auto recovered{MakeChainLock(
        *recovery_target,
        *recovery_target - static_cast<int32_t>(PQ_CL_PERIOD),
        NonNullHash(*recovery_target - PQ_CL_PERIOD), 634)};
    SetExactRecoveryTransitionFromPrior(
        recovered, genesis, initialized, /*newest_epoch=*/7);

    const auto observed_height{NextEligibleChainLockTargetHeight(
        config.chainlock_schedule, recovered.statement.height)};
    BOOST_REQUIRE(observed_height);
    auto observed{MakeChainLock(
        *observed_height, recovered.statement.height,
        recovered.statement.block_hash, 635)};
    SetExactRecoveryObservation(observed, genesis, recovered);

    const auto mixed_height{NextEligibleChainLockTargetHeight(
        config.chainlock_schedule, observed.statement.height)};
    BOOST_REQUIRE(mixed_height);
    auto mixed{MakeChainLock(
        *mixed_height, observed.statement.height,
        observed.statement.block_hash, 636)};
    SetExactPostRecoveryRotation(mixed, genesis, observed);
    const auto source{RecoverySourceFromPrior(recovered)};

    auto mismatched_source{mixed};
    mismatched_source.statement.roster_beacons.active.seeds.front()
        .future_btc_hash = NonNullHash(637);
    BOOST_REQUIRE(mismatched_source.IsStructurallyValid());

    auto recovery_after_normal{mixed};
    auto normal_seed{
        recovery_after_normal.statement.roster_beacons.active.seeds.back()};
    normal_seed.epoch = recovery_after_normal.statement.roster_beacons
                            .active.seeds[1].epoch;
    auto recovery_seed{
        recovery_after_normal.statement.roster_beacons.active.seeds.front()};
    recovery_seed.epoch = recovery_after_normal.statement.roster_beacons
                              .active.seeds[2].epoch;
    recovery_after_normal.statement.roster_beacons.active.seeds[1] =
        std::move(normal_seed);
    recovery_after_normal.statement.roster_beacons.active.seeds[2] =
        std::move(recovery_seed);
    BOOST_REQUIRE(recovery_after_normal.IsStructurallyValid());

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(initialized));
        BOOST_REQUIRE(persistence.PersistRecoveryCatchupBest(recovered));
        BOOST_REQUIRE(persistence.PersistBest(observed));
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.PersistBest(mismatched_source, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_CHECK(!persistence.PersistBest(recovery_after_normal, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        BOOST_REQUIRE(persistence.PersistBest(mixed, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::NONE);
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        const auto loaded{persistence.LoadBest()};
        BOOST_REQUIRE(loaded);
        BOOST_CHECK(*loaded == mixed);
        BOOST_CHECK(loaded->ChainLock().statement.roster_beacons.active
                        .recovery_authority_source == source);
    }
}

BOOST_AUTO_TEST_CASE(marker_only_mutations_do_not_advance_certificate_revision)
{
    auto btcc_config{MakeConfig()};
    btcc_config.btcc_receipt_assumption_anchor =
        BTCCReceiptAssumptionAnchor{
            860, NonNullHash(860), BTCCReceiptState{}};
    BOOST_REQUIRE(btcc_config.IsValid());
    PQChainLockPersistence btcc_persistence{
        MemoryParams(m_path_root / "pqcl_btcc_marker_only"),
        NonNullHash(64), btcc_config};
    const auto empty_btcc_state{btcc_persistence.GetFinalityState()};
    BOOST_REQUIRE(btcc_persistence.PersistBTCCPresealState(
        BTCCPresealState{
            MakePresealMarker(875, 875, 1, 64), std::nullopt}));
    BOOST_CHECK(btcc_persistence.GetFinalityState() == empty_btcc_state);
    BOOST_REQUIRE(btcc_persistence.ClearBTCCPresealState());
    BOOST_CHECK(btcc_persistence.GetFinalityState() == empty_btcc_state);

    const auto payment_config{MakePaymentAuditConfig()};
    BOOST_REQUIRE(payment_config.IsValid());
    PQChainLockPersistence payment_persistence{
        MemoryParams(m_path_root / "pqcl_payment_marker_only"),
        NonNullHash(65), payment_config};
    const auto empty_payment_state{payment_persistence.GetFinalityState()};
    BOOST_REQUIRE(payment_persistence.PersistPaymentAuditPresealState(
        PaymentAuditPresealState{
            MakePaymentAuditPresealMarker(
                payment_config, /*epoch=*/3, /*revision=*/1, /*salt=*/65),
            std::nullopt}));
    BOOST_CHECK(payment_persistence.GetFinalityState() ==
                empty_payment_state);
    BOOST_REQUIRE(payment_persistence.ClearPaymentAuditPresealState());
    BOOST_CHECK(payment_persistence.GetFinalityState() ==
                empty_payment_state);
}

BOOST_AUTO_TEST_CASE(active_and_prospective_preseals_survive_crash_cut)
{
    const fs::path path{m_path_root / "pqcl_preseal_two_branch"};
    const uint256 genesis{NonNullHash(23)};
    auto config{MakeConfig()};
    config.btcc_receipt_assumption_anchor = BTCCReceiptAssumptionAnchor{
        860, NonNullHash(860), BTCCReceiptState{}};
    BOOST_REQUIRE(config.IsValid());

    const BTCCPresealMarker active_b_revision_1{
        MakePresealMarker(875, 875, 1, 880)};
    const BTCCPresealMarker active_b_revision_2{
        MakePresealMarker(875, 875, 2, 880)};
    const BTCCPresealMarker prospective_a_revision_2{
        MakePresealMarker(875, 885, 2, 890)};
    const BTCCPresealState both{
        active_b_revision_2, prospective_a_revision_2};

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistBTCCPresealState(
            BTCCPresealState{active_b_revision_1, std::nullopt}));
        // Crash cut: A's prospective boundary is fsynced before A activates.
        // B's earlier active replay obligation must remain in the same atomic
        // state rather than being overwritten by A.
        BOOST_REQUIRE(persistence.PersistBTCCPresealState(both));
    }
    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_CHECK(persistence.LoadBTCCPresealState() == both);

        const BTCCPresealMarker prospective_a_revision_3{
            MakePresealMarker(875, 885, 3, 890)};
        const BTCCPresealState after_b_replay{
            std::nullopt, prospective_a_revision_3};
        BOOST_REQUIRE(
            persistence.PersistBTCCPresealState(after_b_replay));
    }
    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        const BTCCPresealState expected{
            std::nullopt, MakePresealMarker(875, 885, 3, 890)};
        BOOST_CHECK(persistence.LoadBTCCPresealState() == expected);
    }
}

BOOST_AUTO_TEST_CASE(exact_keep_preseal_survives_restart)
{
    const fs::path path{m_path_root / "pqcl_preseal_keep"};
    const uint256 genesis{NonNullHash(29)};
    auto config{MakeConfig()};
    config.btcc_receipt_assumption_anchor = BTCCReceiptAssumptionAnchor{
        860, NonNullHash(860), BTCCReceiptState{}};
    BOOST_REQUIRE(config.IsValid());
    const BTCCPresealMarker marker{MakeKeepPresealMarker(1, 29)};
    const BTCCPresealState expected{marker, std::nullopt};

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistBTCCPresealState(expected));
    }
    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_CHECK(persistence.LoadBTCCPresealState() == expected);

        auto cursor_substitution{marker};
        cursor_substitution.revision = 2;
        cursor_substitution.terminal_receipt.accepted_cursor.sys_hash =
            NonNullHash(570'000);
        BOOST_CHECK(!persistence.PersistBTCCPresealState(
            BTCCPresealState{cursor_substitution, std::nullopt}));
    }
}

BOOST_AUTO_TEST_CASE(late_initial_preseal_survives_restart)
{
    const fs::path path{m_path_root / "pqcl_preseal_late_initial"};
    const uint256 genesis{NonNullHash(31)};
    auto config{MakeConfig()};
    auto late_anchor_config{config};
    late_anchor_config.btcc_receipt_assumption_anchor =
        BTCCReceiptAssumptionAnchor{
            885, NonNullHash(885),
            BTCCReceiptState{
                BTCCursor{865, NonNullHash(570'000),
                           NonNullHash(570'001)},
                NonNullHash(570'002), 865, 885}};
    BOOST_CHECK(late_anchor_config.IsValid());

    config.btcc_receipt_assumption_anchor = BTCCReceiptAssumptionAnchor{
        860, NonNullHash(860), BTCCReceiptState{}};
    BOOST_REQUIRE(config.IsValid());
    const BTCCPresealMarker marker{MakeLateInitialPresealMarker(1, 31)};
    const BTCCPresealState expected{marker, std::nullopt};

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistBTCCPresealState(expected));
    }
    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_CHECK(persistence.LoadBTCCPresealState() == expected);

        auto non_initial_first{marker};
        non_initial_first.revision = 2;
        non_initial_first.terminal_receipt.chainlock_target_height = 875;
        non_initial_first.terminal_receipt.chainlock_target_hash =
            NonNullHash(569'000);
        non_initial_first.terminal_receipt.accepted_cursor = BTCCursor{
            875, non_initial_first.terminal_receipt.chainlock_target_hash,
            NonNullHash(569'001)};
        BOOST_CHECK(!persistence.PersistBTCCPresealState(
            BTCCPresealState{non_initial_first, std::nullopt}));
    }
}

BOOST_AUTO_TEST_CASE(advance_then_keep_preseal_range_survives_restart)
{
    const fs::path path{m_path_root / "pqcl_preseal_advance_keep"};
    const uint256 genesis{NonNullHash(30)};
    auto config{MakeConfig()};
    config.btcc_receipt_assumption_anchor = BTCCReceiptAssumptionAnchor{
        860, NonNullHash(860), BTCCReceiptState{}};
    BOOST_REQUIRE(config.IsValid());
    const BTCCPresealMarker marker{
        MakeAdvanceThenKeepPresealMarker(1, 30)};
    const BTCCPresealState expected{marker, std::nullopt};

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistBTCCPresealState(expected));
    }
    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_CHECK(persistence.LoadBTCCPresealState() == expected);

        auto parent_substitution{marker};
        parent_substitution.revision = 2;
        parent_substitution.terminal_parent_receipt_state =
            parent_substitution.predecessor_receipt_state;
        BOOST_CHECK(!persistence.PersistBTCCPresealState(
            BTCCPresealState{parent_substitution, std::nullopt}));
    }
}

BOOST_AUTO_TEST_CASE(preseal_marker_revisions_and_dependencies_fail_closed)
{
    const fs::path path{m_path_root / "pqcl_preseal_revision"};
    const uint256 genesis{NonNullHash(24)};
    auto config{MakeConfig()};
    config.btcc_receipt_assumption_anchor = BTCCReceiptAssumptionAnchor{
        860, NonNullHash(860), BTCCReceiptState{}};
    BOOST_REQUIRE(config.IsValid());

    const BTCCPresealMarker initial{MakePresealMarker(875, 875, 7, 1)};
    PQChainLockPersistence persistence{DiskParams(path), genesis, config};
    BOOST_REQUIRE(persistence.PersistBTCCPresealState(
        BTCCPresealState{initial, std::nullopt}));
    BOOST_CHECK(persistence.PersistBTCCPresealState(
        BTCCPresealState{initial, std::nullopt}));

    auto changed_without_revision{initial};
    changed_without_revision.terminal_carrier_height = 885;
    changed_without_revision.terminal_carrier_hash = NonNullHash(885);
    const auto advanced{MakePresealMarker(875, 885, 7, 2)};
    changed_without_revision.terminal_parent_receipt_state =
        advanced.terminal_parent_receipt_state;
    changed_without_revision.terminal_receipt = advanced.terminal_receipt;
    BOOST_CHECK(!persistence.PersistBTCCPresealState(
        BTCCPresealState{changed_without_revision, std::nullopt}));

    auto changed{changed_without_revision};
    changed.revision = 8;
    BOOST_REQUIRE(persistence.PersistBTCCPresealState(
        BTCCPresealState{changed, std::nullopt}));
    BOOST_CHECK(persistence.LoadBTCCPresealState().active == changed);

    auto corrupt_receipt{changed};
    corrupt_receipt.revision = 9;
    corrupt_receipt.terminal_receipt.chainlock_logical_id.SetNull();
    BOOST_CHECK(!persistence.PersistBTCCPresealState(
        BTCCPresealState{corrupt_receipt, std::nullopt}));

    BOOST_REQUIRE(persistence.ClearBTCCPresealState());
    auto reused_revision{MakePresealMarker(875, 895, 8, 3)};
    BOOST_CHECK(!persistence.PersistBTCCPresealState(
        BTCCPresealState{reused_revision, std::nullopt}));
    reused_revision.revision = 9;
    BOOST_CHECK(persistence.PersistBTCCPresealState(
        BTCCPresealState{reused_revision, std::nullopt}));
}

BOOST_AUTO_TEST_CASE(payment_audit_preseal_state_is_atomic_and_monotonic)
{
    const fs::path path{m_path_root / "pqcl_payment_audit_preseal"};
    const uint256 genesis{NonNullHash(27)};
    const auto config{MakePaymentAuditConfig()};
    BOOST_REQUIRE(config.IsValid());

    const auto active_revision_1{
        MakePaymentAuditPresealMarker(config, 3, 1, 1)};
    const auto active_revision_2{
        MakePaymentAuditPresealMarker(config, 3, 2, 1)};
    auto prospective_revision_2{
        MakePaymentAuditPresealMarker(config, 4, 2, 2)};
    // Two branches can share the first missing receipt and diverge only at a
    // later carrier. Both crash-durable obligations must survive together.
    prospective_revision_2.earliest_carrier_height =
        active_revision_2.earliest_carrier_height;
    prospective_revision_2.earliest_carrier_hash =
        active_revision_2.earliest_carrier_hash;
    prospective_revision_2.predecessor_receipt_state =
        active_revision_2.predecessor_receipt_state;
    prospective_revision_2.predecessor_probation_state_hash =
        active_revision_2.predecessor_probation_state_hash;
    const PaymentAuditPresealState both{
        active_revision_2, prospective_revision_2};

    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_CHECK(persistence.LoadPaymentAuditPresealState().IsEmpty());
        BOOST_REQUIRE(persistence.PersistPaymentAuditPresealState(
            PaymentAuditPresealState{active_revision_1, std::nullopt}));
        BOOST_REQUIRE(
            persistence.PersistPaymentAuditPresealState(both));
        BOOST_CHECK(persistence.LoadPaymentAuditPresealState() == both);

        auto stale{active_revision_2};
        stale.terminal_receipt.audit_witness_id = NonNullHash(999'002);
        BOOST_CHECK(!persistence.PersistPaymentAuditPresealState(
            PaymentAuditPresealState{stale, std::nullopt}));

        auto impossible_schedule{active_revision_2};
        ++impossible_schedule.terminal_receipt.seal_height;
        ++impossible_schedule.revision;
        BOOST_CHECK(!persistence.PersistPaymentAuditPresealState(
            PaymentAuditPresealState{impossible_schedule, std::nullopt}));
    }
    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_CHECK(persistence.LoadPaymentAuditPresealState() == both);

        const auto prospective_revision_3{
            MakePaymentAuditPresealMarker(config, 4, 3, 2)};
        const PaymentAuditPresealState after_active_replay{
            std::nullopt, prospective_revision_3};
        BOOST_REQUIRE(persistence.PersistPaymentAuditPresealState(
            after_active_replay));
        BOOST_REQUIRE(persistence.ClearPaymentAuditPresealState());
        BOOST_CHECK(persistence.LoadPaymentAuditPresealState().IsEmpty());

        auto reused{MakePaymentAuditPresealMarker(config, 5, 3, 3)};
        BOOST_CHECK(!persistence.PersistPaymentAuditPresealState(
            PaymentAuditPresealState{reused, std::nullopt}));
        reused.revision = 4;
        BOOST_CHECK(persistence.PersistPaymentAuditPresealState(
            PaymentAuditPresealState{reused, std::nullopt}));
    }
}

BOOST_AUTO_TEST_CASE(truncated_preseal_marker_fails_closed)
{
    const fs::path path{m_path_root / "pqcl_preseal_truncated"};
    const uint256 genesis{NonNullHash(25)};
    auto config{MakeConfig()};
    config.btcc_receipt_assumption_anchor = BTCCReceiptAssumptionAnchor{
        860, NonNullHash(860), BTCCReceiptState{}};
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
    }
    {
        CDBWrapper raw{DiskParams(path)};
        BOOST_REQUIRE(raw.Write(
            RawDiskKey{PQ_CHAINLOCK_PERSISTENCE_BTCC_PRESEAL_KEY},
            RawTruncatedBTCCPresealMarker{
                1, NonNullHash(1), 870, NonNullHash(870), NonNullHash(2)},
            true));
    }
    BOOST_CHECK_THROW(
        PQChainLockPersistence(DiskParams(path), genesis, config),
        std::runtime_error);
}

BOOST_AUTO_TEST_CASE(corrupt_preseal_marker_fails_closed)
{
    const fs::path path{m_path_root / "pqcl_preseal_corrupt"};
    const uint256 genesis{NonNullHash(26)};
    auto config{MakeConfig()};
    config.btcc_receipt_assumption_anchor = BTCCReceiptAssumptionAnchor{
        860, NonNullHash(860), BTCCReceiptState{}};
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistBTCCPresealState(
            BTCCPresealState{MakePresealMarker(875, 875, 1, 4),
                             std::nullopt}));
    }
    {
        CDBWrapper raw{DiskParams(path)};
        RawBTCCPresealMarkerV1 marker;
        BOOST_REQUIRE(raw.Read(
            RawDiskKey{PQ_CHAINLOCK_PERSISTENCE_BTCC_PRESEAL_KEY}, marker));
        BOOST_CHECK_EQUAL(GetSerializeSize(marker), 500U);
        marker.terminal_receipt.chainlock_logical_id.begin()[0] ^= 1;
        BOOST_REQUIRE(raw.Write(
            RawDiskKey{PQ_CHAINLOCK_PERSISTENCE_BTCC_PRESEAL_KEY}, marker,
            true));
    }
    BOOST_CHECK_THROW(
        PQChainLockPersistence(DiskParams(path), genesis, config),
        std::runtime_error);
}

BOOST_AUTO_TEST_CASE(wrong_schema_and_configuration_fail_closed)
{
    const fs::path path{m_path_root / "pqcl_wrong_schema"};
    const uint256 genesis{NonNullHash(3)};
    auto config{MakeConfig()};
    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
    }

    config.btcc_schedule.candidate_origin +=
        config.btcc_schedule.candidate_period;
    BOOST_CHECK_THROW(
        PQChainLockPersistence(DiskParams(path), genesis, config),
        std::runtime_error);
    BOOST_CHECK_THROW(
        PQChainLockPersistence(DiskParams(path), NonNullHash(4), MakeConfig()),
        std::runtime_error);

    const fs::path activation_path{
        m_path_root / "pqcl_wrong_activation_height"};
    {
        PQChainLockPersistence persistence{
            DiskParams(activation_path), genesis, MakeConfig()};
    }
    auto changed_activation{MakeConfig()};
    changed_activation.activation_predecessor_height -= static_cast<int32_t>(
        changed_activation.chainlock_schedule.chainlock_period);
    BOOST_REQUIRE(changed_activation.IsValid());
    BOOST_CHECK_THROW(
        PQChainLockPersistence(
            DiskParams(activation_path), genesis, changed_activation),
        std::runtime_error);

    const fs::path missing_schema{m_path_root / "pqcl_missing_schema"};
    {
        CDBWrapper raw{DiskParams(missing_schema)};
        BOOST_REQUIRE(raw.Write(RawDiskKey{
                                    PQ_CHAINLOCK_PERSISTENCE_BEST_KEY},
                                uint8_t{1}, true));
    }
    BOOST_CHECK_THROW(
        PQChainLockPersistence(
            DiskParams(missing_schema), genesis, MakeConfig()),
        std::runtime_error);

    const fs::path unknown_key{m_path_root / "pqcl_unknown_key"};
    {
        CDBWrapper raw{DiskParams(unknown_key)};
        BOOST_REQUIRE(raw.Write(RawDiskKey{99}, uint8_t{1}, true));
    }
    BOOST_CHECK_THROW(
        PQChainLockPersistence(
            DiskParams(unknown_key), genesis, MakeConfig()),
        std::runtime_error);
}

BOOST_AUTO_TEST_CASE(corrupt_best_record_fails_closed)
{
    const fs::path path{m_path_root / "pqcl_corrupt"};
    const uint256 genesis{NonNullHash(5)};
    const auto config{MakeConfig()};
    auto chainlock{
        MakeChainLock(865, config.activation_predecessor_height,
                      NonNullHash(config.activation_predecessor_height), 5)};
    SetExactInitialization(chainlock, genesis, 5);
    {
        PQChainLockPersistence persistence{
            DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(chainlock));
    }
    {
        CDBWrapper raw{DiskParams(path)};
        BOOST_REQUIRE(raw.Write(RawDiskKey{
                                    PQ_CHAINLOCK_PERSISTENCE_BEST_KEY},
                                std::vector<unsigned char>{1, 2, 3}, true));
    }
    BOOST_CHECK_THROW(
        PQChainLockPersistence(DiskParams(path), genesis, config),
        std::runtime_error);
}

BOOST_AUTO_TEST_CASE(durable_certificate_requires_exact_prepared_context)
{
    const uint256 genesis{NonNullHash(50'001)};
    const auto config{MakeConfig()};
    const fs::path path{m_path_root / "pqcl_context_required"};
    auto chainlock{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 50'001)};
    SetExactInitialization(chainlock, genesis, 50'001);
    auto other{chainlock};
    other.statement.block_hash = NonNullHash(50'002);
    const auto wrong_context{
        ChainLockStoreTestContextFactory::CreateDurable(
            genesis, config.chainlock_schedule, other.statement)};
    BOOST_REQUIRE(wrong_context);

    ProductionPQChainLockPersistence persistence{
        DiskParams(path), genesis, config};
    ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
    BOOST_CHECK(!persistence.PersistInitializedBest(
        chainlock, {}, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    BOOST_CHECK(!persistence.PersistInitializedBest(
        chainlock, wrong_context, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    BOOST_CHECK(!persistence.LoadBest());

    const auto exact_context{
        ChainLockStoreTestContextFactory::CreateDurable(
            genesis, config.chainlock_schedule, chainlock.statement)};
    BOOST_REQUIRE(exact_context);
    BOOST_REQUIRE(persistence.PersistInitializedBest(
        chainlock, exact_context, &error,
        /*verified_reset=*/nullptr, std::nullopt,
        MakePersistenceRecoveryUniverse(
            genesis, chainlock.statement.roster_beacons.active
                         .recovery_authority_source)));
    const auto loaded{persistence.LoadBest()};
    BOOST_REQUIRE(loaded);
    BOOST_CHECK(loaded->ChainLock() == chainlock);
    BOOST_CHECK(loaded->RosterContext().Encode() ==
                DurableRosterContext::Capture(*exact_context).Encode());
}

BOOST_AUTO_TEST_CASE(durable_roster_context_corruption_fails_closed)
{
    const uint256 genesis{NonNullHash(50'010)};
    const auto config{MakeConfig()};
    enum class Mutation : uint8_t { TAMPER, TRUNCATE, MISSING, OVERSIZE };
    const std::array mutations{
        Mutation::TAMPER, Mutation::TRUNCATE,
        Mutation::MISSING, Mutation::OVERSIZE};

    for (std::size_t index{0}; index < mutations.size(); ++index) {
        const fs::path path{
            m_path_root /
            fs::PathFromString(
                strprintf("pqcl_context_corrupt_%u", index))};
        auto chainlock{MakeChainLock(
            865, config.activation_predecessor_height,
            NonNullHash(config.activation_predecessor_height),
            50'010 + index)};
        SetExactInitialization(chainlock, genesis, 50'010 + index);
        const auto context{
            ChainLockStoreTestContextFactory::CreateDurable(
                genesis, config.chainlock_schedule,
                chainlock.statement)};
        BOOST_REQUIRE(context);
        {
            ProductionPQChainLockPersistence persistence{
                DiskParams(path), genesis, config};
            BOOST_REQUIRE(persistence.PersistInitializedBest(
                chainlock, context, nullptr,
                /*verified_reset=*/nullptr, std::nullopt,
                MakePersistenceRecoveryUniverse(
                    genesis, chainlock.statement.roster_beacons.active
                                 .recovery_authority_source)));
        }
        {
            CDBWrapper raw{DiskParams(path)};
            const RawDiskKey key{PQ_CHAINLOCK_PERSISTENCE_BEST_KEY};
            auto disk{std::make_unique<RawDiskRecord>()};
            BOOST_REQUIRE(raw.Read(key, *disk));
            BOOST_REQUIRE(!disk->roster_context.empty());
            switch (mutations[index]) {
            case Mutation::TAMPER:
                // Authenticate malformed inner bytes so startup reaches the
                // strict durable-context decoder rather than stopping at the
                // outer record checksum.
                disk->roster_context.front() ^= 1;
                disk->checksum = GetRawDiskRecordChecksum(*disk);
                break;
            case Mutation::TRUNCATE:
                disk->roster_context.pop_back();
                break;
            case Mutation::MISSING:
                disk->roster_context.clear();
                break;
            case Mutation::OVERSIZE:
                disk->roster_context.assign(
                    DurableRosterContext::MAX_SERIALIZED_SIZE + 1, 0);
                break;
            }
            BOOST_REQUIRE(raw.Write(key, *disk, true));
        }
        BOOST_CHECK_THROW(
            ProductionPQChainLockPersistence(
                DiskParams(path), genesis, config),
            std::runtime_error);
    }
}

BOOST_AUTO_TEST_CASE(writes_are_monotonic_and_first_winner_is_durable)
{
    const uint256 genesis{NonNullHash(6)};
    const auto config{MakeConfig()};
    PQChainLockPersistence persistence{
        MemoryParams(m_path_root / "pqcl_monotonic"), genesis, config};

    auto first{
        MakeChainLock(865, config.activation_predecessor_height,
                      NonNullHash(config.activation_predecessor_height), 6)};
    first.statement.accepted_btcc_cursor =
        BTCCursor{860, NonNullHash(8600), NonNullHash(8601)};
    first.statement.btcc_advance = BTCCAdvance::ADVANCE;
    SetExactInitialization(first, genesis, 6);
    BOOST_REQUIRE(first.IsStructurallyValid());
    BOOST_REQUIRE(persistence.PersistInitializedBest(first));
    BOOST_CHECK(persistence.PersistInitializedBest(first));

    auto conflict{first};
    conflict.statement.block_hash = NonNullHash(9999);
    BOOST_CHECK(!persistence.PersistBest(conflict));

    auto next{MakeChainLock(870, 865, first.statement.block_hash, 7)};
    next.statement.previous_btcc_cursor =
        first.statement.accepted_btcc_cursor;
    next.statement.accepted_btcc_cursor =
        first.statement.accepted_btcc_cursor;
    SetExactContinuation(next, genesis, first);
    BOOST_REQUIRE(persistence.PersistBest(next));

    auto stale{
        MakeChainLock(865, config.activation_predecessor_height,
                      NonNullHash(config.activation_predecessor_height), 8)};
    BOOST_CHECK(!persistence.PersistBest(stale));

    auto rollback{MakeChainLock(875, 870, next.statement.block_hash, 9)};
    rollback.statement.previous_btcc_cursor = {};
    rollback.statement.accepted_btcc_cursor = {};
    BOOST_REQUIRE(rollback.IsStructurallyValid());
    BOOST_CHECK(!persistence.PersistBest(rollback));

    const auto loaded{persistence.LoadBest()};
    BOOST_REQUIRE(loaded);
    BOOST_CHECK(*loaded == next);
}

BOOST_AUTO_TEST_CASE(durable_records_require_the_unique_successor_geometry)
{
    const uint256 genesis{NonNullHash(60)};
    const auto config{MakeConfig()};
    PQChainLockPersistence persistence{
        MemoryParams(m_path_root / "pqcl_successor_geometry"),
        genesis, config};
    const auto skipped{MakeChainLock(
        870, config.activation_predecessor_height, NonNullHash(config.activation_predecessor_height), 60)};
    ChainLockPersistenceError error{ChainLockPersistenceError::NONE};

    BOOST_CHECK(!persistence.PersistBest(skipped, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    BOOST_CHECK(!persistence.PersistCatchupBest(skipped, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    BOOST_CHECK(!persistence.LoadBest());

    auto later_initialize{skipped};
    SetExactInitialization(later_initialize, genesis, 60);
    BOOST_CHECK(!persistence.PersistInitializedBest(
        later_initialize, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
    BOOST_CHECK(!persistence.LoadBest());

    const auto first_target{NextEligibleChainLockTargetHeight(
        config.chainlock_schedule, config.activation_predecessor_height)};
    BOOST_REQUIRE(first_target);
    auto initialized{MakeChainLock(
        *first_target, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 61)};
    SetExactInitialization(initialized, genesis, 61);
    BOOST_REQUIRE(persistence.PersistInitializedBest(
        initialized, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::NONE);
    auto exact{MakeChainLock(
        870, *first_target, initialized.statement.block_hash, 62)};
    SetExactContinuation(exact, genesis, initialized);
    BOOST_REQUIRE(persistence.PersistBest(exact, &error));
    BOOST_CHECK(error == ChainLockPersistenceError::NONE);
    BOOST_REQUIRE(persistence.LoadBest());
    BOOST_CHECK(*persistence.LoadBest() == exact);
}

BOOST_AUTO_TEST_CASE(unsealed_advance_survives_restart_until_descendant_seal)
{
    const fs::path path{m_path_root / "pqcl_unsealed_btcc"};
    const uint256 genesis{NonNullHash(10)};
    const auto config{MakeConfig()};

    auto advance{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 10)};
    advance.statement.accepted_btcc_cursor =
        BTCCursor{865, advance.statement.block_hash, NonNullHash(8650)};
    advance.statement.btcc_advance = BTCCAdvance::ADVANCE;
    SetExactInitialization(advance, genesis, 10);
    BOOST_REQUIRE(advance.IsStructurallyValid());

    auto before_seal{
        MakeChainLock(870, 865, advance.statement.block_hash, 11)};
    before_seal.statement.previous_btcc_cursor =
        advance.statement.accepted_btcc_cursor;
    before_seal.statement.accepted_btcc_cursor =
        advance.statement.accepted_btcc_cursor;
    SetExactContinuation(before_seal, genesis, advance);

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(advance));
        BOOST_REQUIRE(persistence.PersistBest(before_seal));
        // A LIVE winner below the carrier retains the outstanding advance.
        // CATCHUP is a per-candidate mode and follows the same sealing rule.
        BOOST_CHECK(!persistence.HasCatchupMarker());
        const auto unsealed{persistence.LoadUnsealedBTCC()};
        BOOST_REQUIRE(unsealed);
        BOOST_CHECK(*unsealed == advance);
        const auto base{persistence.LoadAuthorizationBase(
            advance.GetLogicalId(genesis))};
        BOOST_REQUIRE(base);
        BOOST_CHECK(*base == advance);
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        const auto unsealed{persistence.LoadUnsealedBTCC()};
        BOOST_REQUIRE(unsealed);
        BOOST_CHECK(*unsealed == advance);
        const auto base{persistence.LoadAuthorizationBase(
            advance.GetLogicalId(genesis))};
        BOOST_REQUIRE(base);
        BOOST_CHECK(*base == advance);
        BOOST_CHECK(!persistence.HasCatchupMarker());

        auto seal{MakeChainLock(875, 870,
                                before_seal.statement.block_hash, 12)};
        seal.statement.previous_btcc_cursor =
            advance.statement.accepted_btcc_cursor;
        seal.statement.accepted_btcc_cursor =
            advance.statement.accepted_btcc_cursor;
        seal.statement.btcc_receipt_state = BTCCReceiptState{
            advance.statement.accepted_btcc_cursor, NonNullHash(8750),
            advance.statement.height, seal.statement.height};
        SetExactContinuation(seal, genesis, before_seal);
        BOOST_REQUIRE(persistence.PersistBest(seal));
        BOOST_REQUIRE(persistence.LoadUnsealedBTCC());
        BOOST_CHECK(*persistence.LoadUnsealedBTCC() == seal);
        BOOST_CHECK(!persistence.HasCatchupMarker());
    }
}

BOOST_AUTO_TEST_CASE(
    unsealed_recovery_keep_survives_restart_until_exact_receipt_slot)
{
    const fs::path path{m_path_root / "pqcl_unsealed_recovery_keep"};
    const uint256 genesis{NonNullHash(18)};
    const auto config{MakeConfig()};

    auto initialized{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 18)};
    SetExactInitialization(initialized, genesis, 18);

    const auto recovery_height{CanonicalRosterRecoveryTargetHeight(
        config.chainlock_schedule, config.btcc_schedule, 7)};
    BOOST_REQUIRE(recovery_height);
    auto recovery{MakeChainLock(
        *recovery_height,
        *recovery_height - static_cast<int32_t>(PQ_CL_PERIOD),
        NonNullHash(*recovery_height - PQ_CL_PERIOD), 19)};
    SetExactRecoveryTransitionFromPrior(
        recovery, genesis, initialized, /*newest_epoch=*/7);
    BOOST_REQUIRE(recovery.statement.btcc_advance == BTCCAdvance::KEEP);
    BOOST_REQUIRE(!recovery.statement.accepted_btcc_cursor.IsNull());
    BOOST_REQUIRE(IsBTCCCandidateHeight(
        config.btcc_schedule, recovery.statement.height));

    const auto intermediate_height{NextEligibleChainLockTargetHeight(
        config.chainlock_schedule, recovery.statement.height)};
    BOOST_REQUIRE(intermediate_height);
    auto intermediate{MakeChainLock(
        *intermediate_height, recovery.statement.height,
        recovery.statement.block_hash, 20)};
    SetExactContinuation(intermediate, genesis, recovery);

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(initialized));
        BOOST_REQUIRE(persistence.PersistRecoveryCatchupBest(recovery));
        BOOST_REQUIRE(persistence.PersistBest(intermediate));
        const auto unsealed{persistence.LoadUnsealedBTCC()};
        BOOST_REQUIRE(unsealed);
        BOOST_CHECK(*unsealed == recovery);
    }

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        const auto unsealed{persistence.LoadUnsealedBTCC()};
        BOOST_REQUIRE(unsealed);
        BOOST_CHECK(*unsealed == recovery);

        const int32_t carrier_height{
            recovery.statement.height +
            static_cast<int32_t>(config.btcc_schedule.nevm_injection_lag)};
        BOOST_REQUIRE_EQUAL(
            carrier_height,
            *intermediate_height + static_cast<int32_t>(PQ_CL_PERIOD));
        auto seal{MakeChainLock(
            carrier_height, intermediate.statement.height,
            intermediate.statement.block_hash, 21)};
        seal.statement.btcc_receipt_state = BTCCReceiptState{
            recovery.statement.accepted_btcc_cursor, NonNullHash(180'021),
            recovery.statement.height, carrier_height};
        SetExactContinuation(seal, genesis, intermediate);
        BOOST_REQUIRE(persistence.PersistBest(seal));

        // The recovery certificate has passed its sole receipt slot. The
        // carrier-height KEEP is itself the next exact-slot candidate, so the
        // single bounded record rolls forward rather than retaining both.
        const auto rolled{persistence.LoadUnsealedBTCC()};
        BOOST_REQUIRE(rolled);
        BOOST_CHECK(*rolled == seal);
        BOOST_CHECK(*rolled != recovery);
    }
}

BOOST_AUTO_TEST_CASE(
    candidate_bound_cursor_reconciliation_is_atomic_across_restart)
{
    const fs::path path{m_path_root / "pqcl_cursor_reconciliation"};
    const fs::path no_unsealed_path{
        m_path_root / "pqcl_cursor_reconciliation_no_unsealed"};
    const uint256 genesis{NonNullHash(13)};
    const auto config{MakeConfig()};
    auto prior{MakeChainLock(
        865, config.activation_predecessor_height, NonNullHash(config.activation_predecessor_height), 13)};
    SetExactInitialization(prior, genesis, 13);
    auto bridge{MakeChainLock(870, 865, prior.statement.block_hash, 140)};
    SetExactContinuation(bridge, genesis, prior);
    auto advance{MakeChainLock(875, 870, bridge.statement.block_hash, 14)};
    advance.statement.accepted_btcc_cursor =
        BTCCursor{875, advance.statement.block_hash, NonNullHash(87'514)};
    advance.statement.btcc_advance = BTCCAdvance::ADVANCE;
    SetExactContinuation(advance, genesis, bridge);
    auto premature{
        MakeChainLock(880, 875, advance.statement.block_hash, 15)};
    SetExactContinuation(premature, genesis, advance);
    auto keep{MakeChainLock(880, 875, advance.statement.block_hash, 16)};
    keep.statement.previous_btcc_cursor =
        advance.statement.accepted_btcc_cursor;
    keep.statement.accepted_btcc_cursor =
        advance.statement.accepted_btcc_cursor;
    SetExactContinuation(keep, genesis, advance);
    auto recovery{
        MakeChainLock(885, 880, keep.statement.block_hash, 17)};
    SetExactContinuation(recovery, genesis, keep);
    recovery.statement.previous_btcc_cursor = {};
    recovery.statement.accepted_btcc_cursor = {};
    const auto proof{MakeReconciliationProof(keep, 17)};
    BOOST_REQUIRE(proof.IsStructurallyValid());

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(prior));
        BOOST_REQUIRE(persistence.PersistBest(bridge));
        BOOST_REQUIRE(persistence.PersistBest(advance));
        BOOST_REQUIRE(persistence.LoadUnsealedBTCC());

        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        BOOST_CHECK(!persistence.PersistCatchupBest(
            premature, &error, proof));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);

        BOOST_REQUIRE(persistence.PersistBest(keep, &error));
        BOOST_REQUIRE(persistence.LoadUnsealedBTCC());
        BOOST_CHECK(!persistence.PersistCatchupBest(recovery, &error));
        BOOST_CHECK(error == ChainLockPersistenceError::NON_MONOTONIC_BTCC);

        auto wrong_proof{proof};
        ++wrong_proof.carrier_height;
        BOOST_CHECK(!persistence.PersistCatchupBest(
            recovery, &error, wrong_proof));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);

        BOOST_REQUIRE(persistence.PersistCatchupBest(
            recovery, &error, proof));
        BOOST_CHECK(error == ChainLockPersistenceError::NONE);
        BOOST_CHECK(!persistence.LoadUnsealedBTCC());
        BOOST_CHECK(persistence.HasCatchupMarker());
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        const auto best{persistence.LoadBest()};
        BOOST_REQUIRE(best);
        BOOST_CHECK(*best == recovery);
        BOOST_CHECK(!persistence.LoadUnsealedBTCC());
        BOOST_CHECK(persistence.HasCatchupMarker());
    }

    // A peer can catch up directly to KEEP(C) without ever archiving the
    // ADVANCE(C). Its signed winner still carries the same cursor-vs-receipt
    // gap and must converge through the identical null-carrier proof.
    auto direct_keep{keep};
    SetExactContinuation(direct_keep, genesis, prior);
    auto direct_recovery{recovery};
    SetExactContinuation(direct_recovery, genesis, direct_keep);
    direct_recovery.statement.previous_btcc_cursor = {};
    direct_recovery.statement.accepted_btcc_cursor = {};
    {
        PQChainLockPersistence persistence{
            DiskParams(no_unsealed_path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(prior));
        BOOST_REQUIRE(persistence.PersistCatchupBest(direct_keep));
        BOOST_CHECK(!persistence.LoadUnsealedBTCC());
    }
    {
        PQChainLockPersistence persistence{
            DiskParams(no_unsealed_path), genesis, config};
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(*persistence.LoadBest() == direct_keep);
        BOOST_CHECK(!persistence.LoadUnsealedBTCC());
        BOOST_REQUIRE(persistence.PersistCatchupBest(
            direct_recovery, nullptr, proof));
    }
    {
        PQChainLockPersistence persistence{
            DiskParams(no_unsealed_path), genesis, config};
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(*persistence.LoadBest() == direct_recovery);
        BOOST_CHECK(!persistence.LoadUnsealedBTCC());
    }
}

BOOST_AUTO_TEST_CASE(first_initialization_receipt_requires_exact_bootstrap_promotion)
{
    const fs::path path{m_path_root / "pqcl_first_receipt_promotion"};
    const uint256 genesis{NonNullHash(13'100'001)};
    const auto config{MakeConfig()};
    auto base{MakeChainLock(865, 864, NonNullHash(864), 13'100'002)};
    SetExactInitialization(base, genesis, 13'100'002);
    const auto base_context{MakeStatementBoundDurableContext(
        genesis, config.chainlock_schedule, base)};
    const auto base_universe{MakePersistenceRecoveryUniverse(
        genesis, RecoverySourceFromPrior(base))};
    auto durable{MakeChainLock(2'025, 864, NonNullHash(864), 13'100'003)};
    const auto pending{MakeInitializationPrecommit(13'100'003, 2'025, 7)};
    SetInitializationTransition(durable, pending, genesis, 13'100'003);
    SetExactRosterAuthorizationStateHash(durable, genesis);
    const auto durable_context{MakeStatementBoundDurableContext(
        genesis, config.chainlock_schedule, durable)};
    const auto durable_universe{MakePersistenceRecoveryUniverse(
        genesis, RecoverySourceFromPrior(durable))};
    auto boundary{MakeHistoricalSyncBoundary(genesis, config, base)};
    boundary.carrier_height = 2'035;
    boundary.carrier_hash = NonNullHash(13'100'004);
    boundary.coverage_height = boundary.carrier_height;
    boundary.coverage_hash = boundary.carrier_hash;
    boundary.receipt_state.latest_receipt_carrier_height = boundary.carrier_height;
    boundary.durable_prior = {durable.statement.height, durable.statement.block_hash,
        durable.GetLogicalId(genesis)};
    BOOST_REQUIRE(boundary.IsStructurallyValid());

    auto candidate{MakeChainLock(3'175, 3'170, NonNullHash(3170), 13'100'005)};
    SetExactRecoveryTransitionFromPrior(candidate, genesis, base, 11);
    candidate.statement.btcc_receipt_state = boundary.receipt_state;
    const auto bound_rosters{MakeStatementBoundDurableContext(
        genesis, config.chainlock_schedule, candidate)};
    RosterAuthorizationVerificationContext authorization;
    authorization.admission = RosterAuthorizationAdmission::RECOVER;
    authorization.predecessor_height = candidate.statement.previous_chainlock_height;
    authorization.predecessor_block_hash = candidate.statement.previous_chainlock_hash;
    authorization.authorization_base = candidate.statement.roster_authorization_base;
    authorization.reset_policy = RosterResetVerificationPolicy{
        config.chainlock_schedule, config.btcc_schedule, config.activation_predecessor_height};
    authorization.previous = RosterAuthorizationPriorState{
        base.statement.roster_authorization_state_hash, base.statement.roster_beacons};
    const auto candidate_context{PreparedChainLockContext::Create(
        config.chainlock_schedule, candidate.statement, bound_rosters->RosterSetPtr(),
        authorization)};
    BOOST_REQUIRE(candidate_context);
    BTCCCursorReconciliationProof reconciliation;
    reconciliation.carrier_height = boundary.carrier_height;
    reconciliation.carrier_hash = boundary.carrier_hash;
    reconciliation.carrier_parent_hash = NonNullHash(13'100'006);
    reconciliation.skipped_cursor = durable.statement.accepted_btcc_cursor;
    reconciliation.current_receipt_state = boundary.receipt_state;
    reconciliation.receipt_logical_id = base.GetLogicalId(genesis);
    BOOST_REQUIRE(IsBTCCCursorReconciliationProof(durable, candidate, reconciliation, config));
    {
        ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(
            durable, durable_context, nullptr, nullptr, std::nullopt, durable_universe));
    }
    {
        ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(persistence.LoadBest()->ChainLock() == durable);
        BOOST_REQUIRE(persistence.PersistVerifiedAuthorizationBase(
            base, base_context, nullptr, base_universe));
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::PersistBootstrap(
            persistence, base, base_context, boundary, 0));
    }
    {
        ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
        uint64_t revision{0};
        const auto imported{persistence.LoadHistoricalSyncBootstrap(&revision)};
        BOOST_REQUIRE(imported);
        const auto identity{imported->record.RecordIdentity()};
        const auto check_unmodified = [&] {
            BOOST_REQUIRE(persistence.LoadBest());
            BOOST_CHECK(persistence.LoadBest()->ChainLock() == durable);
            uint64_t observed_revision{0};
            const auto retained{persistence.LoadHistoricalSyncBootstrap(&observed_revision)};
            BOOST_REQUIRE(retained);
            BOOST_CHECK_EQUAL(observed_revision, revision);
            BOOST_CHECK(retained->record.RecordIdentity() == identity);
            BOOST_CHECK(retained->boundary == boundary);
        };
        ChainLockPersistenceError error{ChainLockPersistenceError::NONE};
        // A valid metadata proof through the ordinary API is insufficient.
        BOOST_CHECK(!persistence.PersistRecoveryCatchupBest(
            candidate, candidate_context, &error, reconciliation));
        BOOST_CHECK(error == ChainLockPersistenceError::INVALID_CHAINLOCK);
        check_unmodified();
        for (unsigned mutation{0}; mutation < 10; ++mutation) {
            BOOST_TEST_CONTEXT("historical capability mutation=" << mutation) {
                auto wrong_boundary{boundary};
                auto wrong_identity{identity};
                auto wrong_candidate{candidate.GetLogicalId(genesis)};
                uint64_t wrong_revision{revision};
                std::optional<RosterRecoveryPrecommit> wrong_precommit;
                std::array<uint256, 2> covered{};
                if (mutation == 0) --wrong_revision;
                if (mutation == 1) wrong_identity = NonNullHash(13'100'010);
                if (mutation == 2) wrong_identity.SetNull();
                if (mutation == 3) wrong_candidate = NonNullHash(13'100'011);
                if (mutation == 4) wrong_boundary.durable_prior.logical_id = NonNullHash(13'100'012);
                if (mutation == 5) wrong_boundary.receipt.chainlock_logical_id = NonNullHash(13'100'013);
                if (mutation == 6) wrong_boundary.coverage_hash = NonNullHash(13'100'014);
                if (mutation == 7) wrong_boundary.carrier_hash = NonNullHash(13'100'015);
                if (mutation == 8) wrong_precommit = pending;
                if (mutation == 9) covered.front() = NonNullHash(13'100'016);
                const auto proof{HistoricalSyncBoundaryPersistenceTestAccess::SuccessorProof(
                    wrong_boundary, wrong_candidate, wrong_precommit, wrong_revision,
                    wrong_identity, covered)};
                BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
                    persistence, candidate, candidate_context, proof, &error, true,
                    reconciliation));
                check_unmodified();
            }
        }
        const auto capability{HistoricalSyncBoundaryPersistenceTestAccess::SuccessorProof(
            boundary, candidate.GetLogicalId(genesis), std::nullopt, revision, identity)};
        for (unsigned mutation{0}; mutation < 6; ++mutation) {
            BOOST_TEST_CONTEXT("receipt proof mutation=" << mutation) {
                auto wrong{reconciliation};
                if (mutation == 0) wrong.carrier_hash = NonNullHash(13'100'020);
                if (mutation == 1) wrong.receipt_logical_id = NonNullHash(13'100'021);
                if (mutation == 2) ++wrong.carrier_height;
                if (mutation == 3) wrong.skipped_cursor.btc_hash = NonNullHash(13'100'022);
                if (mutation == 4) wrong.current_receipt_state.cumulative_hash = NonNullHash(13'100'023);
                if (mutation == 5) wrong.previous_receipt_state = boundary.receipt_state;
                BOOST_CHECK(!HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
                    persistence, candidate, candidate_context, capability, &error, true, wrong));
                check_unmodified();
            }
        }
        BOOST_REQUIRE(HistoricalSyncBoundaryPersistenceTestAccess::PersistSuccessor(
            persistence, candidate, candidate_context, capability, &error, true,
            reconciliation));
        BOOST_CHECK(!persistence.LoadHistoricalSyncBootstrap());
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(persistence.LoadBest()->ChainLock() == candidate);
    }
    {
        ProductionPQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(persistence.LoadBest()->ChainLock() == candidate);
        BOOST_CHECK(!persistence.LoadHistoricalSyncBootstrap());
        BOOST_CHECK(persistence.HasCatchupMarker());
        BOOST_CHECK(persistence.LoadAuthorizationBase(base.GetLogicalId(genesis)));
    }
}

BOOST_AUTO_TEST_CASE(normal_winner_block_index_precedes_certificate_crash_cuts)
{
    const fs::path index_path{m_path_root / "pqcl_index_before_normal"};
    const fs::path certificate_path{m_path_root / "pqcl_cert_after_normal"};
    const uint256 genesis{NonNullHash(20)};
    const auto config{MakeConfig()};
    const auto index_state{WriteDurableBTCCIndexState(index_path)};
    auto winner{MakeBTCCWinner(index_state, config, 20)};
    auto predecessor{MakeChainLock(
        winner.statement.previous_chainlock_height,
        config.activation_predecessor_height,
        winner.statement.previous_chainlock_hash, 19)};
    SetExactInitialization(predecessor, genesis, 19);
    SetExactContinuation(winner, genesis, predecessor);

    // Crash cut 1: the index fsync happened but certificate acceptance did
    // not. Restart sees usable branch metadata and no invented winner.
    {
        const auto loaded_index{
            LoadDurableBTCCIndexState(index_path, index_state.block_hash)};
        BOOST_CHECK(loaded_index.receipt_state == index_state.receipt_state);
        BOOST_CHECK(loaded_index.status &
                    BLOCK_PQ_BTCC_INDEX_VALIDATED);
        PQChainLockPersistence persistence{
            DiskParams(certificate_path), genesis, config};
        BOOST_CHECK(!persistence.LoadBest());
    }

    {
        PQChainLockPersistence persistence{
            DiskParams(certificate_path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(predecessor));
        BOOST_REQUIRE(persistence.PersistBest(winner));
    }

    // Crash cut 2: once the certificate fsync completes, restart can verify
    // it against the exact BTCPREV and receipt state already on disk.
    {
        const auto loaded_index{
            LoadDurableBTCCIndexState(index_path, index_state.block_hash)};
        BOOST_CHECK(loaded_index.btcp_prev == index_state.btcp_prev);
        BOOST_CHECK(loaded_index.receipt_state == winner.statement.btcc_receipt_state);
        PQChainLockPersistence persistence{
            DiskParams(certificate_path), genesis, config};
        const auto loaded_winner{persistence.LoadBest()};
        BOOST_REQUIRE(loaded_winner);
        BOOST_CHECK(*loaded_winner == winner);
    }
}

BOOST_AUTO_TEST_CASE(catchup_winner_block_index_precedes_certificate_crash_cuts)
{
    const fs::path index_path{m_path_root / "pqcl_index_before_catchup"};
    const fs::path certificate_path{m_path_root / "pqcl_cert_after_catchup"};
    const uint256 genesis{NonNullHash(21)};
    const auto config{MakeConfig()};
    const auto index_state{WriteDurableBTCCIndexState(index_path)};
    auto winner{MakeBTCCWinner(index_state, config, 21)};
    auto predecessor{MakeChainLock(
        winner.statement.previous_chainlock_height,
        config.activation_predecessor_height,
        winner.statement.previous_chainlock_hash, 20)};
    SetExactInitialization(predecessor, genesis, 20);
    SetExactContinuation(winner, genesis, predecessor);

    {
        PQChainLockPersistence persistence{
            DiskParams(certificate_path), genesis, config};
        BOOST_CHECK(!persistence.LoadBest());
        BOOST_CHECK(!persistence.HasCatchupMarker());
        BOOST_REQUIRE(persistence.PersistInitializedBest(predecessor));
        BOOST_REQUIRE(persistence.PersistCatchupBest(winner));
    }

    const auto loaded_index{
        LoadDurableBTCCIndexState(index_path, index_state.block_hash)};
    BOOST_CHECK(loaded_index.btcp_prev == index_state.btcp_prev);
    BOOST_CHECK(loaded_index.receipt_state == winner.statement.btcc_receipt_state);
    PQChainLockPersistence persistence{
        DiskParams(certificate_path), genesis, config};
    const auto loaded_winner{persistence.LoadBest()};
    BOOST_REQUIRE(loaded_winner);
    BOOST_CHECK(*loaded_winner == winner);
    BOOST_CHECK(persistence.HasCatchupMarker());
}

BOOST_AUTO_TEST_CASE(catchup_audit_marker_advances_across_later_outages)
{
    const fs::path path{m_path_root / "pqcl_repeatable_catchup"};
    const uint256 genesis{NonNullHash(22)};
    const auto config{MakeConfig()};
    auto first{MakeChainLock(
        865, config.activation_predecessor_height, NonNullHash(config.activation_predecessor_height), 220)};
    SetExactInitialization(first, genesis, 220);
    auto live{MakeChainLock(
        870, first.statement.height, first.statement.block_hash, 221)};
    SetExactContinuation(live, genesis, first);
    auto second{MakeChainLock(895, 890, NonNullHash(890), 222)};
    SetExactContinuation(second, genesis, live);

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_REQUIRE(persistence.PersistInitializedBest(first));
        BOOST_REQUIRE(persistence.PersistBest(live));
        BOOST_REQUIRE(persistence.PersistCatchupBest(second));
        BOOST_CHECK(persistence.HasCatchupMarker());
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(*persistence.LoadBest() == second);
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis, config};
        BOOST_CHECK(persistence.HasCatchupMarker());
        BOOST_REQUIRE(persistence.LoadBest());
        BOOST_CHECK(*persistence.LoadBest() == second);
        BOOST_CHECK(!persistence.PersistCatchupBest(first));
    }
}

BOOST_AUTO_TEST_CASE(
    payment_audit_seal_capsule_restarts_replaces_and_expires_atomically)
{
    const fs::path path{m_path_root / "pqcl_payment_audit_seal_capsule"};
    const uint256 genesis{NonNullHash(23)};
    const auto config{MakePaymentAuditConfig()};
    const PaymentAuditScheduleConfig schedule_config{
        config.chainlock_schedule, config.btcc_schedule};
    constexpr uint32_t first_epoch{3};
    const auto first_schedule{
        BuildPaymentAuditEpochSchedule(schedule_config, first_epoch)};
    BOOST_REQUIRE(first_schedule);

    auto initialized{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 229)};
    SetExactInitialization(initialized, genesis, 229);
    auto observed = MakeChainLock(870, 865, initialized.statement.block_hash, 228);
    SetExactRecoveryObservation(observed, genesis, initialized);
    auto first{MakeChainLock(
        first_schedule->seal_height,
        first_schedule->seal_height -
            config.chainlock_schedule.chainlock_period,
        NonNullHash(first_schedule->seal_height -
                    config.chainlock_schedule.chainlock_period),
        230)};
    SetScheduledSealWindow(first, genesis, config.chainlock_schedule, observed);
    const auto first_context{MakeStatementBoundDurableContext(
        genesis, config.chainlock_schedule, first)};
    BOOST_REQUIRE(first_context);
    const auto first_capsule{
        PaymentAuditSealContextCapsuleTestAccess::Make(
            genesis, config, first_epoch, first, first_context->AuthorizationMask())};
    constexpr uint32_t second_epoch{first_epoch + 1};
    const auto second_schedule{
        BuildPaymentAuditEpochSchedule(schedule_config, second_epoch)};
    BOOST_REQUIRE(second_schedule);
    BOOST_REQUIRE_EQUAL(first_schedule->carrier_end_height_exclusive,
                        second_schedule->seal_height);
    auto second{MakeChainLock(
        second_schedule->seal_height,
        second_schedule->seal_height -
            config.chainlock_schedule.chainlock_period,
        NonNullHash(second_schedule->seal_height -
                    config.chainlock_schedule.chainlock_period),
        231)};
    SetScheduledSealWindow(second, genesis, config.chainlock_schedule, first);
    const auto second_context{MakeStatementBoundDurableContext(
        genesis, config.chainlock_schedule, second)};
    BOOST_REQUIRE(second_context);
    const auto second_capsule{
        PaymentAuditSealContextCapsuleTestAccess::Make(
            genesis, config, second_epoch, second, second_context->AuthorizationMask())};

    ReceiptArchiveRosterAuthorization first_authorization;
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis,
                                           config};
        ChainLockPersistenceError error{
            ChainLockPersistenceError::NONE};
        BOOST_REQUIRE(persistence.PersistInitializedBest(initialized));
        BOOST_REQUIRE(persistence.PersistBest(observed));
        const bool persisted{persistence.PersistCatchupBestWithContext(
            first, first_context, &error, first_capsule)};
        BOOST_TEST_CONTEXT("persistence error " <<
                           static_cast<int>(error)) {
            BOOST_REQUIRE(persisted);
        }
        BOOST_REQUIRE(persistence.LoadPaymentAuditSealContext());
        BOOST_CHECK(*persistence.LoadPaymentAuditSealContext() ==
                    first_capsule);
        const auto state{persistence.GetFinalityState()};
        BOOST_REQUIRE(state.receipt_archive_authorization);
        first_authorization = *state.receipt_archive_authorization;

        // Byte-identical replay is a no-op and cannot clear the still-live
        // capsule merely because the caller omitted its optional input.
        BOOST_REQUIRE(persistence.PersistBestWithContext(
            first, first_context));
        BOOST_CHECK(*persistence.LoadPaymentAuditSealContext() ==
                    first_capsule);
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis,
                                           config};
        BOOST_REQUIRE(persistence.LoadPaymentAuditSealContext());
        BOOST_CHECK(*persistence.LoadPaymentAuditSealContext() ==
                    first_capsule);

        BOOST_REQUIRE(
            persistence.PersistBestCoveringReceiptArchiveWithContext(
                second, second_context, first_authorization, nullptr,
                second_capsule));
        BOOST_REQUIRE(persistence.LoadPaymentAuditSealContext());
        BOOST_CHECK(*persistence.LoadPaymentAuditSealContext() ==
                    second_capsule);

        BOOST_REQUIRE(persistence.PersistBestWithContext(
            second, second_context));
        BOOST_CHECK(*persistence.LoadPaymentAuditSealContext() ==
                    second_capsule);
    }

    auto live_best{second};
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis,
                                           config};
        for (std::size_t offset{1}; offset <= 2; ++offset) {
            const int32_t height{
                second.statement.height +
                static_cast<int32_t>(offset) *
                    static_cast<int32_t>(
                        config.chainlock_schedule.chainlock_period)};
            auto next{MakeChainLock(
                height, live_best.statement.height,
                live_best.statement.block_hash, 231 + offset)};
            SetExactContinuation(next, genesis, live_best);
            BOOST_REQUIRE(persistence.PersistBest(next));
            live_best = std::move(next);
        }

        for (std::size_t index{0};
             index <= VERIFIED_AUTHORIZATION_BASE_CAPACITY + 8;
             ++index) {
            const int32_t churn_height{
                870 + static_cast<int32_t>(index * PQ_CL_PERIOD)};
            auto retained{MakeChainLock(
                churn_height,
                churn_height - static_cast<int32_t>(PQ_CL_PERIOD),
                NonNullHash(churn_height -
                            static_cast<int32_t>(PQ_CL_PERIOD)),
                900'000 + index)};
            BOOST_REQUIRE(
                persistence.PersistVerifiedAuthorizationBase(retained));
        }
        const auto retained_seal{persistence.LoadAuthorizationBase(
            second.GetLogicalId(genesis))};
        BOOST_REQUIRE(retained_seal);
        BOOST_CHECK(retained_seal->ChainLock() == second);
        const auto retained_base{persistence.LoadAuthorizationBase(
            first.GetLogicalId(genesis))};
        BOOST_REQUIRE(retained_base);
        BOOST_CHECK(retained_base->ChainLock() == first);
        BOOST_CHECK_EQUAL(
            persistence.LoadAuthorizationBases().size(),
            VERIFIED_AUTHORIZATION_BASE_CAPACITY);

        const int32_t future_height{
            second_schedule->carrier_end_height_exclusive +
            static_cast<int32_t>(PQ_CL_PERIOD)};
        auto future_authorization{MakeChainLock(
            future_height,
            future_height - static_cast<int32_t>(PQ_CL_PERIOD),
            NonNullHash(future_height -
                        static_cast<int32_t>(PQ_CL_PERIOD)),
            909'999)};
        SetExactContinuation(
            future_authorization, genesis, live_best);
        BOOST_REQUIRE(
            persistence.PersistVerifiedAuthorizationBase(
                future_authorization));
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            second.GetLogicalId(genesis)));
        BOOST_REQUIRE(persistence.LoadAuthorizationBase(
            first.GetLogicalId(genesis)));
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis,
                                           config};
        const auto retained_seal{persistence.LoadAuthorizationBase(
            second.GetLogicalId(genesis))};
        BOOST_REQUIRE(retained_seal);
        BOOST_CHECK(retained_seal->ChainLock() == second);
        const auto retained_base{persistence.LoadAuthorizationBase(
            first.GetLogicalId(genesis))};
        BOOST_REQUIRE(retained_base);
        BOOST_CHECK(retained_base->ChainLock() == first);
    }

    RawPaymentAuditSealContextV1 stale_capsule;
    {
        CDBWrapper raw{DiskParams(path)};
        BOOST_REQUIRE(raw.Read(
            RawDiskKey{
                PQ_CHAINLOCK_PERSISTENCE_PAYMENT_AUDIT_SEAL_CONTEXT_KEY},
            stale_capsule));
    }

    {
        PQChainLockPersistence persistence{DiskParams(path), genesis,
                                           config};
        PaymentAuditPresealState pending;
        pending.active = MakePaymentAuditPresealMarker(
            config, second_epoch, /*revision=*/1, /*salt=*/232);
        pending.active->terminal_receipt.seal_block_hash =
            second.statement.block_hash;
        BOOST_REQUIRE(pending.IsStructurallyValid());
        BOOST_REQUIRE(
            persistence.PersistPaymentAuditPresealState(pending));
        std::size_t advance{0};
        while (live_best.statement.height <
               second_schedule->carrier_end_height_exclusive) {
            const auto next_height{NextEligibleChainLockTargetHeight(
                config.chainlock_schedule,
                live_best.statement.height)};
            BOOST_REQUIRE(next_height);
            BOOST_REQUIRE_LE(
                *next_height,
                second_schedule->carrier_end_height_exclusive);
            auto next{MakeChainLock(
                *next_height, live_best.statement.height,
                live_best.statement.block_hash, 910'000 + advance++)};
            SetExactContinuation(next, genesis, live_best);
            BOOST_REQUIRE(persistence.PersistBest(next));
            live_best = std::move(next);
        }
        BOOST_CHECK_EQUAL(
            live_best.statement.height,
            second_schedule->carrier_end_height_exclusive);
        for (std::size_t index{0};
             index < VERIFIED_AUTHORIZATION_BASE_CAPACITY + 4;
             ++index) {
            auto post_expiry{MakeChainLock(
                second_schedule->carrier_end_height_exclusive -
                    static_cast<int32_t>(PQ_CL_PERIOD),
                second_schedule->carrier_end_height_exclusive -
                    2 * static_cast<int32_t>(PQ_CL_PERIOD),
                NonNullHash(920'000 + index),
                920'000 + index)};
            BOOST_REQUIRE(
                persistence.PersistVerifiedAuthorizationBase(post_expiry));
        }
        BOOST_CHECK(!persistence.LoadPaymentAuditSealContext());
        BOOST_CHECK(persistence.LoadPaymentAuditPresealState() ==
                    pending);
        BOOST_CHECK(!persistence.LoadAuthorizationBase(
            second.GetLogicalId(genesis)));
        BOOST_CHECK(!persistence.LoadAuthorizationBase(
            first.GetLogicalId(genesis)));
    }
    {
        PQChainLockPersistence persistence{DiskParams(path), genesis,
                                           config};
        BOOST_CHECK(!persistence.LoadPaymentAuditSealContext());
        BOOST_CHECK(!persistence.LoadPaymentAuditPresealState().IsEmpty());
    }
    {
        CDBWrapper raw{DiskParams(path)};
        BOOST_REQUIRE(raw.Write(
            RawDiskKey{
                PQ_CHAINLOCK_PERSISTENCE_PAYMENT_AUDIT_SEAL_CONTEXT_KEY},
            stale_capsule, true));
    }
    BOOST_CHECK_THROW(
        PQChainLockPersistence(DiskParams(path), genesis, config),
        std::runtime_error);
}

BOOST_AUTO_TEST_CASE(payment_audit_seal_capsule_requires_exact_roster_record)
{
    enum class Mutation : uint8_t { MISSING, WRONG_ROSTERS };
    const std::array mutations{Mutation::MISSING,
                               Mutation::WRONG_ROSTERS};
    const auto config{MakePaymentAuditConfig()};
    const PaymentAuditScheduleConfig schedule_config{
        config.chainlock_schedule, config.btcc_schedule};
    constexpr uint32_t epoch{3};
    const auto schedule{
        BuildPaymentAuditEpochSchedule(schedule_config, epoch)};
    BOOST_REQUIRE(schedule);

    for (std::size_t index{0}; index < mutations.size(); ++index) {
        const fs::path path{
            m_path_root /
            fs::PathFromString(strprintf(
                "pqcl_payment_audit_seal_exact_%u", index))};
        const uint256 genesis{NonNullHash(240 + index)};
        auto initialized{MakeChainLock(
            865, config.activation_predecessor_height,
            NonNullHash(config.activation_predecessor_height),
            240 + index)};
        SetExactInitialization(initialized, genesis, 240 + index);
        auto observed = MakeChainLock(870, 865, initialized.statement.block_hash, 238 + index);
        SetExactRecoveryObservation(observed, genesis, initialized);
        auto seal{MakeChainLock(
            schedule->seal_height,
            schedule->seal_height -
                config.chainlock_schedule.chainlock_period,
            NonNullHash(schedule->seal_height -
                        config.chainlock_schedule.chainlock_period),
            250 + index)};
        SetScheduledSealWindow(seal, genesis, config.chainlock_schedule, observed);
        const auto seal_context{MakeStatementBoundDurableContext(
            genesis, config.chainlock_schedule, seal)};
        BOOST_REQUIRE(seal_context);
        const auto capsule{
            PaymentAuditSealContextCapsuleTestAccess::Make(
                genesis, config, epoch, seal, seal_context->AuthorizationMask())};

        auto first_successor{MakeChainLock(
            seal.statement.height +
                config.chainlock_schedule.chainlock_period,
            seal.statement.height, seal.statement.block_hash,
            260 + index)};
        SetExactContinuation(first_successor, genesis, seal);
        auto second_successor{MakeChainLock(
            first_successor.statement.height +
                config.chainlock_schedule.chainlock_period,
            first_successor.statement.height,
            first_successor.statement.block_hash, 270 + index)};
        SetExactContinuation(
            second_successor, genesis, first_successor);

        {
            PQChainLockPersistence persistence{
                DiskParams(path), genesis, config};
            BOOST_REQUIRE(
                persistence.PersistInitializedBest(initialized));
            BOOST_REQUIRE(persistence.PersistBest(observed));
            BOOST_REQUIRE(persistence.PersistCatchupBestWithContext(
                seal, seal_context, nullptr, capsule));
            BOOST_REQUIRE(persistence.PersistBest(first_successor));
            BOOST_REQUIRE(persistence.PersistBest(second_successor));
            BOOST_REQUIRE(persistence.LoadAuthorizationBase(
                seal.GetLogicalId(genesis)));
        }
        {
            CDBWrapper raw{DiskParams(path)};
            const RawAuthorizationBaseKey seal_key{
                PQ_CHAINLOCK_PERSISTENCE_AUTHORIZATION_BASE_KEY,
                seal.GetLogicalId(genesis)};
            if (mutations[index] == Mutation::MISSING) {
                BOOST_REQUIRE(raw.Erase(seal_key, /*fSync=*/true));
            } else {
                RawDiskRecord seal_record;
                RawDiskRecord best_record;
                BOOST_REQUIRE(raw.Read(seal_key, seal_record));
                BOOST_REQUIRE(raw.Read(
                    RawDiskKey{PQ_CHAINLOCK_PERSISTENCE_BEST_KEY},
                    best_record));
                BOOST_REQUIRE(seal_record.roster_context !=
                              best_record.roster_context);
                seal_record.roster_context = best_record.roster_context;
                seal_record.checksum =
                    GetRawDiskRecordChecksum(seal_record);
                BOOST_REQUIRE(raw.Write(
                    seal_key, seal_record, /*fSync=*/true));
            }
        }
        BOOST_CHECK_THROW(
            PQChainLockPersistence(DiskParams(path), genesis, config),
            std::runtime_error);
    }
}

BOOST_AUTO_TEST_SUITE_END()

#undef PQChainLockPersistence
