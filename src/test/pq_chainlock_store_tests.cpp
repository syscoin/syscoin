// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_chainlock_persistence.h>
#include <llmq/pq_chainlock_store.h>
#include <llmq/pq_payment_audit.h>

#include <streams.h>

#include <test/pq_test_util.h>
#include <test/util/setup_common.h>

#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <future>
#include <map>
#include <mutex>
#include <optional>
#include <tuple>
#include <vector>

#include <boost/test/unit_test.hpp>

using namespace llmq::pq;

namespace llmq::pq {

class ChainLockStoreHistoricalSyncTestAccess {
public:
    static VerifiedHistoricalSyncSuccessor Create(
        const uint256& genesis_hash, const FinalChainLock& chainlock)
    {
        // The store treats this proof as opaque; persistence tests verify
        // the historical boundary and slot-revision contents themselves.
        return VerifiedHistoricalSyncSuccessor{
            {}, chainlock.GetLogicalId(genesis_hash), std::nullopt, 1};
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
        bitmap[member / 8] |= static_cast<uint8_t>(uint8_t{1} << (member % 8));
    }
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

RosterBeaconWindow ReadyWindow(int32_t height)
{
    RosterBeaconWindow window;
    const auto schedule{MakeChainLockScheduleConfig(0)};
    BOOST_REQUIRE(schedule);
    const auto active{ActiveEpochsAtHeight(*schedule, height)};
    BOOST_REQUIRE(active);
    for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        window.active.seeds[slot] = ReadySeed((*active)[slot].epoch);
    }
    window.active.recovery_authority_source.normal_beacon =
        window.active.seeds.back();
    window.next.epoch = active->back().epoch + 1;
    return window;
}

RosterBeaconWindow InitializationWindow(int32_t height)
{
    RosterBeaconWindow window;
    const auto schedule{MakeChainLockScheduleConfig(0)};
    BOOST_REQUIRE(schedule);
    const auto active{ActiveEpochsAtHeight(*schedule, height)};
    BOOST_REQUIRE(active);
    const auto shared{ReadySeed(active->front().epoch)};
    for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        auto seed{shared};
        seed.epoch = (*active)[slot].epoch;
        window.active.seeds[slot] = std::move(seed);
    }
    window.active.recovery_authority_source.normal_beacon =
        window.active.seeds.back();
    window.next.epoch = active->back().epoch + 1;
    return window;
}

RecoveryUniverseCapsulePtr RecoveryUniverseFor(
    const uint256& genesis_hash,
    const RosterBeaconWindow& window,
    uint64_t salt)
{
    const auto& source{window.active.recovery_authority_source};
    std::vector<RecoveryUniverseMember> members;
    members.reserve(QUORUM_SIZE);
    for (std::size_t index{0}; index < QUORUM_SIZE; ++index) {
        members.push_back(RecoveryUniverseMember{
            NonNullHash(salt + index + 1),
            NonNullHash(salt + QUORUM_SIZE + index + 1),
            COutPoint{NonNullHash(
                          salt + 2 * QUORUM_SIZE + index + 1),
                      static_cast<uint32_t>(index)}});
    }
    std::sort(members.begin(), members.end(),
              [](const auto& left, const auto& right) {
                  return left.pro_tx_hash < right.pro_tx_hash;
              });
    const int32_t snapshot_height{
        source.normal_beacon.anchor_cursor.sys_height - 1};
    const uint256 snapshot_hash{NonNullHash(salt + 10'000)};
    const uint256 source_id{
        GetRecoveryUniverseSourceId(genesis_hash, source)};
    const uint256 members_hash{
        GetRecoveryUniverseMembersHash(genesis_hash, members)};
    const uint256 capsule_id{GetRecoveryUniverseCapsuleId(
        genesis_hash, source, snapshot_height, snapshot_hash,
        members_hash, members.size())};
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
    chainlock.statement.payment_probation_state_hash = NonNullHash(30'000);
    chainlock.statement.roster_transition =
        RosterAuthorizationTransitionKind::KEEP;
    chainlock.statement.roster_authorization_base = {
        previous_height, previous_hash, NonNullHash(39'000 + salt)};
    chainlock.statement.roster_beacons = ReadyWindow(height);
    chainlock.statement.roster_authorization_state_hash =
        NonNullHash(40'000 + salt);
    chainlock.selected_quorum_mask = 0b0111;
    chainlock.signatures.resize(FINAL_SIGNATURE_COUNT, llmq::pq::test::PlaceholderShare());
    for (std::size_t slot{0}; slot < REQUIRED_QUORUMS; ++slot) {
        SetFirstMembers(chainlock.signer_bitmaps[slot], QUORUM_THRESHOLD);
    }
    chainlock.signatures[0].body[2] = static_cast<uint8_t>(salt);
    return chainlock;
}

BTCCursor MakeCursor(int32_t height, uint64_t salt)
{
    return BTCCursor{height, NonNullHash(30000 + salt),
                     NonNullHash(40000 + salt)};
}

PaymentAuditReceiptState MakePaymentAuditReceiptState(
    int32_t carrier_height, uint32_t epoch, uint64_t salt)
{
    return PaymentAuditReceiptState{
        PaymentAuditReceiptCursor{
            carrier_height, epoch, NonNullHash(50'000 + salt),
            NonNullHash(60'000 + salt), NonNullHash(70'000 + salt)},
        NonNullHash(80'000 + salt)};
}

ChainLockFinalityStoreConfig MakeConfig(std::size_t cache_capacity = 4,
                                        std::size_t recent_capacity = 2)
{
    ChainLockFinalityStoreConfig config;
    config.chainlock_schedule = *MakeChainLockScheduleConfig(0);
    config.btcc_schedule.candidate_origin = 870;
    config.activation_predecessor_height = 864;
    config.seen_logical_capacity = cache_capacity;
    config.seen_witness_capacity = cache_capacity;
    config.rejected_witness_capacity = cache_capacity;
    config.recent_chainlocks_capacity = recent_capacity;
    return config;
}

PreparedChainLockContextPtr MakeVerificationContext(
    const uint256& genesis_hash,
    const ChainLockFinalityStoreConfig& config,
    const FinalChainLock& chainlock)
{
    return ChainLockStoreTestContextFactory::Create(
        genesis_hash, config.chainlock_schedule, chainlock.statement);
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

class TestFinalityContext final : public ChainLockFinalityContext {
public:
    bool known{true};
    bool scripts{true};
    bool special{true};
    bool descendant{true};
    bool btcc{true};
    std::optional<BTCCCursorReconciliationProof> btcc_cursor_reconciliation;
    bool reject_recheck{false};
    uint64_t generation{1};
    mutable ChainLockCandidateAdmission last_admission{
        ChainLockCandidateAdmission::LIVE};
    mutable std::map<int32_t, uint256> accepted_branch;

    std::optional<ChainLockCandidateContext> PrepareCandidate(
        const ChainLockCandidateContextRequest& request) const override
    {
        return MakeContext(request);
    }

    std::optional<ChainLockCandidateContext> RecheckCandidate(
        const ChainLockCandidateContextRequest& request,
        const ChainLockCandidateContext& prepared) const override
    {
        if (reject_recheck || prepared.context_token != NonNullHash(generation)) {
            return std::nullopt;
        }
        return MakeContext(request);
    }

    AcceptedBranchRelation QueryAcceptedBranch(
        int32_t height,
        const uint256& block_hash,
        int32_t,
        const uint256&) const override
    {
        const auto found{accepted_branch.find(height)};
        if (found == accepted_branch.end()) return AcceptedBranchRelation::UNKNOWN;
        return found->second == block_hash ? AcceptedBranchRelation::MATCH
                                           : AcceptedBranchRelation::CONFLICT;
    }

private:
    ChainLockCandidateContext MakeContext(
        const ChainLockCandidateContextRequest& request) const
    {
        last_admission = request.admission;
        return ChainLockCandidateContext{
            known, scripts, special, descendant, descendant, btcc,
            request.statement.height, request.statement.block_hash,
            NonNullHash(generation),
            btcc_cursor_reconciliation};
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_chainlock_store_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(receipt_assumption_anchor_binds_exact_latest_slot)
{
    auto config{MakeConfig()};
    config.btcc_receipt_assumption_anchor = BTCCReceiptAssumptionAnchor{
        880, NonNullHash(880),
        BTCCReceiptState{
            MakeCursor(870, 1), NonNullHash(2), 870, 880}};
    BOOST_REQUIRE(config.IsValid());

    auto wrong_target{config};
    wrong_target.btcc_receipt_assumption_anchor.receipt_state
        .latest_chainlock_target_height = 865;
    BOOST_CHECK(!wrong_target.IsValid());

    auto impossible_cursor{config};
    impossible_cursor.btcc_receipt_assumption_anchor.receipt_state
        .cursor.sys_height = 865;
    BOOST_REQUIRE(impossible_cursor.btcc_receipt_assumption_anchor
                      .receipt_state.IsStructurallyValid());
    BOOST_CHECK(!impossible_cursor.IsValid());

    auto wrong_carrier{config};
    wrong_carrier.btcc_receipt_assumption_anchor.height = 890;
    wrong_carrier.btcc_receipt_assumption_anchor.receipt_state
        .latest_receipt_carrier_height = 890;
    BOOST_CHECK(!wrong_carrier.IsValid());

    auto carrier_after_anchor{config};
    carrier_after_anchor.btcc_receipt_assumption_anchor.height = 879;
    BOOST_CHECK(!carrier_after_anchor.IsValid());
}

BOOST_AUTO_TEST_CASE(receipt_assumption_anchor_accepts_delayed_initialization)
{
    auto config{MakeConfig()};
    config.btcc_schedule.candidate_origin = 865;
    config.btcc_receipt_assumption_anchor = BTCCReceiptAssumptionAnchor{
        3'195, NonNullHash(3195),
        BTCCReceiptState{
            MakeCursor(2'025, 1), NonNullHash(2), 2'025, 3'195}};
    BOOST_REQUIRE(config.IsValid());
    auto ordinary_target{config};
    ordinary_target.btcc_receipt_assumption_anchor.receipt_state
        .latest_chainlock_target_height += 10;
    BOOST_CHECK(!ordinary_target.IsValid());
    auto before_propagation{config};
    before_propagation.btcc_receipt_assumption_anchor.height = 2'025;
    before_propagation.btcc_receipt_assumption_anchor.receipt_state
        .latest_receipt_carrier_height = 2'025;
    BOOST_CHECK(!before_propagation.IsValid());
}

BOOST_AUTO_TEST_CASE(durable_btcc_receipt_state_accepts_exact_keep_progress)
{
    const BTCCursor cursor{MakeCursor(870, 10)};
    const BTCCReceiptState previous{
        cursor, NonNullHash(11), 870, 880};
    const BTCCReceiptState keep{
        cursor, NonNullHash(12), 875, 885};
    BOOST_REQUIRE(previous.IsStructurallyValid());
    BOOST_REQUIRE(keep.IsStructurallyValid());
    BOOST_CHECK(IsDurableBTCCReceiptStateMonotonic(previous, previous));
    BOOST_CHECK(IsDurableBTCCReceiptStateMonotonic(previous, keep));

    auto alternate_cursor{keep};
    alternate_cursor.cursor.sys_hash = NonNullHash(13);
    BOOST_CHECK(!IsDurableBTCCReceiptStateMonotonic(
        previous, alternate_cursor));

    auto stale_target{keep};
    stale_target.latest_chainlock_target_height =
        previous.latest_chainlock_target_height;
    BOOST_CHECK(!IsDurableBTCCReceiptStateMonotonic(previous, stale_target));

    auto stale_carrier{keep};
    stale_carrier.latest_receipt_carrier_height =
        previous.latest_receipt_carrier_height;
    BOOST_CHECK(!IsDurableBTCCReceiptStateMonotonic(previous, stale_carrier));

    auto stale_accumulator{keep};
    stale_accumulator.cumulative_hash = previous.cumulative_hash;
    BOOST_CHECK(!IsDurableBTCCReceiptStateMonotonic(
        previous, stale_accumulator));

    BOOST_CHECK(!IsDurableBTCCReceiptStateMonotonic(keep, previous));
    BOOST_CHECK(IsDurableBTCCReceiptStateMonotonic({}, {}));
    BOOST_CHECK(IsDurableBTCCReceiptStateMonotonic({}, previous));
    BOOST_CHECK(!IsDurableBTCCReceiptStateMonotonic(previous, {}));
}

BOOST_AUTO_TEST_CASE(catchup_historical_proof_scans_once_per_branch_context)
{
    int64_t now_ms{0};
    CatchupHistoricalProofCache cache{
        /*capacity=*/2, [&] { return now_ms; }};
    const uint256 branch_a{NonNullHash(501)};
    const uint256 branch_b{NonNullHash(502)};
    const uint256 context_a{NonNullHash(503)};
    const uint256 context_b{NonNullHash(504)};
    const BTCCReceiptState proof_a{
        MakeCursor(870, 501), NonNullHash(505), 870, 880};
    const BTCCReceiptState proof_b{
        MakeCursor(880, 502), NonNullHash(506), 880, 890};
    std::size_t scans{0};

    auto first{cache.GetOrCompute(branch_a, context_a, [&] {
        ++scans;
        return CatchupHistoricalProofCache::BuildResult{proof_a};
    })};
    BOOST_REQUIRE(first);
    BOOST_CHECK(*first == proof_a);
    auto repeated{cache.GetOrCompute(branch_a, context_a, [&] {
        ++scans;
        return CatchupHistoricalProofCache::BuildResult{proof_b};
    })};
    BOOST_REQUIRE(repeated);
    BOOST_CHECK(*repeated == proof_a);
    BOOST_CHECK_EQUAL(scans, 1U);
    BOOST_CHECK_EQUAL(cache.ComputationsForTesting(), 1U);

    BOOST_REQUIRE(cache.GetOrCompute(branch_a, context_b, [&] {
        ++scans;
        return CatchupHistoricalProofCache::BuildResult{proof_b};
    }));
    BOOST_CHECK_EQUAL(scans, 2U);
    BOOST_CHECK_EQUAL(cache.SizeForTesting(), 2U);

    // A tip/branch token change drops all old candidate proofs before the
    // first scan on the replacement best-work branch.
    BOOST_REQUIRE(cache.GetOrCompute(branch_b, context_a, [&] {
        ++scans;
        return CatchupHistoricalProofCache::BuildResult{proof_b};
    }));
    BOOST_CHECK_EQUAL(scans, 3U);
    BOOST_CHECK_EQUAL(cache.SizeForTesting(), 1U);
    BOOST_CHECK_EQUAL(cache.ComputationsForTesting(), 3U);

    const uint256 invalid_context{NonNullHash(507)};
    auto invalid{cache.GetOrCompute(branch_b, invalid_context, [&] {
        ++scans;
        return CatchupHistoricalProofCache::BuildResult{};
    })};
    BOOST_CHECK(!invalid);
    auto repeated_invalid{cache.GetOrCompute(
        branch_b, invalid_context, [&] {
            ++scans;
            return CatchupHistoricalProofCache::BuildResult{proof_a};
        })};
    BOOST_CHECK(!repeated_invalid);
    BOOST_CHECK_EQUAL(scans, 4U);
    BOOST_CHECK_EQUAL(cache.ComputationsForTesting(), 4U);

    const uint256 transient_context{NonNullHash(508)};
    auto transient{cache.GetOrCompute(branch_b, transient_context, [&] {
        ++scans;
        return CatchupHistoricalProofCache::BuildResult{
            std::nullopt, /*definitive=*/false};
    })};
    BOOST_CHECK(!transient);
    auto backed_off{cache.GetOrCompute(branch_b, transient_context, [&] {
        ++scans;
        return CatchupHistoricalProofCache::BuildResult{proof_a};
    })};
    BOOST_CHECK(!backed_off);
    BOOST_CHECK_EQUAL(scans, 5U);
    BOOST_CHECK_EQUAL(cache.ComputationsForTesting(), 5U);

    now_ms += 1000;
    auto recovered{cache.GetOrCompute(branch_b, transient_context, [&] {
        ++scans;
        return CatchupHistoricalProofCache::BuildResult{proof_a};
    })};
    BOOST_REQUIRE(recovered);
    BOOST_CHECK(*recovered == proof_a);
    BOOST_CHECK_EQUAL(scans, 6U);
    BOOST_CHECK_EQUAL(cache.ComputationsForTesting(), 6U);
}

BOOST_AUTO_TEST_CASE(first_verified_statement_wins_and_queries_are_branch_aware)
{
    TestFinalityContext context;
    ChainLockFinalityStore store{NonNullHash(1), MakeConfig(), context};
    const auto first{MakeChainLock(865, 864, NonNullHash(864), 1)};

    auto prepared{store.PrepareCandidate(first)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptVerified(*prepared, first, true));
    context.accepted_branch.emplace(861, NonNullHash(861));

    BOOST_CHECK(store.HasChainLock(865, first.statement.block_hash));
    BOOST_CHECK(store.HasChainLock(861, NonNullHash(861)));
    BOOST_CHECK(store.HasConflictingChainLock(861, NonNullHash(999)));
    BOOST_CHECK(store.GetBest() && *store.GetBest() == first);
    BOOST_CHECK(store.GetByWitness(first.GetWitnessId(NonNullHash(1))));

    const auto conflict{MakeChainLock(865, 864, NonNullHash(864), 2)};
    BOOST_CHECK(!store.PrepareCandidate(conflict));
    BOOST_CHECK(store.GetBest()->statement.block_hash == first.statement.block_hash);
}

BOOST_AUTO_TEST_CASE(best_record_view_shares_witness_and_tracks_store_revision)
{
    const uint256 genesis{NonNullHash(101)};
    TestFinalityContext context;
    ChainLockFinalityStore store{genesis, MakeConfig(), context};
    BOOST_CHECK(!store.GetBestRecord());
    const auto empty_observation{store.ObserveState()};
    BOOST_CHECK_EQUAL(empty_observation.state_revision, 0U);
    BOOST_CHECK(!empty_observation.best);

    const auto first{MakeChainLock(865, 864, NonNullHash(864), 101)};
    auto prepared{store.PrepareCandidate(first)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptVerified(*prepared, first, true));

    const auto certificate{store.GetBest()};
    const auto first_view{store.GetBestRecord()};
    BOOST_REQUIRE(certificate);
    BOOST_REQUIRE(first_view);
    BOOST_CHECK_EQUAL(first_view->state_revision, 1U);
    BOOST_CHECK(first_view->metadata.logical_id ==
                first.GetLogicalId(genesis));
    BOOST_CHECK(first_view->metadata.witness_id ==
                first.GetWitnessId(genesis));
    BOOST_CHECK(first_view->metadata.statement == first.statement);
    BOOST_CHECK(first_view->certificate == certificate);
    const auto first_observation{store.ObserveState()};
    BOOST_CHECK_EQUAL(first_observation.state_revision, 1U);
    BOOST_REQUIRE(first_observation.best);
    BOOST_CHECK(*first_observation.best == first_view->metadata);

    const auto second{MakeChainLock(
        870, first.statement.height, first.statement.block_hash, 102)};
    prepared = store.PrepareCandidate(second);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptVerified(*prepared, second, true));

    const auto second_view{store.GetBestRecord()};
    BOOST_REQUIRE(second_view);
    BOOST_CHECK_EQUAL(second_view->state_revision, 2U);
    BOOST_CHECK(second_view->metadata.statement == second.statement);
    const auto second_observation{store.ObserveState()};
    BOOST_CHECK_EQUAL(second_observation.state_revision, 2U);
    BOOST_REQUIRE(second_observation.best);
    BOOST_CHECK(*second_observation.best == second_view->metadata);
    BOOST_CHECK(first_view->certificate == certificate);
    BOOST_CHECK(*first_view->certificate == first);
}

BOOST_AUTO_TEST_CASE(verified_authorization_base_is_exact_and_not_finality)
{
    const uint256 genesis{NonNullHash(109)};
    const auto config{MakeConfig(/*cache_capacity=*/8,
                                 /*recent_capacity=*/2)};
    TestFinalityContext context;
    std::size_t durable_calls{0};
    PreparedChainLockContextPtr persisted_context;
    ChainLockFinalityStore store{
        genesis, config, context, {}, {}, {}, {}, {}, {},
        [&](const FinalChainLock& durable,
            const PreparedChainLockContextPtr& durable_context,
            const RecoveryUniverseCapsulePtr&) {
            ++durable_calls;
            BOOST_REQUIRE(durable_context);
            BOOST_CHECK(durable.statement ==
                        durable_context->Statement());
            persisted_context = durable_context;
            return true;
        }};
    const auto first{MakeChainLock(865, 864, NonNullHash(864), 109)};
    const auto first_context{MakeVerificationContext(genesis, config, first)};
    BOOST_REQUIRE(first_context);

    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
        first, /*signatures_valid=*/true, first_context, &error));
    BOOST_CHECK(error == ChainLockFinalityError::NONE);
    BOOST_CHECK_EQUAL(durable_calls, 1U);
    BOOST_CHECK(persisted_context == first_context);
    BOOST_CHECK(!store.GetBest());
    BOOST_CHECK(!store.GetByHeight(first.statement.height));
    BOOST_CHECK(!store.GetByLogicalId(first.GetLogicalId(genesis)));
    BOOST_REQUIRE(
        store.GetServableByLogicalId(first.GetLogicalId(genesis)));
    BOOST_CHECK(*store.GetServableByLogicalId(
                    first.GetLogicalId(genesis)) == first);
    const uint256 witness_id{first.GetWitnessId(genesis)};
    BOOST_CHECK(store.AlreadyHaveWitness(witness_id));
    const auto exact{store.GetServableRecord(first.GetLogicalId(genesis), witness_id)};
    BOOST_REQUIRE(exact);
    BOOST_CHECK(*exact->chainlock == first);
    BOOST_CHECK(exact->witness_id == witness_id);
    BOOST_CHECK(!store.GetServableRecord(exact->logical_id, NonNullHash(99'999)));

    const RosterAuthorizationBaseIdentity identity{
        first.statement.height, first.statement.block_hash,
        first.GetLogicalId(genesis)};
    const auto retained{store.GetVerifiedRosterAuthorizationBase(identity)};
    BOOST_REQUIRE(retained);
    BOOST_CHECK(retained->metadata.AuthorizationBase() == identity);
    BOOST_CHECK(retained->certificate && *retained->certificate == first);
    BOOST_CHECK(retained->verification_context == first_context);

    auto wrong{identity};
    wrong.block_hash = NonNullHash(110);
    BOOST_CHECK(!store.GetVerifiedRosterAuthorizationBase(wrong));
    wrong = identity;
    wrong.logical_id = NonNullHash(111);
    BOOST_CHECK(!store.GetVerifiedRosterAuthorizationBase(wrong));

    // A different accepted winner at the same height must not shadow the
    // exact authorization-only certificate named by logical ID.
    const auto same_height_winner{
        MakeChainLock(865, 864, NonNullHash(864), 112)};
    const auto prepared{store.PrepareCandidate(same_height_winner, &error)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptVerified(
        *prepared, same_height_winner, true, &error,
        MakeVerificationContext(genesis, config, same_height_winner)));
    BOOST_REQUIRE(store.GetVerifiedRosterAuthorizationBase(identity));
    const RosterAuthorizationBaseIdentity winner_identity{
        same_height_winner.statement.height,
        same_height_winner.statement.block_hash,
        same_height_winner.GetLogicalId(genesis)};
    BOOST_REQUIRE(
        store.GetVerifiedRosterAuthorizationBase(winner_identity));

    auto second{MakeChainLock(870, 865, first.statement.block_hash, 110)};
    auto third{MakeChainLock(875, 870, second.statement.block_hash, 111)};
    BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
        second, true, MakeVerificationContext(genesis, config, second)));
    BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
        third, true, MakeVerificationContext(genesis, config, third)));
    BOOST_CHECK_EQUAL(store.AuthorizationBaseSizeForTesting(), 4U);
    BOOST_CHECK(store.GetVerifiedRosterAuthorizationBase(identity));
}

BOOST_AUTO_TEST_CASE(
    authorization_only_record_can_promote_to_live_and_catchup)
{
    const uint256 genesis{NonNullHash(113'500)};
    const auto config{MakeConfig()};

    {
        TestFinalityContext context;
        ChainLockFinalityStore store{genesis, config, context};
        const auto candidate{MakeChainLock(
            865, config.activation_predecessor_height,
            NonNullHash(config.activation_predecessor_height), 113'501)};
        BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
            candidate, /*signatures_valid=*/true,
            MakeVerificationContext(genesis, config, candidate)));
        BOOST_CHECK(!store.GetByLogicalId(candidate.GetLogicalId(genesis)));
        BOOST_REQUIRE(store.GetServableByLogicalId(
            candidate.GetLogicalId(genesis)));
        auto alternate{candidate};
        alternate.statement.quorum_context_hash = NonNullHash(113'504);
        BOOST_REQUIRE(alternate.IsStructurallyValid());
        BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
            alternate, /*signatures_valid=*/true,
            MakeVerificationContext(genesis, config, alternate)));
        const auto same_target{
            store.GetVerifiedRosterAuthorizationBasesForTarget(
                candidate.statement.height,
                candidate.statement.block_hash)};
        BOOST_REQUIRE_EQUAL(same_target.size(), 2U);
        BOOST_CHECK(same_target[0].metadata.logical_id <
                    same_target[1].metadata.logical_id);
        BOOST_CHECK((same_target[0].metadata.logical_id ==
                         candidate.GetLogicalId(genesis) ||
                     same_target[1].metadata.logical_id ==
                         candidate.GetLogicalId(genesis)));

        auto prepared{store.PrepareCandidate(candidate)};
        BOOST_REQUIRE(prepared);
        BOOST_REQUIRE(store.AcceptVerified(
            *prepared, candidate, /*signatures_valid=*/true));
        BOOST_REQUIRE(store.GetBest());
        BOOST_CHECK(*store.GetBest() == candidate);
    }

    {
        TestFinalityContext context;
        ChainLockFinalityStore store{genesis, config, context};
        const auto local{MakeChainLock(
            865, config.activation_predecessor_height,
            NonNullHash(config.activation_predecessor_height), 113'502)};
        auto prepared{store.PrepareCandidate(local)};
        BOOST_REQUIRE(prepared);
        BOOST_REQUIRE(store.AcceptVerified(
            *prepared, local, /*signatures_valid=*/true));
        const auto local_view{store.GetBestRecord()};
        BOOST_REQUIRE(local_view);

        const auto catchup{MakeChainLock(
            885, 880, NonNullHash(880), 113'503)};
        BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
            catchup, /*signatures_valid=*/true,
            MakeVerificationContext(genesis, config, catchup)));
        BOOST_REQUIRE(store.GetServableByLogicalId(
            catchup.GetLogicalId(genesis)));

        prepared = store.PrepareCatchupCandidate(catchup);
        BOOST_REQUIRE(prepared);
        BOOST_REQUIRE(store.AcceptCatchupVerified(
            *prepared, catchup, /*signatures_valid=*/true,
            [] { return true; }, {}, nullptr, nullptr,
            MakeVerificationContext(genesis, config, catchup)));
        const auto catchup_view{store.GetBestRecord()};
        BOOST_REQUIRE(catchup_view);
        BOOST_CHECK(*catchup_view->certificate == catchup);
        // A scheduler holding either observation across publication must see
        // the provenance of that witness. A later live successor cannot inherit it.
        BOOST_CHECK(!local_view->historical_enforcement);
        BOOST_CHECK(catchup_view->historical_enforcement);
        const auto successor{MakeChainLock(890, 885, catchup.statement.block_hash, 113'504)};
        prepared = store.PrepareCandidate(successor);
        BOOST_REQUIRE(prepared);
        BOOST_REQUIRE(store.AcceptVerified(*prepared, successor, /*signatures_valid=*/true));
        const auto successor_view{store.GetBestRecord()};
        BOOST_REQUIRE(successor_view);
        BOOST_CHECK(!successor_view->historical_enforcement);
        BOOST_CHECK(catchup_view->metadata.witness_id == catchup.GetWitnessId(genesis));
        BOOST_CHECK(catchup_view->historical_enforcement);
    }
}

BOOST_AUTO_TEST_CASE(
    verified_authorization_base_reference_survives_capacity_churn)
{
    const uint256 genesis{NonNullHash(114)};
    const auto config{MakeConfig()};
    TestFinalityContext context;
    ChainLockFinalityStore store{genesis, config, context};

    const auto retention_best{MakeChainLock(
        1'000'000, 999'995, NonNullHash(999'995), 113'999)};
    auto prepared{store.PreparePersistedCandidate(retention_best)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptPersistedVerified(
        *prepared, retention_best, /*signatures_valid=*/true));

    const auto source{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 114)};
    const auto source_context{
        MakeVerificationContext(genesis, config, source)};
    BOOST_REQUIRE(source_context);
    BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
        source, /*signatures_valid=*/true, source_context));
    const RosterAuthorizationBaseIdentity source_identity{
        source.statement.height, source.statement.block_hash,
        source.GetLogicalId(genesis)};

    uint256 newest_logical_id;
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
            NonNullHash(410'000 + index), 420'000 + index)};
        const auto recovery_window{MakeRecoveryRosterBeaconWindow(
            source.statement.roster_beacons.active
                .recovery_authority_source,
            newest_epoch)};
        BOOST_REQUIRE(recovery_window);
        recovery.statement.roster_transition =
            RosterAuthorizationTransitionKind::RECOVER;
        recovery.statement.roster_beacons = *recovery_window;
        recovery.statement.roster_authorization_base = source_identity;
        BOOST_REQUIRE(recovery.IsStructurallyValid());
        const auto recovery_context{
            MakeVerificationContext(genesis, config, recovery)};
        BOOST_REQUIRE(recovery_context);
        BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
            recovery, /*signatures_valid=*/true, recovery_context));
        newest_logical_id = recovery.GetLogicalId(genesis);
        BOOST_REQUIRE(
            store.GetVerifiedRosterAuthorizationBase(source_identity));
    }

    BOOST_CHECK_EQUAL(store.AuthorizationBaseSizeForTesting(),
                      VERIFIED_AUTHORIZATION_BASE_CAPACITY);
    BOOST_REQUIRE(
        store.GetVerifiedRosterAuthorizationBase(source_identity));
    BOOST_REQUIRE(
        store.GetVerifiedRosterAuthorizationBaseByLogicalId(
            newest_logical_id));
    const auto resets{
        store.GetVerifiedRosterResetAuthorizationBasesAbove(
            config.activation_predecessor_height)};
    BOOST_REQUIRE_EQUAL(
        resets.size(), VERIFIED_AUTHORIZATION_BASE_CAPACITY - 1);
    for (std::size_t index{1}; index < resets.size(); ++index) {
        BOOST_CHECK(std::tie(
                        resets[index - 1].metadata.statement.height,
                        resets[index - 1].metadata.logical_id) <
                    std::tie(resets[index].metadata.statement.height,
                             resets[index].metadata.logical_id));
    }
}

BOOST_AUTO_TEST_CASE(
    payment_audit_window_owner_and_base_survive_live_capacity_churn)
{
    const uint256 genesis{NonNullHash(115)};
    const auto config{MakeConfig()};
    const PaymentAuditScheduleConfig schedule_config{
        config.chainlock_schedule, config.btcc_schedule};
    const auto schedule{
        BuildPaymentAuditEpochSchedule(schedule_config, /*epoch=*/3)};
    BOOST_REQUIRE(schedule);
    TestFinalityContext context;
    ChainLockFinalityStore store{genesis, config, context};

    auto live_best{MakeChainLock(
        schedule->seal_height,
        schedule->seal_height -
            config.chainlock_schedule.chainlock_period,
        NonNullHash(schedule->seal_height -
                    config.chainlock_schedule.chainlock_period),
        499'999)};
    auto prepared{store.PreparePersistedCandidate(live_best)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptPersistedVerified(
        *prepared, live_best, /*signatures_valid=*/true));

    std::size_t protected_owners{0};
    std::size_t possible_base_changes{0};
    for (int32_t height{schedule->seal_height};
         height < schedule->carrier_end_height_exclusive;
         ++height) {
        if (IsEligibleChainLockTarget(config.chainlock_schedule, height)) {
            ++protected_owners;
        }
        if (IsBTCCCandidateHeight(config.btcc_schedule, height) &&
            height + static_cast<int32_t>(PAYMENT_AUDIT_RECEIPT_DELAY) <
                schedule->carrier_end_height_exclusive) {
            ++possible_base_changes;
        }
    }
    BOOST_CHECK_EQUAL(protected_owners, 58U);
    BOOST_CHECK_LE(possible_base_changes, 29U);
    BOOST_CHECK_LT(protected_owners + possible_base_changes + 3,
                   VERIFIED_AUTHORIZATION_BASE_CAPACITY);

    for (std::size_t index{0};
         index < VERIFIED_AUTHORIZATION_BASE_CAPACITY - 3;
         ++index) {
        const int32_t height{
            870 + static_cast<int32_t>(index * PQ_CL_PERIOD)};
        const auto filler{MakeChainLock(
            height, height - static_cast<int32_t>(PQ_CL_PERIOD),
            NonNullHash(height - static_cast<int32_t>(PQ_CL_PERIOD)),
            500'000 + index)};
        BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
            filler, /*signatures_valid=*/true,
            MakeVerificationContext(genesis, config, filler)));
    }

    auto base{MakeChainLock(
        schedule->seal_height -
            config.chainlock_schedule.chainlock_period,
        schedule->seal_height -
            2 * config.chainlock_schedule.chainlock_period,
        NonNullHash(schedule->seal_height -
                    2 * config.chainlock_schedule.chainlock_period),
        114)};
    BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
        base, /*signatures_valid=*/true,
        MakeVerificationContext(genesis, config, base)));
    const RosterAuthorizationBaseIdentity base_identity{
        base.statement.height, base.statement.block_hash,
        base.GetLogicalId(genesis)};

    const int32_t owner_height{
        static_cast<int32_t>(config.chainlock_schedule.epoch_blocks) *
        static_cast<int32_t>(schedule->epoch + 2U)};
    BOOST_REQUIRE_GT(owner_height, schedule->seal_height);
    BOOST_REQUIRE_LT(owner_height,
                     schedule->carrier_end_height_exclusive);
    auto owner{MakeChainLock(
        owner_height,
        owner_height - config.chainlock_schedule.chainlock_period,
        NonNullHash(owner_height -
                    config.chainlock_schedule.chainlock_period),
        115)};
    owner.statement.roster_authorization_base = base_identity;
    BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
        owner, /*signatures_valid=*/true,
        MakeVerificationContext(genesis, config, owner)));

    const int32_t churn_height{
        schedule->carrier_end_height_exclusive -
        static_cast<int32_t>(config.chainlock_schedule.chainlock_period)};
    BOOST_REQUIRE_LT(churn_height,
                     schedule->carrier_end_height_exclusive);
    const auto retained{MakeChainLock(
        churn_height, churn_height -
            config.chainlock_schedule.chainlock_period,
        NonNullHash(churn_height -
                    config.chainlock_schedule.chainlock_period),
        520'000)};
    BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
        retained, /*signatures_valid=*/true,
        MakeVerificationContext(genesis, config, retained)));
    BOOST_REQUIRE(store.GetVerifiedRosterAuthorizationBaseByLogicalId(
        owner.GetLogicalId(genesis)));
    BOOST_REQUIRE(store.GetVerifiedRosterAuthorizationBase(base_identity));
    BOOST_CHECK_EQUAL(store.AuthorizationBaseSizeForTesting(),
                      VERIFIED_AUTHORIZATION_BASE_CAPACITY);

    const auto future_authorization{MakeChainLock(
        schedule->carrier_end_height_exclusive +
            config.chainlock_schedule.chainlock_period,
        schedule->carrier_end_height_exclusive,
        NonNullHash(schedule->carrier_end_height_exclusive),
        529'999)};
    BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
        future_authorization, /*signatures_valid=*/true,
        MakeVerificationContext(
            genesis, config, future_authorization)));
    BOOST_REQUIRE(store.GetVerifiedRosterAuthorizationBaseByLogicalId(
        owner.GetLogicalId(genesis)));
    BOOST_REQUIRE(store.GetVerifiedRosterAuthorizationBase(base_identity));

    while (live_best.statement.height <
           schedule->carrier_end_height_exclusive) {
        const auto next_height{NextEligibleChainLockTargetHeight(
            config.chainlock_schedule, live_best.statement.height)};
        BOOST_REQUIRE(next_height);
        BOOST_REQUIRE_LE(*next_height,
                         schedule->carrier_end_height_exclusive);
        auto next{MakeChainLock(
            *next_height, live_best.statement.height,
            live_best.statement.block_hash,
            530'000 + static_cast<uint64_t>(*next_height))};
        auto next_prepared{store.PrepareCandidate(next)};
        BOOST_REQUIRE(next_prepared);
        BOOST_REQUIRE(store.AcceptVerified(
            *next_prepared, next, /*signatures_valid=*/true));
        live_best = std::move(next);
    }
    BOOST_CHECK_EQUAL(live_best.statement.height,
                      schedule->carrier_end_height_exclusive);

    for (std::size_t index{0};
         index < VERIFIED_AUTHORIZATION_BASE_CAPACITY + 4;
         ++index) {
        const auto expired{MakeChainLock(
            schedule->carrier_end_height_exclusive -
                config.chainlock_schedule.chainlock_period,
            schedule->carrier_end_height_exclusive -
                2 * config.chainlock_schedule.chainlock_period,
            NonNullHash(schedule->carrier_end_height_exclusive -
                        2 * config.chainlock_schedule.chainlock_period),
            600'000 + index)};
        BOOST_REQUIRE(store.AcceptVerifiedRosterAuthorizationBase(
            expired, /*signatures_valid=*/true,
            MakeVerificationContext(genesis, config, expired)));
    }
    BOOST_CHECK(!store.GetVerifiedRosterAuthorizationBaseByLogicalId(
        owner.GetLogicalId(genesis)));
    BOOST_CHECK(!store.GetVerifiedRosterAuthorizationBase(base_identity));
    BOOST_CHECK_EQUAL(store.AuthorizationBaseSizeForTesting(),
                      VERIFIED_AUTHORIZATION_BASE_CAPACITY);
}

BOOST_AUTO_TEST_CASE(
    payment_audit_seal_survives_higher_startup_authorization_imports)
{
    const uint256 genesis{NonNullHash(116)};
    const auto config{MakeConfig()};
    const PaymentAuditScheduleConfig schedule_config{
        config.chainlock_schedule, config.btcc_schedule};
    const auto schedule{
        BuildPaymentAuditEpochSchedule(schedule_config, /*epoch=*/3)};
    BOOST_REQUIRE(schedule);
    TestFinalityContext context;
    ChainLockFinalityStore store{genesis, config, context};

    const auto seal{MakeChainLock(
        schedule->seal_height,
        schedule->seal_height -
            config.chainlock_schedule.chainlock_period,
        NonNullHash(schedule->seal_height -
                    config.chainlock_schedule.chainlock_period),
        116)};
    BOOST_REQUIRE(store.AcceptPersistedRosterAuthorizationBase(
        seal, /*signatures_valid=*/true,
        ChainLockStoreTestContextFactory::CreateTrustedPersistence(
            genesis, config.chainlock_schedule, seal.statement)));

    const int32_t later_height{
        schedule->carrier_end_height_exclusive +
        static_cast<int32_t>(
            config.chainlock_schedule.chainlock_period)};
    for (std::size_t index{0};
         index < VERIFIED_AUTHORIZATION_BASE_CAPACITY - 1;
         ++index) {
        const auto retained{MakeChainLock(
            later_height, later_height -
                config.chainlock_schedule.chainlock_period,
            NonNullHash(540'000 + index), 550'000 + index)};
        BOOST_REQUIRE(store.AcceptPersistedRosterAuthorizationBase(
            retained, /*signatures_valid=*/true,
            ChainLockStoreTestContextFactory::CreateTrustedPersistence(
                genesis, config.chainlock_schedule,
                retained.statement)));
    }
    BOOST_REQUIRE(store.GetVerifiedRosterAuthorizationBaseByLogicalId(
        seal.GetLogicalId(genesis)));
    BOOST_CHECK_EQUAL(store.AuthorizationBaseSizeForTesting(),
                      VERIFIED_AUTHORIZATION_BASE_CAPACITY);
}

BOOST_AUTO_TEST_CASE(
    persisted_best_role_keeps_startup_authorization_cache_bounded)
{
    const uint256 genesis{NonNullHash(117)};
    const auto config{MakeConfig()};
    TestFinalityContext context;
    ChainLockFinalityStore store{genesis, config, context};

    std::optional<uint256> oldest_logical_id;
    for (std::size_t index{0};
         index < VERIFIED_AUTHORIZATION_BASE_CAPACITY;
         ++index) {
        const int32_t height{
            870 + static_cast<int32_t>(index * PQ_CL_PERIOD)};
        const auto retained{MakeChainLock(
            height, height - static_cast<int32_t>(PQ_CL_PERIOD),
            NonNullHash(height - static_cast<int32_t>(PQ_CL_PERIOD)),
            560'000 + index)};
        if (!oldest_logical_id) {
            oldest_logical_id = retained.GetLogicalId(genesis);
        }
        BOOST_REQUIRE(store.AcceptPersistedRosterAuthorizationBase(
            retained, /*signatures_valid=*/true,
            ChainLockStoreTestContextFactory::CreateTrustedPersistence(
                genesis, config.chainlock_schedule,
                retained.statement)));
    }
    BOOST_CHECK_EQUAL(store.AuthorizationBaseSizeForTesting(),
                      VERIFIED_AUTHORIZATION_BASE_CAPACITY);

    const auto best{MakeChainLock(
        /*height=*/10'000, /*previous_height=*/9'995,
        NonNullHash(9'995), 570'000)};
    auto prepared{store.PreparePersistedCandidate(best)};
    BOOST_REQUIRE(prepared);
    const auto best_context{
        ChainLockStoreTestContextFactory::CreateTrustedPersistence(
            genesis, config.chainlock_schedule, best.statement)};
    BOOST_REQUIRE(best_context);
    BOOST_REQUIRE(store.AcceptPersistedVerified(
        *prepared, best, /*signatures_valid=*/true,
        /*error=*/nullptr, best_context));

    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == best);
    BOOST_CHECK_EQUAL(store.AuthorizationBaseSizeForTesting(),
                      VERIFIED_AUTHORIZATION_BASE_CAPACITY);
    BOOST_REQUIRE(store.GetVerifiedRosterAuthorizationBaseByLogicalId(
        best.GetLogicalId(genesis)));
    BOOST_REQUIRE(oldest_logical_id);
    BOOST_CHECK(!store.GetVerifiedRosterAuthorizationBaseByLogicalId(
        *oldest_logical_id));
}

BOOST_AUTO_TEST_CASE(persisted_authorization_base_requires_trusted_context)
{
    const uint256 genesis{NonNullHash(113)};
    const auto config{MakeConfig()};
    TestFinalityContext context;
    ChainLockFinalityStore store{genesis, config, context};
    const auto base{MakeChainLock(865, 864, NonNullHash(864), 113)};
    ChainLockFinalityError error{ChainLockFinalityError::NONE};

    BOOST_CHECK(!store.AcceptPersistedRosterAuthorizationBase(
        base, /*signatures_valid=*/true,
        MakeVerificationContext(genesis, config, base), &error));
    BOOST_CHECK(error == ChainLockFinalityError::INVALID_PREPARATION_TOKEN);

    const auto trusted{
        ChainLockStoreTestContextFactory::CreateTrustedPersistence(
            genesis, config.chainlock_schedule, base.statement)};
    BOOST_REQUIRE(trusted);
    BOOST_REQUIRE(store.AcceptPersistedRosterAuthorizationBase(
        base, /*signatures_valid=*/true, trusted, &error));
    BOOST_CHECK(error == ChainLockFinalityError::NONE);
    BOOST_CHECK(!store.GetBest());

    const RosterAuthorizationBaseIdentity identity{
        base.statement.height, base.statement.block_hash,
        base.GetLogicalId(genesis)};
    const auto retained{store.GetVerifiedRosterAuthorizationBase(identity)};
    BOOST_REQUIRE(retained);
    BOOST_CHECK(retained->certificate && *retained->certificate == base);
    BOOST_CHECK(retained->verification_context->Authorization().admission ==
                RosterAuthorizationAdmission::TRUSTED_PERSISTENCE);
}

BOOST_AUTO_TEST_CASE(activation_height_is_not_finality_before_first_winner)
{
    TestFinalityContext context;
    ChainLockFinalityStore store{NonNullHash(1), MakeConfig(), context};
    const uint256 candidate{NonNullHash(859)};

    BOOST_CHECK(!store.HasChainLock(/*height=*/859, candidate));
    BOOST_CHECK(!store.HasConflictingChainLock(
        /*height=*/859, candidate, /*unknown_is_conflict=*/true));
    BOOST_CHECK(!store.HasConflictingChainLock(
        /*height=*/859, candidate, /*unknown_is_conflict=*/false));

    context.accepted_branch.emplace(859, NonNullHash(999));
    BOOST_CHECK(!store.HasChainLock(/*height=*/859, candidate));
    BOOST_CHECK(!store.HasConflictingChainLock(
        /*height=*/859, candidate, /*unknown_is_conflict=*/true));

    const auto first{MakeChainLock(865, 864, NonNullHash(864), 201)};
    auto prepared{store.PrepareCandidate(first)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptVerified(*prepared, first, true));

    context.accepted_branch[859] = candidate;
    BOOST_CHECK(store.HasChainLock(/*height=*/859, candidate));
    BOOST_CHECK(!store.HasConflictingChainLock(
        /*height=*/859, candidate, /*unknown_is_conflict=*/true));
    BOOST_CHECK(!store.HasConflictingChainLock(
        /*height=*/859, candidate, /*unknown_is_conflict=*/false));

    context.accepted_branch[859] = NonNullHash(999);
    BOOST_CHECK(store.HasConflictingChainLock(
        /*height=*/859, candidate, /*unknown_is_conflict=*/true));
    BOOST_CHECK(store.HasConflictingChainLock(
        /*height=*/859, candidate, /*unknown_is_conflict=*/false));
}

BOOST_AUTO_TEST_CASE(invalid_first_witness_does_not_pin_activation_hash)
{
    TestFinalityContext context;
    ChainLockFinalityStore store{NonNullHash(202), MakeConfig(), context};
    const uint256 predecessor_a{NonNullHash(8641)};
    const uint256 predecessor_b{NonNullHash(8642)};
    const auto invalid{MakeChainLock(865, 864, predecessor_a, 202)};

    auto prepared{store.PrepareCandidate(invalid)};
    BOOST_REQUIRE(prepared);
    BOOST_CHECK(!prepared->has_local_chainlock);
    BOOST_CHECK(prepared->predecessor.block_hash == predecessor_a);
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(!store.AcceptVerified(*prepared, invalid, false, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INVALID_SIGNATURES);
    BOOST_CHECK(!store.GetBest());

    const auto winner{MakeChainLock(865, 864, predecessor_b, 203)};
    prepared = store.PrepareCandidate(winner, &error);
    BOOST_REQUIRE(prepared);
    BOOST_CHECK(prepared->predecessor.block_hash == predecessor_b);
    BOOST_REQUIRE(store.AcceptVerified(*prepared, winner, true, &error));
    BOOST_CHECK(error == ChainLockFinalityError::NONE);
    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == winner);
}

BOOST_AUTO_TEST_CASE(first_seen_candidate_does_not_pin_activation_hash)
{
    TestFinalityContext context;
    ChainLockFinalityStore store{NonNullHash(208), MakeConfig(), context};
    const auto branch_a{
        MakeChainLock(865, 864, NonNullHash(8646), 208)};
    const auto branch_b{
        MakeChainLock(865, 864, NonNullHash(8647), 209)};

    auto prepared_a{store.PrepareCandidate(branch_a)};
    auto prepared_b{store.PrepareCandidate(branch_b)};
    BOOST_REQUIRE(prepared_a);
    BOOST_REQUIRE(prepared_b);
    BOOST_CHECK(prepared_a->predecessor.block_hash !=
                prepared_b->predecessor.block_hash);
    BOOST_REQUIRE(store.AcceptVerified(*prepared_b, branch_b, true));

    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(!store.AcceptVerified(*prepared_a, branch_a, true, &error));
    BOOST_CHECK(error == ChainLockFinalityError::CONTEXT_CHANGED);
    BOOST_CHECK(*store.GetBest() == branch_b);
}

BOOST_AUTO_TEST_CASE(first_predecessor_must_be_proven_by_candidate_context)
{
    TestFinalityContext context;
    ChainLockFinalityStore store{NonNullHash(204), MakeConfig(), context};
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    const auto rejected{
        MakeChainLock(865, 864, NonNullHash(8643), 204)};

    context.descendant = false;
    BOOST_CHECK(!store.PrepareCandidate(rejected, &error));
    BOOST_CHECK(error == ChainLockFinalityError::NOT_PREDECESSOR_DESCENDANT);
    BOOST_CHECK(!store.GetBest());

    context.descendant = true;
    const auto winner{MakeChainLock(865, 864, NonNullHash(8644), 205)};
    auto prepared{store.PrepareCandidate(winner, &error)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptVerified(*prepared, winner, true, &error));
    BOOST_CHECK(*store.GetBest() == winner);
}

BOOST_AUTO_TEST_CASE(first_predecessor_requires_nonnull_hash_and_null_cursor)
{
    TestFinalityContext context;
    ChainLockFinalityStore store{NonNullHash(206), MakeConfig(), context};
    ChainLockFinalityError error{ChainLockFinalityError::NONE};

    const auto null_hash{MakeChainLock(865, 864, {}, 206)};
    BOOST_CHECK(!store.PrepareCandidate(null_hash, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INVALID_CHAINLOCK);

    auto cursor_mismatch{
        MakeChainLock(865, 864, NonNullHash(8645), 207)};
    cursor_mismatch.statement.previous_btcc_cursor = MakeCursor(860, 207);
    cursor_mismatch.statement.accepted_btcc_cursor =
        cursor_mismatch.statement.previous_btcc_cursor;
    BOOST_REQUIRE(cursor_mismatch.IsStructurallyValid());
    BOOST_CHECK(!store.PrepareCandidate(cursor_mismatch, &error));
    BOOST_CHECK(error == ChainLockFinalityError::PREDECESSOR_MISMATCH);
    BOOST_CHECK(!store.GetBest());
}

BOOST_AUTO_TEST_CASE(witness_dedup_does_not_suppress_an_alternate_witness)
{
    const uint256 genesis{NonNullHash(2)};
    TestFinalityContext context;
    ChainLockFinalityStore store{genesis, MakeConfig(), context};
    const auto bad_witness{MakeChainLock(865, 864, NonNullHash(864), 3)};
    auto good_witness{bad_witness};
    good_witness.signatures.back().body[2] ^= 1;
    BOOST_REQUIRE(bad_witness.GetLogicalId(genesis) == good_witness.GetLogicalId(genesis));
    BOOST_REQUIRE(bad_witness.GetWitnessId(genesis) != good_witness.GetWitnessId(genesis));

    auto bad_prepared{store.PrepareCandidate(bad_witness)};
    BOOST_REQUIRE(bad_prepared);
    BOOST_CHECK(!store.AcceptVerified(*bad_prepared, bad_witness, false));
    BOOST_CHECK(!store.PrepareCandidate(bad_witness));

    auto good_prepared{store.PrepareCandidate(good_witness)};
    BOOST_REQUIRE(good_prepared);
    BOOST_CHECK(store.AcceptVerified(*good_prepared, good_witness, true));
}

BOOST_AUTO_TEST_CASE(preparation_and_acceptance_fail_closed_on_context_changes)
{
    TestFinalityContext context;
    ChainLockFinalityStore store{NonNullHash(3), MakeConfig(), context};
    const auto chainlock{MakeChainLock(865, 864, NonNullHash(864), 4)};
    ChainLockFinalityError error{ChainLockFinalityError::NONE};

    context.special = false;
    BOOST_CHECK(!store.PrepareCandidate(chainlock, &error));
    BOOST_CHECK(error == ChainLockFinalityError::BLOCK_NOT_FULLY_VALIDATED);

    context.special = true;
    auto prepared{store.PrepareCandidate(chainlock, &error)};
    BOOST_REQUIRE(prepared);
    ++context.generation;
    BOOST_CHECK(!store.AcceptVerified(*prepared, chainlock, true, &error));
    BOOST_CHECK(error == ChainLockFinalityError::CONTEXT_CHANGED);
    BOOST_CHECK(!store.GetBest());
}

BOOST_AUTO_TEST_CASE(durable_accept_failure_leaves_store_unchanged)
{
    const uint256 genesis{NonNullHash(30)};
    const auto config{MakeConfig()};
    TestFinalityContext context;
    bool allow_persistence{false};
    std::size_t callback_count{0};
    RecoveryUniverseCapsulePtr expected_recovery_universe;
    ChainLockFinalityStore store{
        genesis, config, context,
        [&](const FinalChainLock&,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr& recovery_universe) {
            ++callback_count;
            BOOST_CHECK(recovery_universe == expected_recovery_universe);
            return allow_persistence;
        }};
    const auto chainlock{MakeChainLock(865, 864, NonNullHash(864), 30)};
    expected_recovery_universe = RecoveryUniverseFor(
        genesis, chainlock.statement.roster_beacons, 30'000'000);
    BOOST_REQUIRE(expected_recovery_universe);
    ChainLockFinalityError error{ChainLockFinalityError::NONE};

    auto prepared{store.PrepareCandidate(chainlock, &error)};
    BOOST_REQUIRE(prepared);
    const auto verification_context{
        MakeVerificationContext(genesis, config, chainlock)};
    BOOST_CHECK(!store.AcceptVerified(
        *prepared, chainlock, true, &error, verification_context,
        expected_recovery_universe));
    BOOST_CHECK(error == ChainLockFinalityError::PERSISTENCE_FAILURE);
    BOOST_CHECK(!store.GetBest());
    BOOST_CHECK(!store.GetBestForMining());
    BOOST_CHECK(!store.GetBestRecord());
    BOOST_CHECK_EQUAL(store.RecentSizeForTesting(), 0U);
    BOOST_CHECK_EQUAL(callback_count, 1U);

    store.AbandonPrepared(*prepared);
    allow_persistence = true;
    prepared = store.PrepareCandidate(chainlock, &error);
    BOOST_REQUIRE(prepared);
    BOOST_CHECK(store.AcceptVerified(
        *prepared, chainlock, true, &error, verification_context,
        expected_recovery_universe));
    BOOST_CHECK(store.GetBest() && *store.GetBest() == chainlock);
    BOOST_REQUIRE(store.GetBestRecord());
    BOOST_CHECK_EQUAL(store.GetBestRecord()->state_revision, 1U);
    BOOST_CHECK_EQUAL(callback_count, 2U);
}

static void CheckDurableSnapshotPublication(bool catchup)
{
    const uint256 genesis{NonNullHash(30)};
    const auto config{MakeConfig()};
    TestFinalityContext context;
    std::mutex durable_mutex;
    std::optional<FinalChainLockRecordMetadata> durable_state;
    std::promise<bool> durable_written;
    auto durable_written_future{durable_written.get_future()};
    std::promise<void> release_publication;
    auto publication_release{release_publication.get_future()};
    std::atomic_bool publication_paused{false};
    bool callback_reached{false};
    const auto persist = [&](const FinalChainLock& chainlock,
                             const PreparedChainLockContextPtr&, const RecoveryUniverseCapsulePtr&) {
        {
            std::lock_guard lock{durable_mutex};
            durable_state = FinalChainLockRecordMetadata{
                chainlock.GetLogicalId(genesis),
                chainlock.GetWitnessId(genesis), chainlock.statement};
        }
        callback_reached = true;
        publication_paused.store(true);
        durable_written.set_value(true);
        publication_release.wait();
        publication_paused.store(false);
        return true;
    };
    ChainLockFinalityStore store{
        genesis, config, context, persist, {},
        [&](const FinalChainLock& certificate, const std::optional<BTCCCursorReconciliationProof>&,
            const ReceiptArchiveRosterAuthorization*, const PreparedChainLockContextPtr& verified,
            const RecoveryUniverseCapsulePtr& universe) {
            return persist(certificate, verified, universe);
        }};

    std::optional<FinalChainLockRecordMetadata> observed_durable;
    std::size_t snapshot_reads{0};
    const auto read_durable = [&] {
        std::lock_guard lock{durable_mutex};
        observed_durable = durable_state;
        ++snapshot_reads;
    };
    BOOST_CHECK(!store.GetBestRecordWithDurableSnapshot(read_durable));
    BOOST_CHECK(!observed_durable);
    BOOST_CHECK_EQUAL(snapshot_reads, 1U);

    const auto chainlock{catchup ? MakeChainLock(885, 880, NonNullHash(880), 30)
                                 : MakeChainLock(865, 864, NonNullHash(864), 30)};
    const auto recovery_universe{RecoveryUniverseFor(
        genesis, chainlock.statement.roster_beacons, 30'000'000)};
    const auto verification_context{
        MakeVerificationContext(genesis, config, chainlock)};
    const auto prepared{catchup ? store.PrepareCatchupCandidate(chainlock) : store.PrepareCandidate(chainlock)};
    BOOST_REQUIRE(prepared);
    const auto split_read_accepted{store.GetBestRecord()};
    auto acceptance{std::async(std::launch::async, [&] {
        const bool accepted{catchup
            ? store.AcceptCatchupVerified(*prepared, chainlock, true, [] { return true; }, {},
                  nullptr, nullptr, verification_context, recovery_universe)
            : store.AcceptVerified(*prepared, chainlock, true, nullptr, verification_context, recovery_universe)};
        if (!callback_reached) durable_written.set_value(false);
        return accepted;
    })};
    if (!durable_written_future.get()) {
        BOOST_CHECK(acceptance.get());
        return;
    }

    std::optional<FinalChainLockRecordMetadata> split_read_durable;
    {
        std::lock_guard lock{durable_mutex};
        split_read_durable = durable_state;
    }

    std::promise<void> reader_started;
    auto reader_started_future{reader_started.get_future()};
    bool read_during_publication{false};
    auto snapshot{std::async(std::launch::async, [&] {
        reader_started.set_value();
        return store.GetBestRecordWithDurableSnapshot([&] {
            read_during_publication = publication_paused.load();
            read_durable();
        });
    })};
    reader_started_future.wait();
    // The writer owns the store lock while disk is newer than accepted state.
    const bool reader_blocked{
        snapshot.wait_for(std::chrono::seconds{0}) == std::future_status::timeout};
    auto mining_read{std::async(std::launch::async, [&] { return store.GetBestForMining(); })};
    const bool mining_read_ready{mining_read.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    release_publication.set_value();
    const bool accepted{acceptance.get()};
    const auto concurrent_snapshot{snapshot.get()};

    BOOST_REQUIRE(accepted);
    BOOST_CHECK(mining_read_ready);
    BOOST_CHECK(!mining_read.get());
    BOOST_CHECK(store.GetBestForMining() == store.GetBest());
    // Separate reads deterministically straddle the paused disk publication.
    BOOST_CHECK(!split_read_accepted);
    BOOST_REQUIRE(split_read_durable);
    BOOST_CHECK(reader_blocked);
    BOOST_CHECK(!read_during_publication);
    BOOST_REQUIRE(concurrent_snapshot);
    BOOST_REQUIRE(observed_durable);
    BOOST_CHECK(concurrent_snapshot->metadata == *observed_durable);
    BOOST_CHECK(concurrent_snapshot->metadata.statement == chainlock.statement);
    BOOST_CHECK(concurrent_snapshot->verification_context == verification_context);
    BOOST_CHECK_EQUAL(concurrent_snapshot->historical_enforcement, catchup);
    BOOST_CHECK_EQUAL(concurrent_snapshot->state_revision, 1U);
    BOOST_CHECK_EQUAL(snapshot_reads, 2U);

    const auto stable_snapshot{store.GetBestRecordWithDurableSnapshot(read_durable)};
    BOOST_REQUIRE(stable_snapshot);
    BOOST_CHECK(stable_snapshot->metadata == *observed_durable);
    BOOST_CHECK(stable_snapshot->metadata == concurrent_snapshot->metadata);
    BOOST_CHECK_EQUAL(stable_snapshot->state_revision, concurrent_snapshot->state_revision);
    BOOST_CHECK_EQUAL(snapshot_reads, 3U);
    BOOST_REQUIRE(store.GetBestRecord());
    BOOST_CHECK(store.GetBestRecord()->metadata == stable_snapshot->metadata);
}

BOOST_AUTO_TEST_CASE(durable_snapshot_is_coherent_with_accepted_publication)
{
    CheckDurableSnapshotPublication(/*catchup=*/false);
}

BOOST_AUTO_TEST_CASE(catchup_enforcement_provenance_is_coherent_with_publication)
{
    CheckDurableSnapshotPublication(/*catchup=*/true);
}

BOOST_AUTO_TEST_CASE(reset_capability_crosses_only_the_fully_verified_store_seam)
{
    const uint256 genesis{NonNullHash(31)};
    const auto config{MakeConfig()};
    TestFinalityContext context;
    std::size_t ordinary_callbacks{0};
    std::size_t reset_callbacks{0};
    RecoveryUniverseCapsulePtr expected_recovery_universe;
    ChainLockFinalityStore store{
        genesis, config, context,
        [&](const FinalChainLock&,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++ordinary_callbacks;
            return true;
        },
        {}, {}, {}, {},
        [&](const FinalChainLock& chainlock,
            const std::optional<BTCCCursorReconciliationProof>& reconciliation,
            const ReceiptArchiveRosterAuthorization* authorization,
            const PreparedChainLockContextPtr& verification_context,
            const RecoveryUniverseCapsulePtr& recovery_universe,
            const VerifiedRecoveryResetPersistenceCapability&) {
            ++reset_callbacks;
            BOOST_CHECK(chainlock.statement.roster_transition ==
                        RosterAuthorizationTransitionKind::INITIALIZE);
            BOOST_CHECK(!reconciliation);
            BOOST_CHECK(authorization == nullptr);
            BOOST_REQUIRE(verification_context);
            BOOST_CHECK(verification_context->Statement() ==
                        chainlock.statement);
            BOOST_CHECK(recovery_universe == expected_recovery_universe);
            return true;
        }};

    auto rejected{MakeChainLock(865, 864, NonNullHash(864), 31)};
    rejected.statement.roster_transition =
        RosterAuthorizationTransitionKind::INITIALIZE;
    rejected.statement.roster_authorization_base = {};
    rejected.statement.roster_beacons = InitializationWindow(865);
    auto prepared{store.PrepareCandidate(rejected)};
    BOOST_REQUIRE(prepared);
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(!store.AcceptVerified(
        *prepared, rejected, /*signatures_valid=*/false, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INVALID_SIGNATURES);
    BOOST_CHECK_EQUAL(reset_callbacks, 0U);

    auto accepted{MakeChainLock(865, 864, NonNullHash(864), 32)};
    accepted.statement.roster_transition =
        RosterAuthorizationTransitionKind::INITIALIZE;
    accepted.statement.roster_authorization_base = {};
    accepted.statement.roster_beacons = InitializationWindow(865);
    prepared = store.PrepareCandidate(accepted, &error);
    BOOST_REQUIRE(prepared);
    auto wrong_mask_preparation{*prepared};
    wrong_mask_preparation.selected_quorum_mask = 0b1011;
    BOOST_CHECK(!store.AcceptVerified(
        wrong_mask_preparation, accepted, /*signatures_valid=*/true,
        &error, MakeVerificationContext(genesis, config, accepted)));
    BOOST_CHECK(error == ChainLockFinalityError::INVALID_PREPARATION_TOKEN);
    BOOST_CHECK_EQUAL(reset_callbacks, 0U);
    BOOST_CHECK(!store.AcceptVerified(
        *prepared, accepted, /*signatures_valid=*/true, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INVALID_PREPARATION_TOKEN);
    BOOST_CHECK_EQUAL(reset_callbacks, 0U);
    store.AbandonPrepared(*prepared);

    prepared = store.PrepareCandidate(accepted, &error);
    BOOST_REQUIRE(prepared);
    const auto verification_context{
        MakeVerificationContext(genesis, config, accepted)};
    expected_recovery_universe = RecoveryUniverseFor(
        genesis, accepted.statement.roster_beacons, 31'000'000);
    BOOST_REQUIRE(expected_recovery_universe);
    BOOST_REQUIRE(store.AcceptVerified(
        *prepared, accepted, /*signatures_valid=*/true, &error,
        verification_context, expected_recovery_universe));
    BOOST_CHECK_EQUAL(reset_callbacks, 1U);
    BOOST_CHECK_EQUAL(ordinary_callbacks, 0U);
    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == accepted);
}

BOOST_AUTO_TEST_CASE(historical_successor_requires_the_fully_verified_store_seam)
{
    const uint256 genesis{NonNullHash(32)};
    const auto config{MakeConfig()};
    TestFinalityContext context;
    std::size_t ordinary_callbacks{0};
    std::size_t historical_callbacks{0};
    const VerifiedHistoricalSyncSuccessor* expected_proof{nullptr};
    ChainLockFinalityStore store{
        genesis, config, context,
        [&](const FinalChainLock&,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++ordinary_callbacks;
            return true;
        },
        {}, {}, {}, {}, {}, {},
        [&](const FinalChainLock& chainlock,
            const std::optional<BTCCCursorReconciliationProof>& reconciliation,
            const ReceiptArchiveRosterAuthorization* authorization,
            const PreparedChainLockContextPtr& verification_context,
            const RecoveryUniverseCapsulePtr& recovery_universe,
            const VerifiedRecoveryResetPersistenceCapability* reset,
            const VerifiedHistoricalSyncSuccessor& proof,
            bool catchup) {
            ++historical_callbacks;
            BOOST_CHECK(&proof == expected_proof);
            BOOST_CHECK(proof.CandidateLogicalId() ==
                        chainlock.GetLogicalId(genesis));
            BOOST_REQUIRE(verification_context);
            BOOST_CHECK(verification_context->Statement() ==
                        chainlock.statement);
            BOOST_CHECK(!reconciliation);
            BOOST_CHECK(authorization == nullptr);
            BOOST_CHECK(!recovery_universe);
            BOOST_CHECK(reset == nullptr);
            BOOST_CHECK(!catchup);
            return true;
        }};
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    const auto rejected{MakeChainLock(865, 864, NonNullHash(864), 320)};
    const auto rejected_proof{
        ChainLockStoreHistoricalSyncTestAccess::Create(genesis, rejected)};
    auto prepared{store.PrepareCandidate(rejected)};
    BOOST_REQUIRE(prepared);
    BOOST_CHECK(!store.AcceptVerified(
        *prepared, rejected, false, &error,
        MakeVerificationContext(genesis, config, rejected), nullptr,
        &rejected_proof));
    BOOST_CHECK(error == ChainLockFinalityError::INVALID_SIGNATURES);
    BOOST_CHECK_EQUAL(historical_callbacks, 0U);

    const auto candidate{MakeChainLock(865, 864, NonNullHash(864), 321)};
    const auto proof{
        ChainLockStoreHistoricalSyncTestAccess::Create(genesis, candidate)};
    const auto verification_context{
        MakeVerificationContext(genesis, config, candidate)};
    prepared = store.PrepareCandidate(candidate);
    BOOST_REQUIRE(prepared);
    BOOST_CHECK(!store.AcceptVerified(
        *prepared, candidate, true, &error, nullptr, nullptr, &proof));
    BOOST_CHECK(error == ChainLockFinalityError::INVALID_PREPARATION_TOKEN);
    ++context.generation;
    BOOST_CHECK(!store.AcceptVerified(
        *prepared, candidate, true, &error, verification_context, nullptr,
        &proof));
    BOOST_CHECK(error == ChainLockFinalityError::CONTEXT_CHANGED);
    --context.generation;
    BOOST_CHECK_EQUAL(historical_callbacks, 0U);
    BOOST_CHECK(!store.GetBest());

    TestFinalityContext unavailable_context;
    ChainLockFinalityStore unavailable{genesis, config, unavailable_context};
    const auto unavailable_prepared{unavailable.PrepareCandidate(candidate)};
    BOOST_REQUIRE(unavailable_prepared);
    BOOST_CHECK(!unavailable.AcceptVerified(
        *unavailable_prepared, candidate, true, &error,
        verification_context, nullptr, &proof));
    BOOST_CHECK(error == ChainLockFinalityError::INVALID_PREPARATION_TOKEN);
    BOOST_CHECK(!unavailable.GetBest());

    auto initializer{MakeChainLock(865, 864, NonNullHash(864), 322)};
    initializer.statement.roster_transition =
        RosterAuthorizationTransitionKind::INITIALIZE;
    initializer.statement.roster_authorization_base = {};
    initializer.statement.roster_beacons = InitializationWindow(865);
    const auto initializer_proof{
        ChainLockStoreHistoricalSyncTestAccess::Create(genesis, initializer)};
    const auto initializer_prepared{store.PrepareCandidate(initializer)};
    BOOST_REQUIRE(initializer_prepared);
    BOOST_CHECK(!store.AcceptVerified(
        *initializer_prepared, initializer, true, &error,
        MakeVerificationContext(genesis, config, initializer), nullptr,
        &initializer_proof));
    BOOST_CHECK(error == ChainLockFinalityError::INVALID_PREPARATION_TOKEN);
    BOOST_CHECK_EQUAL(historical_callbacks, 0U);

    const auto stale{MakeChainLock(865, 864, NonNullHash(864), 324)};
    const auto stale_proof{
        ChainLockStoreHistoricalSyncTestAccess::Create(genesis, stale)};
    const auto stale_prepared{store.PrepareCandidate(stale)};
    BOOST_REQUIRE(stale_prepared);
    expected_proof = &proof;
    BOOST_REQUIRE(store.AcceptVerified(
        *prepared, candidate, true, &error, verification_context, nullptr,
        &proof));
    BOOST_CHECK_EQUAL(historical_callbacks, 1U);
    BOOST_CHECK_EQUAL(ordinary_callbacks, 0U);

    BOOST_CHECK(!store.AcceptVerified(
        *stale_prepared, stale, true, &error,
        MakeVerificationContext(genesis, config, stale), nullptr, &stale_proof));
    BOOST_CHECK(error == ChainLockFinalityError::CONTEXT_CHANGED);
    BOOST_CHECK_EQUAL(historical_callbacks, 1U);
    const auto next{MakeChainLock(870, 865, candidate.statement.block_hash, 323)};
    prepared = store.PrepareCandidate(next);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptVerified(
        *prepared, next, true, &error,
        MakeVerificationContext(genesis, config, next)));
    BOOST_CHECK_EQUAL(ordinary_callbacks, 1U);
    BOOST_CHECK_EQUAL(historical_callbacks, 1U);
    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == next);
}

BOOST_AUTO_TEST_CASE(historical_successor_preserves_catchup_capabilities_and_retry)
{
    const uint256 genesis{NonNullHash(33)};
    const auto config{MakeConfig()};
    const auto prior{MakeChainLock(865, 864, NonNullHash(864), 330)};
    auto advance{MakeChainLock(870, 865, prior.statement.block_hash, 331)};
    advance.statement.accepted_btcc_cursor =
        BTCCursor{870, advance.statement.block_hash, NonNullHash(33'100)};
    advance.statement.btcc_advance = BTCCAdvance::ADVANCE;
    auto local{MakeChainLock(875, 870, advance.statement.block_hash, 332)};
    local.statement.previous_btcc_cursor = advance.statement.accepted_btcc_cursor;
    local.statement.accepted_btcc_cursor = advance.statement.accepted_btcc_cursor;
    const auto candidate{MakeChainLock(880, 875, local.statement.block_hash, 333)};
    const auto proof{
        ChainLockStoreHistoricalSyncTestAccess::Create(genesis, candidate)};
    const auto verification_context{
        MakeVerificationContext(genesis, config, candidate)};
    const auto recovery_universe{RecoveryUniverseFor(
        genesis, candidate.statement.roster_beacons, 33'000'000)};
    const auto reconciliation{MakeReconciliationProof(local, 333)};
    const ReceiptArchiveRosterAuthorization authorization{
        {local.GetLogicalId(genesis), local.GetWitnessId(genesis),
         local.statement},
        candidate.GetLogicalId(genesis), candidate.GetWitnessId(genesis),
        {prior.GetLogicalId(genesis), prior.GetWitnessId(genesis),
         prior.statement}};
    BOOST_REQUIRE(authorization.IsInternallyConsistent(genesis));
    TestFinalityContext context;
    bool allow_persistence{false};
    bool inside_authorization{false};
    std::size_t historical_callbacks{0};
    ChainLockFinalityStore store{
        genesis, config, context, {}, {}, {}, {}, {}, {}, {},
        [&](const FinalChainLock& accepted,
            const std::optional<BTCCCursorReconciliationProof>& actual_reconciliation,
            const ReceiptArchiveRosterAuthorization* actual_authorization,
            const PreparedChainLockContextPtr& actual_context,
            const RecoveryUniverseCapsulePtr& actual_universe,
            const VerifiedRecoveryResetPersistenceCapability* reset,
            const VerifiedHistoricalSyncSuccessor& actual_proof,
            bool catchup) {
            ++historical_callbacks;
            BOOST_CHECK(inside_authorization);
            BOOST_CHECK(accepted == candidate);
            BOOST_CHECK(actual_reconciliation == reconciliation);
            BOOST_CHECK(actual_authorization == &authorization);
            BOOST_CHECK(actual_context == verification_context);
            BOOST_CHECK(actual_universe == recovery_universe);
            BOOST_CHECK(reset == nullptr);
            BOOST_CHECK(&actual_proof == &proof);
            BOOST_CHECK(catchup);
            return allow_persistence;
        }};
    auto prepared{store.PreparePersistedCandidate(local)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptPersistedVerified(*prepared, local, true));
    context.btcc_cursor_reconciliation = reconciliation;
    prepared = store.PrepareCatchupCandidate(candidate);
    BOOST_REQUIRE(prepared);
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(!store.AcceptCatchupVerified(
        *prepared, candidate, true,
        [&] { ++context.generation; return true; }, {},
        &error, &authorization, verification_context, recovery_universe, &proof));
    BOOST_CHECK(error == ChainLockFinalityError::CONTEXT_CHANGED);
    BOOST_CHECK_EQUAL(historical_callbacks, 0U);
    --context.generation;
    BOOST_CHECK(!store.AcceptCatchupVerified(
        *prepared, candidate, true, [] { return true; },
        [](const std::function<bool()>&, ChainLockFinalityError* callback_error) {
            *callback_error = ChainLockFinalityError::CONTEXT_CHANGED;
            return false;
        },
        &error, &authorization, verification_context, recovery_universe, &proof));
    BOOST_CHECK(error == ChainLockFinalityError::CONTEXT_CHANGED);
    BOOST_CHECK_EQUAL(historical_callbacks, 0U);

    const auto durable_authorization = [&](
        const std::function<bool()>& persist_record, ChainLockFinalityError*) {
        inside_authorization = true;
        const bool persisted{persist_record()};
        inside_authorization = false;
        return persisted;
    };
    BOOST_CHECK(!store.AcceptCatchupVerified(
        *prepared, candidate, true, [] { return true; }, durable_authorization,
        &error, &authorization, verification_context, recovery_universe, &proof));
    BOOST_CHECK(error == ChainLockFinalityError::PERSISTENCE_FAILURE);
    BOOST_CHECK_EQUAL(historical_callbacks, 1U);
    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == local);
    store.AbandonPrepared(*prepared);
    prepared = store.PrepareCatchupCandidate(candidate);
    BOOST_REQUIRE(prepared);
    allow_persistence = true;
    BOOST_REQUIRE(store.AcceptCatchupVerified(
        *prepared, candidate, true, [] { return true; }, durable_authorization,
        &error, &authorization, verification_context, recovery_universe, &proof));
    BOOST_CHECK_EQUAL(historical_callbacks, 2U);
    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == candidate);
}

BOOST_AUTO_TEST_CASE(historical_successor_mints_recover_capability_without_reset_sink)
{
    const uint256 genesis{NonNullHash(34)};
    const auto config{MakeConfig()};
    constexpr uint32_t newest_epoch{7};
    const auto target{CanonicalRosterRecoveryTargetHeight(
        config.chainlock_schedule, config.btcc_schedule, newest_epoch)};
    BOOST_REQUIRE(target);
    const auto prior{MakeChainLock(
        *target - 5, *target - 10, NonNullHash(34'100), 340)};
    const auto predecessor{MakeChainLock(
        *target - 15, *target - 20, NonNullHash(34'200), 342)};
    auto candidate{MakeChainLock(
        *target, prior.statement.height, prior.statement.block_hash, 341)};
    const auto window{MakeRecoveryRosterBeaconWindow(
        prior.statement.roster_beacons.active.recovery_authority_source,
        newest_epoch)};
    BOOST_REQUIRE(window);
    candidate.statement.roster_transition =
        RosterAuthorizationTransitionKind::RECOVER;
    candidate.statement.roster_beacons = *window;
    BOOST_REQUIRE(candidate.IsStructurallyValid());
    const auto proof{
        ChainLockStoreHistoricalSyncTestAccess::Create(genesis, candidate)};
    const auto verification_context{
        MakeVerificationContext(genesis, config, candidate)};
    const ReceiptArchiveRosterAuthorization covering_authorization{
        {prior.GetLogicalId(genesis), prior.GetWitnessId(genesis), prior.statement},
        candidate.GetLogicalId(genesis), candidate.GetWitnessId(genesis),
        {predecessor.GetLogicalId(genesis), predecessor.GetWitnessId(genesis),
         predecessor.statement}};
    BOOST_REQUIRE(covering_authorization.IsInternallyConsistent(genesis));
    for (const unsigned mode : {0U, 1U, 2U}) {
        const bool catchup{mode == 2};
        const auto* expected_authorization{
            mode == 0 ? nullptr : &covering_authorization};
        TestFinalityContext context;
        std::size_t historical_callbacks{0};
        ChainLockFinalityStore store{
            genesis, config, context, {}, {}, {}, {}, {}, {}, {},
            [&](const FinalChainLock& accepted,
                const std::optional<BTCCCursorReconciliationProof>& reconciliation,
                const ReceiptArchiveRosterAuthorization* authorization,
                const PreparedChainLockContextPtr& actual_context,
                const RecoveryUniverseCapsulePtr&,
                const VerifiedRecoveryResetPersistenceCapability* reset,
                const VerifiedHistoricalSyncSuccessor& actual_proof,
                bool actual_catchup) {
                ++historical_callbacks;
                BOOST_CHECK(accepted == candidate);
                BOOST_CHECK(!reconciliation);
                BOOST_CHECK(authorization == expected_authorization);
                BOOST_CHECK(actual_context == verification_context);
                BOOST_CHECK(reset != nullptr);
                BOOST_CHECK(&actual_proof == &proof);
                BOOST_CHECK_EQUAL(actual_catchup, catchup);
                return true;
            }};
        auto prepared{store.PreparePersistedCandidate(prior)};
        BOOST_REQUIRE(prepared);
        BOOST_REQUIRE(store.AcceptPersistedVerified(*prepared, prior, true));
        prepared = catchup ? store.PrepareCatchupCandidate(candidate)
                           : store.PrepareCandidate(candidate);
        BOOST_REQUIRE(prepared);
        BOOST_REQUIRE(catchup
            ? store.AcceptCatchupVerified(
                  *prepared, candidate, true, [] { return true; }, {}, nullptr,
                  expected_authorization, verification_context, nullptr, &proof)
            : expected_authorization != nullptr
                ? store.AcceptVerifiedCoveringReceiptArchive(
                      *prepared, candidate, true, *expected_authorization, nullptr,
                      verification_context, nullptr, &proof)
                : store.AcceptVerified(
                      *prepared, candidate, true, nullptr, verification_context,
                      nullptr, &proof));
        BOOST_CHECK_EQUAL(historical_callbacks, 1U);
        BOOST_REQUIRE(store.GetBest());
        BOOST_CHECK(*store.GetBest() == candidate);
    }
}

BOOST_AUTO_TEST_CASE(precontext_crypto_rejection_is_deduplicated)
{
    TestFinalityContext context;
    const uint256 genesis{NonNullHash(31)};
    ChainLockFinalityStore store{genesis, MakeConfig(), context};
    const auto chainlock{MakeChainLock(865, 864, NonNullHash(864), 31)};
    const uint256 witness_id{chainlock.GetWitnessId(genesis)};

    BOOST_CHECK(!store.AlreadyHaveWitness(witness_id));
    store.RejectWitness(chainlock);
    BOOST_CHECK(store.AlreadyHaveWitness(witness_id));
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(!store.PrepareCatchupCandidate(chainlock, &error));
    BOOST_CHECK(error == ChainLockFinalityError::REJECTED_WITNESS);
}

BOOST_AUTO_TEST_CASE(live_certificates_chain_exactly_and_caches_remain_bounded)
{
    TestFinalityContext context;
    ChainLockFinalityStore store{NonNullHash(4), MakeConfig(2, 2), context};
    auto previous{MakeChainLock(865, 864, NonNullHash(864), 10)};
    auto prepared{store.PrepareCandidate(previous)};
    BOOST_REQUIRE(prepared && store.AcceptVerified(*prepared, previous, true));

    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    const auto fabricated_predecessor{
        MakeChainLock(885, 880, NonNullHash(880), 11)};
    BOOST_CHECK(!store.PrepareCandidate(fabricated_predecessor, &error));
    BOOST_CHECK(error == ChainLockFinalityError::PREDECESSOR_MISMATCH);

    for (int32_t height : {870, 875}) {
        auto next{MakeChainLock(height, previous.statement.height,
                                previous.statement.block_hash, height)};
        next.statement.previous_btcc_cursor =
            previous.statement.accepted_btcc_cursor;
        next.statement.accepted_btcc_cursor = previous.statement.accepted_btcc_cursor;
        prepared = store.PrepareCandidate(next);
        BOOST_REQUIRE(prepared && store.AcceptVerified(*prepared, next, true));
        previous = std::move(next);
    }

    BOOST_CHECK_EQUAL(store.RecentSizeForTesting(), 2U);
    BOOST_CHECK_LE(store.SeenLogicalSizeForTesting(), 2U);
    BOOST_CHECK_LE(store.SeenWitnessSizeForTesting(), 2U);
    BOOST_CHECK(!store.GetByWitness(MakeChainLock(865, 864, NonNullHash(864), 10)
                                        .GetWitnessId(NonNullHash(4))));

    auto wrong_predecessor{
        MakeChainLock(880, previous.statement.height, NonNullHash(123), 20)};
    context.descendant = false;
    BOOST_CHECK(!store.PrepareCandidate(wrong_predecessor));

    auto bad_btcc{MakeChainLock(880, previous.statement.height,
                                previous.statement.block_hash, 21)};
    context.descendant = true;
    context.btcc = false;
    BOOST_CHECK(!store.PrepareCandidate(bad_btcc));
}

BOOST_AUTO_TEST_CASE(all_admissions_require_the_unique_predecessor_successor)
{
    TestFinalityContext context;
    ChainLockFinalityStore store{NonNullHash(400), MakeConfig(), context};
    auto skipped{MakeChainLock(870, 864, NonNullHash(864), 400)};
    ChainLockFinalityError error{ChainLockFinalityError::NONE};

    BOOST_CHECK(!store.PrepareCandidate(skipped, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INELIGIBLE_HEIGHT);
    BOOST_CHECK(!store.PreparePersistedCandidate(skipped, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INELIGIBLE_HEIGHT);
    BOOST_CHECK(!store.PrepareCatchupCandidate(skipped, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INELIGIBLE_HEIGHT);

    skipped.statement.accepted_btcc_cursor = MakeCursor(870, 400);
    skipped.statement.btcc_advance = BTCCAdvance::ADVANCE;
    BOOST_CHECK(!store.PrepareReceiptArchiveCandidate(skipped, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INELIGIBLE_HEIGHT);
    BOOST_CHECK(!store.PreparePresealReceiptCandidate(skipped, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INELIGIBLE_HEIGHT);
}

BOOST_AUTO_TEST_CASE(late_initialization_can_skip_empty_bootstrap_rounds)
{
    auto config{MakeConfig()};
    config.btcc_schedule.candidate_origin = 865;
    TestFinalityContext context;
    ChainLockFinalityStore store{NonNullHash(401), config, context};
    auto initializer{MakeChainLock(2'025, 864, NonNullHash(864), 401)};
    initializer.statement.roster_transition =
        RosterAuthorizationTransitionKind::INITIALIZE;
    initializer.statement.roster_authorization_base = {};
    initializer.statement.roster_beacons = InitializationWindow(2'025);
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(store.PrepareCandidate(initializer, &error));
    // Startup restoration uses a fresh store, without the live admission
    // attempt's witness-deduplication entry.
    ChainLockFinalityStore reopened{NonNullHash(401), config, context};
    BOOST_CHECK(reopened.PreparePersistedCandidate(initializer, &error));

    auto wrong_target{initializer};
    wrong_target.statement.height += 10;
    BOOST_CHECK(!store.PrepareCandidate(wrong_target, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INELIGIBLE_HEIGHT);
    auto wrong_predecessor{initializer};
    wrong_predecessor.statement.previous_chainlock_height = 865;
    BOOST_CHECK(!store.PrepareCandidate(wrong_predecessor, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INELIGIBLE_HEIGHT);
    auto ordinary{initializer};
    ordinary.statement.roster_transition =
        RosterAuthorizationTransitionKind::KEEP;
    ordinary.statement.roster_authorization_base = {
        864, NonNullHash(864), NonNullHash(402)};
    BOOST_CHECK(!store.PrepareCandidate(ordinary, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INELIGIBLE_HEIGHT);
}

BOOST_AUTO_TEST_CASE(persisted_latest_restore_is_separate_from_live_admission)
{
    const uint256 genesis{NonNullHash(40)};
    TestFinalityContext context;
    std::size_t durable_callback_count{0};
    ChainLockFinalityStore store{
        genesis, MakeConfig(), context,
        [&](const FinalChainLock&,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++durable_callback_count;
            return true;
        }};
    auto persisted{MakeChainLock(885, 880, NonNullHash(880), 40)};
    persisted.statement.previous_btcc_cursor = MakeCursor(870, 1);
    persisted.statement.accepted_btcc_cursor =
        persisted.statement.previous_btcc_cursor;

    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(!store.PrepareCandidate(persisted, &error));
    BOOST_CHECK(error == ChainLockFinalityError::PREDECESSOR_MISMATCH);

    auto prepared{store.PreparePersistedCandidate(persisted, &error)};
    BOOST_REQUIRE(prepared);
    BOOST_CHECK(context.last_admission ==
                ChainLockCandidateAdmission::TRUSTED_PERSISTENCE);
    BOOST_CHECK(prepared->admission ==
                ChainLockCandidateAdmission::TRUSTED_PERSISTENCE);
    BOOST_CHECK(!store.AcceptVerified(*prepared, persisted, true, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INVALID_PREPARATION_TOKEN);
    BOOST_REQUIRE(store.AcceptPersistedVerified(
        *prepared, persisted, true, &error));
    BOOST_CHECK(store.GetBest() && *store.GetBest() == persisted);
    BOOST_CHECK_EQUAL(durable_callback_count, 0U);

    const auto second_import{
        MakeChainLock(895, 890, NonNullHash(890), 41)};
    BOOST_CHECK(!store.PreparePersistedCandidate(second_import, &error));
    BOOST_CHECK(error == ChainLockFinalityError::PERSISTED_IMPORT_NOT_EMPTY);
}

BOOST_AUTO_TEST_CASE(catchup_rebases_repeatably_across_missing_predecessors)
{
    const uint256 genesis{NonNullHash(401)};
    const auto config{MakeConfig()};
    TestFinalityContext context;
    std::size_t catchup_writes{0};
    std::size_t catchup_pre_durable_calls{0};
    std::size_t null_covering_authorizations{0};
    bool require_covering_authorization{false};
    std::optional<ReceiptArchiveRosterAuthorization>
        observed_covering_authorization;
    ChainLockFinalityStore store{
        genesis, config, context, {}, {},
        [&](const FinalChainLock&,
            const std::optional<BTCCCursorReconciliationProof>&,
            const ReceiptArchiveRosterAuthorization* authorization,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++catchup_writes;
            if (authorization == nullptr) {
                ++null_covering_authorizations;
                return !require_covering_authorization;
            }
            observed_covering_authorization = *authorization;
            return true;
        }};

    const auto local{MakeChainLock(865, 864, NonNullHash(864), 401)};
    auto prepared{store.PrepareCandidate(local)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptVerified(*prepared, local, true));

    // The current certificate C names its actual immediate predecessor P=880,
    // which this node missed. LIVE correctly rejects it; CATCHUP may bridge the
    // gap only after the integration proves both local S=865 and P are active
    // ancestors and recomputes the exact receipt state.
    const auto first_rebase{MakeChainLock(885, 880, NonNullHash(880), 402)};
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(!store.PrepareCandidate(first_rebase, &error));
    BOOST_CHECK(error == ChainLockFinalityError::PREDECESSOR_MISMATCH);
    prepared = store.PrepareCatchupCandidate(first_rebase, &error);
    BOOST_REQUIRE(prepared);
    BOOST_CHECK(context.last_admission == ChainLockCandidateAdmission::CATCHUP);
    BOOST_REQUIRE(store.AcceptCatchupVerified(
        *prepared, first_rebase, true,
        [&] {
            ++catchup_pre_durable_calls;
            return true;
        },
        {}, &error, nullptr,
        MakeVerificationContext(genesis, config, first_rebase)));
    BOOST_CHECK_EQUAL(catchup_writes, 1U);
    BOOST_CHECK_EQUAL(catchup_pre_durable_calls, 1U);
    BOOST_CHECK_EQUAL(null_covering_authorizations, 1U);
    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == first_rebase);

    // Exact chaining resumes through LIVE after the rebase.
    const auto exact{MakeChainLock(
        890, first_rebase.statement.height,
        first_rebase.statement.block_hash, 403)};
    prepared = store.PrepareCandidate(exact, &error);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptVerified(*prepared, exact, true, &error));

    // A later outage may require another authenticated gap rebase; the audit
    // marker is not a one-shot liveness fuse.
    const auto second_rebase{MakeChainLock(915, 910, NonNullHash(910), 404)};
    const ReceiptArchiveRosterAuthorization authorization{
        FinalChainLockRecordMetadata{
            first_rebase.GetLogicalId(genesis),
            first_rebase.GetWitnessId(genesis), first_rebase.statement},
        exact.GetLogicalId(genesis), exact.GetWitnessId(genesis),
        FinalChainLockRecordMetadata{
            local.GetLogicalId(genesis), local.GetWitnessId(genesis),
            local.statement}};
    BOOST_REQUIRE(authorization.IsInternallyConsistent(genesis));

    auto malformed_authorization{authorization};
    malformed_authorization.owner.logical_id = NonNullHash(405);
    prepared = store.PrepareCatchupCandidate(second_rebase, &error);
    BOOST_REQUIRE(prepared);
    BOOST_CHECK(!store.AcceptCatchupVerified(
        *prepared, second_rebase, true,
        [&] {
            ++catchup_pre_durable_calls;
            return true;
        },
        {}, &error, &malformed_authorization,
        MakeVerificationContext(genesis, config, second_rebase)));
    BOOST_CHECK(error == ChainLockFinalityError::INVALID_PREPARATION_TOKEN);
    BOOST_CHECK_EQUAL(catchup_writes, 1U);
    BOOST_CHECK_EQUAL(catchup_pre_durable_calls, 1U);
    BOOST_CHECK(*store.GetBest() == exact);
    store.AbandonPrepared(*prepared);

    require_covering_authorization = true;
    prepared = store.PrepareCatchupCandidate(second_rebase, &error);
    BOOST_REQUIRE(prepared);
    BOOST_CHECK(!store.AcceptCatchupVerified(
        *prepared, second_rebase, true,
        [&] {
            ++catchup_pre_durable_calls;
            return true;
        },
        {}, &error, nullptr,
        MakeVerificationContext(genesis, config, second_rebase)));
    BOOST_CHECK(error == ChainLockFinalityError::PERSISTENCE_FAILURE);
    BOOST_CHECK_EQUAL(catchup_writes, 2U);
    BOOST_CHECK_EQUAL(catchup_pre_durable_calls, 2U);
    BOOST_CHECK_EQUAL(null_covering_authorizations, 2U);
    BOOST_CHECK(*store.GetBest() == exact);
    store.AbandonPrepared(*prepared);

    prepared = store.PrepareCatchupCandidate(second_rebase, &error);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptCatchupVerified(
        *prepared, second_rebase, true,
        [&] {
            ++catchup_pre_durable_calls;
            return true;
        },
        {}, &error, &authorization,
        MakeVerificationContext(genesis, config, second_rebase)));
    BOOST_CHECK_EQUAL(catchup_writes, 3U);
    BOOST_CHECK_EQUAL(catchup_pre_durable_calls, 3U);
    BOOST_REQUIRE(observed_covering_authorization);
    BOOST_CHECK(*observed_covering_authorization == authorization);
    BOOST_CHECK(*store.GetBest() == second_rebase);

    const auto predecessor_before_local{
        MakeChainLock(905, 900, NonNullHash(900), 405)};
    BOOST_CHECK(!store.PrepareCatchupCandidate(
        predecessor_before_local, &error));
    BOOST_CHECK(error == ChainLockFinalityError::PREDECESSOR_MISMATCH);
}

BOOST_AUTO_TEST_CASE(
    first_winner_can_be_current_catchup_after_multiple_missed_rounds)
{
    const uint256 genesis{NonNullHash(406)};
    const auto config{MakeConfig()};
    const auto window{CurrentChainLockSigningWindow(
        config.chainlock_schedule, config.activation_predecessor_height,
        /*tip_height=*/885)};
    BOOST_REQUIRE(window);
    // Targets 865, 870, and 875 elapsed without a durable certificate. The
    // live scheduler must move to target 880 instead of waiting on 865.
    BOOST_CHECK_EQUAL(window->target_height, 880);
    BOOST_CHECK_EQUAL(window->declared_predecessor_height, 875);

    TestFinalityContext context;
    std::size_t live_writes{0};
    std::size_t catchup_writes{0};
    std::size_t pre_durable_calls{0};
    ChainLockFinalityStore store{
        genesis, config, context,
        [&](const FinalChainLock&,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++live_writes;
            return true;
        },
        {},
        [&](const FinalChainLock&,
            const std::optional<BTCCCursorReconciliationProof>&,
            const ReceiptArchiveRosterAuthorization*,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++catchup_writes;
            return true;
        }};

    const auto recovered{MakeChainLock(
        window->target_height, window->declared_predecessor_height,
        NonNullHash(window->declared_predecessor_height), 406)};
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(!store.PrepareCandidate(recovered, &error));
    BOOST_CHECK(error == ChainLockFinalityError::PREDECESSOR_MISMATCH);

    auto prepared{store.PrepareCatchupCandidate(recovered, &error)};
    BOOST_REQUIRE(prepared);
    BOOST_CHECK(!prepared->has_local_chainlock);
    BOOST_CHECK(prepared->admission == ChainLockCandidateAdmission::CATCHUP);
    BOOST_CHECK(context.last_admission == ChainLockCandidateAdmission::CATCHUP);
    BOOST_REQUIRE(store.AcceptCatchupVerified(
        *prepared, recovered, /*signatures_valid=*/true,
        [&] {
            ++pre_durable_calls;
            return true;
        },
        {}, &error, nullptr,
        MakeVerificationContext(genesis, config, recovered)));
    BOOST_CHECK(error == ChainLockFinalityError::NONE);
    BOOST_CHECK_EQUAL(pre_durable_calls, 1U);
    BOOST_CHECK_EQUAL(catchup_writes, 1U);
    BOOST_CHECK_EQUAL(live_writes, 0U);
    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == recovered);

    // Once the gap is durably rebased, the immediately following target uses
    // the recovered certificate as its exact predecessor and returns to LIVE.
    const auto next_height{NextEligibleChainLockTargetHeight(
        config.chainlock_schedule, recovered.statement.height)};
    BOOST_REQUIRE(next_height);
    const auto next{MakeChainLock(
        *next_height, recovered.statement.height,
        recovered.statement.block_hash, 407)};
    prepared = store.PrepareCandidate(next, &error);
    BOOST_REQUIRE(prepared);
    BOOST_CHECK(prepared->has_local_chainlock);
    BOOST_CHECK(prepared->predecessor.height == recovered.statement.height);
    BOOST_CHECK(prepared->predecessor.block_hash ==
                recovered.statement.block_hash);
    BOOST_CHECK(prepared->admission == ChainLockCandidateAdmission::LIVE);
    BOOST_CHECK(context.last_admission == ChainLockCandidateAdmission::LIVE);
    BOOST_REQUIRE(store.AcceptVerified(
        *prepared, next, /*signatures_valid=*/true, &error,
        MakeVerificationContext(genesis, config, next)));
    BOOST_CHECK(error == ChainLockFinalityError::NONE);
    BOOST_CHECK_EQUAL(catchup_writes, 1U);
    BOOST_CHECK_EQUAL(live_writes, 1U);
    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == next);
}

BOOST_AUTO_TEST_CASE(
    current_catchup_may_reconcile_a_cursor_view_but_never_regress_durable_state)
{
    const uint256 genesis{NonNullHash(420)};
    const auto config{MakeConfig()};
    TestFinalityContext context;
    std::size_t catchup_writes{0};
    ChainLockFinalityStore store{
        genesis, config, context, {}, {},
        [&](const FinalChainLock&,
            const std::optional<BTCCCursorReconciliationProof>&,
            const ReceiptArchiveRosterAuthorization*,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++catchup_writes;
            return true;
        }};

    const BTCCursor durable_cursor{MakeCursor(870, 420)};
    const BTCCReceiptState durable_receipt{
        durable_cursor, NonNullHash(421), 870, 880};
    const PaymentAuditReceiptState durable_payment{
        MakePaymentAuditReceiptState(870, 1, 422)};
    const uint256 durable_probation{NonNullHash(423)};

    auto local{MakeChainLock(875, 870, NonNullHash(870), 424)};
    local.statement.previous_btcc_cursor = durable_cursor;
    local.statement.accepted_btcc_cursor = durable_cursor;
    local.statement.btcc_receipt_state = durable_receipt;
    local.statement.payment_audit_receipt_state = durable_payment;
    local.statement.payment_probation_state_hash = durable_probation;
    auto prepared{store.PreparePersistedCandidate(local)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptPersistedVerified(*prepared, local, true));

    const BTCCursor alternate_previous{MakeCursor(865, 425)};
    const BTCCursor advanced_cursor{MakeCursor(880, 426)};
    const auto make_recovery = [&](uint64_t salt) {
        auto candidate{MakeChainLock(
            880, local.statement.height, local.statement.block_hash, salt)};
        candidate.statement.previous_btcc_cursor = alternate_previous;
        candidate.statement.accepted_btcc_cursor = advanced_cursor;
        candidate.statement.btcc_advance = BTCCAdvance::ADVANCE;
        candidate.statement.btcc_receipt_state = durable_receipt;
        candidate.statement.payment_audit_receipt_state = durable_payment;
        candidate.statement.payment_probation_state_hash =
            durable_probation;
        return candidate;
    };

    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    const auto recovery{make_recovery(427)};
    BOOST_CHECK(!store.PrepareCandidate(recovery, &error));
    BOOST_CHECK(error == ChainLockFinalityError::PREDECESSOR_MISMATCH);

    auto regressed_cursor{make_recovery(428)};
    regressed_cursor.statement.accepted_btcc_cursor = alternate_previous;
    regressed_cursor.statement.btcc_advance = BTCCAdvance::KEEP;
    regressed_cursor.statement.btcc_receipt_state = {};
    BOOST_CHECK(!store.PrepareCatchupCandidate(regressed_cursor, &error));
    BOOST_CHECK(error == ChainLockFinalityError::PREDECESSOR_MISMATCH);

    auto regressed_receipt{make_recovery(429)};
    regressed_receipt.statement.btcc_receipt_state = {};
    BOOST_CHECK(!store.PrepareCatchupCandidate(regressed_receipt, &error));
    BOOST_CHECK(error == ChainLockFinalityError::PREDECESSOR_MISMATCH);

    auto regressed_payment{make_recovery(430)};
    regressed_payment.statement.payment_audit_receipt_state = {};
    BOOST_CHECK(!store.PrepareCatchupCandidate(regressed_payment, &error));
    BOOST_CHECK(error == ChainLockFinalityError::PREDECESSOR_MISMATCH);

    auto changed_probation{make_recovery(431)};
    changed_probation.statement.payment_probation_state_hash =
        NonNullHash(432);
    BOOST_CHECK(!store.PrepareCatchupCandidate(changed_probation, &error));
    BOOST_CHECK(error == ChainLockFinalityError::PREDECESSOR_MISMATCH);

    prepared = store.PrepareCatchupCandidate(recovery, &error);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptCatchupVerified(
        *prepared, recovery, true, [] { return true; }, {}, &error,
        nullptr, MakeVerificationContext(genesis, config, recovery)));
    BOOST_CHECK_EQUAL(catchup_writes, 1U);
    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == recovery);
}

BOOST_AUTO_TEST_CASE(
    candidate_bound_null_carrier_reconciles_heterogeneous_durable_views)
{
    const uint256 genesis{NonNullHash(433)};
    const auto config{MakeConfig()};
    TestFinalityContext ahead_context;
    TestFinalityContext caught_up_context;
    TestFinalityContext behind_context;
    bool ahead_reconciliation{false};
    bool caught_up_reconciliation{false};
    bool behind_reconciliation{true};
    ChainLockFinalityStore ahead{
        genesis, config, ahead_context, {}, {},
        [&](const FinalChainLock&,
            const std::optional<BTCCCursorReconciliationProof>& reconciliation,
            const ReceiptArchiveRosterAuthorization*,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ahead_reconciliation = reconciliation.has_value();
            return true;
        }};
    ChainLockFinalityStore caught_up{
        genesis, config, caught_up_context, {}, {},
        [&](const FinalChainLock&,
            const std::optional<BTCCCursorReconciliationProof>& reconciliation,
            const ReceiptArchiveRosterAuthorization*,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            caught_up_reconciliation = reconciliation.has_value();
            return true;
        }};
    ChainLockFinalityStore behind{
        genesis, config, behind_context, {}, {},
        [&](const FinalChainLock&,
            const std::optional<BTCCCursorReconciliationProof>& reconciliation,
            const ReceiptArchiveRosterAuthorization*,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            behind_reconciliation = reconciliation.has_value();
            return true;
        }};

    const auto prior{MakeChainLock(865, 864, NonNullHash(864), 433)};
    for (ChainLockFinalityStore* store : {&ahead, &caught_up, &behind}) {
        auto prepared{store->PrepareCandidate(prior)};
        BOOST_REQUIRE(prepared);
        BOOST_REQUIRE(store->AcceptVerified(*prepared, prior, true));
    }

    auto advance{MakeChainLock(870, 865, prior.statement.block_hash, 434)};
    advance.statement.accepted_btcc_cursor =
        BTCCursor{870, advance.statement.block_hash, NonNullHash(43'400)};
    advance.statement.btcc_advance = BTCCAdvance::ADVANCE;
    auto prepared{ahead.PrepareCandidate(advance)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(ahead.AcceptVerified(*prepared, advance, true));
    BOOST_REQUIRE(ahead.GetUnsealedBTCC());

    // H+5 does not commit to H+10's carrier and cannot use a descendant tip's
    // null receipt as authority to roll back the durable ADVANCE.
    const auto premature{
        MakeChainLock(875, 870, advance.statement.block_hash, 435)};
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(!ahead.PrepareCatchupCandidate(premature, &error));
    BOOST_CHECK(error == ChainLockFinalityError::PREDECESSOR_MISMATCH);

    // A normal T+5 KEEP carries C forward before C's carrier exists. A node
    // that catches up directly to this certificate has the same durable gap
    // without retaining the original ADVANCE as an unsealed archive row.
    auto keep{MakeChainLock(875, 870, advance.statement.block_hash, 435)};
    keep.statement.previous_btcc_cursor =
        advance.statement.accepted_btcc_cursor;
    keep.statement.accepted_btcc_cursor =
        advance.statement.accepted_btcc_cursor;
    prepared = ahead.PrepareCandidate(keep, &error);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(ahead.AcceptVerified(*prepared, keep, true, &error));
    BOOST_REQUIRE(ahead.GetUnsealedBTCC());

    prepared = caught_up.PrepareCatchupCandidate(keep, &error);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(caught_up.AcceptCatchupVerified(
        *prepared, keep, true, [] { return true; }, {}, &error, nullptr,
        MakeVerificationContext(genesis, config, keep)));
    BOOST_CHECK(!caught_up.GetUnsealedBTCC());
    BOOST_CHECK(!caught_up_reconciliation);

    // H+10's target hash binds its own null carrier. Both the node that saw
    // ADVANCE(H) and the node that did not can therefore install one exact
    // KEEP(O) current winner. The chain integration must explicitly attest
    // that null-carrier proof before storage will authorize the regression.
    const auto recovery{
        MakeChainLock(880, 875, keep.statement.block_hash, 436)};
    prepared = ahead.PrepareCatchupCandidate(recovery, &error);
    BOOST_REQUIRE(prepared);
    BOOST_CHECK(!ahead.AcceptCatchupVerified(
        *prepared, recovery, true, [] { return true; }, {}, &error,
        nullptr, MakeVerificationContext(genesis, config, recovery)));
    BOOST_CHECK(error == ChainLockFinalityError::CONTEXT_CHANGED);
    ahead.AbandonPrepared(*prepared);

    const auto proof{MakeReconciliationProof(keep, 436)};
    BOOST_REQUIRE(proof.IsStructurallyValid());
    ahead_context.btcc_cursor_reconciliation = proof;
    prepared = ahead.PrepareCatchupCandidate(recovery, &error);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(ahead.AcceptCatchupVerified(
        *prepared, recovery, true, [] { return true; }, {}, &error,
        nullptr, MakeVerificationContext(genesis, config, recovery)));
    BOOST_CHECK(ahead_reconciliation);
    BOOST_CHECK(!ahead.GetUnsealedBTCC());

    caught_up_context.btcc_cursor_reconciliation = proof;
    prepared = caught_up.PrepareCatchupCandidate(recovery, &error);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(caught_up.AcceptCatchupVerified(
        *prepared, recovery, true, [] { return true; }, {}, &error,
        nullptr, MakeVerificationContext(genesis, config, recovery)));
    BOOST_CHECK(caught_up_reconciliation);
    BOOST_CHECK(!caught_up.GetUnsealedBTCC());

    prepared = behind.PrepareCatchupCandidate(recovery, &error);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(behind.AcceptCatchupVerified(
        *prepared, recovery, true, [] { return true; }, {}, &error,
        nullptr, MakeVerificationContext(genesis, config, recovery)));
    BOOST_CHECK(!behind_reconciliation);
    BOOST_REQUIRE(ahead.GetBest());
    BOOST_REQUIRE(caught_up.GetBest());
    BOOST_REQUIRE(behind.GetBest());
    BOOST_CHECK(*ahead.GetBest() == recovery);
    BOOST_CHECK(*caught_up.GetBest() == recovery);
    BOOST_CHECK(*behind.GetBest() == recovery);
}

BOOST_AUTO_TEST_CASE(first_receipt_cursor_proof_cannot_bypass_verified_import)
{
    const uint256 genesis{NonNullHash(440)};
    auto config{MakeConfig()};
    config.btcc_schedule.candidate_origin = 865;
    auto durable{MakeChainLock(2'025, 864, NonNullHash(864), 440)};
    durable.statement.roster_transition = RosterAuthorizationTransitionKind::INITIALIZE;
    durable.statement.roster_authorization_base = {};
    durable.statement.roster_beacons = InitializationWindow(2'025);
    durable.statement.accepted_btcc_cursor = {
        2'025, durable.statement.block_hash, NonNullHash(441)};
    durable.statement.btcc_advance = BTCCAdvance::ADVANCE;
    BOOST_REQUIRE(durable.IsStructurallyValid());
    const BTCCursor first_cursor{865, NonNullHash(442), NonNullHash(443)};
    auto candidate{MakeChainLock(3'175, 3'170, NonNullHash(3170), 444)};
    candidate.statement.roster_transition = RosterAuthorizationTransitionKind::RECOVER;
    candidate.statement.roster_authorization_base = {
        865, first_cursor.sys_hash, NonNullHash(445)};
    const auto recovered{MakeRecoveryRosterBeaconWindow(
        durable.statement.roster_beacons.active.recovery_authority_source, 11)};
    BOOST_REQUIRE(recovered);
    candidate.statement.roster_beacons = *recovered;
    candidate.statement.previous_btcc_cursor = first_cursor;
    candidate.statement.accepted_btcc_cursor = first_cursor;
    candidate.statement.btcc_receipt_state = {
        first_cursor, NonNullHash(446), 865, 2'035};
    BOOST_REQUIRE(candidate.IsStructurallyValid());
    BTCCCursorReconciliationProof proof;
    proof.carrier_height = 2'035;
    proof.carrier_hash = NonNullHash(447);
    proof.carrier_parent_hash = NonNullHash(448);
    proof.skipped_cursor = durable.statement.accepted_btcc_cursor;
    proof.current_receipt_state = candidate.statement.btcc_receipt_state;
    proof.receipt_logical_id = candidate.statement.roster_authorization_base.logical_id;
    BOOST_REQUIRE(proof.IsStructurallyValid());
    BOOST_REQUIRE(IsBTCCCursorReconciliationProof(durable, candidate, proof, config));

    for (unsigned mutation{0}; mutation < 11; ++mutation) {
        BOOST_TEST_CONTEXT("first receipt cursor transition mutation=" << mutation) {
            auto wrong_durable{durable};
            auto wrong_candidate{candidate};
            auto wrong_proof{proof};
            if (mutation == 0) wrong_durable.statement.roster_transition = RosterAuthorizationTransitionKind::KEEP;
            if (mutation == 1) wrong_durable.statement.btcc_receipt_state = candidate.statement.btcc_receipt_state;
            if (mutation == 2) wrong_candidate.statement.roster_transition = RosterAuthorizationTransitionKind::KEEP;
            if (mutation == 3) wrong_candidate.statement.btcc_advance = BTCCAdvance::ADVANCE;
            if (mutation == 4) wrong_candidate.statement.height = 2'025;
            if (mutation == 5) wrong_candidate.statement.previous_chainlock_height = 2'020;
            if (mutation == 6) wrong_candidate.statement.height += 10;
            if (mutation == 7) wrong_candidate.statement.previous_btcc_cursor.btc_hash = NonNullHash(449);
            if (mutation == 8) wrong_proof.receipt_logical_id = NonNullHash(450);
            if (mutation == 9) wrong_proof.previous_receipt_state = wrong_proof.current_receipt_state;
            if (mutation == 10) wrong_proof.carrier_height++;
            BOOST_CHECK(!IsBTCCCursorReconciliationProof(
                wrong_durable, wrong_candidate, wrong_proof, config));
        }
    }

    TestFinalityContext context;
    ChainLockFinalityStore store{genesis, config, context};
    auto prepared{store.PreparePersistedCandidate(durable)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptPersistedVerified(*prepared, durable, true));
    context.btcc_cursor_reconciliation = proof;
    prepared = store.PrepareCatchupCandidate(candidate);
    BOOST_REQUIRE(prepared);
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(!store.AcceptCatchupVerified(
        *prepared, candidate, true, [] { return true; }, {}, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INVALID_PREPARATION_TOKEN);
    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == durable);
}

BOOST_AUTO_TEST_CASE(catchup_rechecks_context_after_index_durability_hook)
{
    TestFinalityContext context;
    ChainLockFinalityStore store{NonNullHash(406), MakeConfig(), context};
    const auto candidate{MakeChainLock(885, 880, NonNullHash(880), 406)};
    auto prepared{store.PrepareCatchupCandidate(candidate)};
    BOOST_REQUIRE(prepared);

    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(!store.AcceptCatchupVerified(
        *prepared, candidate, true,
        [&] {
            // Model an active-tip/context change at the index-fsync seam. The
            // production handler additionally holds m_chainstate_mutex here.
            ++context.generation;
            return true;
        },
        {},
        &error));
    BOOST_CHECK(error == ChainLockFinalityError::CONTEXT_CHANGED);
    BOOST_CHECK(!store.GetBest());
}

BOOST_AUTO_TEST_CASE(historical_durable_authorization_is_the_fsync_seam)
{
    const uint256 genesis{NonNullHash(407)};
    const auto config{MakeConfig()};
    TestFinalityContext context;
    std::size_t durable_writes{0};
    ChainLockFinalityStore store{
        genesis, config, context, {}, {},
        [&](const FinalChainLock&,
            const std::optional<BTCCCursorReconciliationProof>&,
            const ReceiptArchiveRosterAuthorization*,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++durable_writes;
            return true;
        }};
    const auto candidate{MakeChainLock(885, 880, NonNullHash(880), 407)};
    auto prepared{store.PrepareCatchupCandidate(candidate)};
    BOOST_REQUIRE(prepared);

    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    bool authorization_called{false};
    BOOST_CHECK(!store.AcceptCatchupVerified(
        *prepared, candidate, true, [] { return true; },
        [&](const std::function<bool()>&,
            ChainLockFinalityError* callback_error) {
            authorization_called = true;
            BOOST_CHECK_EQUAL(durable_writes, 0U);
            if (callback_error != nullptr) {
                *callback_error = ChainLockFinalityError::CONTEXT_CHANGED;
            }
            return false;
        },
        &error, nullptr,
        MakeVerificationContext(genesis, config, candidate)));
    BOOST_CHECK(authorization_called);
    BOOST_CHECK(error == ChainLockFinalityError::CONTEXT_CHANGED);
    BOOST_CHECK_EQUAL(durable_writes, 0U);
    BOOST_CHECK(!store.GetBest());

    TestFinalityContext success_context;
    ChainLockFinalityStore success_store{
        genesis, config, success_context, {}, {},
        [&](const FinalChainLock&,
            const std::optional<BTCCCursorReconciliationProof>&,
            const ReceiptArchiveRosterAuthorization*,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++durable_writes;
            return true;
        }};
    prepared = success_store.PrepareCatchupCandidate(candidate);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(success_store.AcceptCatchupVerified(
        *prepared, candidate, true, [] { return true; },
        [&](const std::function<bool()>& persist_record,
            ChainLockFinalityError*) {
            BOOST_CHECK_EQUAL(durable_writes, 0U);
            const bool persisted{persist_record()};
            BOOST_CHECK_EQUAL(durable_writes, 1U);
            return persisted;
        },
        &error, nullptr,
        MakeVerificationContext(genesis, config, candidate)));
    BOOST_REQUIRE(success_store.GetBest());
    BOOST_CHECK(*success_store.GetBest() == candidate);
}

BOOST_AUTO_TEST_CASE(
    authorization_base_durable_guard_precedes_fsync_and_publication)
{
    const uint256 genesis{NonNullHash(4'071)};
    const auto config{MakeConfig()};
    const auto candidate{MakeChainLock(
        885, 880, NonNullHash(880), 4'071)};
    const auto verification_context{
        MakeVerificationContext(genesis, config, candidate)};
    BOOST_REQUIRE(verification_context);

    TestFinalityContext unavailable_context;
    ChainLockFinalityStore unavailable{
        genesis, config, unavailable_context};
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    bool unavailable_guard_called{false};
    BOOST_CHECK(!unavailable.AcceptVerifiedRosterAuthorizationBase(
        candidate, /*signatures_valid=*/true, verification_context,
        &error, /*recovery_universe=*/nullptr,
        [&](const std::function<bool()>&,
            ChainLockFinalityError*) {
            unavailable_guard_called = true;
            return true;
        }));
    BOOST_CHECK(!unavailable_guard_called);
    BOOST_CHECK(error == ChainLockFinalityError::PERSISTENCE_FAILURE);

    TestFinalityContext rejected_context;
    std::size_t durable_writes{0};
    ChainLockFinalityStore rejected{
        genesis, config, rejected_context, {}, {}, {}, {}, {}, {},
        [&](const FinalChainLock&,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++durable_writes;
            return true;
        }};
    error = ChainLockFinalityError::NONE;
    bool authorization_called{false};
    BOOST_CHECK(!rejected.AcceptVerifiedRosterAuthorizationBase(
        candidate, /*signatures_valid=*/true, verification_context,
        &error, /*recovery_universe=*/nullptr,
        [&](const std::function<bool()>&,
            ChainLockFinalityError* callback_error) {
            authorization_called = true;
            BOOST_CHECK_EQUAL(durable_writes, 0U);
            if (callback_error != nullptr) {
                *callback_error = ChainLockFinalityError::CONTEXT_CHANGED;
            }
            return false;
        }));
    BOOST_CHECK(authorization_called);
    BOOST_CHECK(error == ChainLockFinalityError::CONTEXT_CHANGED);
    BOOST_CHECK_EQUAL(durable_writes, 0U);
    BOOST_CHECK(!rejected.GetServableByLogicalId(
        candidate.GetLogicalId(genesis)));

    TestFinalityContext accepted_context;
    ChainLockFinalityStore accepted{
        genesis, config, accepted_context, {}, {}, {}, {}, {}, {},
        [&](const FinalChainLock&,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++durable_writes;
            return true;
        }};
    BOOST_REQUIRE(accepted.AcceptVerifiedRosterAuthorizationBase(
        candidate, /*signatures_valid=*/true, verification_context,
        &error, /*recovery_universe=*/nullptr,
        [&](const std::function<bool()>& persist_record,
            ChainLockFinalityError*) {
            BOOST_CHECK_EQUAL(durable_writes, 0U);
            return persist_record();
        }));
    BOOST_CHECK_EQUAL(durable_writes, 1U);
    BOOST_REQUIRE(accepted.GetServableByLogicalId(
        candidate.GetLogicalId(genesis)));
    BOOST_CHECK(!accepted.GetBest());
}

BOOST_AUTO_TEST_CASE(preseal_receipt_at_updated_anchor_rebases_as_catchup)
{
    constexpr int32_t local_best_height{865};
    constexpr int32_t receipt_anchor_height{880};
    constexpr int32_t first_carrier_height{
        receipt_anchor_height + static_cast<int32_t>(PQ_BTCC_NEVM_LAG)};
    const uint256 genesis{NonNullHash(408)};
    const auto config{MakeConfig()};
    TestFinalityContext context;
    std::size_t archive_writes{0};
    std::size_t catchup_writes{0};
    ChainLockFinalityStore store{
        genesis, config, context, {},
        [&](const FinalChainLock&,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++archive_writes;
            return true;
        },
        [&](const FinalChainLock&,
            const std::optional<BTCCCursorReconciliationProof>&,
            const ReceiptArchiveRosterAuthorization*,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++catchup_writes;
            return true;
        }};

    BOOST_REQUIRE(IsBTCCReceiptCarrierHeight(
        MakeConfig().btcc_schedule, first_carrier_height));
    const auto local{MakeChainLock(local_best_height, 864,
                                   NonNullHash(864), 408)};
    auto prepared{store.PrepareCandidate(local)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptVerified(*prepared, local, true));

    // Model C=A+10 carrying the marker's exact ADVANCE T=A. The handler has
    // already authenticated the marker token and signatures before selecting
    // this CATCHUP store seam.
    auto newer_receipt{MakeChainLock(receipt_anchor_height, 875,
                                     NonNullHash(875), 409)};
    newer_receipt.statement.accepted_btcc_cursor =
        MakeCursor(880, 409);
    newer_receipt.statement.btcc_advance = BTCCAdvance::ADVANCE;
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(!store.PreparePresealReceiptCandidate(
        newer_receipt, &error));
    BOOST_CHECK(error == ChainLockFinalityError::STALE_HEIGHT);

    prepared = store.PrepareCatchupCandidate(newer_receipt, &error);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptCatchupVerified(
        *prepared, newer_receipt, true, [] { return true; },
        [&](const std::function<bool()>& persist_record,
            ChainLockFinalityError*) { return persist_record(); },
        &error, nullptr,
        MakeVerificationContext(genesis, config, newer_receipt)));
    BOOST_CHECK_EQUAL(archive_writes, 0U);
    BOOST_CHECK_EQUAL(catchup_writes, 1U);
    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == newer_receipt);

    TestFinalityContext archive_context;
    ChainLockFinalityStore archive_store{
        genesis, config, archive_context, {}, {}, {},
        [&](const FinalChainLock&,
            const ReceiptArchiveRosterAuthorization&,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++archive_writes;
            return true;
        }};
    const auto later_local{
        MakeChainLock(885, 880, NonNullHash(880), 411)};
    prepared = archive_store.PreparePersistedCandidate(later_local);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(archive_store.AcceptPersistedVerified(
        *prepared, later_local, true));

    auto older_receipt{
        MakeChainLock(870, 865, NonNullHash(865), 410)};
    older_receipt.statement.accepted_btcc_cursor =
        MakeCursor(870, 410);
    older_receipt.statement.btcc_advance = BTCCAdvance::ADVANCE;
    const auto authorization_predecessor{MakeChainLock(
        865, config.activation_predecessor_height,
        NonNullHash(config.activation_predecessor_height), 409)};
    const ReceiptArchiveRosterAuthorization authorization{
        FinalChainLockRecordMetadata{
            later_local.GetLogicalId(genesis),
            later_local.GetWitnessId(genesis), later_local.statement},
        later_local.GetLogicalId(genesis),
        later_local.GetWitnessId(genesis),
        FinalChainLockRecordMetadata{
            authorization_predecessor.GetLogicalId(genesis),
            authorization_predecessor.GetWitnessId(genesis),
            authorization_predecessor.statement}};
    BOOST_REQUIRE(authorization.IsInternallyConsistent(genesis));
    prepared = archive_store.PreparePresealReceiptCandidate(
        older_receipt, &error);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(archive_store.AcceptPresealReceiptVerified(
        *prepared, older_receipt, true, [] { return true; },
        [&](const std::function<bool()>& persist_record,
            ChainLockFinalityError*) { return persist_record(); },
        &error,
        MakeVerificationContext(genesis, config, older_receipt),
        &authorization));
    BOOST_CHECK_EQUAL(archive_writes, 1U);
    BOOST_CHECK(*archive_store.GetBest() == later_local);
}

BOOST_AUTO_TEST_CASE(receipt_archive_is_verified_without_rebasing_best)
{
    const uint256 genesis{NonNullHash(42)};
    const auto config{MakeConfig()};
    TestFinalityContext context;
    std::size_t archive_writes{0};
    ChainLockFinalityStore store{
        genesis, config, context, {}, {}, {},
        [&](const FinalChainLock&,
            const ReceiptArchiveRosterAuthorization&,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++archive_writes;
            return true;
        }};

    auto archived{MakeChainLock(870, 865, NonNullHash(865), 42)};
    archived.statement.accepted_btcc_cursor =
        MakeCursor(870, 42);
    archived.statement.btcc_advance = BTCCAdvance::ADVANCE;

    auto latest{MakeChainLock(875, 870, archived.statement.block_hash, 43)};
    latest.statement.previous_btcc_cursor =
        archived.statement.accepted_btcc_cursor;
    latest.statement.accepted_btcc_cursor =
        archived.statement.accepted_btcc_cursor;
    auto latest_prepared{store.PreparePersistedCandidate(latest)};
    BOOST_REQUIRE(latest_prepared);
    BOOST_REQUIRE(store.AcceptPersistedVerified(
        *latest_prepared, latest, true));
    const auto best_before_archive{store.GetBestRecord()};
    BOOST_REQUIRE(best_before_archive);
    BOOST_CHECK(store.GetBestForMining() == best_before_archive->certificate);
    BOOST_CHECK_EQUAL(best_before_archive->state_revision, 1U);
    const auto observed_before_archive{store.ObserveState()};
    BOOST_REQUIRE(observed_before_archive.best);
    BOOST_CHECK_EQUAL(observed_before_archive.state_revision, 1U);
    BOOST_CHECK(*observed_before_archive.best ==
                best_before_archive->metadata);

    auto archive_prepared{store.PrepareReceiptArchiveCandidate(archived)};
    BOOST_REQUIRE(archive_prepared);
    BOOST_CHECK(archive_prepared->admission ==
                ChainLockCandidateAdmission::RECEIPT_ARCHIVE);
    const auto authorization_predecessor{MakeChainLock(
        865, MakeConfig().activation_predecessor_height,
        NonNullHash(MakeConfig().activation_predecessor_height), 41)};
    const ReceiptArchiveRosterAuthorization authorization{
        FinalChainLockRecordMetadata{
            latest.GetLogicalId(genesis), latest.GetWitnessId(genesis),
            latest.statement},
        latest.GetLogicalId(genesis), latest.GetWitnessId(genesis),
        FinalChainLockRecordMetadata{
            authorization_predecessor.GetLogicalId(genesis),
            authorization_predecessor.GetWitnessId(genesis),
            authorization_predecessor.statement}};
    BOOST_REQUIRE(store.AcceptReceiptArchiveVerified(
        *archive_prepared, archived, true, authorization, {}, nullptr,
        MakeVerificationContext(genesis, config, archived)));
    BOOST_CHECK_EQUAL(archive_writes, 1U);
    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == latest);
    const auto best_after_archive{store.GetBestRecord()};
    BOOST_REQUIRE(best_after_archive);
    BOOST_CHECK(store.GetBestForMining() == best_before_archive->certificate);
    BOOST_CHECK_EQUAL(best_after_archive->state_revision, 2U);
    BOOST_CHECK(best_after_archive->metadata ==
                best_before_archive->metadata);
    BOOST_CHECK(best_after_archive->certificate ==
                best_before_archive->certificate);
    const auto observed_after_archive{store.ObserveState()};
    BOOST_REQUIRE(observed_after_archive.best);
    BOOST_CHECK_EQUAL(observed_after_archive.state_revision, 2U);
    BOOST_CHECK(*observed_after_archive.best ==
                best_before_archive->metadata);
    BOOST_REQUIRE(store.GetByLogicalId(archived.GetLogicalId(genesis)));
}

BOOST_AUTO_TEST_CASE(
    trusted_unsealed_restore_is_distinct_from_network_archive_admission)
{
    const uint256 genesis{NonNullHash(421)};
    TestFinalityContext context;
    std::size_t archive_writes{0};
    ChainLockFinalityStore store{
        genesis, MakeConfig(), context, {},
        [&](const FinalChainLock&,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++archive_writes;
            return true;
        }};

    auto archived{MakeChainLock(870, 865, NonNullHash(865), 421)};
    archived.statement.accepted_btcc_cursor = MakeCursor(870, 421);
    archived.statement.btcc_advance = BTCCAdvance::ADVANCE;
    auto latest{MakeChainLock(
        875, 870, archived.statement.block_hash, 422)};
    latest.statement.previous_btcc_cursor =
        archived.statement.accepted_btcc_cursor;
    latest.statement.accepted_btcc_cursor =
        archived.statement.accepted_btcc_cursor;

    auto prepared{store.PreparePersistedCandidate(latest)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptPersistedVerified(*prepared, latest, true));

    auto network{store.PrepareReceiptArchiveCandidate(archived)};
    BOOST_REQUIRE(network);
    BOOST_CHECK(network->admission ==
                ChainLockCandidateAdmission::RECEIPT_ARCHIVE);
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(!store.AcceptTrustedUnsealedVerified(
        *network, archived, true, &error));
    BOOST_CHECK(error ==
                ChainLockFinalityError::INVALID_PREPARATION_TOKEN);
    store.AbandonPrepared(*network);

    auto trusted{store.PrepareTrustedUnsealedCandidate(archived, &error)};
    BOOST_REQUIRE(trusted);
    BOOST_CHECK(trusted->admission == ChainLockCandidateAdmission::
                                            TRUSTED_UNSEALED_PERSISTENCE);
    BOOST_CHECK(context.last_admission == ChainLockCandidateAdmission::
                                               TRUSTED_UNSEALED_PERSISTENCE);
    BOOST_CHECK(!store.AcceptVerified(*trusted, archived, true, &error));
    BOOST_CHECK(error ==
                ChainLockFinalityError::INVALID_PREPARATION_TOKEN);
    BOOST_REQUIRE(store.AcceptTrustedUnsealedVerified(
        *trusted, archived, true, &error));
    BOOST_CHECK_EQUAL(archive_writes, 0U);
    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == latest);
    BOOST_REQUIRE(store.GetUnsealedBTCC());
    BOOST_CHECK(*store.GetUnsealedBTCC() == archived);
}

BOOST_AUTO_TEST_CASE(covered_receipt_gap_uses_dedicated_durable_callback)
{
    const uint256 genesis{NonNullHash(420)};
    const auto config{MakeConfig()};
    TestFinalityContext context;
    std::size_t ordinary_writes{0};
    std::size_t covering_writes{0};
    ChainLockFinalityStore store{
        genesis, config, context,
        [&](const FinalChainLock&,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++ordinary_writes;
            return true;
        },
        {}, {}, {},
        [&](const FinalChainLock&,
            const ReceiptArchiveRosterAuthorization&,
            const PreparedChainLockContextPtr&,
            const RecoveryUniverseCapsulePtr&) {
            ++covering_writes;
            return true;
        }};

    const auto predecessor{MakeChainLock(
        865, MakeConfig().activation_predecessor_height,
        NonNullHash(MakeConfig().activation_predecessor_height), 420)};
    const auto owner{MakeChainLock(
        875, 870, NonNullHash(870), 421)};
    auto prepared{store.PreparePersistedCandidate(owner)};
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptPersistedVerified(*prepared, owner, true));

    const ReceiptArchiveRosterAuthorization authorization{
        FinalChainLockRecordMetadata{
            owner.GetLogicalId(genesis), owner.GetWitnessId(genesis),
            owner.statement},
        owner.GetLogicalId(genesis), owner.GetWitnessId(genesis),
        FinalChainLockRecordMetadata{
            predecessor.GetLogicalId(genesis),
            predecessor.GetWitnessId(genesis), predecessor.statement}};
    BOOST_REQUIRE(authorization.IsInternallyConsistent(genesis));

    const auto successor{MakeChainLock(
        880, owner.statement.height, owner.statement.block_hash, 422)};
    prepared = store.PrepareCandidate(successor);
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(store.AcceptVerifiedCoveringReceiptArchive(
        *prepared, successor, true, authorization, nullptr,
        MakeVerificationContext(genesis, config, successor)));
    BOOST_CHECK_EQUAL(ordinary_writes, 0U);
    BOOST_CHECK_EQUAL(covering_writes, 1U);
    BOOST_REQUIRE(store.GetBest());
    BOOST_CHECK(*store.GetBest() == successor);
}

BOOST_AUTO_TEST_CASE(validated_record_metadata_checks_precomputed_identity)
{
    const uint256 genesis{NonNullHash(43)};
    const auto chainlock{
        MakeChainLock(865, 864, NonNullHash(864), 43)};
    const FinalChainLockRecordMetadata metadata{
        chainlock.GetLogicalId(genesis), chainlock.GetWitnessId(genesis),
        chainlock.statement};
    BOOST_CHECK(metadata.IsInternallyConsistent(genesis));

    auto malformed{metadata};
    malformed.logical_id = NonNullHash(44);
    BOOST_CHECK(!malformed.IsInternallyConsistent(genesis));
    malformed = metadata;
    malformed.witness_id.SetNull();
    BOOST_CHECK(!malformed.IsInternallyConsistent(genesis));
    malformed = metadata;
    malformed.statement.block_hash.SetNull();
    BOOST_CHECK(!malformed.IsInternallyConsistent(genesis));
    BOOST_CHECK(!metadata.IsInternallyConsistent(uint256{}));
}

BOOST_AUTO_TEST_CASE(live_predecessor_binds_the_exact_btcc_cursor)
{
    TestFinalityContext context;
    ChainLockFinalityStore store{NonNullHash(41), MakeConfig(), context};
    const auto first{MakeChainLock(865, 864, NonNullHash(864), 41)};
    auto prepared{store.PrepareCandidate(first)};
    BOOST_REQUIRE(prepared);
    ChainLockFinalityError error{ChainLockFinalityError::NONE};
    BOOST_CHECK(!store.AcceptPersistedVerified(*prepared, first, true, &error));
    BOOST_CHECK(error == ChainLockFinalityError::INVALID_PREPARATION_TOKEN);
    BOOST_REQUIRE(store.AcceptVerified(*prepared, first, true));

    auto mismatch{MakeChainLock(
        870, first.statement.height, first.statement.block_hash, 42)};
    mismatch.statement.previous_btcc_cursor = MakeCursor(860, 2);
    mismatch.statement.accepted_btcc_cursor = mismatch.statement.previous_btcc_cursor;
    BOOST_CHECK(!store.PrepareCandidate(mismatch, &error));
    BOOST_CHECK(error == ChainLockFinalityError::PREDECESSOR_MISMATCH);
}

BOOST_AUTO_TEST_SUITE_END()
