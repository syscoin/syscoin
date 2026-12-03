// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_chainlock_collector.h>
#include <llmq/pq_chainlock_relay.h>

#include <net_processing.h>
#include <streams.h>
#include <test/pq_test_util.h>
#include <test/util/setup_common.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <numeric>
#include <optional>
#include <type_traits>
#include <utility>

#include <boost/test/unit_test.hpp>

using namespace llmq::pq;

static_assert(!std::is_default_constructible_v<
              CollectedChainLockFinalization>);
static_assert(!std::is_copy_constructible_v<
              CollectedChainLockFinalization>);
static_assert(!std::is_constructible_v<
              CollectedChainLockFinalization,
              FinalChainLock,
              PreparedChainLockContextPtr>);
static_assert(std::is_same_v<
              decltype(std::declval<const CollectedChainLockFinalization&>()
                           .Certificate()),
              const FinalChainLock&>);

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

void SealRosterAuthorization(
    const uint256& genesis_hash,
    ChainLockStatement& statement,
    const RosterAuthorizationVerificationContext& authorization)
{
    RosterAuthorizationTransition transition;
    transition.kind = statement.roster_transition;
    transition.target_height = statement.height;
    transition.target_block_hash = statement.block_hash;
    transition.predecessor_height = statement.previous_chainlock_height;
    transition.predecessor_block_hash = statement.previous_chainlock_hash;
    transition.authorization_base = statement.roster_authorization_base;
    transition.previous = authorization.previous;
    transition.new_window = statement.roster_beacons;
    const auto state_hash{
        GetRosterAuthorizationStateHash(genesis_hash, transition)};
    BOOST_REQUIRE(state_hash);
    statement.roster_authorization_state_hash = *state_hash;
}

void SetBit(QuorumBitmap& bitmap, std::size_t member)
{
    bitmap[member / 8] |= static_cast<uint8_t>(uint8_t{1} << (member % 8));
}

ChildPublicKey FakeChildKey(std::size_t slot, std::size_t member)
{
    ChildPublicKey key{};
    const uint64_t value{1 + slot * QUORUM_SIZE + member};
    key[0] = 0xc1;
    for (std::size_t byte{0}; byte < sizeof(value); ++byte) {
        key[1 + byte] = static_cast<uint8_t>(value >> (8 * byte));
    }
    return key;
}

struct CollectorFixture {
    uint256 genesis_hash{NonNullHash(7001)};
    ChainLockScheduleConfig schedule{.epoch_origin = 0};
    ChainLockStatement statement;
    std::array<FrozenQuorumRoster, ACTIVE_QUORUMS> rosters;
    RosterAuthorizationVerificationContext authorization;
    std::optional<test::HiddenTestKey> member_secret_key;
    ChildKeyProof member_key_proof;
};

std::unique_ptr<CollectorFixture> MakeFixture()
{
    auto fixture{std::make_unique<CollectorFixture>()};
    fixture->statement.height = 2000;
    fixture->statement.block_hash = NonNullHash(7100);
    fixture->statement.previous_chainlock_height = 1995;
    fixture->statement.previous_chainlock_hash = NonNullHash(7099);
    fixture->statement.payment_probation_state_hash = NonNullHash(7098);

    const auto active_epochs{
        ActiveEpochsAtHeight(fixture->schedule, fixture->statement.height)};
    BOOST_REQUIRE(active_epochs);
    const uint32_t first_epoch{active_epochs->front().epoch};
    test::HiddenTestKey::Hash seed{};
    std::iota(seed.begin(), seed.end(), uint8_t{1});
    fixture->member_secret_key = test::HiddenTestKey::Create(fixture->genesis_hash, NonNullHash(10'000), first_epoch, seed);
    BOOST_REQUIRE(fixture->member_secret_key);
    const auto& member_public_key = fixture->member_secret_key->epoch_tree.Root();
    fixture->statement.roster_beacons.active = ReadyBundle(first_epoch);
    BindRecoverySource(fixture->statement.roster_beacons.active);
    fixture->statement.roster_beacons.next.epoch =
        active_epochs->back().epoch + 1;
    RosterBeaconWindow previous_window{fixture->statement.roster_beacons};
    fixture->authorization.predecessor_height =
        fixture->statement.previous_chainlock_height;
    fixture->authorization.predecessor_block_hash =
        fixture->statement.previous_chainlock_hash;
    fixture->authorization.reset_policy = RosterResetVerificationPolicy{
        fixture->schedule, BTCCScheduleConfig{.candidate_origin = 865},
        864};
    fixture->statement.roster_authorization_base = {
        fixture->statement.previous_chainlock_height,
        fixture->statement.previous_chainlock_hash,
        NonNullHash(7096)};
    fixture->authorization.authorization_base =
        fixture->statement.roster_authorization_base;
    fixture->authorization.previous = RosterAuthorizationPriorState{
        NonNullHash(7097), previous_window};
    fixture->statement.roster_transition =
        RosterAuthorizationTransitionKind::KEEP;
    fixture->authorization.normal_input =
        test::MakeSyntheticNormalRosterAuthorizationInput(
            fixture->statement, *fixture->authorization.previous);
    SealRosterAuthorization(
        fixture->genesis_hash, fixture->statement, fixture->authorization);

    for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        auto& roster{fixture->rosters[slot]};
        auto& descriptor{roster.descriptor};
        descriptor.epoch = (*active_epochs)[slot].epoch;
        descriptor.base_height = (*active_epochs)[slot].base_height;
        descriptor.base_hash = NonNullHash(7200 + slot);
        descriptor.snapshot_height = descriptor.base_height - 144;
        descriptor.snapshot_hash = NonNullHash(7300 + slot);
        descriptor.roster_beacon_hash = *GetRosterBeaconCommitmentHash(
            fixture->genesis_hash,
            fixture->statement.roster_beacons.active.seeds[slot]);

        for (std::size_t member{0}; member < QUORUM_SIZE; ++member) {
            auto& roster_member{roster.members[member]};
            roster_member.pro_tx_hash = NonNullHash(10'000 + slot * QUORUM_SIZE + member);
            roster_member.eligible = member < QUORUM_MIN_VALID;
            if (!roster_member.eligible) continue;

            ChildPublicKey public_key{FakeChildKey(slot, member)};
            if (slot == 0 && member == 0) {
                public_key = member_public_key;
            }
            const auto authorization{
                test::MakeSyntheticChildAuthorization(
                    fixture->genesis_hash, roster_member.pro_tx_hash,
                    descriptor.epoch, public_key,
                    1 + slot * QUORUM_SIZE + member)};
            roster_member.child_root = authorization.record;
            if (slot == 0 && member == 0) {
                fixture->member_key_proof = authorization.proof;
            }
            SetBit(descriptor.valid_members, member);
        }
        descriptor.valid_count = QUORUM_MIN_VALID;
        descriptor.member_root =
            ComputeQuorumMemberRoot(fixture->genesis_hash, roster);
        descriptor.child_key_root =
            ComputeQuorumChildKeyRoot(fixture->genesis_hash, roster);
    }

    std::array<QuorumDescriptor, ACTIVE_QUORUMS> descriptors;
    for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        descriptors[slot] = fixture->rosters[slot].descriptor;
    }
    fixture->statement.quorum_context_hash = GetQuorumContextHash(
        fixture->genesis_hash, fixture->statement.height,
        fixture->statement.block_hash, descriptors);
    return fixture;
}

ChainLockShare SignFirstShare(const CollectorFixture& fixture,
                              std::optional<uint8_t> leaf_override = std::nullopt)
{
    FinalChainLock shell;
    shell.statement = fixture.statement;
    ChainLockShare share;
    share.transcript = BuildChainLockShareTranscript(
        shell, fixture.rosters[0].descriptor, 0,
        fixture.rosters[0].members[0].pro_tx_hash);
    BOOST_REQUIRE(fixture.member_secret_key);
    BOOST_REQUIRE(fixture.member_secret_key->SignForRoster(fixture.genesis_hash, fixture.rosters[0], fixture.schedule,
        share.transcript, fixture.member_key_proof.siblings, share.authenticated_signature, leaf_override));
    return share;
}

FrozenQuorumRostersPtr ShareRosters(const CollectorFixture& fixture)
{
    return std::make_shared<const FrozenQuorumRosters>(fixture.rosters);
}

PreparedChainLockContextPtr PrepareContext(const CollectorFixture& fixture)
{
    ChainLockVerificationError error{ChainLockVerificationError::NONE};
    auto roster_set{VerifiedRosterSet::Create(
        fixture.genesis_hash, ShareRosters(fixture), &error)};
    BOOST_REQUIRE(roster_set);
    return PreparedChainLockContext::Create(
        fixture.schedule, fixture.statement, std::move(roster_set),
        fixture.authorization, &error);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_chainlock_collector_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(prepared_context_is_exact_reusable_and_owned)
{
    auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    FrozenQuorumRostersPtr rosters{ShareRosters(*fixture)};
    ChainLockVerificationError verification_error{
        ChainLockVerificationError::INVALID_ARGUMENT};
    const uint64_t root_hashes_before{
        GetQuorumRootTaggedHashCountForTesting()};
    auto roster_set{VerifiedRosterSet::Create(
        fixture->genesis_hash, rosters, &verification_error)};
    BOOST_REQUIRE(roster_set);
    BOOST_CHECK(verification_error == ChainLockVerificationError::NONE);
    BOOST_CHECK_EQUAL(GetQuorumRootTaggedHashCountForTesting() -
                          root_hashes_before,
                      8'184U);
    BOOST_CHECK(roster_set->RostersPtr() != rosters);
    const uint64_t prepared_hashes_before{
        GetQuorumRootTaggedHashCountForTesting()};
    auto context{PreparedChainLockContext::Create(
        fixture->schedule, fixture->statement, roster_set,
        fixture->authorization, &verification_error)};
    BOOST_REQUIRE(context);
    BOOST_CHECK(verification_error == ChainLockVerificationError::NONE);
    BOOST_CHECK(context->RosterSetPtr() == roster_set);
    BOOST_CHECK(context->RostersPtr() == roster_set->RostersPtr());
    BOOST_CHECK_EQUAL(GetQuorumRootTaggedHashCountForTesting(),
                      prepared_hashes_before);

    const ChainLockShare share{SignFirstShare(*fixture)};
    const uint64_t prepared_share_hashes_before{
        GetQuorumRootTaggedHashCountForTesting()};
    auto prepared_check{PrepareChainLockShareVerification(
        share, *context, &verification_error)};
    BOOST_REQUIRE(prepared_check);
    BOOST_CHECK_EQUAL(GetQuorumRootTaggedHashCountForTesting(),
                      prepared_share_hashes_before);
    BOOST_CHECK((*prepared_check)());

    const auto expect_rejection{
        [&](const ChainLockShare& candidate,
            const PreparedChainLockContext& prepared,
            ChainLockVerificationError expected) {
            ChainLockVerificationError prepared_error{
                ChainLockVerificationError::NONE};
            BOOST_CHECK(!PrepareChainLockShareVerification(
                candidate, prepared, &prepared_error));
            BOOST_CHECK(prepared_error == expected);
        }};

    auto unknown_quorum{share};
    unknown_quorum.transcript.quorum_base_hash = NonNullHash(7995);
    expect_rejection(
        unknown_quorum, *context,
        ChainLockVerificationError::INVALID_AUTHORIZATION);

    auto bad_proof{share};
    bad_proof.authenticated_signature.outer[0].begin()[0] ^= 1;
    auto bad_opening{PrepareChainLockShareVerification(bad_proof, *context, &verification_error)};
    BOOST_REQUIRE(bad_opening);
    BOOST_CHECK(!(*bad_opening)());

    auto invalid_authorization{fixture->authorization};
    invalid_authorization.admission =
        RosterAuthorizationAdmission::INITIALIZE;
    BOOST_CHECK(!PreparedChainLockContext::Create(
        fixture->schedule, fixture->statement, roster_set,
        invalid_authorization, &verification_error));
    BOOST_CHECK(verification_error ==
                ChainLockVerificationError::INVALID_AUTHORIZATION);
    auto wrong_statement{share};
    wrong_statement.transcript.statement.block_hash = NonNullHash(7998);
    BOOST_CHECK(!PrepareChainLockShareVerification(
        wrong_statement, *context, &verification_error));
    BOOST_CHECK(verification_error ==
                ChainLockVerificationError::QUORUM_CONTEXT_MISMATCH);

    auto alternate_statement{fixture->statement};
    alternate_statement.block_hash = NonNullHash(7997);
    std::array<QuorumDescriptor, ACTIVE_QUORUMS> descriptors;
    for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        descriptors[slot] = (*rosters)[slot].descriptor;
    }
    alternate_statement.quorum_context_hash = GetQuorumContextHash(
        fixture->genesis_hash, alternate_statement.height,
        alternate_statement.block_hash, descriptors);
    auto alternate_authorization{fixture->authorization};
    alternate_authorization.normal_input =
        test::MakeSyntheticNormalRosterAuthorizationInput(
            alternate_statement, *alternate_authorization.previous);
    SealRosterAuthorization(
        fixture->genesis_hash, alternate_statement,
        alternate_authorization);
    const auto original_statement{fixture->statement};
    fixture->statement = alternate_statement;
    const ChainLockShare alternate_share{SignFirstShare(*fixture)};
    fixture->statement = original_statement;
    const uint64_t alternate_hashes_before{
        GetQuorumRootTaggedHashCountForTesting()};
    auto alternate_context{PreparedChainLockContext::Create(
        fixture->schedule, alternate_statement, roster_set,
        alternate_authorization,
        &verification_error)};
    BOOST_REQUIRE(alternate_context);
    BOOST_CHECK(alternate_context->RosterSetPtr() == roster_set);
    BOOST_CHECK_EQUAL(GetQuorumRootTaggedHashCountForTesting(),
                      alternate_hashes_before);

    BOOST_CHECK(!PrepareChainLockShareVerification(
        alternate_share, *context, &verification_error));
    BOOST_CHECK(verification_error ==
                ChainLockVerificationError::QUORUM_CONTEXT_MISMATCH);
    auto alternate_prepared_check{PrepareChainLockShareVerification(
        alternate_share, *alternate_context, &verification_error)};
    BOOST_REQUIRE(alternate_prepared_check);
    BOOST_CHECK((*alternate_prepared_check)());

    ShareCollectionError alternate_collection_error{
        ShareCollectionError::NONE};
    auto exact_collector{ChainLockCollector::Create(context)};
    BOOST_REQUIRE(exact_collector);
    BOOST_CHECK(exact_collector->GetPreparedContext() == context);
    BOOST_CHECK(exact_collector->AddVerifiedShare(
                    alternate_share, &alternate_collection_error) ==
                ShareCollectionResult::REJECTED);
    BOOST_CHECK(alternate_collection_error ==
                ShareCollectionError::STATEMENT_MISMATCH);
    alternate_context.reset();

    auto mutable_rosters{std::make_shared<FrozenQuorumRosters>(*rosters)};
    FrozenQuorumRostersPtr aliased_rosters{mutable_rosters};
    auto alias_safe_set{VerifiedRosterSet::Create(
        fixture->genesis_hash, aliased_rosters, &verification_error)};
    BOOST_REQUIRE(alias_safe_set);
    auto alias_safe_context{PreparedChainLockContext::Create(
        fixture->schedule, fixture->statement, alias_safe_set,
        fixture->authorization, &verification_error)};
    BOOST_REQUIRE(alias_safe_context);
    const auto alias_slot{alias_safe_context->FindQuorumSlot(share.transcript)};
    BOOST_REQUIRE(alias_slot);
    mutable_rosters->at(*alias_slot)
        .members.at(share.transcript.member_index)
        .pro_tx_hash = NonNullHash(7996);
    auto alias_safe_check{PrepareChainLockShareVerification(
        share, *alias_safe_context, &verification_error)};
    BOOST_REQUIRE(alias_safe_check);
    BOOST_CHECK((*alias_safe_check)());

    auto bad_rosters{std::make_shared<FrozenQuorumRosters>(*rosters)};
    (*bad_rosters)[0].descriptor.member_root.begin()[0] ^= 1;
    BOOST_CHECK(!VerifiedRosterSet::Create(
        fixture->genesis_hash, bad_rosters, &verification_error));
    BOOST_CHECK(verification_error ==
                ChainLockVerificationError::MEMBER_ROOT_MISMATCH);

    auto bad_statement{fixture->statement};
    bad_statement.quorum_context_hash.begin()[0] ^= 1;
    BOOST_CHECK(!PreparedChainLockContext::Create(
        fixture->schedule, std::move(bad_statement), roster_set,
        fixture->authorization,
        &verification_error));
    BOOST_CHECK(verification_error ==
                ChainLockVerificationError::QUORUM_CONTEXT_MISMATCH);

    std::weak_ptr<const PreparedChainLockContext> retained{context};
    auto collector{ChainLockCollector::Create(context)};
    BOOST_REQUIRE(collector);
    BOOST_CHECK(collector->GetPreparedContext() == context);
    context.reset();
    rosters.reset();
    BOOST_CHECK(!retained.expired());
    ShareCollectionError collection_error{ShareCollectionError::NONE};
    BOOST_CHECK(collector->AddVerifiedShare(share, &collection_error) ==
                ShareCollectionResult::ACCEPTED);
    BOOST_CHECK(collection_error == ShareCollectionError::NONE);
}

BOOST_AUTO_TEST_CASE(cloned_signer_cannot_add_quorum_weight)
{
    auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    ShareCollectionError error{ShareCollectionError::INVALID_ARGUMENT};
    auto collector{ChainLockCollector::Create(
        PrepareContext(*fixture), &error)};
    BOOST_REQUIRE(collector);
    BOOST_CHECK(error == ShareCollectionError::NONE);

    const ChainLockShare share{SignFirstShare(*fixture)};
    const ChainLockShare cloned_share{SignFirstShare(*fixture)};
    BOOST_CHECK(cloned_share.transcript == share.transcript);
    BOOST_CHECK(cloned_share.authenticated_signature ==
                share.authenticated_signature);
    BOOST_CHECK_EQUAL(GetSerializeSize(share, PROTOCOL_VERSION),
                      ChainLockShare::WIRE_SIZE);
    BOOST_CHECK(collector->AddVerifiedShare(share, &error) ==
                ShareCollectionResult::ACCEPTED);
    BOOST_CHECK(error == ShareCollectionError::NONE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], 1);

    BOOST_CHECK(collector->AddVerifiedShare(cloned_share, &error) ==
                ShareCollectionResult::DUPLICATE);
    BOOST_CHECK(error == ShareCollectionError::DUPLICATE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], 1);

    auto alternate_witness{share};
    alternate_witness.authenticated_signature.body[0] ^= 1;
    BOOST_CHECK(collector->AddVerifiedShare(alternate_witness, &error) ==
                ShareCollectionResult::DUPLICATE);
    BOOST_CHECK(error == ShareCollectionError::DUPLICATE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], 1U);

    // Slot deduplication must not hide a transcript that attributes the slot to
    // a different member.
    auto wrong_member{alternate_witness};
    wrong_member.transcript.member_pro_tx_hash = NonNullHash(9998);
    BOOST_CHECK(collector->AddVerifiedShare(wrong_member, &error) ==
                ShareCollectionResult::REJECTED);
    BOOST_CHECK(error == ShareCollectionError::INVALID_MEMBER);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], 1U);
}

BOOST_AUTO_TEST_CASE(compact_share_round_trip_binds_exact_context_and_position)
{
    const auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    const auto context{PrepareContext(*fixture)};
    BOOST_REQUIRE(context);
    const ChainLockShare share{SignFirstShare(*fixture)};
    ChainLockVerificationError error{ChainLockVerificationError::NONE};

    DataStream full_encoded;
    full_encoded << share;
    BOOST_CHECK_EQUAL(full_encoded.size(), ChainLockShare::WIRE_SIZE);
    ChainLockShare full_decoded;
    full_encoded >> full_decoded;
    BOOST_CHECK(full_encoded.empty());
    BOOST_CHECK(full_decoded == share);
    auto full_check{PrepareChainLockShareVerification(
        full_decoded, *context, &error)};
    BOOST_REQUIRE(full_check);
    BOOST_CHECK(error == ChainLockVerificationError::NONE);
    BOOST_CHECK((*full_check)());

    const auto first{PackChainLockShareSignerPosition(0, 0)};
    const auto end_first{PackChainLockShareSignerPosition(0, 399)};
    const auto start_second{PackChainLockShareSignerPosition(1, 0)};
    const auto last{PackChainLockShareSignerPosition(3, 399)};
    BOOST_REQUIRE(first);
    BOOST_REQUIRE(end_first);
    BOOST_REQUIRE(start_second);
    BOOST_REQUIRE(last);
    BOOST_CHECK_EQUAL(*first, 0U);
    BOOST_CHECK_EQUAL(*end_first, 399U);
    BOOST_CHECK_EQUAL(*start_second, 400U);
    BOOST_CHECK_EQUAL(*last, 1'599U);
    BOOST_CHECK(!PackChainLockShareSignerPosition(4, 0));
    BOOST_CHECK(!PackChainLockShareSignerPosition(0, 400));

    const auto compact{BuildCompactChainLockShare(full_decoded, *context)};
    BOOST_REQUIRE(compact);
    BOOST_CHECK(!compact->statement_logical_id.IsNull());
    BOOST_CHECK(compact->statement_logical_id ==
                context->StatementLogicalId());
    BOOST_CHECK_EQUAL(compact->signer_position, 0U);
    DataStream encoded;
    encoded << *compact;
    BOOST_CHECK_EQUAL(encoded.size(), CompactChainLockShare::WIRE_SIZE);

    CompactChainLockShare decoded;
    encoded >> decoded;
    BOOST_CHECK(encoded.empty());
    BOOST_CHECK(decoded == *compact);
    const auto expanded{ExpandCompactChainLockShare(decoded, *context)};
    BOOST_REQUIRE(expanded);
    BOOST_CHECK(*expanded == share);
    auto expanded_check{PrepareChainLockShareVerification(
        *expanded, *context, &error)};
    BOOST_REQUIRE(expanded_check);
    BOOST_CHECK(error == ChainLockVerificationError::NONE);
    BOOST_CHECK((*expanded_check)());

    auto distinct_statement{fixture->statement};
    distinct_statement.payment_probation_state_hash.begin()[0] ^= 1;
    BOOST_CHECK(distinct_statement.quorum_context_hash ==
                fixture->statement.quorum_context_hash);
    BOOST_CHECK(GetLogicalChainLockId(
                    fixture->genesis_hash, distinct_statement) !=
                context->StatementLogicalId());
    auto wrong_context{decoded};
    wrong_context.statement_logical_id = GetLogicalChainLockId(
        fixture->genesis_hash, distinct_statement);
    BOOST_CHECK(!ExpandCompactChainLockShare(wrong_context, *context));

    auto moved_signer{decoded};
    moved_signer.signer_position =
        *PackChainLockShareSignerPosition(0, 1);
    const auto moved_share{
        ExpandCompactChainLockShare(moved_signer, *context)};
    BOOST_REQUIRE(moved_share);
    auto moved_check{PrepareChainLockShareVerification(*moved_share, *context, &error)};
    BOOST_REQUIRE(moved_check);
    BOOST_CHECK(!(*moved_check)());

    auto invalid_position{decoded};
    invalid_position.signer_position =
        static_cast<uint16_t>(ACTIVE_QUORUMS * QUORUM_SIZE);
    BOOST_CHECK(!invalid_position.IsStructurallyValid());
    DataStream invalid_encoded;
    invalid_encoded << invalid_position;
    CompactChainLockShare invalid_decoded;
    BOOST_CHECK_THROW(invalid_encoded >> invalid_decoded,
                      std::ios_base::failure);

    auto null_context{decoded};
    null_context.statement_logical_id.SetNull();
    BOOST_CHECK(!null_context.IsStructurallyValid());
    DataStream null_encoded;
    null_encoded << null_context;
    CompactChainLockShare null_decoded;
    BOOST_CHECK_THROW(null_encoded >> null_decoded,
                      std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(descriptor_share_bootstraps_before_finality_and_repairs_from_verified_collector)
{
    auto fixture{MakeFixture()};
    const auto context{PrepareContext(*fixture)};
    BOOST_REQUIRE(context);
    const auto share{SignFirstShare(*fixture)};
    const auto full{BuildCompactChainLockShare(share, *context)};
    BOOST_REQUIRE(full);
    const auto warm{DescriptorChainLockShare::FromFull(*full)};
    DataStream stream;
    stream << warm;
    BOOST_CHECK_EQUAL(stream.size(), 626U);
    DescriptorChainLockShare wire;
    stream >> wire;
    BOOST_CHECK(stream.empty());

    ChainLockRelayCache cache;
    cache.SetPreparedRosters(context->RosterSetPtr());
    BOOST_CHECK(!cache.Snapshot());
    BOOST_CHECK(!cache.AssembleShareCandidate(wire, *context));
    const auto id{GetRelayRosterId(context->GenesisHash(), context->Rosters()[0].descriptor)};
    ChildRelayDescriptor descriptor{fixture->member_secret_key->epoch_tree.Pairs(), fixture->member_key_proof.siblings};
    auto damaged{descriptor};
    damaged.pairs[0][0] ^= 1;
    BOOST_CHECK(cache.Accept(id, 0, damaged) == RelayDescriptorAdmission::INVALID);
    BOOST_CHECK(!cache.AssembleShareCandidate(wire, *context));
    BOOST_REQUIRE(cache.Accept(id, 0, descriptor) == RelayDescriptorAdmission::ACCEPTED);
    BOOST_CHECK(!cache.AssembleShareCandidate(wire, *context));
    auto wrong_sibling{full->authenticated_signature.inner.front()};
    wrong_sibling[0] ^= 1;
    auto collector{ChainLockCollector::Create(context)};
    BOOST_REQUIRE(collector);
    const auto wrong{cache.AssembleShareCandidate(wire, *context, wrong_sibling)};
    BOOST_REQUIRE(wrong);
    const auto wrong_share{ExpandCompactChainLockShare(*wrong, *context)};
    BOOST_REQUIRE(wrong_share);
    ShareCollectionError error;
    BOOST_CHECK(collector->AddVerifiedShare(*wrong_share, &error) == ShareCollectionResult::REJECTED);
    BOOST_CHECK(error == ShareCollectionError::INVALID_SIGNATURE);
    BOOST_CHECK(!IsQuorumMemberSet(cache.Availability(true).pair_members[0], 0));
    BOOST_REQUIRE(cache.AssembleShareCandidate(wire, *context, full->authenticated_signature.inner.front()) == full);
    BOOST_CHECK(!IsQuorumMemberSet(cache.Availability(true).pair_members[0], 0));
    auto damaged_wire{wire};
    damaged_wire.signature[12] ^= 1;
    const auto damaged_proof{cache.AssembleShareCandidate(damaged_wire, *context, full->authenticated_signature.inner.front())};
    BOOST_REQUIRE(damaged_proof);
    const auto damaged_share{ExpandCompactChainLockShare(*damaged_proof, *context)};
    BOOST_REQUIRE(damaged_share);
    BOOST_CHECK(collector->AddVerifiedShare(*damaged_share, &error) == ShareCollectionResult::REJECTED);
    BOOST_CHECK(error == ShareCollectionError::INVALID_SIGNATURE);
    BOOST_CHECK(!collector->GetVerifiedShare(wire));
    ChainLockVerifier verifier{0};
    auto reservation{collector->ReserveShareVerification(share)};
    BOOST_REQUIRE(reservation);
    ChainLockCollector::VerifyReservedShare(*reservation, &verifier);
    BOOST_REQUIRE(collector->CompleteShareVerification(std::move(*reservation)) == ShareCollectionResult::ACCEPTED);
    auto checked{PrepareChainLockShareVerification(share, *context)};
    BOOST_REQUIRE(checked);
    BOOST_REQUIRE(verifier.GetVerifiedLeaf(checked->GetBinding(), full->authenticated_signature));
    cache.RememberVerifiedShare(*full, *context, &verifier);
    BOOST_REQUIRE(IsQuorumMemberSet(cache.Availability(true).pair_members[0], 0));
    BOOST_CHECK(cache.AssembleShareCandidate(wire, *context) == full);
    BOOST_CHECK(cache.Availability().roster_ids[0].IsNull());
    BOOST_CHECK(IsQuorumMemberSet(cache.Availability(true).members[0], 0));
    auto misplaced{wire};
    misplaced.signer_position = 1;
    BOOST_CHECK(!cache.AssembleShareCandidate(misplaced, *context));
    misplaced = wire;
    misplaced.statement_logical_id.begin()[0] ^= 1;
    BOOST_CHECK(!cache.AssembleShareCandidate(misplaced, *context));

    // A candidate for a collected position takes the collector's cheap duplicate path.
    const auto warm_damaged{cache.AssembleShareCandidate(damaged_wire, *context)};
    BOOST_REQUIRE(warm_damaged);
    BOOST_REQUIRE(warm_damaged == damaged_proof);
    auto fresh_collector{ChainLockCollector::Create(context)};
    BOOST_REQUIRE(fresh_collector);
    BOOST_CHECK(fresh_collector->AddVerifiedShare(*damaged_share, &error) == ShareCollectionResult::REJECTED);
    BOOST_CHECK(error == ShareCollectionError::INVALID_SIGNATURE);
    BOOST_CHECK(!collector->ReserveShareVerification(*damaged_share, &error));
    BOOST_CHECK(error == ShareCollectionError::DUPLICATE);
    BOOST_CHECK(collector->GetVerifiedShare(wire) == full);

    // An accepted roster takes over the already authenticated entries. Retiring
    // the signing context leaves the public certificate decoder intact.
    cache.SetRosters(context->RosterSetPtr());
    cache.SetPreparedRosters(nullptr);
    BOOST_REQUIRE(cache.Snapshot());
    BOOST_CHECK(IsQuorumMemberSet(cache.Availability().members[0], 0));
    BOOST_CHECK(cache.AssembleShareCandidate(wire, *context) == full);

    DataStream bad_position;
    misplaced = wire;
    misplaced.signer_position = ACTIVE_QUORUMS * QUORUM_SIZE;
    bad_position << misplaced;
    BOOST_CHECK_THROW(bad_position >> wire, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(partial_certificate_pins_verified_shares_and_expands_only_requested_descriptors)
{
    auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    const auto context{PrepareContext(*fixture)};
    BOOST_REQUIRE(context);
    auto source{ChainLockCollector::Create(context)};
    auto receiver{ChainLockCollector::Create(context)};
    BOOST_REQUIRE(source && receiver);
    const auto first{SignFirstShare(*fixture)};
    BOOST_REQUIRE(source->AddVerifiedShare(first) == ShareCollectionResult::ACCEPTED);

    using Access = llmq_tests::ChainLockCollectorTestAccess;
    for (size_t slot{0}; slot < REQUIRED_QUORUMS; ++slot) {
        const size_t begin{slot == 0 ? 1U : 0U};
        Access::InsertFrom(*source, slot, begin, QUORUM_THRESHOLD - begin, 0x31 + slot);
        Access::InsertFrom(*receiver, slot, begin, QUORUM_THRESHOLD - begin, 0x31 + slot);
    }
    const auto finalized{source->FinalizeCollection()};
    BOOST_REQUIRE(finalized);
    const auto& full{finalized->Certificate()};
    const auto offer{ChainLockAnnouncement::FromFull(full, context->StatementLogicalId(), full.GetWitnessId(context->GenesisHash()))};
    BOOST_CHECK(!source->GetPartialRelayPlan(offer));
    BOOST_CHECK(!ChainLockCollector::Create(context)->GetPartialRelayPlan(offer));
    auto wrong_offer{offer};
    wrong_offer.block_hash.begin()[0] ^= 1;
    BOOST_CHECK(!receiver->GetPartialRelayPlan(wrong_offer));
    const auto pending{receiver->ReserveShareVerification(first)};
    BOOST_REQUIRE(pending);
    const auto plan{receiver->GetPartialRelayPlan(offer)};
    BOOST_REQUIRE(plan);
    BOOST_CHECK_EQUAL(plan->MissingCount(), 1U);
    BOOST_CHECK(IsQuorumMemberSet(plan->Missing()[0], 0));
    receiver.reset();

    ChainLockRelayCache cache;
    cache.SetPreparedRosters(context->RosterSetPtr());
    const auto cold{cache.Snapshot(&offer)};
    BOOST_REQUIRE(cold);
    BOOST_CHECK(!plan->CanUseCompact(*cold));
    ChildRelayDescriptor descriptor{fixture->member_secret_key->epoch_tree.Pairs(), fixture->member_key_proof.siblings};
    const auto id{GetRelayRosterId(context->GenesisHash(), context->Rosters()[0].descriptor)};
    BOOST_REQUIRE(cache.Accept(id, 0, descriptor) == RelayDescriptorAdmission::ACCEPTED);
    const auto warm{cache.Snapshot(&offer)};
    BOOST_REQUIRE(warm);
    BOOST_CHECK(!warm->Covers(offer));
    BOOST_CHECK(plan->CanUseCompact(*warm));
    cache.SetPreparedRosters(nullptr);
    for (const bool compact : {false, true}) {
        const auto needed{compact ? warm->NeededSiblings(plan->Missing()) : ChainLockSignerBitmaps{}};
        std::vector<unsigned char> bytes;
        CVectorWriter writer{SER_NETWORK, 0, bytes, 0};
        BOOST_REQUIRE(WritePartialChainLockSignatures(writer, full, plan->Missing(), compact, needed));
        BOOST_CHECK_EQUAL(bytes.size(), compact ? sizeof(scheduled_wots::hidden::Body) + 32 : AuthenticatedChildSignature::WIRE_SIZE);
        CDataStream body{bytes, SER_NETWORK, 0};
        FinalChainLock reconstructed;
        BOOST_REQUIRE(plan->Reconstruct(body, compact ? warm.get() : nullptr, reconstructed, needed));
        BOOST_CHECK(body.empty());
        BOOST_CHECK(reconstructed == full);

        bytes.back() ^= 1;
        CDataStream altered{bytes, SER_NETWORK, 0};
        BOOST_CHECK(!plan->Reconstruct(altered, compact ? warm.get() : nullptr, reconstructed, needed));
        bytes.pop_back();
        CDataStream short_body{bytes, SER_NETWORK, 0};
        BOOST_CHECK(!plan->Reconstruct(short_body, compact ? warm.get() : nullptr, reconstructed, needed));
    }
}

BOOST_AUTO_TEST_CASE(partial_certificate_uses_canonical_wire_order_and_exact_offered_witness)
{
    auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    const auto context{PrepareContext(*fixture)};
    auto sender{ChainLockCollector::Create(context)};
    auto receiver{ChainLockCollector::Create(context)};
    using Access = llmq_tests::ChainLockCollectorTestAccess;
    for (size_t slot{0}; slot < REQUIRED_QUORUMS; ++slot) {
        Access::Insert(*sender, slot, QUORUM_THRESHOLD, 0x53 + slot);
        for (size_t member{0}; member < QUORUM_THRESHOLD; member += 2) {
            Access::InsertFrom(*receiver, slot, member, 1, 0x53 + slot);
        }
    }
    const auto finalized{sender->FinalizeCollection()};
    BOOST_REQUIRE(finalized);
    const auto& full{finalized->Certificate()};
    auto offer{ChainLockAnnouncement::FromFull(full, context->StatementLogicalId(), full.GetWitnessId(context->GenesisHash()))};
    const auto plan{receiver->GetPartialRelayPlan(offer)};
    BOOST_REQUIRE(plan);
    BOOST_CHECK_EQUAL(plan->MissingCount(), REQUIRED_QUORUMS * (QUORUM_THRESHOLD / 2));
    std::vector<unsigned char> bytes;
    CVectorWriter writer{SER_NETWORK, 0, bytes, 0};
    BOOST_CHECK(!WritePartialChainLockSignatures(writer, full, {}, false));
    BOOST_CHECK(!WritePartialChainLockSignatures(writer, full, offer.signer_bitmaps, false));
    auto out_of_offer{plan->Missing()};
    SetQuorumMember(out_of_offer[3], 0);
    BOOST_CHECK(!WritePartialChainLockSignatures(writer, full, out_of_offer, false));
    BOOST_CHECK(bytes.empty());
    BOOST_REQUIRE(WritePartialChainLockSignatures(writer, full, plan->Missing(), false));
    CDataStream body{bytes, SER_NETWORK, 0};
    FinalChainLock reconstructed;
    BOOST_REQUIRE(plan->Reconstruct(body, nullptr, reconstructed));
    BOOST_CHECK(reconstructed == full);
    BOOST_CHECK(body.empty());

    auto alternative{full};
    alternative.signatures[0].body.back() ^= 1; // A locally held slot.
    offer.witness_id = alternative.GetWitnessId(context->GenesisHash());
    const auto alternate_plan{receiver->GetPartialRelayPlan(offer)};
    BOOST_REQUIRE(alternate_plan);
    CDataStream incompatible{bytes, SER_NETWORK, 0};
    BOOST_CHECK(!alternate_plan->Reconstruct(incompatible, nullptr, reconstructed));
    bytes.push_back(0);
    CDataStream oversized{bytes, SER_NETWORK, 0};
    BOOST_CHECK(!plan->Reconstruct(oversized, nullptr, reconstructed));
}

BOOST_AUTO_TEST_CASE(pending_reservation_deduplicates_before_crypto)
{
    auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    auto collector{ChainLockCollector::Create(PrepareContext(*fixture))};
    BOOST_REQUIRE(collector);

    const ChainLockShare share{SignFirstShare(*fixture)};
    ShareCollectionError error{ShareCollectionError::INVALID_ARGUMENT};
    auto reservation{collector->ReserveShareVerification(share, &error)};
    BOOST_REQUIRE(reservation);
    BOOST_CHECK(error == ShareCollectionError::NONE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], 0U);

    BOOST_CHECK(!collector->ReserveShareVerification(share, &error));
    BOOST_CHECK(error == ShareCollectionError::DUPLICATE);
    auto alternate_witness{share};
    alternate_witness.authenticated_signature.body[0] ^= 1;
    BOOST_CHECK(!collector->ReserveShareVerification(
        alternate_witness, &error));
    BOOST_CHECK(error == ShareCollectionError::DUPLICATE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], 0U);

    ChainLockCollector::VerifyReservedShare(*reservation);
    BOOST_CHECK(collector->CompleteShareVerification(
                    std::move(*reservation), &error) ==
                ShareCollectionResult::ACCEPTED);
    BOOST_CHECK(error == ShareCollectionError::NONE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], 1U);
}

BOOST_AUTO_TEST_CASE(failed_reservation_releases_slot_for_valid_retry)
{
    auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    auto collector{ChainLockCollector::Create(PrepareContext(*fixture))};
    BOOST_REQUIRE(collector);

    const ChainLockShare valid{SignFirstShare(*fixture)};
    auto invalid_signature{valid};
    invalid_signature.authenticated_signature.body.back() ^= 1;
    ShareCollectionError error{ShareCollectionError::NONE};
    auto reservation{
        collector->ReserveShareVerification(invalid_signature, &error)};
    BOOST_REQUIRE(reservation);
    ChainLockCollector::VerifyReservedShare(*reservation);
    BOOST_CHECK(collector->CompleteShareVerification(
                    std::move(*reservation), &error) ==
                ShareCollectionResult::REJECTED);
    BOOST_CHECK(error == ShareCollectionError::INVALID_SIGNATURE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], 0U);

    auto invalid_proof{valid};
    invalid_proof.authenticated_signature.outer[0]
        .begin()[0] ^= 1;
    auto proof_reservation{collector->ReserveShareVerification(
        invalid_proof, &error)};
    BOOST_REQUIRE(proof_reservation);
    BOOST_CHECK(collector->CompleteShareVerification(
                    std::move(*reservation), &error) ==
                ShareCollectionResult::REJECTED);
    BOOST_CHECK(error == ShareCollectionError::LOCAL_ERROR);
    BOOST_CHECK(!collector->ReserveShareVerification(valid, &error));
    BOOST_CHECK(error == ShareCollectionError::DUPLICATE);
    ChainLockCollector::VerifyReservedShare(*proof_reservation);
    BOOST_CHECK(collector->CompleteShareVerification(
                    std::move(*proof_reservation), &error) ==
                ShareCollectionResult::REJECTED);
    BOOST_CHECK(error == ShareCollectionError::INVALID_SIGNATURE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], 0U);

    auto valid_reservation{
        collector->ReserveShareVerification(valid, &error)};
    BOOST_REQUIRE(valid_reservation);
    ChainLockCollector::VerifyReservedShare(*valid_reservation);
    BOOST_CHECK(collector->CompleteShareVerification(
                    std::move(*valid_reservation), &error) ==
                ShareCollectionResult::ACCEPTED);
    BOOST_CHECK(error == ShareCollectionError::NONE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], 1U);
}

BOOST_AUTO_TEST_CASE(reservation_survives_collector_replacement_without_aba)
{
    auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    auto context{PrepareContext(*fixture)};
    BOOST_REQUIRE(context);

    auto old_collector{ChainLockCollector::Create(context)};
    auto new_collector{ChainLockCollector::Create(context)};
    BOOST_REQUIRE(old_collector);
    BOOST_REQUIRE(new_collector);
    const ChainLockShare share{SignFirstShare(*fixture)};
    ShareCollectionError error{ShareCollectionError::NONE};
    auto old_reservation{
        old_collector->ReserveShareVerification(share, &error)};
    BOOST_REQUIRE(old_reservation);
    old_collector.reset();

    auto new_reservation{
        new_collector->ReserveShareVerification(share, &error)};
    BOOST_REQUIRE(new_reservation);

    ChainLockCollector::VerifyReservedShare(*old_reservation);
    BOOST_CHECK(new_collector->CompleteShareVerification(
                    std::move(*old_reservation), &error) ==
                ShareCollectionResult::REJECTED);
    BOOST_CHECK(error == ShareCollectionError::LOCAL_ERROR);
    BOOST_CHECK_EQUAL(new_collector->ShareCounts()[0], 0U);
    BOOST_CHECK(!new_collector->ReserveShareVerification(share, &error));
    BOOST_CHECK(error == ShareCollectionError::DUPLICATE);

    ChainLockCollector::VerifyReservedShare(*new_reservation);
    BOOST_CHECK(new_collector->CompleteShareVerification(
                    std::move(*new_reservation), &error) ==
                ShareCollectionResult::ACCEPTED);
    BOOST_CHECK(error == ShareCollectionError::NONE);
    BOOST_CHECK_EQUAL(new_collector->ShareCounts()[0], 1U);
}

BOOST_AUTO_TEST_CASE(reservation_retains_prepared_context)
{
    auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    auto context{PrepareContext(*fixture)};
    BOOST_REQUIRE(context);
    std::weak_ptr<const PreparedChainLockContext> retained{context};
    auto collector{ChainLockCollector::Create(context)};
    BOOST_REQUIRE(collector);
    auto reservation{collector->ReserveShareVerification(
        SignFirstShare(*fixture))};
    BOOST_REQUIRE(reservation);

    context.reset();
    collector.reset();
    BOOST_CHECK(!retained.expired());
    ChainLockCollector::VerifyReservedShare(*reservation);
    reservation.reset();
    BOOST_CHECK(retained.expired());
}

BOOST_AUTO_TEST_CASE(rejects_wrong_statement_member_and_signature)
{
    auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    auto collector{ChainLockCollector::Create(PrepareContext(*fixture))};
    BOOST_REQUIRE(collector);
    const ChainLockShare valid{SignFirstShare(*fixture)};
    ShareCollectionError error{ShareCollectionError::NONE};

    auto wrong_statement{valid};
    wrong_statement.transcript.statement.block_hash = NonNullHash(9999);
    BOOST_CHECK(collector->AddVerifiedShare(wrong_statement, &error) ==
                ShareCollectionResult::REJECTED);
    BOOST_CHECK(error == ShareCollectionError::STATEMENT_MISMATCH);

    auto wrong_member{valid};
    wrong_member.transcript.member_pro_tx_hash = NonNullHash(9998);
    BOOST_CHECK(collector->AddVerifiedShare(wrong_member, &error) ==
                ShareCollectionResult::REJECTED);
    BOOST_CHECK(error == ShareCollectionError::INVALID_MEMBER);

    auto wrong_signature{valid};
    wrong_signature.authenticated_signature.body.back() ^= 1;
    BOOST_CHECK(collector->AddVerifiedShare(wrong_signature, &error) ==
                ShareCollectionResult::REJECTED);
    BOOST_CHECK(error == ShareCollectionError::INVALID_SIGNATURE);

    const auto scheduled_leaf{ChainLockLeafIndex(
        fixture->schedule, fixture->rosters[0].descriptor.epoch,
        fixture->statement.height)};
    BOOST_REQUIRE(scheduled_leaf);
    const ChainLockShare wrong_scheduled_leaf{
        SignFirstShare(*fixture, static_cast<uint8_t>(*scheduled_leaf + 1))};
    BOOST_CHECK(collector->AddVerifiedShare(wrong_scheduled_leaf, &error) ==
                ShareCollectionResult::REJECTED);
    BOOST_CHECK(error == ShareCollectionError::INVALID_SIGNATURE);
}

BOOST_AUTO_TEST_CASE(invalid_impersonation_does_not_reserve_signer_slot)
{
    auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    auto collector{ChainLockCollector::Create(PrepareContext(*fixture))};
    BOOST_REQUIRE(collector);
    const ChainLockShare valid{SignFirstShare(*fixture)};
    auto invalid{valid};
    invalid.authenticated_signature.body.back() ^= 1;
    ShareCollectionError error{ShareCollectionError::NONE};

    BOOST_CHECK(collector->AddVerifiedShare(invalid, &error) ==
                ShareCollectionResult::REJECTED);
    BOOST_CHECK(error == ShareCollectionError::INVALID_SIGNATURE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], 0U);

    BOOST_CHECK(collector->AddVerifiedShare(valid, &error) ==
                ShareCollectionResult::ACCEPTED);
    BOOST_CHECK(error == ShareCollectionError::NONE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], 1U);
}

BOOST_AUTO_TEST_CASE(finalizes_exact_lowest_three_ready_quorums_canonically)
{
    auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    auto prepared_context{PrepareContext(*fixture)};
    BOOST_REQUIRE(prepared_context);
    std::weak_ptr<const PreparedChainLockContext> retained_context{
        prepared_context};
    auto collector{ChainLockCollector::Create(prepared_context)};
    BOOST_REQUIRE(collector);
    prepared_context.reset();

    llmq_tests::ChainLockCollectorTestAccess::Insert(
        *collector, 0, QUORUM_THRESHOLD - 1, 0xa0);
    llmq_tests::ChainLockCollectorTestAccess::Insert(
        *collector, 1, QUORUM_THRESHOLD, 0xb1);
    llmq_tests::ChainLockCollectorTestAccess::Insert(
        *collector, 2, QUORUM_THRESHOLD, 0xc2);
    BOOST_CHECK(!collector->IsComplete());
    BOOST_CHECK(!collector->FinalizeCollection());
    llmq_tests::ChainLockCollectorTestAccess::Insert(
        *collector, 3, QUORUM_THRESHOLD, 0xd3);
    BOOST_CHECK(collector->IsComplete());

    const auto collected{collector->FinalizeCollection()};
    BOOST_REQUIRE(collected);
    const auto* final{&collected->Certificate()};
    BOOST_CHECK(collected->ContextPtr() == retained_context.lock());
    BOOST_CHECK(final->IsStructurallyValid());
    BOOST_CHECK_EQUAL(final->selected_quorum_mask, 0b1110);
    BOOST_CHECK_EQUAL(final->signatures.size(), FINAL_SIGNATURE_COUNT);
    BOOST_CHECK_EQUAL(final->signatures[0].body[0], 0xb1);
    BOOST_CHECK_EQUAL(
        final->signatures[QUORUM_THRESHOLD].body[0], 0xc2);
    BOOST_CHECK_EQUAL(
        final->signatures[2 * QUORUM_THRESHOLD].body[0], 0xd3);
    BOOST_CHECK(!final->SignatureOffset(0, 0));
    BOOST_CHECK_EQUAL(*final->SignatureOffset(3, QUORUM_THRESHOLD - 1),
                      FINAL_SIGNATURE_COUNT - 1);

    auto detached_copy{*final};
    detached_copy.statement.block_hash = NonNullHash(7994);
    BOOST_CHECK(collected->Certificate().statement.block_hash !=
                detached_copy.statement.block_hash);
    collector.reset();
    BOOST_CHECK(!retained_context.expired());
    BOOST_CHECK(collected->ContextPtr() == retained_context.lock());
}

BOOST_AUTO_TEST_CASE(finalization_is_immutable_while_late_shares_remain_accepted)
{
    auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    auto collector{ChainLockCollector::Create(PrepareContext(*fixture))};
    BOOST_REQUIRE(collector);

    const ChainLockShare late_lower_quorum_share{SignFirstShare(*fixture)};
    ShareCollectionError error{ShareCollectionError::INVALID_ARGUMENT};
    auto pending{collector->ReserveShareVerification(
        late_lower_quorum_share, &error)};
    BOOST_REQUIRE(pending);
    BOOST_CHECK(error == ShareCollectionError::NONE);

    // Leave member zero pending so this lower quorum reaches threshold only
    // after the first exact certificate has been frozen.
    llmq_tests::ChainLockCollectorTestAccess::InsertFrom(
        *collector, 0, 1, QUORUM_THRESHOLD - 1, 0xa0);
    for (std::size_t slot{1}; slot < ACTIVE_QUORUMS; ++slot) {
        llmq_tests::ChainLockCollectorTestAccess::Insert(
            *collector, slot, QUORUM_THRESHOLD,
            static_cast<uint8_t>(0xa0 + slot));
    }

    const auto first{collector->FinalizeCollection()};
    BOOST_REQUIRE(first);
    BOOST_REQUIRE_EQUAL(first->Certificate().selected_quorum_mask, 0b1110);
    const uint256 first_witness{
        first->Certificate().GetWitnessId(fixture->genesis_hash)};
    DataStream first_bytes;
    first_bytes << first->Certificate();
    BOOST_REQUIRE_EQUAL(first_bytes.size(), FinalChainLock::WIRE_SIZE);

    ChainLockCollector::VerifyReservedShare(*pending);
    BOOST_CHECK(collector->CompleteShareVerification(
                    std::move(*pending), &error) ==
                ShareCollectionResult::ACCEPTED);
    BOOST_CHECK(error == ShareCollectionError::NONE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], QUORUM_THRESHOLD);

    // The exact accepted slot is still permanently deduplicated after the
    // certificate snapshot, without closing collection to other late members.
    BOOST_CHECK(collector->AddVerifiedShare(
                    late_lower_quorum_share, &error) ==
                ShareCollectionResult::DUPLICATE);
    BOOST_CHECK(error == ShareCollectionError::DUPLICATE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], QUORUM_THRESHOLD);

    const auto second{collector->FinalizeCollection()};
    BOOST_REQUIRE(second);
    BOOST_CHECK(first == second);
    BOOST_CHECK_EQUAL(second->Certificate().selected_quorum_mask, 0b1110);
    BOOST_CHECK(second->Certificate().GetWitnessId(fixture->genesis_hash) ==
                first_witness);
    DataStream second_bytes;
    second_bytes << second->Certificate();
    BOOST_REQUIRE_EQUAL(second_bytes.size(), first_bytes.size());
    BOOST_CHECK(std::equal(first_bytes.begin(), first_bytes.end(),
                           second_bytes.begin()));
}

BOOST_AUTO_TEST_CASE(finalization_does_not_close_new_share_reservations)
{
    auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    auto collector{ChainLockCollector::Create(PrepareContext(*fixture))};
    BOOST_REQUIRE(collector);

    for (std::size_t slot{1}; slot < ACTIVE_QUORUMS; ++slot) {
        llmq_tests::ChainLockCollectorTestAccess::Insert(
            *collector, slot, QUORUM_THRESHOLD,
            static_cast<uint8_t>(0xa0 + slot));
    }
    const auto finalized{collector->FinalizeCollection()};
    BOOST_REQUIRE(finalized);

    const ChainLockShare late_share{SignFirstShare(*fixture)};
    ShareCollectionError error{ShareCollectionError::INVALID_ARGUMENT};
    BOOST_CHECK(collector->AddVerifiedShare(late_share, &error) ==
                ShareCollectionResult::ACCEPTED);
    BOOST_CHECK(error == ShareCollectionError::NONE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], 1U);
    BOOST_CHECK(collector->FinalizeCollection() == finalized);

    BOOST_CHECK(collector->AddVerifiedShare(late_share, &error) ==
                ShareCollectionResult::DUPLICATE);
    BOOST_CHECK(error == ShareCollectionError::DUPLICATE);
    BOOST_CHECK_EQUAL(collector->ShareCounts()[0], 1U);
}

BOOST_AUTO_TEST_CASE(one_transition_ignores_and_rejects_newest_roster)
{
    auto fixture{MakeFixture()};
    BOOST_REQUIRE(fixture);
    const uint32_t first_epoch{
        fixture->statement.roster_beacons.active.seeds.front().epoch};
    RosterBeaconWindow previous_window;
    previous_window.active = ReadyBundle(first_epoch - 1);
    previous_window.next = ReadySeed(first_epoch + ACTIVE_QUORUMS - 1);
    previous_window.active.recovery_authority_source =
        fixture->statement.roster_beacons.active.recovery_authority_source;
    fixture->authorization.previous = RosterAuthorizationPriorState{
        NonNullHash(7096), previous_window};
    fixture->statement.roster_transition =
        RosterAuthorizationTransitionKind::ROTATE;
    fixture->authorization.normal_input =
        test::MakeSyntheticNormalRosterAuthorizationInput(
            fixture->statement, *fixture->authorization.previous);
    SealRosterAuthorization(fixture->genesis_hash, fixture->statement,
                            fixture->authorization);
    auto collector{ChainLockCollector::Create(PrepareContext(*fixture))};
    BOOST_REQUIRE(collector);

    auto unauthorized{SignFirstShare(*fixture)};
    unauthorized.transcript.quorum_epoch =
        fixture->rosters[3].descriptor.epoch;
    unauthorized.transcript.quorum_base_hash =
        fixture->rosters[3].descriptor.base_hash;
    unauthorized.transcript.member_pro_tx_hash =
        fixture->rosters[3].members[0].pro_tx_hash;
    ShareCollectionError error{ShareCollectionError::NONE};
    BOOST_CHECK(collector->AddVerifiedShare(unauthorized, &error) ==
                ShareCollectionResult::REJECTED);
    BOOST_CHECK(error == ShareCollectionError::INVALID_CONTEXT);

    for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        llmq_tests::ChainLockCollectorTestAccess::Insert(
            *collector, slot, QUORUM_THRESHOLD,
            static_cast<uint8_t>(0xa0 + slot));
    }
    const auto finalized{collector->FinalizeCollection()};
    BOOST_REQUIRE(finalized);
    const auto* final{&finalized->Certificate()};
    BOOST_CHECK_EQUAL(final->selected_quorum_mask, 0b0111);
}

BOOST_AUTO_TEST_CASE(partial_download_attempt_fallback_and_cancellation)
{
    using namespace std::chrono_literals;
    const auto fixture{MakeFixture()};
    const auto context{PrepareContext(*fixture)};
    auto collector{ChainLockCollector::Create(context)};
    BOOST_REQUIRE(collector);
    BOOST_REQUIRE(collector->AddVerifiedShare(SignFirstShare(*fixture)) == ShareCollectionResult::ACCEPTED);
    const auto& statement{context->Statement()};
    ChainLockAnnouncement offer{context->StatementLogicalId(), uint256{211}, statement.height, statement.block_hash,
                                statement.quorum_context_hash, 7, {}};
    for (size_t slot{0}; slot < REQUIRED_QUORUMS; ++slot) {
        for (size_t member{0}; member < QUORUM_THRESHOLD; ++member) SetQuorumMember(offer.signer_bitmaps[slot], member);
    }
    const auto plan{collector->GetPartialRelayPlan(offer)};
    BOOST_REQUIRE(plan);
    const NodeId peer{12}, alternate{13};
    const auto priority{ChainLockRequestTracker::SourcePriority::OUTBOUND};
    const auto& id{offer.logical_id};
    ChainLockRequestTracker tracker;
    BOOST_REQUIRE(tracker.Announce(peer, id, priority, false, {}, 1, &offer));
    BOOST_REQUIRE(tracker.Request(peer, 100us, 200us));
    const auto partial{tracker.PrepareDataRequest(peer, id, {}, plan)};
    BOOST_REQUIRE(partial && partial->encoding == ChainLockDataRequest::PARTIAL_FULL && partial->missing == plan->Missing());
    auto other_offer{offer};
    other_offer.witness_id = uint256{212};
    auto other_plan{collector->GetPartialRelayPlan(other_offer)};
    BOOST_REQUIRE(other_plan);
    BOOST_REQUIRE(tracker.Announce(alternate, id, priority, true, {}, 2, &other_offer));
    const auto promoted{tracker.GetRequest(peer)};
    BOOST_REQUIRE(promoted && promoted->required && promoted->partial_plan == plan);
    BOOST_CHECK_EQUAL(promoted->attempt_id, partial->attempt_id);
    BOOST_CHECK(promoted->expiry == 200us);
    BOOST_CHECK(!tracker.HasCancelled(peer, 101us));
    BOOST_CHECK(!tracker.Request(peer, 101us, 201us));
    BOOST_REQUIRE(tracker.Request(alternate, 101us, 201us));
    const auto hedge{tracker.PrepareDataRequest(alternate, id, {}, other_plan)};
    BOOST_REQUIRE(hedge && hedge->witness_id == other_offer.witness_id && hedge->encoding == ChainLockDataRequest::FULL);
    auto wrong_mask{*partial};
    ClearQuorumMember(wrong_mask.missing[0], 1);
    BOOST_CHECK(!tracker.ReceivedUnavailable(peer, wrong_mask, 110us));
    BOOST_CHECK(!tracker.RetryFullAfterPartial(peer, id, hedge->attempt_id, 111us));
    const auto full{tracker.RetryFullAfterPartial(peer, id, partial->attempt_id, 112us)};
    BOOST_REQUIRE(full && full->encoding == ChainLockDataRequest::FULL);
    BOOST_CHECK_NE(full->attempt_id, partial->attempt_id);
    BOOST_CHECK(!tracker.RetryFullAfterPartial(peer, id, full->attempt_id, 114us));
    BOOST_CHECK(!tracker.ReceivedUnavailable(peer, *partial, 115us));
    BOOST_CHECK_EQUAL(tracker.GetRequest(peer)->attempt_id, full->attempt_id);
    BOOST_REQUIRE(tracker.ReceivedUnavailable(peer, *full, 116us));
    BOOST_CHECK(tracker.IsRequested(alternate, id));

    ChainLockRequestTracker cancelled;
    BOOST_REQUIRE(cancelled.Announce(peer, id, priority, false, {}, 1, &offer));
    BOOST_REQUIRE(cancelled.Request(peer, 100us, 200us));
    const auto old{cancelled.PrepareDataRequest(peer, id, {}, plan)};
    BOOST_REQUIRE(old && old->IsPartial());
    BOOST_CHECK(cancelled.CanCompletePartial(peer, id, offer.witness_id, old->attempt_id, 104us));
    cancelled.Forget(id);
    BOOST_REQUIRE(cancelled.Announce(peer, id, priority, true, {}, 1, &offer));
    BOOST_REQUIRE(cancelled.Request(peer, 105us, 205us));
    const auto replacement{cancelled.PrepareDataRequest(peer, id, {}, plan)};
    BOOST_REQUIRE(replacement && replacement->encoding == ChainLockDataRequest::FULL);
    BOOST_CHECK(!cancelled.TakeCancelled(peer, id, 105us, false, &offer.witness_id));
    BOOST_CHECK(!cancelled.TakeCancelledPartial(peer, id, offer.witness_id, old->attempt_id + 1, 105us));
    BOOST_CHECK(!cancelled.CanCompletePartial(peer, id, offer.witness_id, old->attempt_id, 110us));
    BOOST_CHECK(!cancelled.TakeCancelledPartial(peer, id, offer.witness_id, old->attempt_id, 111us));
    BOOST_CHECK_EQUAL(cancelled.GetRequest(peer)->attempt_id, replacement->attempt_id);

    // The original offer remains consumed even if the canceled partial arrives
    // and its duplicate allowance is drained before the exact witness is reissued.
    ChainLockRequestTracker drained;
    BOOST_REQUIRE(drained.Announce(peer, id, priority, false, {}, 1, &offer));
    BOOST_REQUIRE(drained.Request(peer, 100us, 200us));
    const auto retired{drained.PrepareDataRequest(peer, id, {}, plan)};
    BOOST_REQUIRE(retired && retired->IsPartial());
    drained.Forget(id);
    BOOST_REQUIRE(drained.TakeCancelledPartial(peer, id, offer.witness_id, retired->attempt_id, 110us));
    BOOST_CHECK(!drained.HasCancelled(peer, 110us));
    BOOST_CHECK(!drained.TakeCancelledPartial(peer, id, offer.witness_id, retired->attempt_id, 111us));
    BOOST_REQUIRE(drained.Announce(peer, id, priority, false, {}, 1, &offer));
    BOOST_REQUIRE(drained.Request(peer, 112us, 212us));
    const auto repaired{drained.PrepareDataRequest(peer, id, {}, plan)};
    BOOST_REQUIRE(repaired && repaired->encoding == ChainLockDataRequest::FULL);

    // Authenticating two live connections as the same source can retire the
    // first partial. Its grant still repairs after the second connection drops.
    ChainLockRequestTracker merged;
    const uint256 identity{219};
    BOOST_REQUIRE(merged.Announce(peer, id, priority, true, identity, 1, &offer));
    BOOST_REQUIRE(merged.Request(peer, 100us, 200us));
    const auto merging{merged.PrepareDataRequest(peer, id, {}, plan)};
    BOOST_REQUIRE(merging && merging->IsPartial());
    BOOST_REQUIRE(merged.Announce(alternate, id, priority, true, {}, 2, &offer));
    BOOST_REQUIRE(merged.Request(alternate, 101us, 201us));
    BOOST_REQUIRE(merged.PrepareDataRequest(alternate, id, {}, plan));
    merged.UpdateSourceIdentity(alternate, identity, 2, ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND);
    BOOST_REQUIRE(!merged.IsRequested(peer, id));
    BOOST_REQUIRE(merged.TakeCancelledPartial(peer, id, offer.witness_id, merging->attempt_id, 102us));
    merged.DisconnectedPeer(alternate, 103us);
    BOOST_REQUIRE(merged.Request(peer, 3min, 4min));
    const auto merged_repair{merged.PrepareDataRequest(peer, id, {}, plan)};
    BOOST_REQUIRE(merged_repair && merged_repair->encoding == ChainLockDataRequest::FULL);
    BOOST_CHECK(merged.GetRequest(peer)->full_only_repair);

    // The supplier may have sent its last credited body before a different
    // dependency displaces the repair. An expired repair still expects that
    // whole FULL response even when we hold enough votes for another partial.
    for (const bool old_full_arrives_first : {false, true}) {
        ChainLockRequestTracker displaced;
        BOOST_REQUIRE(displaced.Announce(peer, id, priority, false, {}, 1, &offer));
        BOOST_REQUIRE(displaced.Request(peer, 100us, 200us));
        const auto original{displaced.PrepareDataRequest(peer, id, {}, plan)};
        BOOST_REQUIRE(original && original->IsPartial());
        const auto old_repair{displaced.RetryFullAfterPartial(peer, id, original->attempt_id, 110us)};
        BOOST_REQUIRE(old_repair && old_repair->encoding == ChainLockDataRequest::FULL);
        BOOST_REQUIRE(displaced.Announce(peer, uint256{220}, priority, true, {}, 1));
        BOOST_REQUIRE(displaced.Announce(peer, id, priority, true, {}, 1, &offer));
        BOOST_REQUIRE(displaced.Request(peer, 250us, 350us));
        const auto reissue{displaced.PrepareDataRequest(peer, id, {}, plan)};
        BOOST_REQUIRE(reissue && reissue->encoding == ChainLockDataRequest::FULL);
        BOOST_CHECK_NE(reissue->attempt_id, old_repair->attempt_id);
        BOOST_CHECK(displaced.GetRequest(peer)->full_only_repair);
        if (old_full_arrives_first) {
            // The retired whole reply carries its own witness and attempt.
            // Consuming it leaves the reissued download outstanding for its exact miss.
            BOOST_REQUIRE(displaced.TakeCancelled(peer, id, 250us, /*compact=*/false,
                                                  &old_repair->witness_id, old_repair->attempt_id));
            BOOST_REQUIRE(displaced.GetRequest(peer));
            BOOST_CHECK_EQUAL(displaced.GetRequest(peer)->attempt_id, reissue->attempt_id);
            BOOST_CHECK(displaced.ReceivedUnavailable(peer, *reissue, 251us));
        } else {
            BOOST_CHECK(displaced.ReceivedUnavailable(peer, *old_repair, 251us));
            BOOST_CHECK_EQUAL(displaced.GetRequest(peer)->attempt_id, reissue->attempt_id);
            displaced.ReceivedResponse(peer, id);
        }
        BOOST_CHECK(!displaced.IsRequested(peer, id));
        BOOST_CHECK(!displaced.HasCancelled(peer, 252us));
    }

    // Promotion keeps the consumed attempt both for a whole repair and for an
    // original whole download that could now have been encoded as a partial.
    for (const bool repair : {false, true}) {
        ChainLockRequestTracker live;
        BOOST_REQUIRE(live.Announce(peer, id, priority, false, {}, 1, &offer));
        BOOST_REQUIRE(live.Request(peer, 100us, 200us));
        auto whole{live.PrepareDataRequest(peer, id, {}, repair ? plan : nullptr)};
        BOOST_REQUIRE(whole);
        if (repair) whole = live.RetryFullAfterPartial(peer, id, whole->attempt_id, 110us);
        BOOST_REQUIRE(whole && whole->encoding == ChainLockDataRequest::FULL);
        const auto before{live.GetRequest(peer)};
        BOOST_REQUIRE(live.Announce(peer, id, priority, true, {}, 1, &offer));
        const auto after{live.GetRequest(peer)};
        BOOST_REQUIRE(before && after && after->required && after->expiry == before->expiry);
        BOOST_CHECK_EQUAL(after->attempt_id, whole->attempt_id);
        BOOST_CHECK(!live.PrepareDataRequest(peer, id, {}, plan));
        BOOST_CHECK(!live.HasCancelled(peer, 111us));
        BOOST_REQUIRE(live.Announce(peer, uint256{223}, priority, true, {}, 1));
        BOOST_REQUIRE(live.Announce(peer, id, priority, true, {}, 1, &offer));
        if (repair) {
            // Even after its expired whole reply is drained, the supplier's
            // next request for this witness must stay on the full-repair path.
            BOOST_CHECK(live.TakeCancelled(peer, id, 249us, false));
            BOOST_CHECK(!live.TakeCancelled(peer, id, 249us, false));
        }
        BOOST_REQUIRE(live.Request(peer, 250us, 350us));
        const auto again{live.PrepareDataRequest(peer, id, {}, plan)};
        BOOST_CHECK(again && again->encoding == ChainLockDataRequest::FULL);
    }
}

BOOST_AUTO_TEST_CASE(live_batch_preserves_order_and_each_share_encoding)
{
    std::vector<uint8_t> warm(DescriptorChainLockShare::WIRE_SIZE, 0x11);
    auto first{warm};
    first.resize(DescriptorChainLockShare::WITH_SIBLING_SIZE, 0x22);
    auto cold{warm};
    cold.resize(CompactChainLockShare::WIRE_SIZE, 0x33);
    ++first[32];
    ++cold[33];
    const std::array<std::span<const uint8_t>, 3> mixed{warm, first, cold};
    auto encoded{EncodeLiveShareBatch(mixed)};
    const auto decoded{DecodeLiveShareBatch(encoded)};
    BOOST_REQUIRE(decoded);
    BOOST_CHECK(*decoded == (std::deque<std::vector<uint8_t>>{warm, first, cold}));
    encoded.pop_back();
    BOOST_CHECK(!DecodeLiveShareBatch(encoded));
    encoded = EncodeLiveShareBatch(mixed);
    encoded.push_back(0);
    BOOST_CHECK(!DecodeLiveShareBatch(encoded));
    encoded = EncodeLiveShareBatch(mixed);
    encoded[33] = 3;
    BOOST_CHECK(!DecodeLiveShareBatch(encoded));
    ++cold[0];
    BOOST_CHECK(EncodeLiveShareBatch(mixed).empty());
    std::array<std::span<const uint8_t>, MAX_LIVE_SHARE_BATCH> ready;
    ready.fill(first);
    BOOST_CHECK_EQUAL(EncodeLiveShareBatch(ready).size() + 24, 5073U);
    BOOST_CHECK(EncodeLiveShareBatch(std::span{ready}.first(1)).empty());
}

BOOST_AUTO_TEST_SUITE_END()
