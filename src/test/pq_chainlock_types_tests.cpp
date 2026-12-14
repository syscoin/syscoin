// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_chainlock_types.h>

#include <hash.h>
#include <streams.h>
#include <test/pq_test_util.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <ios>
#include <limits>
#include <vector>

#include <boost/test/unit_test.hpp>

using namespace llmq::pq;

namespace {

uint256 NonNullHash(uint32_t value)
{
    uint256 hash;
    hash.begin()[0] = value & 0xff;
    hash.begin()[1] = (value >> 8) & 0xff;
    hash.begin()[2] = (value >> 16) & 0xff;
    hash.begin()[3] = (value >> 24) & 0xff;
    if (hash.IsNull()) hash.begin()[0] = 1;
    return hash;
}

void SetFirstMembers(QuorumBitmap& bitmap, std::size_t count)
{
    bitmap.fill(0);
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
        1'000 + static_cast<int32_t>(epoch),
        NonNullHash(100 + epoch), NonNullHash(200 + epoch)};
    seed.anchor_btc_height = 800'000 + static_cast<int32_t>(epoch);
    seed.future_btc_hash = NonNullHash(300 + epoch);
    return seed;
}

RosterBeaconWindow ReadyWindow(uint32_t first_epoch)
{
    RosterBeaconWindow window;
    for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        window.active.seeds[slot] =
            ReadySeed(first_epoch + static_cast<uint32_t>(slot));
    }
    window.active.recovery_authority_source.normal_beacon =
        window.active.seeds.back();
    window.next.epoch =
        first_epoch + static_cast<uint32_t>(ACTIVE_QUORUMS);
    return window;
}

ChainLockStatement ValidStatement()
{
    ChainLockStatement statement;
    statement.height = 1445;
    statement.block_hash = NonNullHash(1);
    statement.previous_chainlock_height = 1440;
    statement.previous_chainlock_hash = NonNullHash(2);
    statement.quorum_context_hash = NonNullHash(3);
    statement.payment_probation_state_hash = NonNullHash(4);
    statement.roster_transition =
        RosterAuthorizationTransitionKind::KEEP;
    statement.roster_authorization_base = {
        statement.previous_chainlock_height,
        statement.previous_chainlock_hash,
        NonNullHash(8)};
    statement.roster_beacons = ReadyWindow(2);
    statement.roster_authorization_state_hash = NonNullHash(5);
    return statement;
}

ChainLockShareTranscript ValidTranscript()
{
    ChainLockShareTranscript transcript;
    transcript.statement = ValidStatement();
    transcript.quorum_epoch = 5;
    transcript.quorum_base_hash = NonNullHash(9);
    transcript.member_index = 10;
    transcript.member_pro_tx_hash = NonNullHash(10);
    return transcript;
}

FinalChainLock ValidChainLock()
{
    FinalChainLock chainlock;
    chainlock.statement = ValidStatement();
    chainlock.selected_quorum_mask = 0b1011;
    chainlock.signatures.resize(FINAL_SIGNATURE_COUNT, llmq::pq::test::PlaceholderShare());
    SetFirstMembers(chainlock.signer_bitmaps[0], QUORUM_THRESHOLD);
    SetFirstMembers(chainlock.signer_bitmaps[1], QUORUM_THRESHOLD);
    SetFirstMembers(chainlock.signer_bitmaps[3], QUORUM_THRESHOLD);
    for (std::size_t sig{0}; sig < chainlock.signatures.size(); ++sig) {

        chainlock.signatures[sig].body[2] =
            static_cast<uint8_t>(sig);
        chainlock.signatures[sig].body[3] =
            static_cast<uint8_t>(sig >> 8);
    }
    return chainlock;
}

template <typename T>
T RoundTrip(const T& value)
{
    DataStream stream;
    stream << value;
    T decoded;
    stream >> decoded;
    BOOST_CHECK(stream.empty());
    return decoded;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_chainlock_types_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(quorum_bitmap_helpers_are_bounded)
{
    QuorumBitmap bitmap{};
    SetQuorumMember(bitmap, 0);
    SetQuorumMember(bitmap, QUORUM_SIZE - 1);
    BOOST_CHECK(IsQuorumMemberSet(bitmap, 0));
    BOOST_CHECK(IsQuorumMemberSet(bitmap, QUORUM_SIZE - 1));
    BOOST_CHECK(!IsQuorumMemberSet(bitmap, 1));
    BOOST_CHECK(!IsQuorumMemberSet(bitmap, QUORUM_SIZE));

    QuorumBitmap superset{bitmap};
    SetQuorumMember(superset, 1);
    BOOST_CHECK(IsQuorumBitmapSubset(bitmap, superset));
    BOOST_CHECK(!IsQuorumBitmapSubset(superset, bitmap));

    ClearQuorumMember(bitmap, 0);
    BOOST_CHECK(!IsQuorumMemberSet(bitmap, 0));
    BOOST_CHECK(IsQuorumMemberSet(bitmap, QUORUM_SIZE - 1));
    BOOST_CHECK_EQUAL(CountSet(bitmap), 1U);
}

BOOST_AUTO_TEST_CASE(child_key_tree_id_is_canonical_and_domain_separated)
{
    const uint256 genesis{NonNullHash(1)};
    const uint256 pro_tx_hash{NonNullHash(2)};
    constexpr uint32_t generation{3};
    constexpr uint32_t first_epoch{7};

    const auto tree_id{GetChildKeyTreeId(
        genesis, pro_tx_hash, generation, first_epoch)};
    BOOST_REQUIRE(tree_id);
    BOOST_CHECK(*tree_id == uint256S(
        "913a44fbcd47c051b2ac2ca455fd1d503a16390b24113bf166655ffbe4508a9f"));
    BOOST_CHECK(tree_id == GetChildKeyTreeId(
                               genesis, pro_tx_hash, generation,
                               first_epoch));

    const auto other_genesis{GetChildKeyTreeId(
        NonNullHash(3), pro_tx_hash, generation, first_epoch)};
    const auto other_operator{GetChildKeyTreeId(
        genesis, NonNullHash(3), generation, first_epoch)};
    const auto other_generation{GetChildKeyTreeId(
        genesis, pro_tx_hash, generation + 1, first_epoch)};
    const auto other_first_epoch{GetChildKeyTreeId(
        genesis, pro_tx_hash, generation, first_epoch + 1)};
    BOOST_REQUIRE(other_genesis);
    BOOST_REQUIRE(other_operator);
    BOOST_REQUIRE(other_generation);
    BOOST_REQUIRE(other_first_epoch);
    BOOST_CHECK(*tree_id != *other_genesis);
    BOOST_CHECK(*tree_id != *other_operator);
    BOOST_CHECK(*tree_id != *other_generation);
    BOOST_CHECK(*tree_id != *other_first_epoch);

    BOOST_CHECK(!GetChildKeyTreeId(
        uint256{}, pro_tx_hash, generation, first_epoch));
    BOOST_CHECK(!GetChildKeyTreeId(
        genesis, uint256{}, generation, first_epoch));
    BOOST_CHECK(!GetChildKeyTreeId(
        genesis, pro_tx_hash, /*generation=*/0, first_epoch));
    BOOST_CHECK(!GetChildKeyTreeId(
        genesis, pro_tx_hash, CHILD_KEY_TREE_MAX_GENERATION + 1,
        first_epoch));
    constexpr uint32_t last_valid_first_epoch{
        std::numeric_limits<uint32_t>::max() -
        static_cast<uint32_t>(CHILD_KEY_TREE_LEAF_COUNT - 1)};
    BOOST_CHECK(GetChildKeyTreeId(
        genesis, pro_tx_hash, generation, last_valid_first_epoch));
    BOOST_CHECK(!GetChildKeyTreeId(
        genesis, pro_tx_hash, generation,
        last_valid_first_epoch + 1));
}

BOOST_AUTO_TEST_CASE(sentry_sdk_global_record_wire_vector)
{
    // Pin the full Sentry SDK vector independently of the Core profile constants.
    GlobalKeyRecord global;
    global.key_version = 1;
    global.activated_height = 1440;
    const auto key{ParseHex("7f913748b280de3ed65444fced6d4d4c5a25e4e6d6065eba8c6522e73085cf2ef62b5b70b163b3a6f878c9253221aca5")};
    BOOST_REQUIRE_EQUAL(key.size(), global.public_key.size());
    std::copy(key.begin(), key.end(), global.public_key.begin());
    auto& child{global.child_key_commitment};
    child.generation = 1;
    child.first_epoch = 7;
    std::fill(child.tree_id.begin(), child.tree_id.end(), 0x66);
    std::fill(child.root.begin(), child.root.end(), 0x77);
    BOOST_REQUIRE(global.IsStructurallyValid());
    DataStream encoded;
    encoded << global;
    BOOST_CHECK_EQUAL(HexStr(encoded),
        "02000100010000007f913748b280de3ed65444fced6d4d4c5a25e4e6d6065eba8c6522e73085cf2ef62b5b70b163b3a6f878c9253221aca5"
        "01000200eb0010000100000007000000"
        "6666666666666666666666666666666666666666666666666666666666666666"
        "7777777777777777777777777777777777777777777777777777777777777777a0050000");
    BOOST_CHECK_EQUAL(encoded.size(), GlobalKeyRecord::WIRE_SIZE);
    global.version = 1;
    BOOST_CHECK(!global.IsStructurallyValid());
    global.version = GLOBAL_KEY_RECORD_VERSION;
    global.profile = 2;
    BOOST_CHECK(!global.IsStructurallyValid());
}

BOOST_AUTO_TEST_CASE(records_and_commitment_canonicality)
{
    GlobalKeyRecord global;
    global.key_version = 1;
    global.public_key[0] = 1;
    global.child_key_commitment.generation = 1;
    global.child_key_commitment.tree_id = NonNullHash(2);
    global.child_key_commitment.root = NonNullHash(3);
    global.activated_height = 1440;
    BOOST_CHECK(global.IsStructurallyValid());
    BOOST_CHECK(RoundTrip(global) == global);
    global.profile++;
    BOOST_CHECK(!global.IsStructurallyValid());

    auto commitment = GlobalKeyRecord{}.child_key_commitment;
    commitment.generation = 1;
    commitment.tree_id = NonNullHash(4);
    commitment.root = NonNullHash(5);
    BOOST_REQUIRE(commitment.IsStructurallyValid());
    BOOST_CHECK(commitment.CoversEpoch(0));
    BOOST_CHECK(commitment.CoversEpoch(CHILD_KEY_TREE_LEAF_COUNT - 1));
    BOOST_CHECK(!commitment.CoversEpoch(CHILD_KEY_TREE_LEAF_COUNT));
    commitment.generation = CHILD_KEY_TREE_MAX_GENERATION;
    BOOST_CHECK(commitment.IsStructurallyValid());
    BOOST_CHECK(!CanAdvanceChildKeyTreeGeneration(commitment.generation));
    commitment.generation = CHILD_KEY_TREE_MAX_GENERATION + 1;
    BOOST_CHECK(!commitment.IsStructurallyValid());
    commitment.generation = 1;
    commitment.tree_id.SetNull();
    BOOST_CHECK(!commitment.IsStructurallyValid());
}

BOOST_AUTO_TEST_CASE(cursor_and_descriptor_structure)
{
    BTCCursor cursor;
    BOOST_CHECK(cursor.IsNull());
    BOOST_CHECK(cursor.IsStructurallyValid());
    cursor.sys_height = 10;
    BOOST_CHECK(!cursor.IsStructurallyValid());
    cursor.sys_hash = NonNullHash(1);
    cursor.btc_hash = NonNullHash(2);
    BOOST_CHECK(cursor.IsStructurallyValid());

    QuorumDescriptor descriptor;
    descriptor.epoch = 5;
    descriptor.base_height = 1440;
    descriptor.base_hash = NonNullHash(3);
    descriptor.snapshot_height = 1152;
    descriptor.snapshot_hash = NonNullHash(4);
    descriptor.member_root = NonNullHash(5);
    descriptor.child_key_root = NonNullHash(6);
    descriptor.roster_beacon_hash = NonNullHash(7);
    SetFirstMembers(descriptor.valid_members, QUORUM_MIN_VALID);
    descriptor.valid_count = QUORUM_MIN_VALID;
    BOOST_CHECK(descriptor.IsStructurallyValid());
    BOOST_CHECK(RoundTrip(descriptor) == descriptor);
    descriptor.valid_count--;
    BOOST_CHECK(!descriptor.IsStructurallyValid());
}

BOOST_AUTO_TEST_CASE(initialization_alone_has_no_authorization_base)
{
    auto statement{ValidStatement()};
    statement.roster_transition =
        RosterAuthorizationTransitionKind::INITIALIZE;
    statement.roster_authorization_base = {};
    BOOST_CHECK(statement.IsStructurallyValid());
    auto gated_initialize{statement};
    for (auto& seed : gated_initialize.roster_beacons.active.seeds) {
        seed.readiness_group_floor_plus_one = 1;
    }
    gated_initialize.roster_beacons.next.readiness_group_floor_plus_one = 1;
    gated_initialize.roster_beacons.active.recovery_authority_source
        .normal_beacon.readiness_group_floor_plus_one = 1;
    BOOST_REQUIRE(gated_initialize.roster_beacons.IsStructurallyValid());
    BOOST_CHECK(!gated_initialize.IsStructurallyValid());
    statement.roster_authorization_base = {
        statement.previous_chainlock_height,
        statement.previous_chainlock_hash,
        NonNullHash(11)};
    BOOST_CHECK(!statement.IsStructurallyValid());

    auto transcript{ValidTranscript()};
    transcript.statement.roster_transition =
        RosterAuthorizationTransitionKind::INITIALIZE;
    transcript.statement.roster_authorization_base = {};
    BOOST_CHECK(transcript.IsStructurallyValid());
    transcript.statement.roster_authorization_base = {
        transcript.statement.previous_chainlock_height,
        transcript.statement.previous_chainlock_hash,
        NonNullHash(12)};
    BOOST_CHECK(!transcript.IsStructurallyValid());

    const std::array continuous_kinds{
        RosterAuthorizationTransitionKind::KEEP,
        RosterAuthorizationTransitionKind::OBSERVE,
        RosterAuthorizationTransitionKind::REVEAL,
        RosterAuthorizationTransitionKind::ROTATE,
        RosterAuthorizationTransitionKind::RECOVER};
    for (const auto kind : continuous_kinds) {
        auto statement{ValidStatement()};
        statement.roster_transition = kind;
        BOOST_CHECK(statement.IsStructurallyValid());
        statement.roster_authorization_base = {};
        BOOST_CHECK(!statement.IsStructurallyValid());

        auto transcript{ValidTranscript()};
        transcript.statement.roster_transition = kind;
        BOOST_CHECK(transcript.IsStructurallyValid());
        transcript.statement.roster_authorization_base = {};
        BOOST_CHECK(!transcript.IsStructurallyValid());
    }
}

BOOST_AUTO_TEST_CASE(chainlock_share_exact_geometry_and_roundtrip)
{
    ChainLockShare share;
    share.transcript = ValidTranscript();

    share.authenticated_signature = llmq::pq::test::PlaceholderShare();
    share.authenticated_signature.body[2] = 1;
    BOOST_REQUIRE(share.IsStructurallyValid());
    BOOST_CHECK_EQUAL(&share.GetStatement(), &share.transcript.statement);

    DataStream statement_stream;
    statement_stream << share.GetStatement();
    DataStream share_stream;
    share_stream << share;
    BOOST_CHECK_EQUAL(statement_stream.size(), ChainLockStatement::WIRE_SIZE);
    BOOST_CHECK_EQUAL(share_stream.size(), ChainLockShare::WIRE_SIZE);
    BOOST_REQUIRE_GE(share_stream.size(), statement_stream.size());
    BOOST_CHECK(std::equal(statement_stream.begin(), statement_stream.end(),
                           share_stream.begin()));

    ChainLockShare decoded;
    share_stream >> decoded;
    BOOST_CHECK(share_stream.empty());
    BOOST_CHECK(decoded == share);
    BOOST_CHECK(decoded.GetStatement() == share.GetStatement());

    share.transcript.statement.block_hash.SetNull();
    BOOST_REQUIRE(!share.IsStructurallyValid());
    DataStream malformed_stream;
    malformed_stream << share;
    BOOST_CHECK_THROW(malformed_stream >> decoded, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(chainlock_share_transcript_canonical_vector)
{
    const ChainLockShareTranscript transcript{ValidTranscript()};
    const uint256 genesis_hash{NonNullHash(100)};

    DataStream encoded;
    encoded << transcript;
    BOOST_REQUIRE_EQUAL(encoded.size(), ChainLockShareTranscript::WIRE_SIZE);

    BOOST_CHECK_EQUAL(
        Hash(encoded).ToString(),
        "96d68c6a2d83636345f26d571a20bc54fd4209f701a2d0cc48ea80e83575c392");
    BOOST_CHECK_EQUAL(
        GetChainLockShareHash(genesis_hash, transcript).ToString(),
        "e1972c617f06368d3c3d70a7116943d42e5c5327f49fd35b2d55e9743462bee6");
}

BOOST_AUTO_TEST_CASE(final_chainlock_exact_geometry_and_roundtrip)
{
    FinalChainLock chainlock = ValidChainLock();
    BOOST_REQUIRE(chainlock.IsStructurallyValid());
    BOOST_CHECK(IsSelectedQuorumMask(0b0111));
    BOOST_CHECK(IsSelectedQuorumMask(0b1011));
    BOOST_CHECK(!IsSelectedQuorumMask(0b0011));
    BOOST_CHECK(!IsSelectedQuorumMask(0b1111));
    BOOST_CHECK(!IsSelectedQuorumMask(0b10000111));

    DataStream stream;
    stream << chainlock;
    BOOST_CHECK_EQUAL(stream.size(), FinalChainLockSerializedSize());
    BOOST_CHECK_LT(stream.size(), MAX_CHAINLOCK_SIZE);
    FinalChainLock decoded = ReadFinalChainLock(stream, FinalChainLockSerializedSize());
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(decoded == chainlock);

    const auto first = chainlock.SignatureOffset(0, 0);
    const auto last_first_quorum = chainlock.SignatureOffset(0, QUORUM_THRESHOLD - 1);
    const auto first_second_quorum = chainlock.SignatureOffset(1, 0);
    const auto first_third_quorum = chainlock.SignatureOffset(3, 0);
    BOOST_REQUIRE(first && last_first_quorum && first_second_quorum && first_third_quorum);
    BOOST_CHECK_EQUAL(*first, 0U);
    BOOST_CHECK_EQUAL(*last_first_quorum, QUORUM_THRESHOLD - 1);
    BOOST_CHECK_EQUAL(*first_second_quorum, QUORUM_THRESHOLD);
    BOOST_CHECK_EQUAL(*first_third_quorum, 2 * QUORUM_THRESHOLD);
    BOOST_CHECK(!chainlock.SignatureOffset(2, 0));
    BOOST_CHECK(!chainlock.SignatureOffset(4, 0));
    BOOST_CHECK(!chainlock.SignatureOffset(0, QUORUM_SIZE));
}

BOOST_AUTO_TEST_CASE(final_chainlock_rejects_declared_payload_size)
{
    const FinalChainLock chainlock = ValidChainLock();
    DataStream encoded;
    encoded << chainlock;
    BOOST_CHECK_THROW(ReadFinalChainLock(encoded, FinalChainLock::WIRE_SIZE - 1),
                      std::ios_base::failure);

    DataStream encoded_oversize;
    encoded_oversize << chainlock;
    BOOST_CHECK_THROW(ReadFinalChainLock(encoded_oversize, MAX_CHAINLOCK_SIZE + 1),
                      std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(compact_final_chainlock_has_canonical_header_and_exact_witness_prefixes)
{
    auto full{ValidChainLock()};
    for (std::size_t i{0}; i < full.signatures.size(); ++i) {
        full.signatures[i].body[2] = static_cast<uint8_t>(i);
        full.signatures[i].body[CHILD_SIGNATURE_SIZE - 1] =
            static_cast<uint8_t>(i >> 8);
    }
    auto compact{CompactFinalChainLock::FromFull(full)};
    BOOST_REQUIRE(compact);
    BOOST_CHECK(compact->IsStructurallyValid());
    BOOST_CHECK(compact->statement == full.statement);
    BOOST_CHECK(compact->signer_bitmaps == full.signer_bitmaps);
    BOOST_CHECK_EQUAL(compact->selected_quorum_mask, full.selected_quorum_mask);
    BOOST_REQUIRE_EQUAL(compact->signatures.size(), FINAL_SIGNATURE_COUNT);
    for (std::size_t i{0}; i < compact->signatures.size(); ++i) {
        const auto& prefix{compact->signatures[i]};
        BOOST_CHECK(std::equal(prefix.begin(), prefix.end(), full.signatures[i].body.begin()));
    }

    DataStream encoded;
    encoded << *compact;
    BOOST_REQUIRE_EQUAL(encoded.size(), CompactFinalChainLock::WIRE_SIZE);
    BOOST_CHECK_THROW(ReadCompactFinalChainLock(encoded, encoded.size() + 1), std::ios_base::failure);
    BOOST_CHECK_THROW(ReadCompactFinalChainLock(encoded, encoded.size() - 1), std::ios_base::failure);
    BOOST_CHECK(ReadCompactFinalChainLock(encoded, encoded.size()) == *compact);
    BOOST_CHECK(encoded.empty());

    compact->signer_bitmaps[2][0] = 1;
    BOOST_CHECK_THROW(encoded << *compact, std::ios_base::failure);
    full.signatures.front().body[17] = SCHEDULED_USAGE_CAP;
    BOOST_CHECK(!CompactFinalChainLock::FromFull(full));
    full.signatures.front().body[17] = 0;

    full.selected_quorum_mask = 0;
    BOOST_CHECK(!CompactFinalChainLock::FromFull(full));
}

BOOST_AUTO_TEST_CASE(child_relay_descriptor_wire_roundtrip)
{
    ChildRelayDescriptor descriptor;
    descriptor.siblings.back() = uint256{3};
    descriptor.public_key.front() = 0x11;
    descriptor.public_key.back() = 0x99;
    DataStream wire;
    wire << descriptor;
    BOOST_REQUIRE_EQUAL(wire.size(), ChildRelayDescriptor::WIRE_SIZE);
    ChildRelayDescriptor decoded;
    wire >> decoded;
    BOOST_CHECK(decoded == descriptor);
    BOOST_CHECK(wire.empty());
}

BOOST_AUTO_TEST_CASE(final_chainlock_rejects_noncanonical_bitmaps)
{
    for (const std::size_t count : {QUORUM_THRESHOLD - 1,
                                    QUORUM_THRESHOLD + 1}) {
        FinalChainLock chainlock = ValidChainLock();
        SetFirstMembers(chainlock.signer_bitmaps[0], count);
        BOOST_CHECK(!chainlock.IsStructurallyValid());
        DataStream stream;
        stream << chainlock;
        FinalChainLock decoded;
        BOOST_CHECK_THROW(stream >> decoded, std::ios_base::failure);
    }

    FinalChainLock nonzero_unselected = ValidChainLock();
    nonzero_unselected.signer_bitmaps[2][0] = 1;
    BOOST_CHECK(!nonzero_unselected.IsStructurallyValid());

    FinalChainLock two_quorums = ValidChainLock();
    two_quorums.selected_quorum_mask = 0b0011;
    SetFirstMembers(two_quorums.signer_bitmaps[3], 0);
    BOOST_CHECK(!two_quorums.IsStructurallyValid());

    FinalChainLock four_quorums = ValidChainLock();
    four_quorums.selected_quorum_mask = 0b1111;
    SetFirstMembers(four_quorums.signer_bitmaps[2], QUORUM_THRESHOLD);
    BOOST_CHECK(!four_quorums.IsStructurallyValid());

    FinalChainLock too_few_signatures = ValidChainLock();
    too_few_signatures.signatures.resize(FINAL_SIGNATURE_COUNT - 1);
    BOOST_CHECK(!too_few_signatures.IsStructurallyValid());
    DataStream too_few_stream;
    BOOST_CHECK_THROW(too_few_stream << too_few_signatures, std::ios_base::failure);

    FinalChainLock too_many_signatures = ValidChainLock();
    too_many_signatures.signatures.resize(FINAL_SIGNATURE_COUNT + 1);
    BOOST_CHECK(!too_many_signatures.IsStructurallyValid());
    DataStream too_many_stream;
    BOOST_CHECK_THROW(too_many_stream << too_many_signatures, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(final_chainlock_rejects_truncated_encoding)
{
    const FinalChainLock chainlock = ValidChainLock();
    DataStream encoded;
    encoded << chainlock;
    BOOST_REQUIRE_EQUAL(encoded.size(), FinalChainLockSerializedSize());

    const std::vector<std::byte> truncated(encoded.begin(), encoded.end() - 1);
    DataStream stream{truncated};
    FinalChainLock decoded;
    BOOST_CHECK_THROW(stream >> decoded, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(final_chainlock_rejects_wire_signature_count_before_allocation)
{
    FinalChainLock chainlock = ValidChainLock();
    DataStream encoded;
    encoded << chainlock;
    BOOST_REQUIRE_EQUAL(encoded.size(), FinalChainLockSerializedSize());

    constexpr std::size_t SIGNATURE_COUNT_OFFSET{
        FinalChainLock::WIRE_SIZE - sizeof(uint16_t) -
        FINAL_SIGNATURE_COUNT * AuthenticatedChildSignature::WIRE_SIZE};
    const uint16_t too_few{FINAL_SIGNATURE_COUNT - 1};
    encoded[SIGNATURE_COUNT_OFFSET] =
        static_cast<std::byte>(too_few & 0xff);
    encoded[SIGNATURE_COUNT_OFFSET + 1] =
        static_cast<std::byte>(too_few >> 8);
    FinalChainLock decoded;
    BOOST_CHECK_THROW(encoded >> decoded, std::ios_base::failure);

    DataStream encoded_too_many;
    encoded_too_many << chainlock;
    const uint16_t too_many{FINAL_SIGNATURE_COUNT + 1};
    encoded_too_many[SIGNATURE_COUNT_OFFSET] =
        static_cast<std::byte>(too_many & 0xff);
    encoded_too_many[SIGNATURE_COUNT_OFFSET + 1] =
        static_cast<std::byte>(too_many >> 8);
    BOOST_CHECK_THROW(encoded_too_many >> decoded, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(logical_and_witness_ids_are_separated)
{
    const uint256 genesis = NonNullHash(100);
    FinalChainLock first = ValidChainLock();
    FinalChainLock second = first;

    SetFirstMembers(second.signer_bitmaps[0], 0);
    for (std::size_t member{QUORUM_SIZE - QUORUM_THRESHOLD}; member < QUORUM_SIZE; ++member) {
        second.signer_bitmaps[0][member / 8] |=
            static_cast<uint8_t>(uint8_t{1} << (member % 8));
    }
    second.signatures[0].body[2] ^= 1;

    BOOST_REQUIRE(first.IsStructurallyValid());
    BOOST_REQUIRE(second.IsStructurallyValid());
    BOOST_CHECK(first.GetLogicalId(genesis) == second.GetLogicalId(genesis));
    BOOST_CHECK(first.GetWitnessId(genesis) != second.GetWitnessId(genesis));
    BOOST_CHECK(first.GetLogicalId(genesis) != first.GetLogicalId(NonNullHash(101)));
    BOOST_CHECK(first.GetWitnessId(genesis) != first.GetWitnessId(NonNullHash(101)));
}

BOOST_AUTO_TEST_CASE(share_hash_binds_member_epoch_btcc_and_genesis)
{
    ChainLockShareTranscript transcript;
    transcript.statement = ValidStatement();
    transcript.quorum_epoch = 5;
    transcript.quorum_base_hash = NonNullHash(4);
    transcript.member_index = 10;
    transcript.member_pro_tx_hash = NonNullHash(5);
    BOOST_REQUIRE(transcript.IsStructurallyValid());

    const uint256 genesis = NonNullHash(100);
    const uint256 baseline = GetChainLockShareHash(genesis, transcript);
    auto changed = transcript;
    changed.member_index++;
    BOOST_CHECK(baseline != GetChainLockShareHash(genesis, changed));
    changed = transcript;
    changed.quorum_epoch++;
    BOOST_CHECK(baseline != GetChainLockShareHash(genesis, changed));
    changed = transcript;
    changed.statement.btcc_advance = BTCCAdvance::ADVANCE;
    BOOST_CHECK(baseline != GetChainLockShareHash(genesis, changed));
    BOOST_CHECK(!changed.IsStructurallyValid());

    ChainLockStatement statement = ValidStatement();
    statement.accepted_btcc_cursor = {};
    statement.btcc_advance = BTCCAdvance::ADVANCE;
    BOOST_CHECK(!statement.IsStructurallyValid());

    const BTCCursor previous_cursor{
        1430, NonNullHash(201), NonNullHash(202)};
    const BTCCursor advanced_cursor{
        1440, NonNullHash(203), NonNullHash(204)};
    statement = ValidStatement();
    statement.previous_btcc_cursor = previous_cursor;
    statement.accepted_btcc_cursor = previous_cursor;
    BOOST_CHECK(statement.IsStructurallyValid());
    statement.btcc_advance = BTCCAdvance::ADVANCE;
    BOOST_CHECK(!statement.IsStructurallyValid());
    statement.accepted_btcc_cursor = advanced_cursor;
    BOOST_CHECK(statement.IsStructurallyValid());
    statement.previous_btcc_cursor = advanced_cursor;
    statement.accepted_btcc_cursor = previous_cursor;
    BOOST_CHECK(!statement.IsStructurallyValid());
    BOOST_CHECK(baseline != GetChainLockShareHash(NonNullHash(101), transcript));
}

BOOST_AUTO_TEST_CASE(chainlock_announcement_wire_identifies_exact_witness)
{
    const uint256 genesis{NonNullHash(400)};
    auto certificate{ValidChainLock()};
    const uint256 logical_id{certificate.GetLogicalId(genesis)};
    const auto offer{ChainLockAnnouncement::FromFull(certificate, logical_id, certificate.GetWitnessId(genesis))};
    BOOST_REQUIRE(offer.IsStructurallyValid());
    DataStream wire;
    wire << offer;
    BOOST_CHECK_EQUAL(wire.size(), ChainLockAnnouncement::WIRE_SIZE);
    ChainLockAnnouncement parsed;
    wire >> parsed;
    BOOST_CHECK(parsed == offer);
    BOOST_CHECK(wire.empty());

    // Changing only the witness cannot be detected by the logical ID.
    certificate.signatures.back().body[2] ^= 1;
    auto alternate{ChainLockAnnouncement::FromFull(
        certificate, certificate.GetLogicalId(genesis), certificate.GetWitnessId(genesis))};
    BOOST_CHECK(alternate.logical_id == offer.logical_id);
    BOOST_CHECK(alternate.witness_id != offer.witness_id);
    BOOST_CHECK(alternate.signer_bitmaps == offer.signer_bitmaps);
    BOOST_CHECK(alternate != offer);
    alternate.witness_id.SetNull();
    BOOST_CHECK(!alternate.IsStructurallyValid());
    parsed.selected_quorum_mask = 0;
    BOOST_CHECK(!parsed.IsStructurallyValid());
    parsed = offer;
    parsed.signer_bitmaps[0].fill(0);
    BOOST_CHECK(!parsed.IsStructurallyValid());
}

BOOST_AUTO_TEST_SUITE_END()
