// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/pq_providertx.h>
#include <crypto/slhdsa/slhdsa.h>

#include <llmq/pq_global_auth.h>
#include <streams.h>

#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

using namespace llmq::pq;

namespace {

uint256 NonNullHash(uint32_t value)
{
    uint256 hash;
    for (std::size_t i{0}; i < sizeof(value); ++i) {
        hash.begin()[i] = static_cast<uint8_t>(value >> (8 * i));
    }
    if (hash.IsNull()) hash.begin()[0] = 1;
    return hash;
}

ChildKeyTreeCommitment Commitment(uint32_t generation = 1)
{
    ChildKeyTreeCommitment commitment;
    commitment.generation = generation;
    commitment.first_epoch = 7;
    commitment.tree_id = NonNullHash(100 + generation);
    commitment.root = NonNullHash(200 + generation);
    return commitment;
}

GlobalKeyTxPayload ValidGlobal(GlobalKeyOperation operation)
{
    GlobalKeyTxPayload payload;
    payload.operation = operation;
    payload.pro_tx_hash = NonNullHash(1);
    payload.candidate.key_version =
        operation == GlobalKeyOperation::INITIAL ? 1 : 2;
    payload.candidate.public_key[0] = 2;
    payload.candidate.child_key_commitment = Commitment();
    payload.transaction_inputs_hash = NonNullHash(3);
    if (operation == GlobalKeyOperation::INITIAL) {
        payload.owner_authorization[0] = 27;
        payload.owner_authorization[1] = 1;
        payload.owner_authorization.back() = 1;
    }
    payload.authorization[0] = 4;
    return payload;
}

std::vector<unsigned char> Encode(const GlobalKeyTxPayload& value)
{
    DataStream stream;
    stream << value;
    const auto bytes = MakeUCharSpan(stream);
    return {bytes.begin(), bytes.end()};
}

} // namespace

BOOST_AUTO_TEST_SUITE(pq_providertx_tests)

BOOST_AUTO_TEST_CASE(global_payload_is_fixed_and_canonical)
{
    for (const auto operation : {GlobalKeyOperation::INITIAL,
                                 GlobalKeyOperation::ROTATE}) {
        const auto payload = ValidGlobal(operation);
        BOOST_REQUIRE(payload.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION));
        const auto encoded = Encode(payload);
        BOOST_CHECK_EQUAL(encoded.size(), GlobalKeyTxPayload::WIRE_SIZE);
        GlobalKeyTxPayload decoded;
        BOOST_REQUIRE(DecodeGlobalKeyTxPayload(encoded, decoded));
        BOOST_CHECK(decoded == payload);

        auto truncated = encoded;
        truncated.pop_back();
        BOOST_CHECK(!DecodeGlobalKeyTxPayload(truncated, decoded));
        auto suffixed = encoded;
        suffixed.push_back(0);
        BOOST_CHECK(!DecodeGlobalKeyTxPayload(suffixed, decoded));
    }

    auto payload = ValidGlobal(GlobalKeyOperation::INITIAL);
    BOOST_CHECK(!payload.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION + 1));
    payload.version++;
    BOOST_CHECK(!payload.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION));
    payload = ValidGlobal(GlobalKeyOperation::INITIAL);
    payload.candidate.child_key_commitment.root.SetNull();
    BOOST_CHECK(!payload.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION));
    payload = ValidGlobal(GlobalKeyOperation::ROTATE);
    payload.candidate.activated_height = 1;
    BOOST_CHECK(!payload.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION));
    payload = ValidGlobal(GlobalKeyOperation::ROTATE);
    payload.authorization.fill(0);
    BOOST_CHECK(!payload.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION));

    payload = ValidGlobal(GlobalKeyOperation::INITIAL);
    payload.owner_authorization.fill(0);
    BOOST_CHECK(!payload.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION));
    payload = ValidGlobal(GlobalKeyOperation::INITIAL);
    payload.owner_authorization[0] = 26;
    BOOST_CHECK(!payload.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION));
    payload = ValidGlobal(GlobalKeyOperation::ROTATE);
    payload.owner_authorization[0] = 27;
    payload.owner_authorization[1] = 1;
    BOOST_CHECK(!payload.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION));
}

BOOST_AUTO_TEST_CASE(owner_registration_digest_binds_child_root_metadata)
{
    const uint256 genesis = NonNullHash(9);
    const auto payload = ValidGlobal(GlobalKeyOperation::INITIAL);
    const auto digest = GetGlobalOwnerRegistrationAuthorizationHash(
        genesis, payload);
    BOOST_REQUIRE(digest);

    auto changed = payload;
    changed.pro_tx_hash = NonNullHash(10);
    auto changed_digest = GetGlobalOwnerRegistrationAuthorizationHash(
        genesis, changed);
    BOOST_REQUIRE(changed_digest);
    BOOST_CHECK(*digest != *changed_digest);
    changed = payload;
    changed.candidate.child_key_commitment.root = NonNullHash(11);
    changed_digest = GetGlobalOwnerRegistrationAuthorizationHash(
        genesis, changed);
    BOOST_REQUIRE(changed_digest);
    BOOST_CHECK(*digest != *changed_digest);
    changed = payload;
    changed.candidate.child_key_commitment.tree_id = NonNullHash(12);
    changed_digest = GetGlobalOwnerRegistrationAuthorizationHash(
        genesis, changed);
    BOOST_REQUIRE(changed_digest);
    BOOST_CHECK(*digest != *changed_digest);
    changed = payload;
    changed.transaction_inputs_hash = NonNullHash(13);
    changed_digest = GetGlobalOwnerRegistrationAuthorizationHash(
        genesis, changed);
    BOOST_REQUIRE(changed_digest);
    BOOST_CHECK(*digest != *changed_digest);
}

BOOST_AUTO_TEST_CASE(global_transcript_binds_complete_candidate)
{
    const uint256 genesis = NonNullHash(20);
    auto payload = ValidGlobal(GlobalKeyOperation::INITIAL);
    const uint256 registration = GetGlobalRegistrationHash(
        genesis, payload.pro_tx_hash, payload.candidate,
        payload.transaction_inputs_hash);

    auto changed = payload;
    changed.candidate.child_key_commitment.first_epoch++;
    BOOST_CHECK(registration != GetGlobalRegistrationHash(
                                    genesis, changed.pro_tx_hash,
                                    changed.candidate,
                                    changed.transaction_inputs_hash));
    changed = payload;
    changed.candidate.public_key[1] = 1;
    BOOST_CHECK(registration != GetGlobalRegistrationHash(
                                    genesis, changed.pro_tx_hash,
                                    changed.candidate,
                                    changed.transaction_inputs_hash));
    changed = payload;
    changed.transaction_inputs_hash = NonNullHash(21);
    BOOST_CHECK(registration != GetGlobalRegistrationHash(
                                    genesis, changed.pro_tx_hash,
                                    changed.candidate,
                                    changed.transaction_inputs_hash));
}

BOOST_AUTO_TEST_CASE(pq_owner_registration_has_distinct_authority_type_and_no_legacy_fallback)
{
    const auto genesis = NonNullHash(31);
    auto payload = ValidGlobal(GlobalKeyOperation::INITIAL);
    const auto legacy_payload = payload;
    payload.owner_type = GlobalKeyOwner::P2MR;
    payload.owner_authorization = {};
    payload.owner_key_version = 2;
    payload.owner_leaf_version = p2mr::SLH_LEAF_VERSION;
    slhdsa::KeyGenerationSeed seed{};
    seed.fill(0x71);
    auto owner = slhdsa::GenerateSecretKey(seed);
    BOOST_REQUIRE(owner);
    OwnerKeyRecord owner_record;
    GlobalPublicKey public_key{};
    BOOST_REQUIRE(owner->GetPublicKey(public_key));
    payload.owner_opening = public_key;
    GlobalPublicKey successor{};
    successor.fill(0x67);
    payload.next_owner_commitment = OwnerAuthorityCommitment(genesis, successor);
    payload.next_owner_nonce = uint256::ONEV;
    BOOST_REQUIRE(owner_record.UpdateCommitment(OwnerAuthorityCommitment(genesis, public_key), 100));
    owner_record.key_version = 2;
    const auto digest = GetGlobalOwnerRegistrationAuthorizationHash(genesis, payload);
    BOOST_REQUIRE(digest);
    BOOST_REQUIRE(slhdsa::SignDeterministic(*owner,
        std::span<const uint8_t>{digest->begin(), digest->size()},
        std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(PQ_GLOBAL_OWNER_REGISTER_CONTEXT.data()),
                                PQ_GLOBAL_OWNER_REGISTER_CONTEXT.size()},
        payload.pq_owner_authorization));
    BOOST_REQUIRE(payload.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION));
    const auto encoded = Encode(payload);
    BOOST_CHECK_EQUAL(encoded.size(), GlobalKeyTxPayload::PQ_OWNER_WIRE_SIZE);
    GlobalKeyTxPayload decoded;
    BOOST_REQUIRE(DecodeGlobalKeyTxPayload(encoded, decoded));
    BOOST_CHECK(decoded == payload);
    BOOST_REQUIRE_EQUAL(encoded.at(0), PQ_GLOBAL_KEY_PAYLOAD_VERSION);
    BOOST_REQUIRE_EQUAL(encoded.at(1), static_cast<uint8_t>(GlobalKeyOwner::P2MR));
    for (const auto& [format, owner_type] : {std::pair{2U, 0U}, std::pair{1U, 0U}, std::pair{1U, 2U}}) {
        auto wrong_header = encoded;
        wrong_header[0] = format;
        wrong_header[1] = owner_type;
        BOOST_CHECK(!DecodeGlobalKeyTxPayload(wrong_header, decoded));
    }
    BOOST_CHECK(std::search(encoded.begin(), encoded.end(), successor.begin(), successor.end()) == encoded.end());
    BOOST_CHECK(VerifyGlobalOwnerRegistrationAuthorization(genesis, payload, CKeyID{}, owner_record));
    BOOST_CHECK(!VerifyGlobalOwnerRegistrationAuthorization(genesis, legacy_payload, CKeyID{}, owner_record));
    BOOST_CHECK(!VerifyGlobalOwnerRegistrationAuthorization(genesis, payload, CKeyID{}, OwnerKeyRecord{}));
    for (const uint8_t version : {0x00, 0xc0, 0xc3, 0xc4}) {
        auto different_leaf = payload;
        different_leaf.owner_leaf_version = version;
        BOOST_CHECK(!different_leaf.IsTriviallyValid(GlobalKeyTxPayload::SPECIALTX_TYPE));
        BOOST_CHECK(!GetGlobalOwnerRegistrationAuthorizationHash(genesis, different_leaf));
        BOOST_CHECK(!VerifyGlobalOwnerRegistrationAuthorization(genesis, different_leaf, CKeyID{}, owner_record));
    }
    auto previous_version = owner_record;
    --previous_version.key_version;
    BOOST_CHECK(!VerifyGlobalOwnerRegistrationAuthorization(genesis, payload, CKeyID{}, previous_version));
    BOOST_CHECK(!VerifyGlobalOwnerRegistrationAuthorization(NonNullHash(32), payload, CKeyID{}, owner_record));
    auto changed = payload;
    changed.candidate.child_key_commitment.root = NonNullHash(33);
    BOOST_CHECK(!VerifyGlobalOwnerRegistrationAuthorization(genesis, changed, CKeyID{}, owner_record));
    changed = payload;
    changed.transaction_inputs_hash = NonNullHash(34);
    BOOST_CHECK(!VerifyGlobalOwnerRegistrationAuthorization(genesis, changed, CKeyID{}, owner_record));
    changed = payload;
    changed.owner_authorization = legacy_payload.owner_authorization;
    BOOST_CHECK(!changed.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION));
    changed = payload;
    changed.next_owner_nonce.SetNull();
    BOOST_CHECK(!VerifyGlobalOwnerRegistrationAuthorization(genesis, changed, CKeyID{}, owner_record));
    changed = payload;
    changed.next_owner_commitment[1] ^= 1;
    BOOST_CHECK(!VerifyGlobalOwnerRegistrationAuthorization(genesis, changed, CKeyID{}, owner_record));
    changed.next_owner_commitment = owner_record.commitment;
    BOOST_CHECK(!GetGlobalOwnerRegistrationAuthorizationHash(genesis, changed));
    changed.next_owner_commitment = OwnerAuthorityCommitment(genesis, payload.candidate.public_key);
    BOOST_CHECK(!GetGlobalOwnerRegistrationAuthorizationHash(genesis, changed));
    changed = payload;
    changed.operation = GlobalKeyOperation::ROTATE;
    BOOST_CHECK(!changed.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION));
    changed.candidate.key_version = 2;
    BOOST_REQUIRE(changed.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION));
    BOOST_CHECK(!VerifyGlobalOwnerRegistrationAuthorization(genesis, changed, CKeyID{}, owner_record));
    const auto rotation_digest{GetGlobalOwnerRegistrationAuthorizationHash(genesis, changed)};
    BOOST_REQUIRE(rotation_digest);
    BOOST_REQUIRE(slhdsa::SignDeterministic(*owner,
        std::span{rotation_digest->begin(), rotation_digest->size()},
        std::span{reinterpret_cast<const uint8_t*>(PQ_GLOBAL_OWNER_REGISTER_CONTEXT.data()),
                  PQ_GLOBAL_OWNER_REGISTER_CONTEXT.size()}, changed.pq_owner_authorization));
    BOOST_REQUIRE(VerifyGlobalOwnerRegistrationAuthorization(genesis, changed, CKeyID{}, owner_record));
    BOOST_REQUIRE(owner_record.UpdateCommitment(changed.next_owner_commitment, 101));
    BOOST_CHECK(!VerifyGlobalOwnerRegistrationAuthorization(genesis, changed, CKeyID{}, owner_record));
    auto truncated = encoded;
    truncated.pop_back();
    BOOST_CHECK(!DecodeGlobalKeyTxPayload(truncated, decoded));
    auto extended = encoded;
    extended.push_back(0);
    BOOST_CHECK(!DecodeGlobalKeyTxPayload(extended, decoded));
}

BOOST_AUTO_TEST_SUITE_END()
