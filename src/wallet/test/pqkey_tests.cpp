// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/pqkey.h>

#include <hash.h>
#include <evo/pq_owner_key.h>
#include <span.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <string>
#include <utility>

namespace wallet {
namespace {

constexpr std::string_view PREFIX{"syspqkey2:"};
constexpr std::string_view KNOWN_RECORD{
    "syspqkey2:5350514b020208"
    "c4ad0efb83fc556a191ceb15c5dd816014af7adef512acf90eb30d7b8ae4072514a655445d3b889ab15d9253db1ad5c0"
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "941152008c340ab4c7f1f124ea67ece42acbcb8590e7ad05ac6ff451d2c2a228651197e8"};

PQKeyExport KnownKey(PQKeyRole role = PQKeyRole::PAYMENT)
{
    // Independent Pali WASM payment opening and a synthetic regtest master.
    const auto master{ParseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f941152008c340ab4c7f1f124ea67ece42acbcb8590e7ad05ac6ff451d2c2a228")};
    PQKeyExport result;
    result.roles = static_cast<uint8_t>(role);
    result.secret.assign(master.begin(), master.end());
    shrincs_dev::PublicKey opening;
    result.public_key = ShrincsKeyId(role, result.secret, opening);
    return result;
}

std::string ChangePayloadByte(size_t index, unsigned char value, std::string_view source = KNOWN_RECORD)
{
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result{source};
    const size_t offset{PREFIX.size() + 2 * index};
    result[offset] = digits[value >> 4];
    result[offset + 1] = digits[value & 15];
    CKeyingMaterial payload((source.size() - PREFIX.size()) / 2 - 4, 0);
    for (size_t i{0}; i < payload.size(); ++i) {
        payload[i] = (HexDigit(result[PREFIX.size() + 2 * i]) << 4) |
            HexDigit(result[PREFIX.size() + 2 * i + 1]);
    }
    const auto checksum{Hash(Span{payload})};
    result.replace(PREFIX.size() + 2 * payload.size(), 8,
                   HexStr(Span{checksum}.first(4)));
    return result;
}

} // namespace

BOOST_AUTO_TEST_SUITE(wallet_pqkey_tests)

BOOST_AUTO_TEST_CASE(portable_key_known_encoding_and_all_roles)
{
    auto original{KnownKey()};
    std::string error{"stale error"};
    const auto known_encoded{EncodePQKey(original, error)};
    BOOST_REQUIRE(known_encoded);
    BOOST_CHECK_EQUAL(*known_encoded, KNOWN_RECORD);
    BOOST_CHECK(error.empty());

    for (const auto role : {PQKeyRole::VOTING, PQKeyRole::OWNER, PQKeyRole::COLLATERAL, PQKeyRole::PAYMENT}) {
        original = KnownKey(role);
        const auto encoded{EncodePQKey(original, error)};
        BOOST_REQUIRE(encoded);
        BOOST_CHECK_EQUAL(encoded->size(), PREFIX.size() + 246);
        error = "stale error";
        const auto decoded{DecodePQKey(*encoded, error)};
        BOOST_REQUIRE(decoded);
        BOOST_CHECK(error.empty());
        BOOST_CHECK(decoded->public_key == original.public_key);
        BOOST_CHECK(decoded->secret == original.secret);
        BOOST_CHECK_EQUAL(decoded->roles, original.roles);
    }

    std::string uppercase{KNOWN_RECORD};
    std::transform(uppercase.begin() + PREFIX.size(), uppercase.end(),
        uppercase.begin() + PREFIX.size(), [](char c) { return c >= 'a' && c <= 'f' ? c - 'a' + 'A' : c; });
    BOOST_CHECK(!DecodePQKey(uppercase, error));
}

BOOST_AUTO_TEST_CASE(bound_collateral_restores_its_bootstrap_owner)
{
    auto record{KnownKey(PQKeyRole::COLLATERAL)};
    record.collateral_bootstrap_owner = uint256{12};
    std::string error;
    const auto encoded{EncodePQKey(record, error)};
    BOOST_REQUIRE(encoded);
    const auto restored{DecodePQKey(*encoded, error)};
    BOOST_REQUIRE(restored);
    BOOST_CHECK(restored->collateral_bootstrap_owner == record.collateral_bootstrap_owner);
    BOOST_CHECK(EncodePQKey(*restored, error) == encoded);
    BOOST_CHECK(!DecodePQKey(ChangePayloadByte(119, 0, *encoded), error));
    BOOST_CHECK(!DecodePQKey(ChangePayloadByte(6, uint8_t(PQKeyRole::OWNER), *encoded), error));
    record.collateral_bootstrap_owner->SetNull();
    BOOST_CHECK(!EncodePQKey(record, error));
}

BOOST_AUTO_TEST_CASE(shrincs_backup_restores_only_the_requested_owner_path)
{
    auto record{KnownKey(PQKeyRole::OWNER)};
    std::string error;
    const auto initial{EncodePQKey(record, error)};
    BOOST_REQUIRE(initial);
    BOOST_CHECK_EQUAL(initial->size(), PREFIX.size() + 2 * 123);
    const OwnerKeyDerivation path{uint256{3}, 7, uint256{8}};
    shrincs_dev::PublicKey opening;
    BOOST_REQUIRE(DeriveShrincsOwner(record.secret, &path.pro_tx_hash, path.version, path.nonce, opening));
    const auto root{llmq::pq::OwnerAuthorityCommitment(uint256{Span{record.secret}.last(32)}, opening)};
    record.derived_owner = DerivedOwnerAddress{root, path};
    const auto encoded{EncodePQKey(record, error)};
    BOOST_REQUIRE(encoded);
    BOOST_CHECK_EQUAL(encoded->size(), initial->size() + 2 * 100);
    const auto restored{DecodePQKey(*encoded, error)};
    BOOST_REQUIRE(restored && restored->derived_owner && restored->initial_owner_opened);
    BOOST_CHECK(restored->derived_owner->root == root);
    BOOST_CHECK(EncodePQKey(*restored, error) == encoded);
    BOOST_CHECK(!DecodePQKey(ChangePayloadByte(6, static_cast<uint8_t>(PQKeyRole::VOTING), *encoded), error));
    BOOST_CHECK(!DecodePQKey(ChangePayloadByte(119, root.front() ^ 1, *encoded), error));
    BOOST_CHECK(!DecodePQKey(ChangePayloadByte(151, 4, *encoded), error));
    BOOST_CHECK(!DecodePQKey(ChangePayloadByte(183, 6, *encoded), error));
    BOOST_CHECK(!DecodePQKey(ChangePayloadByte(187, 9, *encoded), error));
    record.derived_owner->path.nonce.SetNull();
    BOOST_CHECK(!EncodePQKey(record, error));
}

BOOST_AUTO_TEST_CASE(portable_key_rejects_malformed_text_and_checksum)
{
    std::string error;
    const auto reject = [&](std::string_view text) {
        error.clear();
        BOOST_CHECK(!DecodePQKey(text, error));
        BOOST_CHECK(!error.empty());
    };
    reject("");
    reject("syspqkey1:");
    reject(std::string(1'000'000, 'a'));
    reject(KNOWN_RECORD.substr(0, KNOWN_RECORD.size() - 1));
    reject(std::string{KNOWN_RECORD} + "0");
    reject(" " + std::string{KNOWN_RECORD});
    reject(std::string{KNOWN_RECORD} + "\n");
    for (const char replacement : {' ', 'g', '\0'}) {
        std::string malformed{KNOWN_RECORD};
        malformed[PREFIX.size() + 14] = replacement;
        reject(malformed);
    }
    std::string foreign_prefix{KNOWN_RECORD};
    foreign_prefix[8] = '1';
    reject(foreign_prefix);
    std::string bad_checksum{KNOWN_RECORD};
    bad_checksum.back() = bad_checksum.back() == '0' ? '1' : '0';
    reject(bad_checksum);
}

BOOST_AUTO_TEST_CASE(portable_key_rejects_rechecksummed_unsupported_or_corrupt_records)
{
    std::string error;
    // A valid checksum never permits foreign magic, formats, algorithms,
    // invalid role bits, mismatched public keys, or inconsistent secret roots.
    for (const auto [offset, replacement] : std::array<std::pair<size_t, unsigned char>, 8>{{
             {0, 'X'}, {4, 1}, {5, 1}, {6, 0}, {6, 3}, {7, 0}, {55, 1}, {118, 0}}}) {
        BOOST_CHECK(!DecodePQKey(ChangePayloadByte(offset, replacement), error));
        BOOST_CHECK(!error.empty());
    }
}

BOOST_AUTO_TEST_CASE(portable_key_export_rejects_invalid_records)
{
    const auto valid{KnownKey()};
    std::string error;
    for (const uint8_t roles : {0, 3, 255}) {
        auto invalid{valid};
        invalid.roles = roles;
        BOOST_CHECK(!EncodePQKey(invalid, error));
    }
    auto invalid{valid};
    invalid.secret.pop_back();
    BOOST_CHECK(!EncodePQKey(invalid, error));
    invalid = valid;
    invalid.secret.push_back(0);
    BOOST_CHECK(!EncodePQKey(invalid, error));
    invalid = valid;
    invalid.public_key[0] ^= 1;
    BOOST_CHECK(!EncodePQKey(invalid, error));
    invalid = valid;
    invalid.secret.back() ^= 1;
    BOOST_CHECK(!EncodePQKey(invalid, error));
}

BOOST_AUTO_TEST_SUITE_END()

} // namespace wallet
