// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/scheduled_wots/scheduled_wots.h>
#include <crypto/scheduled_wots/wots_simd.h>
#include <crypto/sha256.h>
#include <crypto/slhdsa/selftest.h>
#include <support/cleanse.h>
#include <test/util/pq_crypto_worker.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <limits>
#include <random>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace {

scheduled_wots::KeyGenerationSeed ScheduledWotsSeed()
{
    scheduled_wots::KeyGenerationSeed seed{};
    for (std::size_t i{0}; i < seed.size(); ++i) {
        seed[i] = static_cast<std::uint8_t>(i);
    }
    return seed;
}

scheduled_wots::Message ScheduledWotsMessage()
{
    scheduled_wots::Message message{};
    for (std::size_t i{0}; i < message.size(); ++i) {
        message[i] = static_cast<std::uint8_t>(3 + 7 * i);
    }
    return message;
}

std::array<std::uint8_t, CSHA256::OUTPUT_SIZE> SignatureDigest(
    const scheduled_wots::Signature& signature)
{
    std::array<std::uint8_t, CSHA256::OUTPUT_SIZE> digest{};
    CSHA256().Write(signature.data(), signature.size()).Finalize(digest.data());
    return digest;
}

bool IsAllZero(std::span<const std::uint8_t> bytes)
{
    return std::all_of(bytes.begin(), bytes.end(),
                       [](std::uint8_t value) { return value == 0; });
}

} // namespace

BOOST_AUTO_TEST_SUITE(pq_crypto_tests)

BOOST_AUTO_TEST_CASE(slhdsa_shake_128s_kat)
{
    BOOST_CHECK(slhdsa::RunSelfTest());
}

BOOST_AUTO_TEST_CASE(scheduled_wots_recovery_backends)
{
    using namespace scheduled_wots;
    const auto avx2{GetChainFunction(ChainBackend::AVX2)};
    const auto avx512{GetChainFunction(ChainBackend::AVX512)};
    BOOST_CHECK(GetChainFunction(ChainBackend::Auto) == (avx512 ? avx512 : avx2));

    // Compare recovered public keys on arbitrary signature bytes. This covers
    // outputs even when high-level verification would reject both signatures.
    std::mt19937 rng{0xbe4fc031};
    for (unsigned int sample = 0; sample < 64; ++sample) {
        std::array<uint8_t, WOTS_SIGNATURE_SIZE + 1> sig;
        TreeNode digest, seed, reference;
        const auto next_byte = [&] { return static_cast<uint8_t>(rng()); };
        std::generate(sig.begin(), sig.end(), next_byte);
        std::generate(seed.begin(), seed.end(), next_byte);
        std::generate(digest.begin(), digest.end(), next_byte);
        if (sample < 16) digest.fill(static_cast<uint8_t>(sample * 0x11));
        uint32_t leaf = static_cast<uint32_t>(rng() % TREE_LEAF_COUNT);
        if (sample < 2) leaf = sample * (TREE_LEAF_COUNT - 1);
        BOOST_REQUIRE(syscoin_slhdsa_vendor_wots_128s_pk_from_sig(
            reference.data(), sig.data() + 1, digest.data(), seed.data(), leaf, nullptr));
        for (auto backend : {avx2, avx512}) {
            if (!backend) continue;
            TreeNode recovered;
            BOOST_REQUIRE(syscoin_slhdsa_vendor_wots_128s_pk_from_sig(
                recovered.data(), sig.data() + 1, digest.data(), seed.data(), leaf, backend));
            BOOST_CHECK(recovered == reference);
        }
    }
}

BOOST_AUTO_TEST_CASE(scheduled_wots_shake_kat_and_all_leaves)
{
    auto seed{ScheduledWotsSeed()};
    BOOST_CHECK(!scheduled_wots::GenerateSecretKey(
        std::span<const std::uint8_t>{seed}.first(seed.size() - 1)));

    auto secret_key{scheduled_wots::GenerateSecretKey(seed)};
    BOOST_REQUIRE(secret_key);
    BOOST_CHECK(secret_key->IsValid());
    BOOST_CHECK_EQUAL(secret_key->CacheBytes(),
                      scheduled_wots::TREE_CACHE_BYTES);

    scheduled_wots::PublicKey public_key{};
    BOOST_REQUIRE(secret_key->GetPublicKey(public_key));
    BOOST_CHECK(!secret_key->GetPublicKey(
        std::span<std::uint8_t>{public_key}.first(public_key.size() - 1)));
    BOOST_CHECK_EQUAL(
        HexStr(public_key),
        "202122232425262728292a2b2c2d2e2f"
        "80820b5fc375938cec8f6e0243346404");

    scheduled_wots::SubtreeRoots roots{};
    BOOST_REQUIRE(secret_key->GetSubtreeRoots(roots));
    const auto prepared{scheduled_wots::PreparedSubtreeRoots::Build(public_key, roots)};
    BOOST_REQUIRE(prepared);
    scheduled_wots::SubtreeRoots exported{};
    prepared->GetSubtreeRoots(exported);
    BOOST_CHECK(exported == roots);
    auto corrupt_roots{roots};
    std::swap(corrupt_roots.front(), corrupt_roots.back());
    BOOST_CHECK(!scheduled_wots::PreparedSubtreeRoots::Build(public_key, corrupt_roots));
    corrupt_roots = roots;
    corrupt_roots.back().back() ^= 1;
    BOOST_CHECK(!scheduled_wots::PreparedSubtreeRoots::Build(public_key, corrupt_roots));
    auto other_key{public_key};
    other_key.front() ^= 1;
    BOOST_CHECK(!scheduled_wots::PreparedSubtreeRoots::Build(other_key, roots));
    other_key = public_key;
    other_key.back() ^= 1;
    BOOST_CHECK(!scheduled_wots::PreparedSubtreeRoots::Build(other_key, roots));

    const auto message{ScheduledWotsMessage()};
    constexpr std::array<std::uint32_t, 4> KAT_LEAVES{0, 230, 231, 234};
    constexpr std::array<std::string_view, KAT_LEAVES.size()> KAT_DIGESTS{
        "6296e80681e63b931587a238f201fc667754ff5de8e55b3f9be018c298876581",
        "98f8a2db99e4efc2bc115841fe4da6c67270b316ce09c536909756a1172eb1ca",
        "902f5c987e9aa043cf506693da16841bba8a8e9c8db7837a41354e494394fb24",
        "3fa60ddc4045dfefb61bbef0bb81970ad4a3b039267f1c790c23a717c8a4542f",
    };

    scheduled_wots::Signature signature{};
    for (std::size_t i{0}; i < KAT_LEAVES.size(); ++i) {
        const std::uint32_t leaf{KAT_LEAVES[i]};
        BOOST_REQUIRE(scheduled_wots::SignDeterministic(
            *secret_key, leaf, message, signature));
        BOOST_CHECK(scheduled_wots::Verify(
            public_key, leaf, message, signature));
        BOOST_CHECK_EQUAL(HexStr(SignatureDigest(signature)), KAT_DIGESTS[i]);

        scheduled_wots::Signature repeated{};
        BOOST_REQUIRE(scheduled_wots::SignDeterministic(
            *secret_key, leaf, message, repeated));
        BOOST_CHECK(repeated == signature);

        const std::uint32_t wrong_leaf{leaf == 0 ? 1U : leaf - 1};
        BOOST_CHECK(!scheduled_wots::Verify(
            public_key, wrong_leaf, message, signature));
    }

    scheduled_wots::CompactSignature compact{};
    scheduled_wots::Signature expanded{};
    for (std::uint32_t leaf{0};
         leaf < scheduled_wots::AUTHORIZED_LEAF_COUNT; ++leaf) {
        BOOST_REQUIRE(scheduled_wots::SignDeterministic(
            *secret_key, leaf, message, signature));
        BOOST_REQUIRE(scheduled_wots::Verify(
            public_key, leaf, message, signature));
        std::copy_n(signature.begin(), compact.size(), compact.begin());
        BOOST_REQUIRE(prepared->Expand(leaf, compact, expanded));
        BOOST_CHECK(expanded == signature);
    }
    BOOST_CHECK(!prepared->Expand(scheduled_wots::AUTHORIZED_LEAF_COUNT, compact, expanded));
    compact.back() ^= 1;
    BOOST_REQUIRE(prepared->Expand(234, compact, expanded));
    BOOST_CHECK(!scheduled_wots::Verify(public_key, 234, message, expanded));

    auto changed_message{message};
    changed_message.front() ^= 1;
    BOOST_CHECK(!scheduled_wots::Verify(
        public_key, 234, changed_message, signature));

    for (const std::size_t offset : std::array<std::size_t, 4>{
             0, scheduled_wots::N,
             scheduled_wots::N + scheduled_wots::WOTS_SIGNATURE_SIZE,
             scheduled_wots::SIGNATURE_SIZE - 1}) {
        auto changed_signature{signature};
        changed_signature[offset] ^= 1;
        BOOST_CHECK(!scheduled_wots::Verify(
            public_key, 234, message, changed_signature));
    }

    BOOST_CHECK(!scheduled_wots::Verify(
        std::span<const std::uint8_t>{public_key}.first(public_key.size() - 1),
        234, message, signature));
    BOOST_CHECK(!scheduled_wots::Verify(
        public_key, 234,
        std::span<const std::uint8_t>{message}.first(message.size() - 1),
        signature));
    BOOST_CHECK(!scheduled_wots::Verify(
        public_key, 234, message,
        std::span<const std::uint8_t>{signature}.first(signature.size() - 1)));

    std::fill(signature.begin(), signature.end(), 0xa5);
    BOOST_CHECK(!scheduled_wots::SignDeterministic(
        *secret_key, scheduled_wots::AUTHORIZED_LEAF_COUNT,
        message, signature));
    BOOST_CHECK(IsAllZero(signature));
    BOOST_CHECK(!scheduled_wots::Verify(
        public_key, scheduled_wots::AUTHORIZED_LEAF_COUNT,
        message, signature));

    std::fill(signature.begin(), signature.end(), 0xa5);
    BOOST_CHECK(!scheduled_wots::SignDeterministic(
        *secret_key, std::numeric_limits<std::uint32_t>::max(),
        message, signature));
    BOOST_CHECK(IsAllZero(signature));

    std::array<std::uint8_t, scheduled_wots::SECRET_KEY_SIZE> encoded{};
    BOOST_REQUIRE(secret_key->Export(encoded));
    BOOST_CHECK_EQUAL(
        HexStr(encoded),
        "000102030405060708090a0b0c0d0e0f"
        "101112131415161718191a1b1c1d1e1f"
        "202122232425262728292a2b2c2d2e2f"
        "80820b5fc375938cec8f6e0243346404");
    BOOST_CHECK(!secret_key->Export(
        std::span<std::uint8_t>{encoded}.first(encoded.size() - 1)));
    BOOST_CHECK(!scheduled_wots::ImportSecretKey(
        std::span<const std::uint8_t>{encoded}.first(encoded.size() - 1)));

    std::array<std::uint8_t, scheduled_wots::SECRET_KEY_SIZE + 1> oversized{};
    std::copy(encoded.begin(), encoded.end(), oversized.begin());
    BOOST_CHECK(!secret_key->Export(oversized));
    BOOST_CHECK(!scheduled_wots::ImportSecretKey(oversized));

    auto imported{scheduled_wots::ImportSecretKey(encoded)};
    BOOST_REQUIRE(imported);
    BOOST_CHECK_EQUAL(imported->CacheBytes(), scheduled_wots::TREE_CACHE_BYTES);
    scheduled_wots::PublicKey imported_public_key{};
    BOOST_REQUIRE(imported->GetPublicKey(imported_public_key));
    BOOST_CHECK(imported_public_key == public_key);
    BOOST_REQUIRE(scheduled_wots::SignDeterministic(
        *imported, 231, message, signature));
    BOOST_CHECK(scheduled_wots::Verify(
        public_key, 231, message, signature));

    encoded.back() ^= 1;
    BOOST_CHECK(!scheduled_wots::ImportSecretKey(encoded));
    encoded.back() ^= 1;

    scheduled_wots::SecretKey moved{std::move(*imported)};
    BOOST_CHECK(!imported->IsValid());
    BOOST_CHECK(!imported->GetSubtreeRoots(roots));
    std::fill(signature.begin(), signature.end(), 0xa5);
    BOOST_CHECK(!scheduled_wots::SignDeterministic(
        *imported, 0, message, signature));
    BOOST_CHECK(IsAllZero(signature));
    BOOST_REQUIRE(scheduled_wots::SignDeterministic(
        moved, 0, message, signature));
    BOOST_CHECK(scheduled_wots::Verify(
        public_key, 0, message, signature));

    memory_cleanse(encoded.data(), encoded.size());
    memory_cleanse(oversized.data(), oversized.size());
    memory_cleanse(seed.data(), seed.size());
}

BOOST_FIXTURE_TEST_CASE(pq_worker_protocol_binds_complete_requests, BasicTestingSetup)
{
    using namespace pq_test_crypto;
    const auto input = m_path_root / "crypto-request";
    const auto output = m_path_root / "crypto-response";
    Request request{Operation::Sign, {'r', 'e', 'g'}, {Job{800, {}, {}}}};
    request.jobs[0].seed[0] = 0x72;
    request.jobs[0].digest[0] = 0x42;
    WriteRequest(input, request);
    const auto decoded = ReadRequest(input);
    BOOST_REQUIRE_EQUAL(decoded.jobs.size(), 1U);
    BOOST_CHECK(decoded.context == request.context);
    BOOST_CHECK(decoded.jobs[0].seed == request.jobs[0].seed);
    BOOST_CHECK(decoded.jobs[0].digest == request.jobs[0].digest);
    // Framing-only bytes: real execution and registry verification are separate.
    Result result;
    result.member = 800;
    result.public_key.fill(0x21);
    result.signature.fill(0x32);
    WriteResponse(output, request, {result});
    const auto results = ReadResponse(output, request);
    BOOST_REQUIRE_EQUAL(results.size(), 1U);
    BOOST_CHECK(results[0].signature == result.signature);
    for (unsigned change{0}; change < 4; ++change) {
        auto different = request;
        if (change == 0) different.jobs[0].member = 799;
        if (change == 1) different.jobs[0].seed[0] = 0x73;
        if (change == 2) different.jobs[0].digest[0] = 0x43;
        if (change == 3) different.context[0] = 'x';
        BOOST_CHECK_THROW(ReadResponse(output, different), std::runtime_error);
    }
    { std::ofstream append(output, std::ios::binary | std::ios::app); append.put('x'); }
    BOOST_CHECK_THROW(ReadResponse(output, request), std::runtime_error);
    WriteResponse(output, request, {result});
    std::filesystem::resize_file(output, std::filesystem::file_size(output) - 1);
    BOOST_CHECK_THROW(ReadResponse(output, request), std::runtime_error);
    auto duplicate = request;
    duplicate.jobs.push_back(duplicate.jobs.front());
    BOOST_CHECK_THROW(WriteRequest(input, duplicate), std::runtime_error);
    auto excessive = request;
    excessive.jobs.resize(MAX_JOBS + 1);
    BOOST_CHECK_THROW(WriteRequest(input, excessive), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(pq_worker_mode_is_explicit_and_rejects_missing_paths)
{
    char program[]{"test_syscoin"};
    char mode[]{"--pq-test-crypto-worker"};
    char* argv[]{program, mode};
    BOOST_CHECK(!pq_test_crypto::TryWorkerMain(1, argv));
    const auto result = pq_test_crypto::TryWorkerMain(2, argv);
    BOOST_REQUIRE(result);
    BOOST_CHECK_NE(*result, 0);
}

BOOST_AUTO_TEST_SUITE_END()
