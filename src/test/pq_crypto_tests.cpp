// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/pq_role_key.h>
#include <test/util/pq_crypto_worker.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <fstream>
#include <stdexcept>

BOOST_AUTO_TEST_SUITE(pq_crypto_tests)

BOOST_AUTO_TEST_CASE(shrincs_wallet_signature_contexts_are_disjoint)
{
    using namespace shrincs_dev;
    // Hold the seed and digest constant to exercise the signature context
    // itself, independently of wallet key derivation and transaction hashing.
    const std::array<unsigned char, 48> seed{1};
    const std::array<unsigned char, 32> digest{2};
    const std::pair<uint8_t, decltype(&VerifyOwner)> purposes[]{
        {1, VerifyOwner}, {3, VerifyOwnerSpend}, {5, VerifyFundingVote},
        {6, VerifyColdCollateralSpend}, {7, VerifyPayment}, {8, VerifyVotingSpend},
    };
    PublicKey expected{};
    BOOST_REQUIRE_EQUAL(syscoin_shrincs_wallet_sign(seed.data(), nullptr, 0, expected.data(), nullptr), 1U);
    for (const auto& [operation, verify] : purposes) {
        PublicKey key{};
        std::array<unsigned char, STATELESS_SIGNATURE_BYTES> signature{};
        BOOST_REQUIRE_EQUAL(syscoin_shrincs_wallet_sign(seed.data(), digest.data(), operation, key.data(), signature.data()), signature.size());
        BOOST_REQUIRE(key == expected);
        BOOST_CHECK(verify(key, digest, signature));
        for (const auto& [other, check] : purposes) {
            if (other != operation) BOOST_CHECK(!check(key, digest, signature));
        }
        BOOST_CHECK(!VerifyStatelessOperator(key, digest, signature));
    }
}

BOOST_FIXTURE_TEST_CASE(pq_worker_protocol_binds_complete_requests, BasicTestingSetup)
{
    using namespace pq_test_crypto;
    const auto input = m_path_root / "crypto-request";
    const auto output = m_path_root / "crypto-response";
    Request request{Operation::Register, uint256::ONEV, {Job{800, {}, {}}}};
    request.jobs[0].seed[0] = 0x72;
    request.jobs[0].digest[0] = 0x42;
    WriteRequest(input, request);
    const auto decoded = ReadRequest(input);
    BOOST_REQUIRE_EQUAL(decoded.jobs.size(), 1U);
    BOOST_CHECK(decoded.genesis == request.genesis);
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
    for (unsigned change{0}; change < 5; ++change) {
        auto different = request;
        if (change == 0) different.jobs[0].member = 799;
        if (change == 1) different.jobs[0].seed[0] = 0x73;
        if (change == 2) different.jobs[0].digest[0] = 0x43;
        if (change == 3) different.genesis.begin()[0] ^= 2;
        if (change == 4) different.operation = Operation::Readiness;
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
