// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see COPYING.

#include <crypto/shrincs_dev.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/util/pq_role_key.h>

#include <cassert>
#include <cstdint>

// Keep one valid stateless opening in the corpus even when the fuzzer
// supplies only a few bytes. The same opening cannot cross role domains.
FUZZ_TARGET(pq_shrincs_verify)
{
    static const llmq::pq::test::OwnerKey signer{27};
    static const auto proof{signer.SignVote(uint256::ONEV)};
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    if (provider.ConsumeBool()) {
        auto key{signer.public_key};
        auto digest{uint256::ONEV};
        auto sig{proof};
        const auto index{provider.ConsumeIntegralInRange<size_t>(0, key.size() + digest.size() + sig.size() - 1)};
        const auto diff{provider.ConsumeIntegral<uint8_t>()};
        if (index < key.size()) key[index] ^= diff;
        else if (index < key.size() + digest.size()) digest.begin()[index - key.size()] ^= diff;
        else sig[index - key.size() - digest.size()] ^= diff;
        assert(shrincs_dev::VerifyFundingVote(key, digest, sig) ==
               (sig == proof && key == signer.public_key && digest == uint256::ONEV));
        assert(!shrincs_dev::VerifyVotingSpend(key, digest, sig));
        return;
    }
    const auto verify{provider.PickValueInArray({shrincs_dev::VerifyOwner, shrincs_dev::VerifyOwnerSpend,
        shrincs_dev::VerifyPayment, shrincs_dev::VerifyColdCollateralSpend, shrincs_dev::VerifyVotingSpend,
        shrincs_dev::VerifyFundingVote, shrincs_dev::VerifyStatelessOperator})};
    const auto key{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, sizeof(shrincs_dev::PublicKey) + 1))};
    const auto digest{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, uint256::size() + 1))};
    const auto sig{provider.ConsumeBytes<uint8_t>(shrincs_dev::STATELESS_SIGNATURE_BYTES + 1)};
    if (verify(key, digest, sig)) {
        assert(key.size() == sizeof(shrincs_dev::PublicKey));
        assert(digest.size() == uint256::size());
        assert(shrincs_dev::HasValidSignatureSize(sig));
    }
}
