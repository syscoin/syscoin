// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_TEST_UTIL_PQ_ROLE_KEY_H
#define SYSCOIN_TEST_UTIL_PQ_ROLE_KEY_H

#include <crypto/shrincs_dev.h>
#include <script/p2mr.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <stdexcept>
#include <vector>

extern "C" size_t syscoin_shrincs_wallet_sign(const unsigned char*, const unsigned char*, uint8_t, unsigned char*, unsigned char*);

namespace llmq::pq::test {

/** Deterministic fixture keys. Only stateless signatures are reusable without a journal. */
class OwnerKey {
    std::array<unsigned char, 48> m_seed{};

    void DerivePublicKey()
    {
        if (syscoin_shrincs_wallet_sign(m_seed.data(), nullptr, 0, public_key.data(), nullptr) != 1) {
            throw std::runtime_error("cannot derive fixture key");
        }
    }

public:
    shrincs_dev::PublicKey public_key{};

    explicit OwnerKey(uint8_t tag)
    {
        m_seed.fill(tag);
        DerivePublicKey();
    }

    explicit OwnerKey(Span<const unsigned char> seed)
    {
        if (seed.size() != m_seed.size()) throw std::runtime_error("invalid fixture seed size");
        std::copy(seed.begin(), seed.end(), m_seed.begin());
        DerivePublicKey();
    }

    std::array<uint8_t, shrincs_dev::STATELESS_SIGNATURE_BYTES> SignVote(const uint256& digest) const
    {
        shrincs_dev::PublicKey key{};
        std::array<uint8_t, shrincs_dev::STATELESS_SIGNATURE_BYTES> out{};
        if (syscoin_shrincs_wallet_sign(m_seed.data(), digest.begin(), 5, key.data(), out.data()) != out.size() ||
            key != public_key || !shrincs_dev::VerifyFundingVote(key, digest, out)) {
            throw std::runtime_error("cannot sign fixture funding vote");
        }
        return out;
    }

    CScript Output(const uint256& genesis, p2mr::Role role) const
    {
        switch (role) {
        case p2mr::Role::VOTING: return CScript{} << OP_2 << ToByteVector(p2mr::MakeShrincsVotingOpening(genesis, public_key).value().root);
        case p2mr::Role::OWNER: return CScript{} << OP_2 << ToByteVector(p2mr::ShrincsOwnerRoot(genesis, public_key));
        case p2mr::Role::COLLATERAL: return p2mr::CollateralScript(genesis, p2mr::ShrincsColdCollateralKeyCommitment(genesis, public_key));
        case p2mr::Role::PAYMENT: return CScript{} << OP_2 << ToByteVector(p2mr::ShrincsPaymentRoot(genesis, public_key));
        }
        throw std::runtime_error("invalid fixture role");
    }

    std::vector<unsigned char> SpendSignature(const uint256& digest, p2mr::Role role) const
    {
        const uint8_t operation = role == p2mr::Role::OWNER ? 3 : role == p2mr::Role::VOTING ? 8 :
                                  role == p2mr::Role::PAYMENT ? 7 : 6;
        shrincs_dev::PublicKey key{};
        std::vector<unsigned char> sig(shrincs_dev::STATELESS_SIGNATURE_BYTES);
        if (syscoin_shrincs_wallet_sign(m_seed.data(), digest.begin(), operation, key.data(), sig.data()) != sig.size() ||
            key != public_key) throw std::runtime_error("cannot sign fixture spend");
        return sig;
    }

    bool Spend(const uint256& genesis, const CMutableTransaction& tx, uint32_t index,
               const PrecomputedTransactionData& data, CScriptWitness& witness, p2mr::Role role = p2mr::Role::COLLATERAL,
               const uint256& bootstrap = {}) const
    {
        uint256 digest;
        if (!p2mr::PrepareShrincsSpend(genesis, public_key, tx, index, data, witness, digest, role, bootstrap)) return false;
        witness.stack.front() = SpendSignature(digest, role);
        return true;
    }

    std::vector<unsigned char> Sign(const uint256& digest) const
    {
        shrincs_dev::PublicKey key{};
        std::vector<unsigned char> out(shrincs_dev::STATELESS_SIGNATURE_BYTES);
        if (syscoin_shrincs_wallet_sign(m_seed.data(), digest.begin(), 1, key.data(), out.data()) != out.size() ||
            key != public_key || !shrincs_dev::VerifyOwner(key, digest, out)) {
            throw std::runtime_error("cannot sign fixture owner authorization");
        }
        return out;
    }
};

} // namespace llmq::pq::test

#endif // SYSCOIN_TEST_UTIL_PQ_ROLE_KEY_H
