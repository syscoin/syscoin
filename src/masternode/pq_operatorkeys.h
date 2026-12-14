// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_MASTERNODE_PQ_OPERATORKEYS_H
#define SYSCOIN_MASTERNODE_PQ_OPERATORKEYS_H

#include <support/allocators/secure.h>
#include <llmq/pq_child_key_derivation.h>
#include <llmq/pq_child_key_tree.h>
#include <llmq/pq_global_auth.h>

#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace llmq::pq {

/** An operator credential derives a network-specific, stateless-only key.
 * It never shares seed material with a wallet or the scheduled signing tree. */
class OperatorCredential final {
    std::vector<uint8_t, secure_allocator<uint8_t>> m_seed;
    uint256 m_genesis;
    GlobalPublicKey m_public_key{};

    OperatorCredential() = default;

public:
    static constexpr std::size_t SEED_SIZE{48};
    OperatorCredential(OperatorCredential&&) noexcept = default;
    OperatorCredential& operator=(OperatorCredential&&) noexcept = default;

    static std::optional<OperatorCredential> FromSeed(const uint256& genesis, std::span<const uint8_t> seed);
    [[nodiscard]] bool IsValid() const noexcept { return m_seed.size() == SEED_SIZE; }
    [[nodiscard]] bool GetPublicKey(GlobalPublicKey& out) const noexcept
    {
        if (!IsValid()) return false;
        out = m_public_key;
        return true;
    }
    [[nodiscard]] bool Sign(GlobalAuthPurpose purpose, const uint256& authorization_hash,
                            GlobalSignature& signature) const noexcept;
};

class LocalOperatorKeyManager final {
public:
    LocalOperatorKeyManager(OperatorCredential&& global_secret_key,
                            ChainLockMasterSeed&& chainlock_master_seed);
    ~LocalOperatorKeyManager();

    LocalOperatorKeyManager(const LocalOperatorKeyManager&) = delete;
    LocalOperatorKeyManager& operator=(const LocalOperatorKeyManager&) = delete;
    LocalOperatorKeyManager(LocalOperatorKeyManager&& other) noexcept;
    LocalOperatorKeyManager& operator=(LocalOperatorKeyManager&& other) noexcept;

    [[nodiscard]] bool IsValid() const noexcept;
    [[nodiscard]] const GlobalPublicKey& GetGlobalPublicKey() const noexcept
    {
        return m_global_public_key;
    }
    [[nodiscard]] bool Matches(const GlobalKeyRecord& record) const noexcept;

    [[nodiscard]] bool SignMNAUTH(const uint256& authorization_hash,
                                  GlobalSignature& signature) const noexcept;

    [[nodiscard]] bool SignGovernanceTrigger(
        const uint256& authorization_hash,
        GlobalSignature& signature) const noexcept;

    [[nodiscard]] bool SignGovernanceVote(
        const uint256& authorization_hash,
        GlobalSignature& signature) const noexcept;

    [[nodiscard]] bool SignGovernanceProposalVote(
        const uint256& authorization_hash,
        GlobalSignature& signature) const noexcept;

    [[nodiscard]] std::optional<ChildPublicKey> DeriveEpochPublicKey(
        const uint256& genesis, const uint256& pro_tx_hash,
        const ChildKeyTreeCommitment& commitment, uint32_t epoch) const;

    /** Expensive setup operation; callers must run it outside consensus and
     * network-processing paths. The resulting cache contains public data. */
    [[nodiscard]] std::optional<ChildKeyTree> BuildCommittedChildKeyTree(
        const uint256& pro_tx_hash, const ChildKeyTreeConfig& config,
        std::size_t worker_count,
        const std::atomic<bool>* cancel = nullptr) const;

private:
    // Only prepared, journal-backed signers may use the long-lived master.
    friend class ChainLockShareSigner;
    friend class PaymentAuditShareSigner;
    OperatorCredential m_global_secret_key;
    GlobalPublicKey m_global_public_key{};
    ChainLockMasterSeed m_chainlock_master_seed{};
};

} // namespace llmq::pq

#endif // SYSCOIN_MASTERNODE_PQ_OPERATORKEYS_H
