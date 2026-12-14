// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <masternode/pq_operatorkeys.h>

#include <llmq/pq_global_auth.h>
#include <span.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <string_view>
#include <utility>

namespace llmq::pq {

bool ImportChainLockMasterSeed(std::span<const uint8_t> encoded,
                               ChainLockMasterSeed& output) noexcept
{
    output.fill(0);
    if (encoded.size() != CHAINLOCK_MASTER_SEED_SIZE ||
        std::all_of(encoded.begin(), encoded.end(),
                    [](uint8_t byte) { return byte == 0; })) {
        return false;
    }
    std::copy(encoded.begin(), encoded.end(), output.begin());
    return true;
}

LocalOperatorKeyManager::LocalOperatorKeyManager(
    slhdsa::SecretKey&& global_secret_key,
    ChainLockMasterSeed&& chainlock_master_seed)
    : m_global_secret_key{std::move(global_secret_key)},
      m_chainlock_master_seed{chainlock_master_seed}
{
    memory_cleanse(chainlock_master_seed.data(), chainlock_master_seed.size());
    if (!m_global_secret_key.GetPublicKey(m_global_public_key)) {
        m_global_public_key.fill(0);
    }
}

LocalOperatorKeyManager::~LocalOperatorKeyManager()
{
    memory_cleanse(m_chainlock_master_seed.data(),
                   m_chainlock_master_seed.size());
}

LocalOperatorKeyManager::LocalOperatorKeyManager(
    LocalOperatorKeyManager&& other) noexcept
    : m_global_secret_key{std::move(other.m_global_secret_key)},
      m_global_public_key{other.m_global_public_key},
      m_chainlock_master_seed{other.m_chainlock_master_seed}
{
    other.m_global_public_key.fill(0);
    memory_cleanse(other.m_chainlock_master_seed.data(),
                   other.m_chainlock_master_seed.size());
}

LocalOperatorKeyManager& LocalOperatorKeyManager::operator=(
    LocalOperatorKeyManager&& other) noexcept
{
    if (this == &other) return *this;
    memory_cleanse(m_chainlock_master_seed.data(),
                   m_chainlock_master_seed.size());
    m_global_secret_key = std::move(other.m_global_secret_key);
    m_global_public_key = other.m_global_public_key;
    m_chainlock_master_seed = other.m_chainlock_master_seed;
    other.m_global_public_key.fill(0);
    memory_cleanse(other.m_chainlock_master_seed.data(),
                   other.m_chainlock_master_seed.size());
    return *this;
}

bool LocalOperatorKeyManager::IsValid() const noexcept
{
    return m_global_secret_key.IsValid() &&
           std::any_of(m_global_public_key.begin(), m_global_public_key.end(),
                       [](uint8_t byte) { return byte != 0; }) &&
           std::any_of(m_chainlock_master_seed.begin(),
                       m_chainlock_master_seed.end(),
                       [](uint8_t byte) { return byte != 0; });
}

bool LocalOperatorKeyManager::Matches(const GlobalKeyRecord& record) const noexcept
{
    return IsStoredGlobalKeyRecordStructurallyValid(record) &&
           record.public_key == m_global_public_key;
}

bool LocalOperatorKeyManager::SignMNAUTH(
    const uint256& authorization_hash,
    GlobalSignature& signature) const noexcept
{
    if (!IsValid() || authorization_hash.IsNull()) {
        signature.fill(0);
        return false;
    }
    return slhdsa::SignDeterministic(
        m_global_secret_key,
        std::span<const uint8_t>{authorization_hash.begin(),
                                 authorization_hash.size()},
        GetGlobalAuthContext(GlobalAuthPurpose::MNAUTH), signature);
}

bool LocalOperatorKeyManager::SignGovernanceTrigger(
    const uint256& authorization_hash,
    GlobalSignature& signature) const noexcept
{
    if (!IsValid() || authorization_hash.IsNull()) {
        signature.fill(0);
        return false;
    }
    return slhdsa::SignDeterministic(
        m_global_secret_key,
        std::span<const uint8_t>{authorization_hash.begin(),
                                 authorization_hash.size()},
        GetGlobalAuthContext(GlobalAuthPurpose::GOVERNANCE_TRIGGER),
        signature);
}

bool LocalOperatorKeyManager::SignGovernanceVote(
    const uint256& authorization_hash,
    GlobalSignature& signature) const noexcept
{
    if (!IsValid() || authorization_hash.IsNull()) {
        signature.fill(0);
        return false;
    }
    return slhdsa::SignDeterministic(
        m_global_secret_key,
        std::span<const uint8_t>{authorization_hash.begin(),
                                 authorization_hash.size()},
        GetGlobalAuthContext(GlobalAuthPurpose::GOVERNANCE_VOTE), signature);
}

bool LocalOperatorKeyManager::SignGovernanceProposalVote(
    const uint256& authorization_hash,
    GlobalSignature& signature) const noexcept
{
    if (!IsValid() || authorization_hash.IsNull()) {
        signature.fill(0);
        return false;
    }
    return slhdsa::SignDeterministic(
        m_global_secret_key,
        std::span<const uint8_t>{authorization_hash.begin(),
                                 authorization_hash.size()},
        GetGlobalAuthContext(
            GlobalAuthPurpose::GOVERNANCE_PROPOSAL_VOTE),
        signature);
}

std::optional<ChildPublicKey> LocalOperatorKeyManager::DeriveEpochPublicKey(
    const uint256& genesis, const uint256& pro_tx_hash,
    const ChildKeyTreeCommitment& commitment, uint32_t epoch) const
{
    if (!IsValid() || !commitment.CoversEpoch(epoch) || genesis.IsNull() ||
        commitment.profile != CHILD_SHRINCS_V1 ||
        GetChildKeyTreeId(genesis, pro_tx_hash, commitment.generation, commitment.first_epoch) != commitment.tree_id) {
        return std::nullopt;
    }
    return DeriveCommittedChildPublicKey(m_chainlock_master_seed, genesis, commitment.tree_id,
                                         commitment.generation, epoch);
}

std::optional<ChildKeyTree>
LocalOperatorKeyManager::BuildCommittedChildKeyTree(
    const uint256& pro_tx_hash, const ChildKeyTreeConfig& config,
    std::size_t worker_count,
    const std::atomic<bool>* cancel) const
{
    if (!IsValid() || GetChildKeyTreeId(config.genesis_hash, pro_tx_hash, config.generation,
                                       config.first_epoch) != config.tree_id) {
        return std::nullopt;
    }
    return ChildKeyTree::Build(m_chainlock_master_seed, config, worker_count, cancel);
}

} // namespace llmq::pq
