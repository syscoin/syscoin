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

extern "C" std::size_t syscoin_shrincs_operator_sign(const uint8_t*, const uint8_t*, const uint8_t*,
                                                       uint8_t, uint8_t*, uint8_t*);

std::optional<OperatorCredential> OperatorCredential::FromSeed(const uint256& genesis, std::span<const uint8_t> seed)
{
    if (seed.size() != SEED_SIZE || genesis.IsNull()) return std::nullopt;
    OperatorCredential key;
    if (syscoin_shrincs_operator_sign(seed.data(), genesis.begin(), nullptr, 0,
                                      key.m_public_key.data(), nullptr) != 1) return std::nullopt;
    key.m_seed.assign(seed.begin(), seed.end());
    key.m_genesis = genesis;
    return key;
}

bool OperatorCredential::Sign(GlobalAuthPurpose purpose, const uint256& authorization_hash,
                              GlobalSignature& signature) const noexcept
{
    if (IsValid() && !authorization_hash.IsNull()) {
        GlobalPublicKey public_key{};
        signature.fill(0);
        const auto digest{OperatorSignatureDigest(purpose, authorization_hash)};
        if (syscoin_shrincs_operator_sign(m_seed.data(), m_genesis.begin(), digest.begin(), 1,
                                         public_key.data(), signature.data()) == signature.size() &&
            public_key == m_public_key && VerifyOperatorSignature(public_key, purpose, authorization_hash, signature)) {
            return true;
        }
    }
    signature.fill(0);
    return false;
}

LocalOperatorKeyManager::LocalOperatorKeyManager(
    OperatorCredential&& global_secret_key,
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
    if (!IsValid()) {
        signature.fill(0);
        return false;
    }
    return m_global_secret_key.Sign(GlobalAuthPurpose::MNAUTH, authorization_hash, signature);
}

bool LocalOperatorKeyManager::SignGovernanceTrigger(
    const uint256& authorization_hash,
    GlobalSignature& signature) const noexcept
{
    if (!IsValid()) {
        signature.fill(0);
        return false;
    }
    return m_global_secret_key.Sign(GlobalAuthPurpose::GOVERNANCE_TRIGGER, authorization_hash, signature);
}

bool LocalOperatorKeyManager::SignGovernanceVote(
    const uint256& authorization_hash,
    GlobalSignature& signature) const noexcept
{
    if (!IsValid()) {
        signature.fill(0);
        return false;
    }
    return m_global_secret_key.Sign(GlobalAuthPurpose::GOVERNANCE_VOTE, authorization_hash, signature);
}

bool LocalOperatorKeyManager::SignGovernanceProposalVote(
    const uint256& authorization_hash,
    GlobalSignature& signature) const noexcept
{
    if (!IsValid()) {
        signature.fill(0);
        return false;
    }
    return m_global_secret_key.Sign(GlobalAuthPurpose::GOVERNANCE_PROPOSAL_VOTE, authorization_hash, signature);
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
