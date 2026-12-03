// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <governance/pq_governance_auth.h>

#include <chain.h>
#include <chainparams.h>
#include <consensus/pq_migration_config.h>
#include <evo/deterministicmns.h>
#include <evo/pq_registry.h>
#include <governance/governancecommon.h>

#include <stdexcept>
#include <utility>

static_assert(llmq::pq::GovernanceAuthorization::FUNDING_WIRE_SIZE <=
              MAX_GOVERNANCE_SIGNATURE_SIZE);

namespace llmq::pq {
namespace {

bool CheckPostActivationBlock(const CBlockIndex& block, std::string& error)
{
    const auto& consensus{Params().GetConsensus()};
    if (Consensus::CheckPQActivationConfiguration(consensus) !=
        Consensus::PQActivationResult::VALID) {
        error = "PQ activation is not configured";
        return false;
    }
    if (block.nHeight < consensus.nPQActivationHeight) {
        error = "governance authorization predates PQ activation";
        return false;
    }
    return true;
}

template <typename FindOperator>
bool CheckGovernanceAuthorizationContextImpl(
    const CBlockIndex& validation_branch,
    const CDeterministicMNList& validation_mn_list,
    int32_t registry_height,
    const uint256& registry_block_hash,
    FindOperator&& find_operator,
    const COutPoint& masternode_outpoint,
    std::span<const unsigned char> encoded,
    GovernanceAuthorization& authorization,
    GlobalKeyRecord* resolved_current_key,
    std::string& error,
    GovernanceAuthPurpose purpose)
{
    const auto expected_size = purpose == GovernanceAuthPurpose::PROPOSAL_FUNDING_VOTE
        ? GovernanceAuthorization::FUNDING_WIRE_SIZE : GovernanceAuthorization::WIRE_SIZE;
    if (encoded.size() != expected_size ||
        !DecodeGovernanceAuthorization(encoded, authorization)) {
        error = "non-canonical governance SLH authorization";
        return false;
    }
    if (validation_mn_list.IsNull() ||
        validation_mn_list.GetHeight() != validation_branch.nHeight ||
        validation_mn_list.GetBlockHash() !=
            validation_branch.GetBlockHash()) {
        error = "governance validation contexts do not match";
        return false;
    }
    if (!IsGovernanceAuthorizationOnBranch(validation_branch,
                                           authorization)) {
        error = "invalid governance signing height or branch";
        return false;
    }
    const CBlockIndex* signing_block{
        validation_branch.GetAncestor(authorization.signed_height)};
    if (signing_block == nullptr ||
        signing_block->GetBlockHash() != authorization.signed_block_hash ||
        !CheckPostActivationBlock(*signing_block, error)) {
        if (error.empty()) {
            error = "governance signed block is not a branch ancestor";
        }
        return false;
    }

    const auto dmn{
        validation_mn_list.GetValidMNByCollateral(masternode_outpoint)};
    if (!dmn || dmn->proTxHash != authorization.pro_tx_hash) {
        error = "governance signer is not a current valid deterministic masternode";
        return false;
    }
    if (!dmn->pdmnState->pqOwnerKey.WasEnrolledAt(authorization.signed_height)) {
        error = "governance signer lacked a PQ owner at the signing block";
        return false;
    }
    if (registry_height != validation_branch.nHeight ||
        registry_block_hash != validation_branch.GetBlockHash()) {
        error = "current governance registry does not match the branch";
        return false;
    }
    if (purpose == GovernanceAuthPurpose::PROPOSAL_FUNDING_VOTE) {
        const auto& genesis{Params().GetConsensus().hashGenesisBlock};
        if (!GovernanceAuthorizationMatchesCurrentVotingKey(
                genesis, authorization, dmn->pdmnState->pqVotingKey)) {
            error = "governance voting key is unset, revoked, rotated, or replaced";
            return false;
        }
        if (OwnerAuthorityCommitment(genesis, authorization.voting_public_key,
                                     authorization.voting_leaf_version) == dmn->pdmnState->pqOwnerKey.commitment) {
            error = "governance voting key exposes the owner key";
            return false;
        }
        if (!dmn->pdmnState->boundCollateralKeyCommitment.IsNull() &&
            p2mr::KeyCommitment(genesis, authorization.voting_public_key) == dmn->pdmnState->boundCollateralKeyCommitment) {
            error = "governance voting key exposes the bound collateral key";
            return false;
        }
        error.clear();
        return true;
    }
    const OperatorKeyState* current_state{
        find_operator(authorization.pro_tx_hash)};
    // Registry key versions are immutable and monotonic. The exact current
    // record plus its activation bound proves authority without replaying the
    // signed-height registry, while preserving immediate rotation/revocation.
    if (current_state == nullptr || !current_state->HasActiveGlobalKey() ||
        !GovernanceAuthorizationMatchesCurrentKey(
            authorization, current_state->global_key)) {
        error = "governance signer key is revoked, rotated, or replaced";
        return false;
    }
    if (resolved_current_key != nullptr) {
        *resolved_current_key = current_state->global_key;
    }

    error.clear();
    return true;
}

template <typename FindOperator>
bool VerifyGovernanceAuthorizationWithCurrentRegistry(
    const CBlockIndex& validation_branch,
    const CDeterministicMNList& validation_mn_list,
    int32_t registry_height,
    const uint256& registry_block_hash,
    FindOperator&& find_operator,
    const COutPoint& masternode_outpoint,
    GovernanceAuthPurpose purpose,
    const uint256& unsigned_payload_hash,
    std::span<const unsigned char> encoded,
    std::string& error)
{
    if (unsigned_payload_hash.IsNull()) {
        error = "invalid governance unsigned payload hash";
        return false;
    }
    GovernanceAuthorization authorization;
    GlobalKeyRecord current_key;
    if (!CheckGovernanceAuthorizationContextImpl(
            validation_branch, validation_mn_list, registry_height,
            registry_block_hash, std::forward<FindOperator>(find_operator),
            masternode_outpoint, encoded, authorization, &current_key,
            error, purpose)) {
        return false;
    }
    const bool signature_valid = purpose == GovernanceAuthPurpose::PROPOSAL_FUNDING_VOTE
        ? VerifyGovernanceFundingAuthorization(
              Params().GetConsensus().hashGenesisBlock,
              validation_mn_list.GetValidMNByCollateral(masternode_outpoint)->pdmnState->pqVotingKey,
              authorization, unsigned_payload_hash)
        : VerifyGovernanceAuthorization(
              Params().GetConsensus().hashGenesisBlock, current_key,
              authorization, purpose, unsigned_payload_hash);
    if (!signature_valid) {
        error = "invalid governance SLH signature";
        return false;
    }
    error.clear();
    return true;
}

} // namespace

bool IsGovernanceAuthorizationOnBranch(
    const CBlockIndex& validation_branch,
    const GovernanceAuthorization& authorization) noexcept
{
    if (!authorization.IsHeaderStructurallyValid() ||
        authorization.signed_height > validation_branch.nHeight) {
        return false;
    }
    const CBlockIndex* signing_block{
        validation_branch.GetAncestor(authorization.signed_height)};
    return signing_block != nullptr &&
           signing_block->GetBlockHash() == authorization.signed_block_hash;
}

bool GetCurrentGovernanceSigningKey(const CBlockIndex& signing_tip,
                                    const uint256& pro_tx_hash,
                                    uint32_t global_key_version,
                                    GlobalKeyRecord& key,
                                    std::string& error)
{
    if (pro_tx_hash.IsNull() || global_key_version == 0 ||
        !CheckPostActivationBlock(signing_tip, error)) {
        if (error.empty()) error = "invalid governance signer identity";
        return false;
    }
    if (deterministicMNManager == nullptr) {
        error = "deterministic masternode manager is unavailable";
        return false;
    }

    PQRegistryReadView snapshot;
    bool available{false};
    try {
        available = deterministicMNManager->GetPQRegistryReadView(
            &signing_tip, snapshot, error);
        if (available) {
            const auto member{deterministicMNManager->GetListForBlock(&signing_tip).GetValidMN(pro_tx_hash)};
            if (!member || !member->pdmnState->pqOwnerKey.HasActiveKey()) {
                error = "governance signer has no eligible PQ owner at the signing tip";
                return false;
            }
        }
    } catch (const std::runtime_error& e) {
        error = e.what();
    }
    if (!available) {
        error = "unable to reconstruct current governance signing registry: " +
                error;
        return false;
    }
    const OperatorKeyState* state{snapshot.FindOperator(pro_tx_hash)};
    if (state == nullptr || !state->HasActiveGlobalKey() ||
        state->global_key.key_version != global_key_version ||
        state->global_key.activated_height >
            static_cast<uint32_t>(signing_tip.nHeight)) {
        error = "governance signer key is not current at the signing tip";
        return false;
    }
    key = state->global_key;
    error.clear();
    return true;
}

GovernanceAuthResult CheckGovernanceAuthorizationContextForBranch(
    const CBlockIndex& validation_branch,
    const CDeterministicMNList& validation_mn_list,
    const COutPoint& masternode_outpoint,
    std::span<const unsigned char> encoded,
    GovernanceAuthorization& authorization,
    std::string& error,
    GovernanceAuthPurpose purpose)
{
    PQRegistryReadView current_snapshot;
    if (deterministicMNManager == nullptr) {
        error = "deterministic masternode manager is unavailable";
        return GovernanceAuthResult::UNAVAILABLE;
    }
    bool available{false};
    try {
        available = deterministicMNManager->GetPQRegistryReadView(
            &validation_branch, current_snapshot, error);
    } catch (const std::runtime_error& e) {
        error = e.what();
    }
    if (!available) {
        error = "unable to reconstruct current governance registry: " + error;
        return GovernanceAuthResult::UNAVAILABLE;
    }
    return CheckGovernanceAuthorizationContext(
        validation_branch, validation_mn_list, current_snapshot,
        masternode_outpoint, encoded, authorization, error, purpose)
        ? GovernanceAuthResult::VALID
        : GovernanceAuthResult::INVALID;
}

bool CheckGovernanceAuthorizationContext(
    const CBlockIndex& validation_branch,
    const CDeterministicMNList& validation_mn_list,
    const PQRegistrySnapshot& current_snapshot,
    const COutPoint& masternode_outpoint,
    std::span<const unsigned char> encoded,
    GovernanceAuthorization& authorization,
    std::string& error,
    GovernanceAuthPurpose purpose)
{
    return CheckGovernanceAuthorizationContextImpl(
        validation_branch, validation_mn_list, current_snapshot.height,
        current_snapshot.block_hash,
        [&](const uint256& pro_tx_hash) {
            return current_snapshot.FindOperator(pro_tx_hash);
        },
        masternode_outpoint, encoded, authorization,
        /*resolved_current_key=*/nullptr, error, purpose);
}

bool CheckGovernanceAuthorizationContext(
    const CBlockIndex& validation_branch,
    const CDeterministicMNList& validation_mn_list,
    const PQRegistryReadView& current_snapshot,
    const COutPoint& masternode_outpoint,
    std::span<const unsigned char> encoded,
    GovernanceAuthorization& authorization,
    std::string& error,
    GovernanceAuthPurpose purpose)
{
    return CheckGovernanceAuthorizationContextImpl(
        validation_branch, validation_mn_list, current_snapshot.Height(),
        current_snapshot.BlockHash(),
        [&](const uint256& pro_tx_hash) {
            return current_snapshot.FindOperator(pro_tx_hash);
        },
        masternode_outpoint, encoded, authorization,
        /*resolved_current_key=*/nullptr, error, purpose);
}

GovernanceAuthResult VerifyGovernanceAuthorizationForBranch(
    const CBlockIndex& validation_branch,
    const CDeterministicMNList& validation_mn_list,
    const COutPoint& masternode_outpoint,
    GovernanceAuthPurpose purpose,
    const uint256& unsigned_payload_hash,
    std::span<const unsigned char> encoded,
    std::string& error)
{
    if (unsigned_payload_hash.IsNull()) {
        error = "invalid governance unsigned payload hash";
        return GovernanceAuthResult::INVALID;
    }
    PQRegistryReadView current_snapshot;
    if (deterministicMNManager == nullptr) {
        error = "deterministic masternode manager is unavailable";
        return GovernanceAuthResult::UNAVAILABLE;
    }
    bool available{false};
    try {
        available = deterministicMNManager->GetPQRegistryReadView(
            &validation_branch, current_snapshot, error);
    } catch (const std::runtime_error& e) {
        error = e.what();
    }
    if (!available) {
        error = "unable to reconstruct current governance registry: " + error;
        return GovernanceAuthResult::UNAVAILABLE;
    }
    return VerifyGovernanceAuthorizationWithCurrentRegistry(
        validation_branch, validation_mn_list, current_snapshot.Height(),
        current_snapshot.BlockHash(),
        [&](const uint256& pro_tx_hash) {
            return current_snapshot.FindOperator(pro_tx_hash);
        },
        masternode_outpoint, purpose, unsigned_payload_hash, encoded, error)
        ? GovernanceAuthResult::VALID
        : GovernanceAuthResult::INVALID;
}

bool VerifyGovernanceAuthorizationForBranch(
    const CBlockIndex& validation_branch,
    const CDeterministicMNList& validation_mn_list,
    const PQRegistrySnapshot& current_snapshot,
    const COutPoint& masternode_outpoint,
    GovernanceAuthPurpose purpose,
    const uint256& unsigned_payload_hash,
    std::span<const unsigned char> encoded,
    std::string& error)
{
    return VerifyGovernanceAuthorizationWithCurrentRegistry(
        validation_branch, validation_mn_list, current_snapshot.height,
        current_snapshot.block_hash,
        [&](const uint256& pro_tx_hash) {
            return current_snapshot.FindOperator(pro_tx_hash);
        },
        masternode_outpoint, purpose, unsigned_payload_hash, encoded, error);
}

} // namespace llmq::pq
