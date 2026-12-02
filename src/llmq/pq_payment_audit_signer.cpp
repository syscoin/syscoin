// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_payment_audit_signer.h>
#include <llmq/pq_hidden_slot_signer.h>
#include <masternode/pq_operatorkeys.h>

#include <hash.h>

#include <algorithm>
#include <utility>

namespace llmq::pq {
namespace {

void SetError(ChainLockSigningError* error, ChainLockSigningError value)
{
    if (error != nullptr) *error = value;
}

ChainLockSigningError MapJournalError(PQSignerJournalOutcome outcome)
{
    switch (outcome) {
    case PQSignerJournalOutcome::CONFLICT:
    case PQSignerJournalOutcome::BRANCH_CONFLICT:
        return ChainLockSigningError::JOURNAL_CONFLICT;
    case PQSignerJournalOutcome::CONSUMED:
        return ChainLockSigningError::JOURNAL_CONSUMED;
    case PQSignerJournalOutcome::INVALID_ARGUMENT:
        return ChainLockSigningError::INVALID_ARGUMENT;
    default:
        return ChainLockSigningError::JOURNAL_FAILURE;
    }
}

PaymentAuditSigningResult Failure(ChainLockSigningError* error,
                                  ChainLockSigningError value)
{
    SetError(error, value);
    return {};
}

} // namespace

PaymentAuditShareSigner::PaymentAuditShareSigner(
    uint256 genesis_hash,
    uint256 local_pro_tx_hash,
    PaymentAuditScheduleConfig schedule,
    CPQSignerJournal& journal)
    : m_genesis_hash{std::move(genesis_hash)},
      m_local_pro_tx_hash{std::move(local_pro_tx_hash)},
      m_schedule{schedule},
      m_journal{journal}
{
}

PaymentAuditSigningResult PaymentAuditShareSigner::Sign(
    const PreparedPaymentAuditContext& context,
    const QuorumBitmap& reporter_observed_members,
    uint8_t quorum_slot,
    uint16_t member_index,
    const LocalOperatorKeyManager& keys,
    const scheduled_wots::hidden::EpochTree& epoch_tree,
    const ChildKeyProof& child_key_proof,
    const std::optional<PQSignerBranchLock>& expected_accepted_certificate,
    ChainLockSigningError* error)
{
    SetError(error, ChainLockSigningError::NONE);
    if (m_genesis_hash.IsNull() || m_local_pro_tx_hash.IsNull() ||
        !keys.IsValid()) {
        return Failure(error, ChainLockSigningError::INVALID_ARGUMENT);
    }
    if (!m_schedule.IsValid()) {
        return Failure(error, ChainLockSigningError::INVALID_SCHEDULE);
    }
    if (context.GenesisHash() != m_genesis_hash ||
        context.Schedule() != m_schedule) {
        return Failure(error, ChainLockSigningError::INVALID_CONTEXT);
    }
    const auto& statement{context.Statement()};
    const auto& rosters{context.Rosters()};
    const uint8_t authorization_mask{context.AuthorizationMask()};
    if (!statement.IsStructurallyValid()) {
        return Failure(error, ChainLockSigningError::INVALID_CONTEXT);
    }
    if (!IsEligibleChainLockTarget(m_schedule.chainlock,
                                   statement.commitment.seal_height)) {
        return Failure(error, ChainLockSigningError::INELIGIBLE_HEIGHT);
    }
    const auto expected_seal{NextEligibleChainLockTargetHeight(
        m_schedule.chainlock,
        statement.seal_statement.previous_chainlock_height)};
    if (!expected_seal || statement.commitment.seal_height !=
                              *expected_seal) {
        return Failure(error, ChainLockSigningError::INELIGIBLE_HEIGHT);
    }
    if (quorum_slot >= ACTIVE_QUORUMS) {
        return Failure(error, ChainLockSigningError::INVALID_QUORUM_SLOT);
    }
    if ((authorization_mask & (uint8_t{1} << quorum_slot)) == 0) {
        return Failure(error, ChainLockSigningError::INACTIVE_QUORUM);
    }
    const auto& roster{rosters[quorum_slot]};
    const auto leaf_index{context.LeafIndex(quorum_slot)};
    if (!IsEpochActiveForTarget(m_schedule.chainlock, roster.descriptor.epoch,
                                statement.commitment.seal_height) ||
        roster.descriptor.valid_count < QUORUM_MIN_VALID || !leaf_index) {
        return Failure(error, ChainLockSigningError::INACTIVE_QUORUM);
    }
    if (member_index >= QUORUM_SIZE ||
        !IsQuorumMemberSet(roster.descriptor.valid_members, member_index)) {
        return Failure(error, ChainLockSigningError::INVALID_MEMBER);
    }
    const auto& member{roster.members[member_index]};
    if (member.pro_tx_hash != m_local_pro_tx_hash) {
        return Failure(error, ChainLockSigningError::WRONG_OPERATOR);
    }
    if (!member.eligible || !member.child_root) {
        return Failure(error, ChainLockSigningError::INVALID_MEMBER);
    }
    const auto authority{hidden_slot::FrozenAuthority::FromRoster(m_genesis_hash, roster, member_index)};
    const auto inner{epoch_tree.Path(*leaf_index)};
    if (!authority || !inner || epoch_tree.Root() != child_key_proof.public_key) {
        return Failure(error, ChainLockSigningError::SECRET_KEY_MISMATCH);
    }

    PaymentAuditShare share;
    share.transcript = BuildPaymentAuditShareTranscript(
        statement, reporter_observed_members, roster.descriptor,
        member_index, member.pro_tx_hash);
    const auto& seal_statement{statement.seal_statement};
    const PQSignerBranchLock seal_lock{
        seal_statement.height,
        seal_statement.block_hash,
        GetLogicalChainLockId(m_genesis_hash, seal_statement)};
    if (!expected_accepted_certificate ||
        *expected_accepted_certificate != seal_lock) {
        return Failure(error, ChainLockSigningError::JOURNAL_CONFLICT);
    }
    const auto result{hidden_slot::SignPaymentAudit(m_journal, keys.m_chainlock_master_seed, *authority,
        m_schedule, share.transcript, *inner, child_key_proof.siblings)};
    if (!result.body) {
        return Failure(error, result.outcome == PQSignerJournalOutcome::INVALID_ARGUMENT
            ? ChainLockSigningError::SECRET_KEY_MISMATCH : MapJournalError(result.outcome));
    }
    share.authenticated_signature = {*result.body, *inner, child_key_proof.siblings};
    return {.share = std::move(share), .replayed = result.outcome == PQSignerJournalOutcome::REPLAY};
}

} // namespace llmq::pq
