// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_scheduled_signer.h>

// The raw signer stays private to the reservation path. A null digest and
// signature derive public material without consuming a slot.
extern "C" bool syscoin_shrincs_epoch(const uint8_t* master, const uint8_t* genesis,
    const uint8_t* tree_id, uint32_t generation, uint32_t epoch, uint16_t slot,
    const uint8_t* digest, uint8_t* public_key, uint8_t* signature);

namespace llmq::pq {
std::optional<ChildPublicKey> DeriveCommittedChildPublicKey(
    std::span<const uint8_t> master, const uint256& genesis, const uint256& tree_id,
    uint32_t generation, uint32_t epoch) noexcept
{
    ChildPublicKey key{};
    if (master.size() != CHAINLOCK_MASTER_SEED_SIZE || !IsValidChildKeyTreeGeneration(generation) ||
        !syscoin_shrincs_epoch(master.data(), genesis.data(), tree_id.data(), generation,
                               epoch, 0, nullptr, key.data(), nullptr)) return std::nullopt;
    return key;
}

namespace scheduled_share {
namespace {
using Outcome = PQSignerJournalOutcome;

SignResult SignBoundShare(CPQSignerJournal& journal, const ChainLockMasterSeed& master,
    const ShareBinding& binding, const ChildKeyProof& proof,
    const PQSignerBranchLock& branch, const std::optional<PQSignerBranchLock>& expected_vote)
{
    const auto& authority{binding.Authority()};
    const auto& tree{authority.tree};
    const auto slot{binding.Slot()};
    if (!VerifyEpochKey(authority, proof) ||
        DeriveCommittedChildPublicKey(master, tree.genesis_hash, tree.tree_id, tree.generation,
                                      authority.epoch) != proof.public_key) {
        return {Outcome::INVALID_ARGUMENT, std::nullopt};
    }

    // A changed outer root changes what was signed, but must never create a
    // second reservation for the same physical slot. Tree ID is derived from
    // the same network, operator and schedule used for secret generation.
    const auto key{JournalKey(authority, slot, branch.height)};
    const auto& replay_hash{binding.Message()};
    const auto reservation{key.purpose == PQSignerPurpose::CHAINLOCK
        ? journal.Reserve(key, replay_hash, branch, expected_vote)
        : journal.ReservePaymentAudit(key, replay_hash, branch)};

    if (reservation.outcome == Outcome::REPLAY) {
        if (!reservation.signature ||
            !shrincs_dev::VerifyScheduledShare(proof.public_key, replay_hash, *reservation.signature, slot)) {
            return {journal.ReportCorruptReplay(), std::nullopt};
        }
        return {Outcome::REPLAY, reservation.signature};
    }
    if (reservation.outcome != Outcome::RESERVED) return {reservation.outcome, std::nullopt};
    ChildPublicKey key_out{};
    ChildSignature body{};
    if (!syscoin_shrincs_epoch(master.data(), tree.genesis_hash.data(), tree.tree_id.data(),
                               tree.generation, authority.epoch, slot, replay_hash.data(),
                               key_out.data(), body.data()) || key_out != proof.public_key ||
        !shrincs_dev::VerifyScheduledShare(proof.public_key, replay_hash, body, slot)) {
        return {Outcome::CONSUMED, std::nullopt};
    }
    const auto stored{journal.StoreSignature(key, replay_hash, body)};
    if (stored.outcome != Outcome::STORED) return {stored.outcome, std::nullopt};
    return {Outcome::STORED, body};
}

PQSignerBranchLock StatementLock(const uint256& genesis, const ChainLockStatement& statement)
{
    return {statement.height, statement.block_hash, GetLogicalChainLockId(genesis, statement)};
}
} // namespace

PQSignerJournalKey JournalKey(const FrozenAuthority& authority, uint8_t slot, int32_t height)
{
    return {
        .genesis_hash = authority.tree.genesis_hash,
        .child_profile = CHILD_SHRINCS_V1,
        .pro_tx_hash = authority.operator_id,
        .quorum_epoch = authority.epoch,
        .child_key_hash = authority.tree.tree_id,
        .leaf_index = slot,
        .purpose = slot < SCHEDULED_CHAINLOCK_LEAF_COUNT ? PQSignerPurpose::CHAINLOCK : PQSignerPurpose::PAYMENT_AUDIT,
        .absolute_height = height,
    };
}

SignResult SignChainLock(CPQSignerJournal& journal, const ChainLockMasterSeed& master,
    const FrozenAuthority& authority, const ChainLockScheduleConfig& schedule,
    const ChainLockShareTranscript& transcript, const ChildKeyProof& proof,
    const std::optional<PQSignerBranchLock>& expected_vote)
{
    const auto binding{MakeBinding(authority, schedule, transcript)};
    if (!binding) return {Outcome::INVALID_ARGUMENT, std::nullopt};
    return SignBoundShare(journal, master, *binding, proof,
        StatementLock(authority.tree.genesis_hash, transcript.statement), expected_vote);
}

SignResult SignPaymentAudit(CPQSignerJournal& journal, const ChainLockMasterSeed& master,
    const FrozenAuthority& authority, const PaymentAuditScheduleConfig& schedule,
    const PaymentAuditShareTranscript& transcript, const ChildKeyProof& proof)
{
    const auto binding{MakeBinding(authority, schedule, transcript)};
    if (!binding) return {Outcome::INVALID_ARGUMENT, std::nullopt};
    return SignBoundShare(journal, master, *binding, proof,
        StatementLock(authority.tree.genesis_hash, transcript.statement.seal_statement), std::nullopt);
}
} // namespace scheduled_share
} // namespace llmq::pq
