// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_hidden_slot_signer.h>

#include <algorithm>

namespace llmq::pq::hidden_slot {
namespace {
using Outcome = PQSignerJournalOutcome;

SignResult SignBoundShare(CPQSignerJournal& journal, const crypto::Hash& master,
    const ShareBinding& binding, const crypto::InnerPath& inner, const OuterPath& outer,
    const PQSignerBranchLock& branch, const std::optional<PQSignerBranchLock>& expected_vote)
{
    const auto& authority{binding.Authority()};
    const auto& context{binding.SigningContext()};
    const auto slot{binding.Slot()};
    const auto leaf{crypto::PublicLeaf(master, context, slot)};
    if (!leaf) return {Outcome::INVALID_ARGUMENT, std::nullopt};
    const auto epoch_root{crypto::RootFromPath(context, slot, *leaf, inner)};
    if (!epoch_root || !VerifyChildKeyTreeProof(authority.tree, authority.outer_root, authority.epoch,
            ChildKeyTreeProof{*epoch_root, {outer.begin(), outer.end()}})) {
        return {Outcome::INVALID_ARGUMENT, std::nullopt};
    }

    // A changed outer root changes what was signed, but must never create a
    // second reservation for the same physical slot. Tree ID is derived from
    // the same network, operator and schedule used for secret generation.
    const auto key{JournalKey(authority, slot, branch.height)};
    const uint256 replay_hash{TaggedHash("SYS_PQ_HIDDEN_SLOT_REPLAY_V1", key.genesis_hash,
        key, authority.outer_root, binding.Message())};
    const auto reservation{key.purpose == PQSignerPurpose::CHAINLOCK
        ? journal.Reserve(key, replay_hash, branch, expected_vote)
        : journal.ReservePaymentAudit(key, replay_hash, branch)};

    if (reservation.outcome == Outcome::REPLAY) {
        if (!reservation.signature) return {Outcome::CORRUPT, std::nullopt};
        crypto::Body body;
        const auto& stored{*reservation.signature};
        // The prototype journal uses the existing fixed-width disk field. Its
        // unused suffix is canonical zero padding and never goes on the wire.
        static_assert(std::tuple_size_v<crypto::Body> <= std::tuple_size_v<PQChildSignature>);
        std::copy_n(stored.begin(), body.size(), body.begin());
        if (!std::all_of(stored.begin() + body.size(), stored.end(), [](auto byte) { return byte == 0; }) ||
            crypto::RecoverLeaf(context, slot, binding.OuterRoot(), binding.Message(), body) != leaf) {
            return {Outcome::CORRUPT, std::nullopt};
        }
        return {Outcome::REPLAY, body};
    }
    if (reservation.outcome != Outcome::RESERVED) return {reservation.outcome, std::nullopt};
    const auto body{crypto::Sign(master, context, slot, binding.OuterRoot(), binding.Message())};
    if (!body) return {Outcome::CONSUMED, std::nullopt};
    PQChildSignature record{};
    std::copy(body->begin(), body->end(), record.begin());
    const auto stored{journal.StoreSignature(key, replay_hash, record)};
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
        .child_profile = crypto::PROFILE_ID,
        .pro_tx_hash = authority.operator_id,
        .quorum_epoch = authority.epoch,
        .child_key_hash = authority.tree.tree_id,
        .leaf_index = slot,
        .purpose = slot < crypto::CHAINLOCK_SLOTS ? PQSignerPurpose::CHAINLOCK : PQSignerPurpose::PAYMENT_AUDIT,
        .absolute_height = height,
    };
}

SignResult SignChainLock(CPQSignerJournal& journal, const crypto::Hash& master,
    const FrozenAuthority& authority, const ChainLockScheduleConfig& schedule,
    const ChainLockShareTranscript& transcript, const crypto::InnerPath& inner, const OuterPath& outer,
    const std::optional<PQSignerBranchLock>& expected_vote)
{
    const auto binding{MakeBinding(authority, schedule, transcript)};
    if (!binding) return {Outcome::INVALID_ARGUMENT, std::nullopt};
    return SignBoundShare(journal, master, *binding, inner, outer,
        StatementLock(authority.tree.genesis_hash, transcript.statement), expected_vote);
}

SignResult SignPaymentAudit(CPQSignerJournal& journal, const crypto::Hash& master,
    const FrozenAuthority& authority, const PaymentAuditScheduleConfig& schedule,
    const PaymentAuditShareTranscript& transcript, const crypto::InnerPath& inner, const OuterPath& outer)
{
    const auto binding{MakeBinding(authority, schedule, transcript)};
    if (!binding) return {Outcome::INVALID_ARGUMENT, std::nullopt};
    return SignBoundShare(journal, master, *binding, inner, outer,
        StatementLock(authority.tree.genesis_hash, transcript.statement.seal_statement), std::nullopt);
}
} // namespace llmq::pq::hidden_slot
