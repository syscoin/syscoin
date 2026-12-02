// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_LLMQ_PQ_HIDDEN_SLOT_SIGNER_H
#define SYSCOIN_LLMQ_PQ_HIDDEN_SLOT_SIGNER_H

#include <llmq/pq_hidden_slot_proof.h>
#include <llmq/pq_signer_journal.h>

namespace llmq::pq::hidden_slot {
struct SignResult {
    PQSignerJournalOutcome outcome;
    std::optional<crypto::Body> body;
};

/** Identity used by both live signing and startup quarantine. The tree ID
 * identifies the derivation. A replacement outer root cannot free a used slot. */
[[nodiscard]] PQSignerJournalKey JournalKey(const FrozenAuthority& authority, uint8_t slot, int32_t height);

/** Candidates and frozen authority come from semantic validation. Only a durable
 * reservation permits signing. Only a durable signed row permits returning a body. */
[[nodiscard]] SignResult SignChainLock(CPQSignerJournal& journal, const crypto::Hash& master,
    const FrozenAuthority& authority, const ChainLockScheduleConfig& schedule,
    const ChainLockShareTranscript& transcript, const crypto::InnerPath& inner, const OuterPath& outer,
    const std::optional<PQSignerBranchLock>& expected_vote);

[[nodiscard]] SignResult SignPaymentAudit(CPQSignerJournal& journal, const crypto::Hash& master,
    const FrozenAuthority& authority, const PaymentAuditScheduleConfig& schedule,
    const PaymentAuditShareTranscript& transcript, const crypto::InnerPath& inner, const OuterPath& outer);
}
#endif // SYSCOIN_LLMQ_PQ_HIDDEN_SLOT_SIGNER_H
