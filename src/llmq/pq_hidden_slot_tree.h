// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_LLMQ_PQ_HIDDEN_SLOT_TREE_H
#define SYSCOIN_LLMQ_PQ_HIDDEN_SLOT_TREE_H

#include <crypto/scheduled_wots/hidden_slots.h>
#include <llmq/pq_child_key_tree.h>

namespace llmq::pq::hidden_slot {

/** Build a complete public hidden-slot registration tree from the master seed.
 * Cancellation is checked between epoch derivations and internal nodes. Depth
 * 16 covers the production schedule; smaller depths allow deterministic tests.
 * GetProof returns an epoch path. Save and Load authenticate the tree against
 * the registered root and the expected profile. */
[[nodiscard]] std::optional<ChildKeyTree> BuildRegistrationTree(
    const scheduled_wots::hidden::Hash& master, const uint256& operator_id,
    const ChildKeyTreeConfig& config, std::size_t worker_count = 1,
    const std::atomic<bool>* cancel = nullptr);

} // namespace llmq::pq::hidden_slot
#endif // SYSCOIN_LLMQ_PQ_HIDDEN_SLOT_TREE_H
