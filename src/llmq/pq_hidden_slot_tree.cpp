// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_hidden_slot_tree.h>

#include <algorithm>

namespace llmq::pq::hidden_slot {

std::optional<ChildKeyTree> BuildRegistrationTree(const scheduled_wots::hidden::Hash& master,
    const uint256& operator_id, const ChildKeyTreeConfig& config,
    std::size_t worker_count, const std::atomic<bool>* cancel)
{
    namespace crypto = scheduled_wots::hidden;
    const auto tree_id{GetChildKeyTreeId(config.genesis_hash, operator_id, config.generation,
                                         config.first_epoch)};
    if (config.profile != crypto::PROFILE_ID || !tree_id || config.tree_id != *tree_id) return std::nullopt;

    crypto::Context base{};
    std::copy(config.genesis_hash.begin(), config.genesis_hash.end(), base.genesis.begin());
    std::copy(operator_id.begin(), operator_id.end(), base.operator_id.begin());
    std::copy(config.tree_id.begin(), config.tree_id.end(), base.tree_id.begin());
    base.generation = config.generation;

    return ChildKeyTree::BuildFromEpochKeys(config, [&](uint32_t epoch) -> std::optional<ChildPublicKey> {
        auto context{base};
        context.epoch = epoch;
        const auto tree{crypto::EpochTree::Build(master, context)};
        if (!tree) return std::nullopt;
        return tree->Root();
    }, worker_count, cancel);
}

} // namespace llmq::pq::hidden_slot
