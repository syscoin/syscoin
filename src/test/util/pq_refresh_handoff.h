// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_TEST_UTIL_PQ_REFRESH_HANDOFF_H
#define SYSCOIN_TEST_UTIL_PQ_REFRESH_HANDOFF_H

#include <llmq/pq_quorum_builder.h>
#include <llmq/pq_recovery_refresh.h>

#include <vector>

class CBlockHeader;
class CBlockIndex;
namespace node { struct NodeContext; }

namespace llmq::pq::test {

// SYSCOIN: Keep the public schedule and the branch used to verify the work
// sample identical between the registry and the ChainLock handler.
RecoveryRefreshWorkCommitment MineRefreshWork(
    CBlockHeader& header, const Consensus::Params& consensus, uint32_t group);
void CheckRefreshHandoff(node::NodeContext& node, const std::vector<CBlockIndex*>& chain,
                         const QuorumSnapshotLookup& registry_lookup, const RecoveryUniverseCapsulePtr& expected);

} // namespace llmq::pq::test

#endif // SYSCOIN_TEST_UTIL_PQ_REFRESH_HANDOFF_H
