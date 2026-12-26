// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_TEST_UTIL_PQ_ACTIVE_CHILD_CACHE_H
#define SYSCOIN_TEST_UTIL_PQ_ACTIVE_CHILD_CACHE_H

#include <masternode/activemasternode.h>

namespace llmq::pq {
struct ActiveChildKeyCacheTestAccess {
    static bool IsBuilding(const ActiveChildKeyCache& cache, const ChildKeyTreeCommitment& commitment)
    {
        return cache.IsBuildingForTesting(commitment);
    }
    static auto PauseEpochDerivation(const ActiveChildKeyCache& cache)
    {
        return cache.LockEpochDerivationForTesting();
    }
};
} // namespace llmq::pq

#endif // SYSCOIN_TEST_UTIL_PQ_ACTIVE_CHILD_CACHE_H
