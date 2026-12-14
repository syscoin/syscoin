// Copyright (c) 2018-2019 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/quorums_init.h>

#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <consensus/pq_migration_config.h> // SYSCOIN: height-only activation predecessor.
#include <llmq/quorums_blockprocessor.h>
#include <llmq/quorums_chainlocks.h>
#include <llmq/pq_chainlock_test_fixture.h>
#include <llmq/pq_quorum_overlay.h>
#include <evo/deterministicmns.h>
#include <evo/pq_registry.h>
#include <logging.h>
#include <validation.h>

#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

namespace llmq
{

void InitLLMQSystem(CConnman& connman,
                    PeerManager& peerman,
                    ChainstateManager& chainman,
                    bool rebuild_core_chainstate)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    const PQHistoryAuthState initialization_state{
        MakePQChainLockFinalityStoreConfig(chainman.GetConsensus())
            ? PQHistoryAuthState::UNINITIALIZED
            : PQHistoryAuthState::READY};
    if (!chainman.PublishPQHistoryAuthState(
            initialization_state)) {
        throw std::runtime_error(
            "cannot recreate PQ finality after public IBD completed");
    }

    const auto quorum_build_config{
        MakePQQuorumBuildConfig(chainman.GetConsensus())};
    pq::QuorumSnapshotLookup snapshot_lookup{
        [](const CBlockIndex& index)
            -> std::optional<pq::QuorumSnapshotState> {
            if (!deterministicMNManager) return std::nullopt;

            pq::QuorumSnapshotState state;
            state.deterministic_mns =
                deterministicMNManager->GetListForBlock(&index);

            // SYSCOIN: Quorum selection needs operators only. Retain their
            // immutable backing allocation instead of materializing and then
            // discarding the registry's potentially million-entry tree history.
            pq::PQRegistryReadView registry_view;
            std::string error;
            if (!deterministicMNManager->GetPQRegistryReadView(
                    &index, registry_view, error) ||
                !registry_view.IsValid() ||
                registry_view.Height() != index.nHeight ||
                registry_view.BlockHash() != index.GetBlockHash()) {
                LogPrint(BCLog::CHAINLOCKS,
                         "PQ quorum snapshot unavailable at height=%d block=%s: %s\n",
                         index.nHeight, index.GetBlockHash().ToString(), error);
                return std::nullopt;
            }
            state.operator_key_states =
                registry_view.ShareOperatorStates();
            if (!state.operator_key_states) return std::nullopt;
            return state;
        }};

    const bool fixture_enabled{
        gArgs.IsArgSet("-pqchainlocktestfixture")};
    if (fixture_enabled) {
        if (chainman.GetParams().GetChainType() != ChainType::REGTEST ||
            !chainman.GetParams().MineBlocksOnDemand()) {
            throw std::runtime_error(
                "-pqchainlocktestfixture is restricted to mine-on-demand "
                "regression-test chains");
        }
        const fs::path fixture_path{
            gArgs.GetPathArg("-pqchainlocktestfixture")};
        if (fixture_path.empty() || !fixture_path.is_absolute()) {
            throw std::runtime_error(
                "-pqchainlocktestfixture requires an absolute path");
        }
        if (!quorum_build_config) {
            throw std::runtime_error(
                "-pqchainlocktestfixture requires a complete PQ deployment");
        }
        std::string error;
        auto fixture_lookup{pq::test::LoadQuorumSnapshotFixture(
            fixture_path, chainman.GetConsensus().hashGenesisBlock,
            *quorum_build_config, chainman, error)};
        if (!fixture_lookup) {
            throw std::runtime_error(
                "invalid PQ ChainLock test fixture: " + error);
        }
        snapshot_lookup = std::move(*fixture_lookup);
        LogPrintf("Loaded branch-bound PQ ChainLock regtest fixture\n");
    }

    // SYSCOIN: This processor structurally replays legacy commitments for
    // compatibility sync below the height-only PQ activation boundary.
    // It has no live P2P or mining path.
    auto block_processor{std::make_unique<CQuorumBlockProcessor>()};
    auto chainlocks_handler{
        std::make_unique<CChainLocksHandler>(
            connman, peerman, chainman, rebuild_core_chainstate)};

    pq::FrozenQuorumRosterCachePtr roster_cache;
    if (quorum_build_config) {
        roster_cache = pq::FrozenQuorumRosterCache::Create(
            chainman.GetConsensus().hashGenesisBlock,
            *quorum_build_config, std::move(snapshot_lookup),
            /*cache_results=*/!fixture_enabled,
            chainlocks_handler->GetRecoveryUniversePersistenceLookup());
        if (!roster_cache) {
            throw std::runtime_error(
                "cannot initialize PQ quorum roster cache");
        }
    }
    // SYSCOIN: Frozen SHRINCS rosters need only deterministic share-relay
    // connectivity; there is no DKG or threshold-key lifecycle.
    const auto& consensus{chainman.GetConsensus()};
    const std::optional<int32_t> initial_predecessor_height{
        Consensus::CheckPQActivationConfiguration(consensus) ==
                Consensus::PQActivationResult::VALID
            ? std::optional<int32_t>{consensus.nPQActivationHeight - 1}
            : std::nullopt};
    CChainLocksHandler* const handler_ptr{chainlocks_handler.get()};
    auto connection_overlay{std::make_unique<CPQQuorumConnectionOverlay>(
        connman, roster_cache,
        [handler_ptr,
         initial_predecessor_height]() -> std::optional<int32_t> {
            const auto best{handler_ptr->GetBestChainLock()};
            return best ? std::optional<int32_t>{best->statement.height}
                        : initial_predecessor_height;
        }, pq::GetBTCCScheduleConfig(consensus),
        [handler_ptr](const PQShareRelayFallbackKey& key) {
            return handler_ptr->IsCurrentChainLockRelaySource(key);
        })};
    chainlocks_handler->SetQuorumRosterCache(std::move(roster_cache));

    quorumBlockProcessor = block_processor.release();
    chainLocksHandler = chainlocks_handler.release();
    pqQuorumConnectionOverlay = connection_overlay.release();
}

void DestroyPQQuorumConnectionOverlay()
{
    delete pqQuorumConnectionOverlay;
    pqQuorumConnectionOverlay = nullptr;
}

void DestroyLLMQSystem()
{
    DestroyPQQuorumConnectionOverlay();
    delete chainLocksHandler;
    chainLocksHandler = nullptr;
    delete quorumBlockProcessor;
    quorumBlockProcessor = nullptr;
}

// SYSCOIN: Check the startup boundary before entering the service's negative
// lock contract without imposing it on the unrelated node/GUI startup APIs.
static void AssertFinalityStartupUnlocked() ASSERT_EXCLUSIVE_LOCK(!cs_main)
{
    AssertLockNotHeld(cs_main);
}

void StartLLMQSystem()
{
    AssertFinalityStartupUnlocked();
    if (chainLocksHandler) {
        chainLocksHandler->Start();
    }
}

void StopLLMQSystem()
{
    if (pqQuorumConnectionOverlay) {
        pqQuorumConnectionOverlay->Clear();
    }
    if (chainLocksHandler) {
        chainLocksHandler->Stop();
    }
}

} // namespace llmq
