// Copyright (c) 2020-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
#include <chainparams.h>
#include <addresstype.h>
#include <consensus/validation.h>
#include <consensus/merkle.h>
#include <crypto/common.h> // SYSCOIN: PQ authority fixture serialization.
#include <crypto/slhdsa/slhdsa.h>
#include <evo/deterministicmns.h> // SYSCOIN: governance authority fixtures.
#include <evo/pq_registry.h> // SYSCOIN: PQ authority snapshot fixtures.
#include <governance/governanceclasses.h>
#include <governance/governanceexceptions.h>
#include <governance/pq_governance_auth.h> // SYSCOIN: PQ governance authorization fixtures.
#include <governance/governancevote.h>
#include <governance/governancevalidators.h>
#include <key_io.h>
#include <llmq/quorums_commitment.h>
#include <masternode/activemasternode.h>
#include <masternode/masternodepayments.h>
#include <masternode/masternodesync.h>
#include <masternode/pq_operatorkeys.h>
#include <net.h> // SYSCOIN: bounded governance transport fixtures.
#include <net_processing.h> // SYSCOIN: governance peer-state fixtures.
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <pubkey.h> // SYSCOIN: delegated governance signature fixtures.
#include <random.h>
#include <rpc/blockchain.h>
#include <rpc/protocol.h>
#include <rpc/server.h>
#include <script/script.h>
#include <sync.h>
#include <spork.h> // SYSCOIN: signed payment-switch regression.
#include <test/util/chainstate.h>
#include <test/util/auxpow_miner.h>
#include <test/util/coins.h>
#include <test/util/logging.h>
#include <test/util/net.h>
#include <test/util/pq_registry_read_error.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>
#include <uint256.h>
#include <util/time.h>
#include <validation.h>
#include <timedata.h>

// SYSCOIN BEGIN: fork governance/PQ chainstate test dependencies.
#include <node/blockstorage.h>
#include <node/kernel_notifications.h>
#include <node/miner.h>
#include <txdb.h>
#include <txmempool.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <future>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <span>
#include <thread>
#include <utility>
// SYSCOIN END: fork governance/PQ chainstate test dependencies.
#include <vector>

#include <boost/test/unit_test.hpp>

// SYSCOIN: Existing chainstate test access forces a metadata-only timer event.
namespace node::test {
void AgeMetadataWriteForTesting(Chainstate& chainstate)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
}

// SYSCOIN BEGIN: fork governance/PQ test accessors.
namespace governance_tests {

class CGovernanceManagerTestAccess
{
public:
    using AuthorityView =
        std::map<COutPoint, std::pair<uint256, uint32_t>>;

    static void SetReady(CGovernanceManager& manager, bool ready)
    {
        const CBlockIndex* tip{WITH_LOCK(
            manager.chainman.GetMutex(), return manager.chainman.ActiveTip())};
        manager.is_valid.store(true, std::memory_order_release);
        manager.ObserveChainTip(tip);
        if (tip == nullptr) return;
        if (ready) {
            BOOST_REQUIRE(manager.PublishPQGovernanceReadyForTip(*tip));
        } else {
            manager.MarkPQGovernanceUnavailableForTip(*tip);
        }
    }

    static void SetInitialized(CGovernanceManager& manager, bool initialized)
    {
        manager.is_valid.store(initialized, std::memory_order_release);
    }

    static bool AddTriggerAtHeight(
        CGovernanceManager& manager,
        int observed_height,
        CGovernanceObject&& trigger,
        uint256& trigger_hash)
    {
        const auto [active_height, tip] = WITH_LOCK(
            manager.chainman.GetMutex(),
            return (std::pair{manager.chainman.ActiveHeight(),
                              manager.chainman.ActiveTip()}));
        trigger_hash = trigger.GetHash();
        LOCK(manager.cs);
        manager.is_valid.store(true, std::memory_order_release);
        manager.ObserveChainTip(tip);
        BOOST_REQUIRE(tip != nullptr);
        BOOST_REQUIRE(manager.PublishPQGovernanceReadyForTip(*tip));
        manager.nCachedBlockHeight = observed_height;
        const auto [it, inserted] =
            manager.mapObjects.emplace(trigger_hash, std::move(trigger));
        return inserted &&
            manager.AddNewTrigger(trigger_hash, active_height) ==
                GovernanceTriggerAdmissionResult::ACCEPTED;
    }

    static bool ProcessVoteAtHeight(
        CGovernanceManager& manager,
        int observed_height,
        const CGovernanceVote& vote,
        CGovernanceException& exception,
        CConnman& connman,
        bool* orphan_vote_retained = nullptr)
    {
        const CBlockIndex* tip{WITH_LOCK(
            manager.chainman.GetMutex(), return manager.chainman.ActiveTip())};
        {
            LOCK(manager.cs);
            manager.is_valid.store(true, std::memory_order_release);
            manager.ObserveChainTip(tip);
            BOOST_REQUIRE(tip != nullptr);
            BOOST_REQUIRE(manager.PublishPQGovernanceReadyForTip(*tip));
            manager.nCachedBlockHeight = observed_height;
        }
        return manager.ProcessVote(
            /*pfrom=*/nullptr, vote, exception, connman,
            orphan_vote_retained);
    }

    static bool InsertPreviouslyAdmittedTrigger(
        CGovernanceManager& manager,
        CGovernanceObject&& trigger,
        uint256& trigger_hash)
    {
        trigger_hash = trigger.GetHash();
        const CBlockIndex* tip{WITH_LOCK(
            manager.chainman.GetMutex(), return manager.chainman.ActiveTip())};
        LOCK(manager.cs);
        manager.is_valid.store(true, std::memory_order_release);
        manager.ObserveChainTip(tip);
        BOOST_REQUIRE(tip != nullptr);
        BOOST_REQUIRE(manager.PublishPQGovernanceReadyForTip(*tip));
        const auto [it, inserted] =
            manager.mapObjects.emplace(trigger_hash, std::move(trigger));
        if (!inserted) return false;

        auto superblock = std::make_shared<CSuperblock>(trigger_hash);
        superblock->SetStatus(SeenObjectStatus::Valid);
        return manager.mapTrigger.emplace(
            trigger_hash, std::move(superblock)).second;
    }

    static CSuperblock_sptr GetTrigger(
        CGovernanceManager& manager,
        const uint256& trigger_hash)
    {
        LOCK(manager.cs);
        const auto it = manager.mapTrigger.find(trigger_hash);
        return it == manager.mapTrigger.end() ? nullptr : it->second;
    }

    // SYSCOIN: governance orphan admission regression accessors.
    static std::size_t OrphanVoteCount(CGovernanceManager& manager)
    {
        LOCK(manager.cs);
        return manager.cmmapOrphanVotes.GetSize();
    }

    static std::vector<vote_time_pair_t> OrphanVotes(
        CGovernanceManager& manager, const uint256& object_hash)
    {
        LOCK(manager.cs);
        std::vector<vote_time_pair_t> votes;
        manager.cmmapOrphanVotes.GetAll(object_hash, votes);
        return votes;
    }

    static bool ProcessVote(
        CGovernanceManager& manager, const CGovernanceVote& vote,
        CGovernanceException& exception, CConnman& connman,
        bool* retained = nullptr)
    {
        return manager.ProcessVote(nullptr, vote, exception, connman, retained);
    }

    static bool StoreOrphanVote(
        CGovernanceManager& manager, const uint256& object_hash,
        const CGovernanceVote& vote, int64_t expiry)
    {
        LOCK(manager.cs);
        return manager.StoreOrphanVote(
            object_hash, vote_time_pair_t{vote, expiry});
    }

    static void CheckOrphanVotes(
        CGovernanceManager& manager, const uint256& object_hash,
        PeerManager& peerman)
    {
        manager.CheckOrphanVotes(object_hash, peerman);
    }

    static void CleanOrphanObjects(CGovernanceManager& manager)
    {
        manager.CleanOrphanObjects();
    }

    static constexpr std::size_t MaxOrphanVotes()
    {
        return CGovernanceManager::MAX_ORPHAN_VOTES;
    }

    static constexpr std::size_t MaxOrphanVotesPerObject()
    {
        return CGovernanceManager::MAX_ORPHAN_VOTES_PER_OBJECT;
    }

    static std::string CacheVersion()
    {
        return GovernanceStore::SERIALIZATION_VERSION_STRING;
    }

    static bool OldCacheVersionIsIgnored()
    {
        GovernanceStore store;
        CGovernanceObject object{
            uint256{}, /*revision=*/1, /*time=*/1, uint256{},
            "7b2274797065223a317d"};
        {
            LOCK(store.cs);
            store.mapObjects.emplace(object.GetHash(), object);
        }
        CDataStream legacy{SER_DISK, PROTOCOL_VERSION};
        legacy << std::string{"CGovernanceManager-Version-16"};
        legacy >> store;
        LOCK(store.cs);
        return store.mapObjects.empty();
    }

    static bool BuildAuthorityView(
        const CBlockIndex& tip,
        const CDeterministicMNList& mn_list,
        const llmq::pq::PQRegistrySnapshot& snapshot,
        AuthorityView& view,
        std::string& error)
    {
        CGovernanceManager::pq_authority_map_t authorities;
        CGovernanceManager::delegated_authority_map_t delegated;
        std::size_t valid_mn_count{0};
        if (!CGovernanceManager::BuildPQGovernanceAuthoritySnapshot(
                tip, mn_list, snapshot, authorities, delegated,
                valid_mn_count, error)) {
            view.clear();
            return false;
        }
        view.clear();
        for (const auto& [outpoint, authority] : authorities) {
            view.emplace(
                outpoint,
                std::pair{authority.pro_tx_hash,
                          authority.global_key_version});
        }
        return true;
    }

    static bool BuildDelegatedAuthorityView(
        const CBlockIndex& tip,
        const CDeterministicMNList& mn_list,
        const llmq::pq::PQRegistrySnapshot& snapshot,
        std::size_t& authority_count,
        std::string& error)
    {
        CGovernanceManager::pq_authority_map_t pq_authorities;
        CGovernanceManager::delegated_authority_map_t authorities;
        std::size_t valid_mn_count{0};
        const bool result{
            CGovernanceManager::BuildPQGovernanceAuthoritySnapshot(
                tip, mn_list, snapshot, pq_authorities, authorities,
                valid_mn_count, error)};
        authority_count = authorities.size();
        return result;
    }

    static std::size_t ChangedAuthorityCount(
        const AuthorityView& previous,
        const AuthorityView& next)
    {
        const auto convert = [](const AuthorityView& view) {
            CGovernanceManager::pq_authority_map_t converted;
            for (const auto& [outpoint, authority] : view) {
                converted.emplace(
                    outpoint,
                    CGovernanceManager::PQGovernanceAuthority{
                        authority.first, authority.second});
            }
            return converted;
        };
        return CGovernanceManager::FindChangedPQGovernanceAuthorities(
                   convert(previous), convert(next))
            .size();
    }

    static std::size_t ChangedDelegatedAuthorityCount(
        const CBlockIndex& tip,
        const CDeterministicMNList& previous,
        const CDeterministicMNList& next,
        const llmq::pq::PQRegistrySnapshot& snapshot)
    {
        CGovernanceManager::pq_authority_map_t pq_authorities;
        CGovernanceManager::delegated_authority_map_t previous_authorities;
        CGovernanceManager::delegated_authority_map_t next_authorities;
        std::size_t count{0};
        std::string error;
        BOOST_REQUIRE(CGovernanceManager::BuildPQGovernanceAuthoritySnapshot(
            tip, previous, snapshot, pq_authorities, previous_authorities, count, error));
        BOOST_REQUIRE(CGovernanceManager::BuildPQGovernanceAuthoritySnapshot(
            tip, next, snapshot, pq_authorities, next_authorities, count, error));
        return CGovernanceManager::FindChangedDelegatedGovernanceAuthorities(
            previous_authorities, next_authorities).size();
    }

    static void RememberAuthorityTip(
        CGovernanceManager& manager,
        const CBlockIndex& tip,
        const AuthorityView& view,
        bool snapshot_valid = true)
    {
        LOCK(manager.cs);
        manager.m_pq_authorities.clear();
        for (const auto& [outpoint, authority] : view) {
            manager.m_pq_authorities.emplace(
                outpoint,
                CGovernanceManager::PQGovernanceAuthority{
                    authority.first, authority.second});
        }
        manager.m_pq_authority_tip_hash = tip.GetBlockHash();
        manager.m_pq_authority_tip_height = tip.nHeight;
        manager.m_pq_authority_snapshot_valid = snapshot_valid;
    }

    struct AuthoritySnapshotCacheStats {
        uint64_t builds{0};
        uint64_t reuses{0};
    };

    static void RememberAuthorityContent(
        CGovernanceManager& manager,
        const CBlockIndex& tip,
        const uint256& dmn_content_hash,
        const uint256& registry_state_root)
    {
        LOCK(manager.cs);
        manager.m_pq_authority_tip_hash = tip.GetBlockHash();
        manager.m_pq_authority_tip_height = tip.nHeight;
        manager.m_pq_authority_snapshot_valid = true;
        manager.m_pq_authority_dmn_content_hash = dmn_content_hash;
        manager.m_pq_authority_registry_state_root = registry_state_root;
        manager.m_pq_trigger_state_initialized = true;
    }

    static bool TryReuseAuthorityContent(
        CGovernanceManager& manager,
        const CBlockIndex& tip,
        const uint256& dmn_content_hash,
        const uint256& registry_state_root)
    {
        LOCK(manager.cs);
        return manager.TryReusePQGovernanceSnapshot(
            tip, dmn_content_hash, registry_state_root);
    }

    static AuthoritySnapshotCacheStats AuthoritySnapshotStats(
        CGovernanceManager& manager)
    {
        LOCK(manager.cs);
        return {manager.m_pq_authority_snapshot_builds,
                manager.m_pq_authority_snapshot_reuses};
    }

    static uint64_t VoteContextChecks(CGovernanceManager& manager)
    {
        LOCK(manager.cs);
        return manager.m_pq_vote_context_checks;
    }

    static bool IsStraightExtension(
        CGovernanceManager& manager,
        const CBlockIndex& tip)
    {
        LOCK(manager.cs);
        return manager.IsStraightPQGovernanceExtension(tip);
    }

    static bool IsRememberedTip(
        CGovernanceManager& manager,
        const CBlockIndex& tip)
    {
        LOCK(manager.cs);
        return manager.IsRememberedPQGovernanceTip(tip);
    }

    static std::pair<int32_t, uint256> RememberedAuthorityTip(
        CGovernanceManager& manager)
    {
        LOCK(manager.cs);
        return {manager.m_pq_authority_tip_height,
                manager.m_pq_authority_tip_hash};
    }

    static uint256 InsertObject(
        CGovernanceManager& manager,
        CGovernanceObject&& object)
    {
        const uint256 hash{object.GetHash()};
        LOCK(manager.cs);
        manager.mapObjects.emplace(hash, std::move(object));
        return hash;
    }

    static void InvalidateObjectPage(CGovernanceManager& manager)
    {
        LOCK(manager.cs);
        manager.InvalidateObjectPageCache();
    }

    static std::shared_ptr<GovernancePageSnapshotBudget> PageBudget(
        CGovernanceManager& manager)
    {
        LOCK(manager.cs);
        return manager.m_page_snapshot_budget;
    }

    static std::size_t ObjectCount(CGovernanceManager& manager)
    {
        LOCK(manager.cs);
        return manager.mapObjects.size();
    }

    static void InsertActiveTriggerMarker(
        CGovernanceManager& manager, const uint256& object_hash)
    {
        LOCK(manager.cs);
        manager.mapTrigger.emplace(
            object_hash, std::make_shared<CSuperblock>());
    }

    static std::size_t ActiveTriggerCount(CGovernanceManager& manager)
    {
        LOCK(manager.cs);
        return manager.GetActiveTriggers().size();
    }

    static void InsertFutureTriggerForVoting(
        CGovernanceManager& manager, const uint256& trigger_hash,
        int trigger_height)
    {
        LOCK(manager.cs);
        manager.mapObjects.try_emplace(trigger_hash);
        manager.mapTrigger.emplace(
            trigger_hash,
            std::make_shared<CSuperblock>(
                trigger_height, std::vector<CGovernancePayment>{}));
    }

    static void SetVotedFundingYesTrigger(
        CGovernanceManager& manager,
        std::optional<uint256> trigger_hash)
    {
        LOCK(manager.cs);
        manager.votedFundingYesTriggerHash = std::move(trigger_hash);
    }

    static void VoteTriggers(CGovernanceManager& manager,
                             const CGovernanceObject& trigger,
                             CConnman& connman, PeerManager& peerman)
    {
        manager.VoteGovernanceTriggers(trigger, connman, peerman);
    }

    static std::optional<uint256> VotedFundingYesTrigger(CGovernanceManager& manager)
    {
        LOCK(manager.cs);
        return manager.votedFundingYesTriggerHash;
    }

    static std::optional<const CGovernanceObject> CreateTrigger(
        CGovernanceManager& manager, const CSuperblock& candidate,
        const CBlockIndex& tip, PeerManager& peerman)
    {
        return manager.CreateGovernanceTrigger(candidate, &tip, peerman);
    }

    static std::vector<uint256> NoFundingTriggerHashes(
        CGovernanceManager& manager, int active_height)
    {
        LOCK(manager.cs);
        manager.nCachedBlockHeight = active_height;
        return manager.GetNoFundingTriggerHashes();
    }

    static bool ObjectHasVote(
        CGovernanceManager& manager, const uint256& object_hash,
        const uint256& vote_hash)
    {
        LOCK(manager.cs);
        auto object{manager.mapObjects.find(object_hash)};
        return object != manager.mapObjects.end() &&
            object->second.GetVoteFile().HasVote(vote_hash);
    }

    static std::optional<CGovernanceVote> RetainedVote(
        CGovernanceManager& manager, const uint256& object_hash,
        const uint256& vote_hash)
    {
        LOCK(manager.cs);
        const auto object{manager.mapObjects.find(object_hash)};
        if (object == manager.mapObjects.end()) return std::nullopt;
        return object->second.GetVoteFile().GetVote(vote_hash);
    }

    static bool InsertVoteForSerializationTest(
        CGovernanceManager& manager, const uint256& object_hash,
        const CGovernanceVote& vote)
    {
        LOCK(manager.cs);
        auto object{manager.mapObjects.find(object_hash)};
        if (object == manager.mapObjects.end()) return false;
        auto& vote_file{const_cast<CGovernanceObjectVoteFile&>(
            object->second.GetVoteFile())};
        vote_file.AddVote(vote);
        return manager.cmapVoteToObject.Insert(
            vote.GetHash(), &object->second);
    }

    static void InsertRetainedVoteForSerializationTest(
        CGovernanceManager& manager, const uint256& object_hash,
        const CGovernanceVote& vote)
    {
        LOCK(manager.cs);
        const auto object{manager.mapObjects.find(object_hash)};
        BOOST_REQUIRE(object != manager.mapObjects.end());
        auto& file{const_cast<CGovernanceObjectVoteFile&>(
            object->second.GetVoteFile())};
        file.AddVote(vote, /*retain_replaced=*/true);
        BOOST_REQUIRE(manager.RebuildIndexes());
    }

    static bool PublishReadyForTip(
        CGovernanceManager& manager, const CBlockIndex& tip,
        bool advance_validation_context = false)
    {
        manager.is_valid.store(true, std::memory_order_release);
        return manager.PublishPQGovernanceReadyForTip(
            tip, advance_validation_context);
    }

    static std::optional<uint64_t> ValidationContextEpoch(
        const CGovernanceManager& manager)
    {
        return manager.GetPQGovernanceValidationContextEpoch();
    }

    static bool RebuildTriggerState(
        CGovernanceManager& manager,
        const CBlockIndex& tip,
        const CDeterministicMNList& mn_list,
        const llmq::pq::PQRegistrySnapshot& snapshot,
        bool recompute_cached_flags = true,
        std::set<uint256>* reactivated_triggers = nullptr)
    {
        LOCK(manager.cs);
        return manager.RebuildPQTriggerState(
            tip, mn_list, snapshot,
            recompute_cached_flags,
            reactivated_triggers);
    }

    struct ReconcileResult {
        std::set<uint256> refreshed_objects;
        std::size_t checked_pq_votes{0};
        std::size_t checked_delegated_votes{0};
    };

    static bool ReconcileAuthorityDeltas(
        CGovernanceManager& manager,
        const CBlockIndex& tip,
        const CDeterministicMNList& mn_list,
        const llmq::pq::PQRegistrySnapshot& snapshot,
        const std::set<COutPoint>& changed_pq_operators,
        const std::set<COutPoint>& changed_delegated_operators,
        const std::set<uint256>& reactivated_triggers,
        ReconcileResult& result)
    {
        LOCK(manager.cs);
        result = {};
        return manager.ReconcileGovernanceVotes(
            tip, mn_list, snapshot,
            /*full_revalidation=*/false,
            changed_pq_operators, changed_delegated_operators,
            reactivated_triggers, result.refreshed_objects,
            result.checked_pq_votes,
            result.checked_delegated_votes);
    }

    static bool ReconcileAllVotes(
        CGovernanceManager& manager,
        const CBlockIndex& tip,
        const CDeterministicMNList& mn_list,
        const llmq::pq::PQRegistrySnapshot& snapshot,
        const std::set<uint256>& reactivated_triggers,
        ReconcileResult& result)
    {
        LOCK(manager.cs);
        result = {};
        return manager.ReconcileGovernanceVotes(
            tip, mn_list, snapshot,
            /*full_revalidation=*/true,
            {}, {}, reactivated_triggers, result.refreshed_objects,
            result.checked_pq_votes,
            result.checked_delegated_votes);
    }

    static bool RebuildIndexes(CGovernanceManager& manager)
    {
        return manager.RebuildIndexes();
    }

    static std::pair<std::size_t, std::size_t> TriggerStateCounts(
        CGovernanceManager& manager)
    {
        LOCK(manager.cs);
        return {manager.mapTrigger.size(),
                manager.m_pq_inactive_triggers.size()};
    }

    static bool IsCachedDelete(
        CGovernanceManager& manager, const uint256& object_hash)
    {
        LOCK(manager.cs);
        const auto it{manager.mapObjects.find(object_hash)};
        return it == manager.mapObjects.end() ||
            it->second.IsSetCachedDelete();
    }

    static bool IsCachedDeleteByVotes(
        CGovernanceManager& manager, const uint256& object_hash)
    {
        LOCK(manager.cs);
        const auto it{manager.mapObjects.find(object_hash)};
        return it != manager.mapObjects.end() &&
            it->second.IsSetCachedDeleteByVotes();
    }

    static bool IsPageObjectEligible(
        CGovernanceManager& manager, const uint256& object_hash,
        int active_height)
    {
        LOCK(manager.cs);
        const auto it{manager.mapObjects.find(object_hash)};
        return it != manager.mapObjects.end() &&
            manager.IsGovernancePageObjectEligible(
                object_hash, it->second, active_height);
    }

    static void SetCachedHeight(CGovernanceManager& manager, int height)
    {
        manager.nCachedBlockHeight.store(height, std::memory_order_relaxed);
    }

    static void RefreshObjectFlags(
        CGovernanceManager& manager, const uint256& object_hash,
        const CDeterministicMNList& mn_list)
    {
        LOCK(manager.cs);
        const auto it{manager.mapObjects.find(object_hash)};
        BOOST_REQUIRE(it != manager.mapObjects.end());
        it->second.UpdateSentinelVariables(
            mn_list, /*reset_vote_caused_deletion=*/true);
    }

    static void RememberValidMNCount(
        CGovernanceManager& manager, std::size_t count)
    {
        LOCK(manager.cs);
        manager.m_governance_valid_mn_count = count;
    }

    static std::size_t RememberedValidMNCount(
        CGovernanceManager& manager)
    {
        LOCK(manager.cs);
        return manager.m_governance_valid_mn_count;
    }

    static void SetTriggerStatus(
        CGovernanceManager& manager, const uint256& object_hash,
        SeenObjectStatus status)
    {
        LOCK(manager.cs);
        const auto it{manager.mapTrigger.find(object_hash)};
        BOOST_REQUIRE(it != manager.mapTrigger.end());
        BOOST_REQUIRE(it->second != nullptr);
        it->second->SetStatus(status);
    }

    static SeenObjectStatus TriggerStatus(
        CGovernanceManager& manager, const uint256& object_hash)
    {
        LOCK(manager.cs);
        const auto it{manager.mapTrigger.find(object_hash)};
        BOOST_REQUIRE(it != manager.mapTrigger.end());
        BOOST_REQUIRE(it->second != nullptr);
        return it->second->GetStatus();
    }

    static constexpr uint64_t MaxPersistedVoteBytes()
    {
        return CGovernanceManager::MAX_PERSISTED_VOTE_BYTES;
    }

    static uint64_t VoteBytes(const CGovernanceVote& vote)
    {
        return CGovernanceManager::PersistedVoteBytes(vote);
    }

    static void SetPersistedVoteBytes(
        CGovernanceManager& manager, uint64_t bytes)
    {
        LOCK(manager.cs);
        manager.m_persisted_vote_bytes = bytes;
    }

    static uint64_t PersistedVoteBytes(CGovernanceManager& manager)
    {
        LOCK(manager.cs);
        return manager.m_persisted_vote_bytes;
    }

    static GovernanceObjectAdmissionResult AddObject(
        CGovernanceManager& manager, CGovernanceObject& object,
        PeerManager& peerman) NO_THREAD_SAFETY_ANALYSIS
    {
        return manager.AddGovernanceObject(object, peerman);
    }

    static void ClearOrphanVotes(CGovernanceManager& manager)
    {
        LOCK(manager.cs);
        manager.cmmapOrphanVotes.Clear();
        BOOST_REQUIRE(manager.RebuildPersistedVoteBytes());
    }
};

} // namespace governance_tests
// SYSCOIN END: fork governance/PQ test accessors.

// SYSCOIN BEGIN: fork governance-page sync test accessors.
namespace masternode_sync_tests {

class CMasternodeSyncTestAccess
{
public:
    struct AdvanceResult {
        bool restart_state{false};
        bool complete{false};
        bool temporarily_unavailable{false};
        bool unserviceable{false};
    };

    struct RetryResult {
        bool release_tracker_session{false};
        bool advance_scope{false};
        bool restart_state{false};
        bool temporarily_unavailable{false};
        bool tracker_session_active{false};
        int64_t tracker_source{-1};
        std::size_t source_index{0};
        std::size_t restarts{0};
        std::size_t resource_retries{0};
        std::size_t session_admission_retries{0};
        std::chrono::microseconds retry_not_before{0};
    };

    static uint64_t PrepareInitialPagePump(CMasternodeSync& sync)
    {
        LOCK(sync.m_governance_page_mutex);
        sync.nCurrentAsset = MASTERNODE_SYNC_GOVERNANCE;
        sync.m_governance_page_sync =
            CMasternodeSync::GovernancePageSyncState{};
        return sync.m_governance_page_generation.load();
    }

    static bool IsInitialPagePumpEligible(
        const CMasternodeSync& sync, uint64_t generation)
    {
        return sync.IsGovernancePagePumpEligible(
            CMasternodeSync::GovernancePagePumpContext::INITIAL_SYNC,
            generation);
    }

    static uint64_t PreparePeriodicPagePump(CMasternodeSync& sync)
    {
        LOCK(sync.m_governance_page_mutex);
        sync.nCurrentAsset = MASTERNODE_SYNC_FINISHED;
        sync.m_next_governance_page_resync = GetTime() - 1;
        sync.m_governance_page_sync =
            CMasternodeSync::GovernancePageSyncState{};
        return sync.m_governance_page_generation.load();
    }

    static bool IsPeriodicPagePumpEligible(
        const CMasternodeSync& sync, uint64_t generation)
    {
        return sync.IsGovernancePagePumpEligible(
            CMasternodeSync::GovernancePagePumpContext::PERIODIC_RESYNC,
            generation);
    }

    static void DeferPeriodicPagePump(CMasternodeSync& sync)
    {
        sync.m_next_governance_page_resync = GetTime() + 60;
    }

    static int64_t NextInitialPageAttempt(const CMasternodeSync& sync)
    {
        return sync.m_next_governance_page_attempt.load();
    }

    static int64_t NextPeriodicPageAttempt(const CMasternodeSync& sync)
    {
        return sync.m_next_governance_page_resync.load();
    }

    static bool ResetDrainPending(const CMasternodeSync& sync)
    {
        LOCK(sync.m_governance_page_mutex);
        return sync.m_governance_page_sync.reset_tracker_session;
    }

    static void ConsumeResetMarker(CMasternodeSync& sync)
    {
        LOCK(sync.m_governance_page_mutex);
        BOOST_REQUIRE(
            sync.m_governance_page_sync.reset_tracker_session);
        sync.m_governance_page_sync =
            CMasternodeSync::GovernancePageSyncState{};
    }

    static void StartObjectPass(
        CMasternodeSync& sync, std::vector<int64_t> sources)
    {
        LOCK(sync.m_governance_page_mutex);
        auto& state{sync.m_governance_page_sync};
        state = CMasternodeSync::GovernancePageSyncState{};
        state.phase = CMasternodeSync::GovernancePagePhase::OBJECTS;
        state.cohort_sources = sources;
        state.sources = std::move(sources);
        state.scope.Reset(uint256{});
    }

    static auto CapturePageCandidates(const std::vector<CNode*>& candidates)
    {
        return CMasternodeSync::CaptureGovernancePageCandidates(candidates);
    }

    static std::vector<CNode*> SelectPageCandidates(
        std::vector<CMasternodeSync::GovernancePageCandidate> candidates)
    {
        return CMasternodeSync::DeduplicateGovernancePageCandidates(
            std::move(candidates));
    }

    static std::vector<CNode*> DeduplicatePageCandidates(
        const std::vector<CNode*>& candidates)
    {
        return SelectPageCandidates(CapturePageCandidates(candidates));
    }

    static CNode* FindPageSource(
        const std::vector<CNode*>& eligible_nodes, int64_t id)
    {
        return CMasternodeSync::FindGovernancePageSource(
            eligible_nodes, id);
    }

    static bool NoUsablePageCandidatesAreTemporary(
        bool has_capable_peer)
    {
        const auto result{
            CMasternodeSync::NoUsableGovernancePageCandidateResult(
                has_capable_peer)};
        return result == CMasternodeSync::GovernancePagePumpResult::
            TEMPORARILY_UNAVAILABLE;
    }

    static AdvanceResult AdvanceObjectSource(
        CMasternodeSync& sync, bool success,
        std::optional<uint256> received_hash = std::nullopt)
    {
        LOCK(sync.m_governance_page_mutex);
        auto& state{sync.m_governance_page_sync};
        if (received_hash) {
            state.scope.transcript.emplace_back(
                MSG_GOVERNANCE_OBJECT, *received_hash);
        }
        AdvanceResult result;
        sync.AdvanceGovernanceScope(
            success
                ? CMasternodeSync::GovernancePageSourceOutcome::SUCCESS
                : CMasternodeSync::GovernancePageSourceOutcome::FAILED,
            result.restart_state, result.complete,
            result.temporarily_unavailable, result.unserviceable);
        return result;
    }

    static AdvanceResult CompleteFinalVoteScope(CMasternodeSync& sync)
    {
        LOCK(sync.m_governance_page_mutex);
        auto& state{sync.m_governance_page_sync};
        state.vote_scope_index = state.vote_scopes.size() - 1;
        state.source_index = state.sources.size() - 1;
        AdvanceResult result;
        sync.AdvanceGovernanceScope(
            CMasternodeSync::GovernancePageSourceOutcome::SUCCESS,
            result.restart_state, result.complete,
            result.temporarily_unavailable, result.unserviceable);
        return result;
    }

    static void SetTrackerSession(CMasternodeSync& sync, int64_t source)
    {
        LOCK(sync.m_governance_page_mutex);
        auto& state{sync.m_governance_page_sync};
        state.tracker_session_active = true;
        state.tracker_source = source;
        state.scope.retry_not_before = std::chrono::microseconds{0};
    }

    static bool SetMetadataRequestOutstanding(CMasternodeSync& sync)
    {
        LOCK(sync.m_governance_page_mutex);
        return sync.m_governance_page_sync.TryBeginMetadataRequest();
    }

    static void FinishMetadataRequest(CMasternodeSync& sync)
    {
        LOCK(sync.m_governance_page_mutex);
        sync.m_governance_page_sync.FinishMetadataRequest();
    }

    static bool MetadataRequestOutstanding(const CMasternodeSync& sync)
    {
        LOCK(sync.m_governance_page_mutex);
        return sync.m_governance_page_sync.metadata_request_outstanding;
    }

    static RetryResult ScheduleTemporaryUnavailable(
        CMasternodeSync& sync, std::chrono::microseconds now)
    {
        LOCK(sync.m_governance_page_mutex);
        auto& state{sync.m_governance_page_sync};
        RetryResult result;
        const bool tracker_session_was_active{
            state.tracker_session_active};
        const auto action{sync.ScheduleGovernanceScopeRetry(now)};
        result.release_tracker_session =
            tracker_session_was_active &&
            action == CMasternodeSync::GovernanceScopeRetryAction::PARK;
        result.advance_scope =
            action == CMasternodeSync::GovernanceScopeRetryAction::ADVANCE;
        if (result.advance_scope) {
            bool complete{false};
            bool unserviceable{false};
            sync.AdvanceGovernanceScope(
                CMasternodeSync::GovernancePageSourceOutcome::
                    TEMPORARILY_UNAVAILABLE,
                result.restart_state, complete,
                result.temporarily_unavailable, unserviceable);
            if (result.restart_state) {
                result.release_tracker_session |=
                    state.tracker_session_active;
                state = CMasternodeSync::GovernancePageSyncState{};
            }
        }
        result.tracker_session_active = state.tracker_session_active;
        result.tracker_source = state.tracker_source;
        result.source_index = state.source_index;
        result.restarts = state.scope.restarts;
        result.resource_retries = state.scope.resource_retries;
        result.retry_not_before = state.scope.retry_not_before;
        return result;
    }

    static RetryResult ParkFailedPageRequest(
        CMasternodeSync& sync, std::chrono::microseconds now)
    {
        LOCK(sync.m_governance_page_mutex);
        auto& state{sync.m_governance_page_sync};
        RetryResult result;
        const bool retry{
            sync.ScheduleGovernancePageSessionAdmissionRetry(now)};
        result.release_tracker_session =
            sync.ParkGovernancePageSessionUntil(
                now + std::chrono::seconds{1});
        result.advance_scope = !retry;
        if (result.advance_scope) {
            bool complete{false};
            bool unserviceable{false};
            sync.AdvanceGovernanceScope(
                CMasternodeSync::GovernancePageSourceOutcome::
                    TEMPORARILY_UNAVAILABLE,
                result.restart_state, complete,
                result.temporarily_unavailable, unserviceable);
            if (result.restart_state) {
                state = CMasternodeSync::GovernancePageSyncState{};
            }
        }
        result.tracker_session_active = state.tracker_session_active;
        result.tracker_source = state.tracker_source;
        result.source_index = state.source_index;
        result.restarts = state.scope.restarts;
        result.resource_retries = state.scope.resource_retries;
        result.session_admission_retries =
            state.tracker_session_admission_retries;
        result.retry_not_before = state.scope.retry_not_before;
        return result;
    }

    static RetryResult ScheduleSessionAdmissionFailure(
        CMasternodeSync& sync, std::chrono::microseconds now)
    {
        LOCK(sync.m_governance_page_mutex);
        auto& state{sync.m_governance_page_sync};
        RetryResult result;
        const bool retry{
            sync.ScheduleGovernancePageSessionAdmissionRetry(now)};
        result.advance_scope = !retry;
        if (result.advance_scope) {
            bool complete{false};
            bool unserviceable{false};
            sync.AdvanceGovernanceScope(
                CMasternodeSync::GovernancePageSourceOutcome::
                    TEMPORARILY_UNAVAILABLE,
                result.restart_state, complete,
                result.temporarily_unavailable, unserviceable);
            if (result.restart_state) {
                state = CMasternodeSync::GovernancePageSyncState{};
            }
        }
        result.tracker_session_active = state.tracker_session_active;
        result.tracker_source = state.tracker_source;
        result.source_index = state.source_index;
        result.restarts = state.scope.restarts;
        result.resource_retries = state.scope.resource_retries;
        result.session_admission_retries =
            state.tracker_session_admission_retries;
        result.retry_not_before = state.scope.retry_not_before;
        return result;
    }

    static std::size_t ImmediateTemporaryRetries()
    {
        return CMasternodeSync::MAX_GOVERNANCE_RESOURCE_RETRIES;
    }

    static std::size_t MaximumViewRestarts()
    {
        return CMasternodeSync::MAX_GOVERNANCE_VIEW_RESTARTS;
    }

    static bool RestartView(CMasternodeSync& sync)
    {
        LOCK(sync.m_governance_page_mutex);
        return sync.RestartGovernanceScopeView();
    }

    static void SetPartialPageProgress(CMasternodeSync& sync)
    {
        LOCK(sync.m_governance_page_mutex);
        auto& scope{sync.m_governance_page_sync.scope};
        const std::vector<CInv> full_scope{
            {MSG_GOVERNANCE_OBJECT, uint256S("01")},
            {MSG_GOVERNANCE_OBJECT, uint256S("02")},
            {MSG_GOVERNANCE_OBJECT, uint256S("03")}};
        const auto view{ComputeGovernancePageViewHash(
            scope.scope_hash, full_scope)};
        BOOST_REQUIRE(view);
        // Install admitted progress for the first page of this exact view.
        // Retrying the same scope must retain both independent retry budgets.
        scope.established = true;
        scope.view_id = *view;
        scope.total_count = full_scope.size();
        scope.seen_count = 2;
        scope.transcript.assign(full_scope.begin(), full_scope.begin() + 2);
        scope.cursor = scope.transcript.back().hash;
    }

    static bool IsIdleAndEmpty(const CMasternodeSync& sync)
    {
        LOCK(sync.m_governance_page_mutex);
        const auto& state{sync.m_governance_page_sync};
        return state.phase == CMasternodeSync::GovernancePagePhase::IDLE &&
               state.sources.empty() && state.cohort_sources.empty() &&
               !state.metadata_request_outstanding &&
               !state.tracker_session_active &&
               state.scope.retry_not_before ==
                   std::chrono::microseconds{0};
    }

    static std::vector<int64_t> Sources(const CMasternodeSync& sync)
    {
        LOCK(sync.m_governance_page_mutex);
        return sync.m_governance_page_sync.sources;
    }

    static std::vector<uint256> VoteScopes(const CMasternodeSync& sync)
    {
        LOCK(sync.m_governance_page_mutex);
        return sync.m_governance_page_sync.vote_scopes;
    }

    static bool IsObjectReconciliation(const CMasternodeSync& sync)
    {
        LOCK(sync.m_governance_page_mutex);
        return sync.m_governance_page_sync.phase ==
                   CMasternodeSync::GovernancePagePhase::OBJECTS &&
               sync.m_governance_page_sync.reconciliation_pass;
    }
};

} // namespace masternode_sync_tests
// SYSCOIN END: fork governance-page sync test accessors.

BOOST_FIXTURE_TEST_SUITE(validation_chainstate_tests, ChainTestingSetup)

//! Test resizing coins-related Chainstate caches during runtime.
//!
BOOST_AUTO_TEST_CASE(validation_chainstate_resize_caches)
{
    ChainstateManager& manager = *Assert(m_node.chainman);
    CTxMemPool& mempool = *Assert(m_node.mempool);
    Chainstate& c1 = WITH_LOCK(cs_main, return manager.InitializeChainstate(&mempool));
    c1.InitCoinsDB(
        /* cache_size_bytes */ 1 << 23, /* in_memory */ true, /* should_wipe */ false);
    WITH_LOCK(::cs_main, c1.InitCoinsCache(1 << 23));
    BOOST_REQUIRE(c1.LoadGenesisBlock()); // Need at least one block loaded to be able to flush caches

    // Add a coin to the in-memory cache, upsize once, then downsize.
    {
        LOCK(::cs_main);
        const auto outpoint = AddTestCoin(c1.CoinsTip());

        // SYSCOIN: Set a real indexed best block so recovery-marker validation
        // permits this inherited cache-resize flush path.
        c1.CoinsTip().SetBestBlock(
            Params().GetConsensus().hashGenesisBlock);

        BOOST_CHECK(c1.CoinsTip().HaveCoinInCache(outpoint));

        c1.ResizeCoinsCaches(
            1 << 24,  // upsizing the coinsview cache
            1 << 22  // downsizing the coinsdb cache
        );

        // View should still have the coin cached, since we haven't destructed the cache on upsize.
        BOOST_CHECK(c1.CoinsTip().HaveCoinInCache(outpoint));

        c1.ResizeCoinsCaches(
            1 << 22,  // downsizing the coinsview cache
            1 << 23  // upsizing the coinsdb cache
        );

        // The view cache should be empty since we had to destruct to downsize.
        BOOST_CHECK(!c1.CoinsTip().HaveCoinInCache(outpoint));
    }
}

BOOST_FIXTURE_TEST_CASE(verifydb_pq_level4_preserves_live_provenance,
                        TestChain100Setup)
{
    auto& chainman{*Assert(m_node.chainman)};
    LOCK(::cs_main);
    auto& chainstate{chainman.ActiveChainstate()};
    auto* tip{chainman.ActiveTip()};
    BOOST_REQUIRE(tip != nullptr);
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    struct RestoreConsensus {
        Consensus::Params& consensus;
        const Consensus::Params saved;
        ~RestoreConsensus() { consensus = saved; }
    } restore{consensus, consensus};

    // An ordinary preactivation suffix still supports a real reconnect.
    // This coins-only fixture has no historical governance state to replay.
    consensus.nSuperblockStartBlock = tip->nHeight + 1;
    consensus.DIP0003Height = tip->nHeight + 1;
    consensus.nPQActivationHeight = tip->nHeight + 1;
    CVerifyDB verifier{chainman.GetNotifications()};
    for (const int depth : {1, 0}) {
        BOOST_REQUIRE(verifier.VerifyDB(chainstate, consensus,
            chainstate.CoinsTip(), 4, depth) == VerifyDBResult::SUCCESS);
    }

    consensus.DIP0003Height = tip->nHeight;
    consensus.nPQActivationHeight = tip->nHeight;
    const auto original_status{tip->nStatus};
    const bool original_recovery_work{tip->pqRecoveryRefreshWorkValidated};
    tip->nStatus |= BLOCK_PQ_BTCC_INDEX_VALIDATED |
        BLOCK_PQ_RECEIPT_INDEX_VALIDATED;
    tip->pqRecoveryRefreshWorkValidated = true;
    std::vector<std::pair<uint32_t, bool>> index_state;
    for (int height{0}; height <= tip->nHeight; ++height) {
        const auto* index{chainman.ActiveChain()[height]};
        index_state.emplace_back(index->nStatus,
                                 index->pqRecoveryRefreshWorkValidated);
    }
    const auto revision{chainman.GetPQProvenanceRevocationRevision()};
    const auto coins_tip{chainstate.CoinsTip().GetBestBlock()};
    const auto check_unchanged = [&]() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        for (int height{0}; height <= tip->nHeight; ++height) {
            const auto* index{chainman.ActiveChain()[height]};
            BOOST_CHECK_EQUAL(index->nStatus, index_state[height].first);
            BOOST_CHECK_EQUAL(index->pqRecoveryRefreshWorkValidated,
                              index_state[height].second);
        }
        BOOST_CHECK_EQUAL(chainman.GetPQProvenanceRevocationRevision(), revision);
        BOOST_CHECK(chainstate.CoinsTip().GetBestBlock() == coins_tip);
        BOOST_CHECK(chainman.ActiveTip() == tip);
    };
    for (const int depth : {1, 0}) {
        BOOST_CHECK(verifier.VerifyDB(chainstate, consensus,
            chainstate.CoinsTip(), 4, depth) ==
            VerifyDBResult::UNSUPPORTED_CHECK_LEVEL);
        check_unchanged();
        for (int level{0}; level <= 3; ++level) {
            BOOST_CHECK(verifier.VerifyDB(chainstate, consensus,
                chainstate.CoinsTip(), level, depth) == VerifyDBResult::SUCCESS);
            check_unchanged();
        }
    }

    node::JSONRPCRequest request;
    request.context = &m_node;
    request.strMethod = "verifychain";
    request.params = UniValue{UniValue::VARR};
    request.params.push_back(4);
    request.params.push_back(0);
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    BOOST_CHECK_EXCEPTION(tableRPC.execute(request), UniValue,
        [](const UniValue& error) {
            return error.find_value("code").getInt<int>() == RPC_INVALID_PARAMETER &&
                error.find_value("message").get_str() ==
                    "Check level 4 is unavailable after PQ activation; use check levels 0 through 3";
        });
    check_unchanged();
    tip->nStatus = original_status;
    tip->pqRecoveryRefreshWorkValidated = original_recovery_work;
}

//! Test UpdateTip behavior for both active and background chainstates.
//!
//! When run on the background chainstate, UpdateTip should do a subset
//! of what it does for the active chainstate.
BOOST_FIXTURE_TEST_CASE(chainstate_update_tip, TestChain100Setup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    uint256 curr_tip = ::g_best_block;

    // Mine 10 more blocks, putting at us height 110 where a valid assumeutxo value can
    // be found.
    mineBlocks(10);

    // After adding some blocks to the tip, best block should have changed.
    BOOST_CHECK(::g_best_block != curr_tip);

    // Grab block 1 from disk; we'll add it to the background chain later.
    std::shared_ptr<CBlock> pblockone = std::make_shared<CBlock>();
    {
        LOCK(::cs_main);
        chainman.m_blockman.ReadBlockFromDisk(*pblockone, *chainman.ActiveChain()[1]);
    }

    BOOST_REQUIRE(CreateAndActivateUTXOSnapshot(
        this, NoMalleation, /*reset_chainstate=*/ true));

    // Ensure our active chain is the snapshot chainstate.
    BOOST_CHECK(WITH_LOCK(::cs_main, return chainman.IsSnapshotActive()));

    curr_tip = ::g_best_block;

    // Mine a new block on top of the activated snapshot chainstate.
    mineBlocks(1);  // Defined in TestChain100Setup.

    // After adding some blocks to the snapshot tip, best block should have changed.
    BOOST_CHECK(::g_best_block != curr_tip);

    curr_tip = ::g_best_block;

    BOOST_CHECK_EQUAL(chainman.GetAll().size(), 2U);

    Chainstate& background_cs{*[&] {
        for (Chainstate* cs : chainman.GetAll()) {
            if (cs != &chainman.ActiveChainstate()) {
                return cs;
            }
        }
        assert(false);
    }()};

    // Append the first block to the background chain.
    BlockValidationState state;
    CBlockIndex* pindex = nullptr;
    const CChainParams& chainparams = Params();
    bool newblock = false;

    // TODO: much of this is inlined from ProcessNewBlock(); just reuse PNB()
    // once it is changed to support multiple chainstates.
    {
        LOCK(::cs_main);
        bool checked = CheckBlock(*pblockone, state, chainparams.GetConsensus());
        BOOST_CHECK(checked);
        bool accepted = chainman.AcceptBlock(
            pblockone, state, &pindex, true, nullptr, &newblock, true);
        BOOST_CHECK(accepted);
    }

    // UpdateTip is called here
    bool block_added = background_cs.ActivateBestChain(state, pblockone);

    // Ensure tip is as expected
    BOOST_CHECK_EQUAL(background_cs.m_chain.Tip()->GetBlockHash(), pblockone->GetHash());

    // g_best_block should be unchanged after adding a block to the background
    // validation chain.
    BOOST_CHECK(block_added);
    BOOST_CHECK_EQUAL(curr_tip, ::g_best_block);
}

// SYSCOIN BEGIN: fork governance and PQ finality chainstate regressions.
BOOST_FIXTURE_TEST_CASE(pq_empty_payment_templates_keep_miner_subsidy_and_all_fees,
                        TestChain100Setup)
{
    LOCK(::cs_main);
    auto& consensus{
        const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestorePaymentProfile {
        Consensus::Params& consensus;
        const Consensus::Params original;
        const int sync_mode;
        ~RestorePaymentProfile()
        {
            consensus = original;
            masternodeSync.SetSyncMode(sync_mode);
        }
    } restore{consensus, consensus, masternodeSync.GetAssetID()};
    constexpr int preparation_height{1295};
    constexpr int activation_height{1441};
    consensus.DIP0003Height = preparation_height - 1;
    consensus.DIP0003EnforcementHeight = preparation_height - 1;
    consensus.nPQPreparationHeight = preparation_height;
    consensus.nPQChainLockEpochOrigin = 1440;
    consensus.nPQRegistrationCutoffBlocks = 144;
    consensus.nPQFutureHorizonEpochs = 8;
    consensus.nPQActivationHeight = activation_height;
    llmq::pq::PQRegistryConfig registry_config;
    BOOST_REQUIRE(llmq::pq::GetPQRegistryConfig(consensus, registry_config) ==
                  llmq::pq::PQRegistryDeploymentResult::VALID);

    int previous_superblock{0};
    int superblock_height{0};
    CSuperblock::GetNearestSuperblocksHeights(
        activation_height, previous_superblock, superblock_height);
    std::vector<uint256> hashes(static_cast<size_t>(superblock_height + 2));
    std::vector<CBlockIndex> indices(hashes.size());
    for (int height{0}; height <= superblock_height + 1; ++height) {
        WriteLE32(hashes[height].begin(),
                  static_cast<uint32_t>(height + 10'000));
        auto& index{indices[height]};
        index.nHeight = height;
        index.phashBlock = &hashes[height];
        index.pprev = height == 0 ? nullptr : &indices[height - 1];
        index.BuildSkip();
    }
    CChain payment_chain;
    payment_chain.SetTip(indices[preparation_height - 1]);
    const CScript payout{GetScriptForDestination(
        PKHash(coinbaseKey.GetPubKey()))};
    auto mn_state{std::make_shared<CDeterministicMNState>()};
    mn_state->keyIDOwner = coinbaseKey.GetPubKey().GetID();
    mn_state->nRegisteredHeight = preparation_height - 10;
    mn_state->nCollateralHeight = preparation_height - 10;
    mn_state->scriptPayout = payout;
    auto rootless_mn{std::make_shared<CDeterministicMN>(1)};
    rootless_mn->proTxHash = uint256{200};
    rootless_mn->collateralOutpoint = COutPoint{uint256{201}, 0};
    rootless_mn->pdmnState = std::move(mn_state);
    CDeterministicMNList base_list{
        hashes[preparation_height - 1], preparation_height - 1, 0};
    base_list.AddMN(rootless_mn);
    BOOST_REQUIRE(base_list.GetValidMN(rootless_mn->proTxHash));
    BOOST_REQUIRE(deterministicMNManager->m_evoDb->WriteThrough(
        hashes[preparation_height - 1], base_list, /*fSync=*/true));

    const auto make_coinbase = [&](CAmount value) {
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vin[0].prevout.SetNull();
        tx.vout.emplace_back(value, payout);
        return tx;
    };
    const auto check_payee = [&](const CMutableTransaction& tx, int height,
                                 CAmount subsidy, CAmount fees,
                                 MasternodePaymentStatus expected) {
        CAmount seniority{77};
        CAmount floor{88};
        std::vector<bool> matched;
        MasternodePaymentStatus status{MasternodePaymentStatus::UNAVAILABLE};
        BOOST_REQUIRE(IsBlockPayeeValid(
            payment_chain, CTransaction{tx}, height, subsidy, fees,
            seniority, floor, &matched, &status));
        BOOST_CHECK(status == expected);
        BOOST_CHECK_EQUAL(matched.size(), tx.vout.size());
        if (expected == MasternodePaymentStatus::PQ_NO_PAYEE) {
            BOOST_CHECK_EQUAL(seniority, 0);
            BOOST_CHECK_EQUAL(floor, 0);
            BOOST_CHECK(std::none_of(matched.begin(), matched.end(),
                                     [](bool used) { return used; }));
        }
        return GetBlockPaymentValueLimit(status, subsidy, fees,
                                         seniority, floor);
    };
    std::vector<CTxOut> mn_outputs;
    std::vector<CTxOut> governance_outputs;
    constexpr CAmount legacy_subsidy{100 * COIN};
    constexpr CAmount odd_fees{5};
    auto legacy_empty_tx{make_coinbase(legacy_subsidy + odd_fees)};
    BOOST_REQUIRE(FillBlockPayments(
        payment_chain, legacy_empty_tx, preparation_height - 1,
        legacy_subsidy, odd_fees, mn_outputs, governance_outputs));
    BOOST_CHECK(mn_outputs.empty());
    BOOST_CHECK_EQUAL(legacy_empty_tx.vout[0].nValue,
                      legacy_subsidy + odd_fees);
    BOOST_CHECK_EQUAL(check_payee(
        legacy_empty_tx, preparation_height - 1, legacy_subsidy, odd_fees,
        MasternodePaymentStatus::LEGACY_NO_PAYEE), legacy_subsidy + odd_fees);
    auto legacy_tx{make_coinbase(legacy_subsidy + odd_fees)};
    BOOST_REQUIRE(FillBlockPayments(
        payment_chain, legacy_tx, preparation_height, legacy_subsidy,
        odd_fees, mn_outputs, governance_outputs));
    BOOST_REQUIRE_EQUAL(mn_outputs.size(), 1U);
    BOOST_CHECK_EQUAL(legacy_tx.vout[0].nValue,
                      legacy_subsidy / 4 + odd_fees / 2);
    BOOST_CHECK_EQUAL(mn_outputs[0].nValue,
                      legacy_subsidy * 3 / 4 + odd_fees / 2);
    BOOST_CHECK_EQUAL(check_payee(
        legacy_tx, preparation_height, legacy_subsidy, odd_fees,
        MasternodePaymentStatus::PAYEE), legacy_subsidy + odd_fees);

    CCoinsView base_view;
    CCoinsViewCache coins{&base_view};
    const llmq::CFinalCommitmentTxPayload no_legacy_commitment;
    int processed_height{preparation_height - 1};
    const auto process_through = [&](int target_height)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        while (processed_height < target_height) {
            const int height{++processed_height};
            CBlock block;
            block.hashPrevBlock = hashes[height - 1];
            block.nTime = static_cast<uint32_t>(height);
            block.vtx.emplace_back(MakeTransactionRef(make_coinbase(0)));
            hashes[height] = block.GetHash();
            BlockValidationState state;
            CDeterministicMNListNEVMAddressDiff diff;
            BOOST_REQUIRE_MESSAGE(deterministicMNManager->ProcessBlock(
                block, &indices[height], state, coins, no_legacy_commitment,
                diff, /*fJustCheck=*/false, /*ibd=*/true), state.ToString());
        }
        payment_chain.SetTip(indices[target_height]);
    };
    // Process the preparation history so the empty frozen-root view is
    // authenticated independently of the still-valid legacy MN membership.
    process_through(activation_height - 1);
    CDeterministicMNCPtr payee;
    BOOST_REQUIRE(deterministicMNManager->GetMNPayeeForBlock(
        payment_chain.Tip(), payee));
    BOOST_CHECK(!payee);
    BOOST_REQUIRE(deterministicMNManager->GetListForBlock(
        payment_chain.Tip()).GetValidMN(rootless_mn->proTxHash));
    BOOST_REQUIRE(!CSuperblock::IsValidBlockHeight(activation_height));

    for (const auto& [subsidy, fees] :
         std::array<std::pair<CAmount, CAmount>, 8>{{
             {100 * COIN, 0}, {100 * COIN + 1, 5}, {7, 3},
             {4, 1}, {1, 0}, {0, 0}, {0, 5}, {0, 4}}}) {
        const CAmount miner_subsidy{(subsidy + 3) / 4};
        const CAmount expected{miner_subsidy + fees};
        auto tx{make_coinbase(subsidy + fees)};
        mn_outputs.clear();
        governance_outputs.clear();
        BOOST_REQUIRE(FillBlockPayments(
            payment_chain, tx, activation_height, subsidy, fees,
            mn_outputs, governance_outputs));
        BOOST_CHECK(mn_outputs.empty());
        BOOST_CHECK(governance_outputs.empty());
        BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
        BOOST_CHECK_EQUAL(tx.vout[0].nValue, expected);
        BOOST_CHECK_EQUAL(CTransaction{tx}.GetValueOut() - fees,
                          miner_subsidy);
        const CAmount limit{check_payee(
            tx, activation_height, subsidy, fees,
            MasternodePaymentStatus::PQ_NO_PAYEE)};
        BOOST_CHECK_EQUAL(limit, expected);
        BOOST_CHECK_EQUAL(GetBlockPaymentValueLimit(
            MasternodePaymentStatus::PQ_NO_PAYEE, subsidy, fees,
            /*mnSeniority=*/100 * COIN, /*mnFloorDiff=*/100 * COIN), expected);
        CBlock block;
        block.vtx.emplace_back(MakeTransactionRef(tx));
        std::string error;
        BOOST_CHECK(IsBlockValueValid(
            block, &indices[activation_height], limit, error,
            /*fJustCheck=*/true, /*check_superblock=*/true));
        ++tx.vout[0].nValue;
        block.vtx[0] = MakeTransactionRef(tx);
        BOOST_CHECK(!IsBlockValueValid(
            block, &indices[activation_height], limit, error,
            /*fJustCheck=*/true, /*check_superblock=*/true));
    }

    // PQ accounting follows A even if a regtest profile delays the legacy
    // enforcement height; a normal empty-set template retains the same cap.
    consensus.DIP0003EnforcementHeight = superblock_height + 10;
    BOOST_REQUIRE(!deterministicMNManager->IsDIP3Enforced(activation_height));
    BOOST_REQUIRE(Consensus::CheckPQPaymentEligibility(
        consensus, activation_height) ==
        Consensus::PQPaymentEligibilityResult::ROOT_REQUIRED);
    auto delayed_enforcement_tx{make_coinbase(legacy_subsidy + odd_fees)};
    BOOST_REQUIRE(FillBlockPayments(
        payment_chain, delayed_enforcement_tx, activation_height,
        legacy_subsidy, odd_fees, mn_outputs, governance_outputs));
    BOOST_CHECK_EQUAL(check_payee(
        delayed_enforcement_tx, activation_height, legacy_subsidy, odd_fees,
        MasternodePaymentStatus::PQ_NO_PAYEE),
        legacy_subsidy / 4 + odd_fees);
    BOOST_CHECK_EQUAL(CTransaction{delayed_enforcement_tx}.GetValueOut(),
                      legacy_subsidy / 4 + odd_fees);

    process_through(superblock_height - 1);
    BOOST_REQUIRE(governance != nullptr);
    BOOST_REQUIRE(governance_tests::PublishGovernanceReadyForTest(
        *governance, *payment_chain.Tip()));
    masternodeSync.SetSyncMode(MASTERNODE_SYNC_FINISHED);
    auto superblock_tx{make_coinbase(legacy_subsidy + odd_fees)};
    BOOST_REQUIRE(FillBlockPayments(
        payment_chain, superblock_tx, superblock_height, legacy_subsidy,
        odd_fees, mn_outputs, governance_outputs));
    BOOST_CHECK(mn_outputs.empty());
    BOOST_CHECK(governance_outputs.empty());
    const CAmount limit{check_payee(
        superblock_tx, superblock_height, legacy_subsidy, odd_fees,
        MasternodePaymentStatus::PQ_NO_PAYEE)};
    BOOST_CHECK_EQUAL(limit, legacy_subsidy / 4 + odd_fees);
    BOOST_CHECK_EQUAL(CTransaction{superblock_tx}.GetValueOut() - odd_fees,
                      legacy_subsidy / 4);
    CBlock superblock;
    superblock.vtx.emplace_back(MakeTransactionRef(superblock_tx));
    std::string error;
    bool exact{false};
    BOOST_CHECK(IsBlockValueValid(
        superblock, &indices[superblock_height], limit, error,
        /*fJustCheck=*/true, /*check_superblock=*/true, &exact));
    BOOST_CHECK(exact);
    const CAmount payment_limit{CSuperblock::GetPaymentsLimit(
        indices[superblock_height].GetAncestor(previous_superblock))};
    const CAmount budget_up{std::min(
        (payment_limit * CSuperblock::SHIFT_UP) / CSuperblock::SHIFT,
        CSuperblock::SUPERBLOCK_BUDGET_MAX)};
    BOOST_REQUIRE_GT(budget_up, 0);
    superblock_tx.vout[0].nValue = limit + budget_up;
    superblock.vtx[0] = MakeTransactionRef(superblock_tx);
    for (const bool check_superblock : {true, false}) {
        masternodeSync.SetSyncMode(check_superblock
            ? MASTERNODE_SYNC_GOVERNANCE : MASTERNODE_SYNC_FINISHED);
        exact = true;
        BOOST_CHECK(IsBlockValueValid(
            superblock, &indices[superblock_height], limit, error,
            /*fJustCheck=*/true, check_superblock, &exact));
        BOOST_CHECK(!exact);
    }
    ++superblock_tx.vout[0].nValue;
    superblock.vtx[0] = MakeTransactionRef(superblock_tx);
    BOOST_CHECK(!IsBlockValueValid(
        superblock, &indices[superblock_height], limit, error,
        /*fJustCheck=*/true, /*check_superblock=*/false));

    // The next parent has not been processed: absence of its local view is
    // an unavailable state, not an authenticated empty eligibility set.
    payment_chain.SetTip(indices[superblock_height]);
    auto unavailable_tx{make_coinbase(legacy_subsidy + odd_fees)};
    BOOST_REQUIRE(!CSuperblock::IsValidBlockHeight(superblock_height + 1));
    BOOST_CHECK(!FillBlockPayments(
        payment_chain, unavailable_tx, superblock_height + 1,
        legacy_subsidy, odd_fees, mn_outputs, governance_outputs));
    CAmount seniority{0};
    CAmount floor{0};
    MasternodePaymentStatus status{MasternodePaymentStatus::PQ_NO_PAYEE};
    BOOST_CHECK(!IsBlockPayeeValid(
        payment_chain, CTransaction{unavailable_tx}, superblock_height + 1,
        legacy_subsidy, odd_fees, seniority, floor, nullptr, &status));
    BOOST_CHECK(status == MasternodePaymentStatus::UNAVAILABLE);
}

BOOST_FIXTURE_TEST_CASE(
    superblock_first_adaptive_cycle_uses_default_budget_only,
    TestChain100Setup)
{
    auto& consensus{
        const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct DIP3HeightGuard {
        Consensus::Params& consensus;
        const int old_height;
        ~DIP3HeightGuard() { consensus.DIP0003Height = old_height; }
    } dip3_guard{consensus, consensus.DIP0003Height};
    consensus.DIP0003Height = 1;

    int before_first{0};
    int first_height{0};
    CSuperblock::GetNearestSuperblocksHeights(
        /*nBlockHeight=*/0, before_first, first_height);
    BOOST_REQUIRE_EQUAL(before_first, 0);
    BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(first_height));

    int last_height{0};
    int second_height{0};
    CSuperblock::GetNearestSuperblocksHeights(
        first_height, last_height, second_height);
    BOOST_REQUIRE_EQUAL(last_height, first_height);
    BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(second_height));

    const CBlockIndex* first_index;
    const CBlockIndex* second_index;
    {
        LOCK(::cs_main);
        first_index = m_node.chainman->ActiveChain()[first_height];
        second_index = m_node.chainman->ActiveChain()[second_height];
    }
    BOOST_REQUIRE(first_index != nullptr);
    BOOST_REQUIRE(second_index != nullptr);
    BOOST_REQUIRE(first_index->pprev != nullptr);
    BOOST_CHECK_EQUAL(CSuperblock::GetPaymentsLimit(nullptr),
                      CSuperblock::SUPERBLOCK_BUDGET);
    BOOST_CHECK_EQUAL(
        CSuperblock::GetPaymentsLimit(first_index->pprev),
        CSuperblock::SUPERBLOCK_BUDGET);

    const CAmount block_reward{50 * COIN};
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vout.emplace_back(block_reward + 1, CScript() << OP_TRUE);
    CBlock block;
    block.vtx.emplace_back(MakeTransactionRef(coinbase));

    struct SyncModeGuard {
        const int old_mode;
        ~SyncModeGuard() { masternodeSync.SetSyncMode(old_mode); }
    } sync_mode_guard{masternodeSync.GetAssetID()};
    masternodeSync.SetSyncMode(MASTERNODE_SYNC_GOVERNANCE);
    BOOST_REQUIRE(!masternodeSync.IsSynced());

    std::string error;
    bool exact_superblock_validation{true};
    BOOST_CHECK(IsBlockValueValid(
        block, first_index, block_reward, error,
        /*fJustCheck=*/true, /*check_superblock=*/true,
        &exact_superblock_validation));
    BOOST_CHECK(!exact_superblock_validation);

    BOOST_REQUIRE(governance != nullptr);
    CAmount previous_limit{0};
    const bool had_previous_limit{governance->m_sb->ReadCache(
        first_index->GetBlockHash(), previous_limit)};
    struct BudgetCacheGuard {
        CGovernanceManager& manager;
        const uint256 block_hash;
        const bool had_previous_limit;
        const CAmount previous_limit;
        ~BudgetCacheGuard()
        {
            if (had_previous_limit) {
                manager.m_sb->WriteCache(block_hash, previous_limit);
            } else {
                manager.m_sb->EraseCache(block_hash);
            }
        }
    } budget_cache_guard{*governance, first_index->GetBlockHash(),
                         had_previous_limit, previous_limit};
    governance->m_sb->WriteCache(first_index->GetBlockHash(), 0);
    BOOST_CHECK_EQUAL(CSuperblock::GetPaymentsLimit(first_index), 0);

    error.clear();
    exact_superblock_validation = true;
    BOOST_CHECK(!IsBlockValueValid(
        block, second_index, block_reward, error,
        /*fJustCheck=*/true, /*check_superblock=*/true,
        &exact_superblock_validation));
    BOOST_CHECK(!exact_superblock_validation);
    BOOST_CHECK(error.find("exceeded superblock max value") !=
                std::string::npos);

    struct NEVMStartHeightGuard {
        Consensus::Params& consensus;
        const int old_height;
        ~NEVMStartHeightGuard()
        {
            consensus.nNEVMStartBlock = old_height;
        }
    } nevm_start_guard{consensus, consensus.nNEVMStartBlock};
    consensus.nNEVMStartBlock = second_height;
    const int transition_cycle{consensus.SuperBlockCycle(second_height)};
    const int cadence_predecessor_height{second_height - transition_cycle};
    const CBlockIndex* cadence_predecessor;
    {
        LOCK(::cs_main);
        cadence_predecessor =
            m_node.chainman->ActiveChain()[cadence_predecessor_height];
    }
    BOOST_REQUIRE(cadence_predecessor != nullptr);
    BOOST_REQUIRE(!CSuperblock::IsValidBlockHeight(
        cadence_predecessor_height));
    BOOST_CHECK_EQUAL(
        CSuperblock::GetPaymentsLimit(cadence_predecessor), 0);

    error.clear();
    exact_superblock_validation = true;
    BOOST_CHECK(!IsBlockValueValid(
        block, second_index, block_reward, error,
        /*fJustCheck=*/true, /*check_superblock=*/true,
        &exact_superblock_validation));
    BOOST_CHECK(!exact_superblock_validation);
    BOOST_CHECK(error.find("exceeded superblock max value") !=
                std::string::npos);

    consensus.nNEVMStartBlock = 1;
    const CBlockIndex* early_predecessor;
    const CBlockIndex* post_first_invalid;
    {
        LOCK(::cs_main);
        early_predecessor = m_node.chainman->ActiveChain()[9];
        post_first_invalid = m_node.chainman->ActiveChain()[14];
    }
    BOOST_REQUIRE(early_predecessor != nullptr);
    BOOST_REQUIRE(post_first_invalid != nullptr);
    BOOST_REQUIRE(!CSuperblock::IsValidBlockHeight(
        early_predecessor->nHeight));
    BOOST_REQUIRE(!CSuperblock::IsValidBlockHeight(
        post_first_invalid->nHeight));
    BOOST_CHECK_EQUAL(
        CSuperblock::GetPaymentsLimit(early_predecessor),
        CSuperblock::SUPERBLOCK_BUDGET);
    BOOST_CHECK_EQUAL(
        CSuperblock::GetPaymentsLimit(post_first_invalid), 0);
}

// SYSCOIN: An accepted scheduled block inherits the same adaptive budget
// regardless of local sync mode or whether governance payments are enabled.
BOOST_FIXTURE_TEST_CASE(superblock_disabled_payments_preserve_inherited_budget,
                        TestChain100Setup)
{
    auto& original{*m_node.chainman};
    auto& consensus{const_cast<Consensus::Params&>(original.GetConsensus())};
    struct Restore {
        Consensus::Params& consensus;
        const Consensus::Params previous_consensus;
        const int previous_sync{masternodeSync.GetAssetID()};
        std::unique_ptr<CSporkManager> previous_sporks{std::move(sporkManager)};
        std::unique_ptr<CGovernanceManager> previous_governance{std::move(governance)};
        std::unique_ptr<CDeterministicMNManager> previous_mns{std::move(deterministicMNManager)};
        ~Restore()
        {
            governance = std::move(previous_governance);
            deterministicMNManager = std::move(previous_mns);
            sporkManager = std::move(previous_sporks);
            masternodeSync.SetSyncMode(previous_sync);
            consensus = previous_consensus;
        }
    } restore{consensus, consensus};
    consensus.DIP0003Height = 1;
    consensus.nPQPreparationHeight = 1000;
    consensus.nPQChainLockEpochOrigin = 1440;
    consensus.nPQRegistrationCutoffBlocks = 144;
    consensus.nPQFutureHorizonEpochs = 8;
    sporkManager = std::make_unique<CSporkManager>();
    BOOST_REQUIRE_EQUAL(original.GetParams().SporkAddresses().size(), 1U);
    BOOST_REQUIRE(sporkManager->SetSporkAddress(original.GetParams().SporkAddresses().front()));
    BOOST_REQUIRE(sporkManager->SetMinSporkKeys(1));
    // Public regtest key shared with the functional-test framework.
    BOOST_REQUIRE(sporkManager->SetPrivKey("cVpF924EspNh8KjYsfhgY96mmxvT6DgdWiTYMtMjuM74hJaU5psW"));
    BOOST_REQUIRE(m_node.peerman);
    CBlockIndex *predecessor, *index, *next;
    CBlock predecessor_block, block, next_block;
    {
        LOCK(::cs_main);
        predecessor = original.ActiveChain()[25];
        index = original.ActiveChain()[50];
        next = original.ActiveChain()[75];
        BOOST_REQUIRE(predecessor && index && next);
        BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(predecessor->nHeight));
        BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(index->nHeight));
        BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(next->nHeight));
        BOOST_REQUIRE(index->GetAncestor(index->nHeight - consensus.SuperBlockCycle(index->nHeight)) == predecessor);
        BOOST_REQUIRE(next->GetAncestor(next->nHeight - consensus.SuperBlockCycle(next->nHeight)) == index);
        BOOST_REQUIRE(original.m_blockman.ReadBlockFromDisk(predecessor_block, *predecessor));
        BOOST_REQUIRE(original.m_blockman.ReadBlockFromDisk(block, *index));
        BOOST_REQUIRE(original.m_blockman.ReadBlockFromDisk(next_block, *next));
    }
    BOOST_REQUIRE(block.GetHash() == index->GetBlockHash());
    const CAmount reward{block.vtx.front()->GetValueOut()};
    const CAmount budget{CSuperblock::SUPERBLOCK_BUDGET * CSuperblock::SHIFT_DOWN / CSuperblock::SHIFT};
    const CAmount expected_maximum{budget * CSuperblock::SHIFT_UP / CSuperblock::SHIFT};
    std::array<CAmount, 3> reopened_budgets{};
    std::array<CAmount, 3> reopened_maxima{};
    std::array<bool, 3> next_accepted{};
    const std::array<std::string, 3> modes{"synced-disabled", "historical-disabled", "enabled-untriggered"};
    for (std::size_t mode{0}; mode < modes.size(); ++mode) {
        BOOST_TEST_CONTEXT(modes[mode]) {
            auto options{original.m_options};
            options.datadir = m_path_root / fs::u8path(modes[mode]);
            ChainstateManager isolated{m_node.kernel->interrupt, options,
                {.chainparams = original.GetParams(), .blocks_dir = options.datadir / "blocks",
                 .notifications = *m_node.notifications}};
            {
                LOCK(::cs_main);
                isolated.InitializeChainstate(nullptr).m_chain.SetTip(*index->pprev);
            }
            struct ReleaseManagers {
                ~ReleaseManagers()
                {
                    governance.reset();
                    deterministicMNManager.reset();
                }
            } release_managers;
            governance = std::make_unique<CGovernanceManager>(isolated);
            BOOST_REQUIRE(governance->m_sb->StoragePath() == options.datadir / "evodb_sb");
            std::string error;
            masternodeSync.SetSyncMode(MASTERNODE_SYNC_GOVERNANCE);
            // Use the existing amount-only producer to seed the same prior
            // nondefault budget in each isolated store.
            BOOST_REQUIRE_GT(predecessor_block.vtx.front()->GetValueOut(), COIN);
            BOOST_REQUIRE_MESSAGE(IsBlockValueValid(predecessor_block, predecessor,
                predecessor_block.vtx.front()->GetValueOut() - COIN, error,
                /*fJustCheck=*/false, /*check_superblock=*/false), error);
            BOOST_REQUIRE(governance->FlushCacheToDisk(/*fSync=*/true));
            CAmount previous{0};
            BOOST_REQUIRE(governance->m_sb->Read(predecessor->GetBlockHash(), previous));
            BOOST_REQUIRE_EQUAL(previous, budget);
            const bool enabled{mode == 2};
            BOOST_REQUIRE(sporkManager->UpdateSpork(SPORK_9_SUPERBLOCKS_ENABLED,
                enabled ? 0 : 4070908800LL, *m_node.peerman));
            BOOST_REQUIRE_EQUAL(AreSuperblocksEnabled(), enabled);
            if (enabled) {
                deterministicMNManager = std::make_unique<CDeterministicMNManager>(DBParams{
                    .path = options.datadir / "dmn", .cache_bytes = 1U << 20, .memory_only = true});
                const auto* parent{index->pprev};
                deterministicMNManager->m_evoDb->WriteCache(parent->GetBlockHash(),
                    CDeterministicMNList{parent->GetBlockHash(), parent->nHeight, 0});
                BOOST_REQUIRE(governance->LoadCache(/*load_cache=*/false));
                BOOST_REQUIRE(governance->RevalidatePQGovernance(*parent));
                BOOST_REQUIRE(CSuperblockManager::GetSuperblockTriggerState(
                    index->nHeight, parent) == SuperblockTriggerState::NOT_TRIGGERED);
            }
            masternodeSync.SetSyncMode(mode == 1 ? MASTERNODE_SYNC_GOVERNANCE : MASTERNODE_SYNC_FINISHED);
            const auto check_absent = [&](const uint256& hash) {
                CAmount absent{0};
                BOOST_CHECK(!governance->m_sb->ReadCache(hash, absent));
                BOOST_CHECK(!governance->m_sb->Read(hash, absent));
                BOOST_CHECK_EQUAL(governance->m_sb->GetReadWriteCacheSize(), 0U);
            };
            bool exact{false};
            BOOST_REQUIRE_MESSAGE(IsBlockValueValid(block, index, reward, error,
                /*fJustCheck=*/true, /*check_superblock=*/true, &exact), error);
            BOOST_CHECK_EQUAL(exact, mode != 1);
            check_absent(block.GetHash());
            if (mode == 0) {
                CBlock overpaid{block};
                CMutableTransaction coinbase{*overpaid.vtx.front()};
                ++coinbase.vout.front().nValue;
                overpaid.vtx.front() = MakeTransactionRef(std::move(coinbase));
                overpaid.hashMerkleRoot = BlockMerkleRoot(overpaid);
                const uint256 rejected_hash{overpaid.GetHash()};
                CBlockIndex rejected{overpaid};
                rejected.phashBlock = &rejected_hash;
                rejected.nHeight = index->nHeight;
                rejected.pprev = index->pprev;
                BOOST_REQUIRE_LT(overpaid.vtx.front()->GetValueOut(), reward + expected_maximum);
                BOOST_CHECK(!IsBlockValueValid(overpaid, &rejected, reward, error,
                    /*fJustCheck=*/false, /*check_superblock=*/true));
                BOOST_CHECK(error.find("superblocks are disabled") != std::string::npos);
                check_absent(rejected_hash);
            }
            governance->m_sb->FailNextSynchronousFlushBatchForTesting();
            BOOST_REQUIRE_MESSAGE(IsBlockValueValid(block, index, reward, error,
                /*fJustCheck=*/false, /*check_superblock=*/true, &exact), error);
            BOOST_CHECK_EQUAL(exact, mode != 1);
            CAmount staged{0};
            BOOST_CHECK(governance->m_sb->ReadCache(block.GetHash(), staged));
            BOOST_CHECK_EQUAL(staged, budget);
            CAmount physical{0};
            BOOST_CHECK(!governance->m_sb->Read(block.GetHash(), physical));
            // Accepted validation only stages the budget; existing explicit
            // persistence boundaries own synchronization.
            BOOST_CHECK_THROW(governance->FlushCacheToDisk(/*fSync=*/true), dbwrapper_error);
            BOOST_REQUIRE(governance->FlushCacheToDisk(/*fSync=*/true));
            BOOST_REQUIRE_EQUAL(governance->m_sb->GetReadWriteCacheSize(), 0U);
            governance.reset();
            governance = std::make_unique<CGovernanceManager>(isolated);
            BOOST_CHECK_EQUAL(governance->m_sb->GetReadWriteCacheSize(), 0U);
            BOOST_CHECK(governance->m_sb->Read(block.GetHash(), reopened_budgets[mode]));
            BOOST_CHECK_EQUAL(reopened_budgets[mode], budget);
            const CAmount limit{CSuperblock::GetPaymentsLimit(index)};
            reopened_maxima[mode] = limit * CSuperblock::SHIFT_UP / CSuperblock::SHIFT;
            BOOST_CHECK_EQUAL(reopened_maxima[mode], expected_maximum);
            // Isolate the subsequent amount maximum, before trigger or
            // historical-sync decisions. This does not assert a funded payout.
            CBlock later{next_block};
            const CAmount later_reward{later.vtx.front()->GetValueOut()};
            CMutableTransaction later_coinbase{*later.vtx.front()};
            later_coinbase.vout.front().nValue += CSuperblock::SUPERBLOCK_BUDGET;
            later.vtx.front() = MakeTransactionRef(std::move(later_coinbase));
            later.hashMerkleRoot = BlockMerkleRoot(later);
            const uint256 later_hash{later.GetHash()};
            CBlockIndex later_index{later};
            later_index.phashBlock = &later_hash;
            later_index.nHeight = next->nHeight;
            later_index.pprev = next->pprev;
            masternodeSync.SetSyncMode(MASTERNODE_SYNC_GOVERNANCE);
            next_accepted[mode] = IsBlockValueValid(later, &later_index, later_reward, error,
                /*fJustCheck=*/true, /*check_superblock=*/false);
            BOOST_CHECK(!next_accepted[mode]);
            BOOST_CHECK(error.find("exceeded superblock max value") != std::string::npos);
        }
    }
    BOOST_CHECK_EQUAL(reopened_budgets[0], reopened_budgets[1]);
    BOOST_CHECK_EQUAL(reopened_budgets[0], reopened_budgets[2]);
    BOOST_CHECK_EQUAL(reopened_maxima[0], reopened_maxima[1]);
    BOOST_CHECK_EQUAL(next_accepted[0], next_accepted[1]);
}

// SYSCOIN BEGIN: Budget retirement on rollback without a NEVM coins barrier.
struct SuperblockBudgetRollbackSetup : TestChain100Setup {
    SuperblockBudgetRollbackSetup()
        : TestChain100Setup{ChainType::REGTEST, {}, 100,
                           /*coins_db_in_memory=*/false,
                           /*block_tree_db_in_memory=*/false} {}

    void CheckBudgetRetirement(bool fail_sync)
    {
        auto& chainman{*Assert(m_node.chainman)};
        auto& chainstate{chainman.ActiveChainstate()};
        CBlockIndex* tip;
        CAmount budget{0};
        {
            LOCK(::cs_main);
            tip = chainman.ActiveTip();
            BOOST_REQUIRE(tip && tip->pprev);
            BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(tip->nHeight));
            BOOST_REQUIRE(!fNEVMConnection);
            BOOST_REQUIRE_LT(tip->nHeight, chainman.GetConsensus().nNEVMStartBlock);
            CBlock block;
            BOOST_REQUIRE(chainman.m_blockman.ReadBlockFromDisk(block, *tip));
            BOOST_REQUIRE_EQUAL(block.vtx.size(), 1U);
            BOOST_REQUIRE(block.vtx.front()->IsCoinBase());

            // Reconstruct a recorded adaptive budget through the historical
            // amount-validation path, using a positive one-coin payment.
            auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
            struct RestoreBudgetContext {
                Consensus::Params& consensus;
                int dip3_height{consensus.DIP0003Height};
                int sync_mode{masternodeSync.GetAssetID()};
                ~RestoreBudgetContext()
                {
                    consensus.DIP0003Height = dip3_height;
                    masternodeSync.SetSyncMode(sync_mode);
                }
            } restore{consensus};
            consensus.DIP0003Height = 1;
            masternodeSync.SetSyncMode(MASTERNODE_SYNC_GOVERNANCE);
            std::string error;
            BOOST_REQUIRE_MESSAGE(IsBlockValueValid(
                block, tip, block.vtx.front()->GetValueOut() - COIN, error,
                /*fJustCheck=*/false, /*check_superblock=*/false), error);
            BOOST_REQUIRE(governance->m_sb->ReadCache(tip->GetBlockHash(), budget));
            BOOST_REQUIRE_EQUAL(budget,
                CSuperblock::SUPERBLOCK_BUDGET * CSuperblock::SHIFT_DOWN /
                    CSuperblock::SHIFT);
            BOOST_REQUIRE_NE(budget, CSuperblock::SUPERBLOCK_BUDGET);
        }
        {
            LOCK(::cs_main);
            BlockValidationState state;
            BOOST_REQUIRE_MESSAGE(chainstate.FlushStateToDisk(
                state, FlushStateMode::ALWAYS), state.ToString());
            BOOST_REQUIRE(chainstate.CoinsDB().FlushWithSync(chainstate.CoinsTip()));
            BOOST_REQUIRE(governance->FlushCacheToDisk(/*fSync=*/true));
            BOOST_REQUIRE(chainstate.CoinsDB().GetBestBlock() == tip->GetBlockHash());
        }

        struct RestoreFailureState {
            Chainstate& chainstate;
            node::KernelNotifications& notifications;
            std::atomic<int>& exit_status;
            bool shutdown_on_error;
            int previous_exit_status;
            ~RestoreFailureState()
            {
                WITH_LOCK(::cs_main, chainstate.CoinsDB().SetSyncCallbackForTesting({}));
                notifications.m_shutdown_on_fatal_error = shutdown_on_error;
                exit_status.store(previous_exit_status);
            }
        } restore{chainstate, *m_node.notifications, m_node.exit_status,
            m_node.notifications->m_shutdown_on_fatal_error, m_node.exit_status.load()};
        m_node.notifications->m_shutdown_on_fatal_error = false;
        std::size_t syncs{0};
        WITH_LOCK(::cs_main, chainstate.CoinsDB().SetSyncCallbackForTesting([&] {
            LOCK(::cs_main);
            ++syncs;
            BOOST_CHECK(chainman.ActiveTip() == tip);
            BOOST_CHECK(chainstate.CoinsTip().GetBestBlock() == tip->pprev->GetBlockHash());
            BOOST_CHECK(chainstate.CoinsDB().GetBestBlock() == tip->pprev->GetBlockHash());
            // A read must not find or flush a premature budget tombstone at
            // the last boundary before the parent coins become durable.
            BOOST_CHECK_EQUAL(governance->m_sb->GetEraseCacheSize(), 0U);
            BOOST_CHECK_EQUAL(CSuperblock::GetPaymentsLimit(tip), budget);
            return !fail_sync;
        }));
        BlockValidationState state;
        BOOST_CHECK_EQUAL(chainstate.InvalidateBlock(state, tip), !fail_sync);
        BOOST_CHECK_EQUAL(syncs, 1U);
        BOOST_CHECK_EQUAL(state.IsError(), fail_sync);
        BOOST_CHECK_EQUAL(m_node.exit_status.load(), fail_sync ? EXIT_FAILURE : EXIT_SUCCESS);

        LOCK(::cs_main);
        chainstate.CoinsDB().SetSyncCallbackForTesting({});
        BOOST_CHECK(chainman.ActiveTip() == (fail_sync ? tip : tip->pprev));
        BOOST_CHECK_EQUAL(bool(tip->nStatus & BLOCK_FAILED_MASK), !fail_sync);
        CAmount stored{0};
        BOOST_CHECK_EQUAL(governance->m_sb->ReadCache(tip->GetBlockHash(), stored), fail_sync);
        if (fail_sync) BOOST_CHECK_EQUAL(stored, budget);
        BOOST_REQUIRE(governance->FlushCacheToDisk(/*fSync=*/true));

        // Inspect an independent disk handle after the read-triggered flush.
        // In the failure case, the async parent-coins writes may also survive;
        // retaining the old budget remains safe until rollback can complete.
        auto budget_params{governance->m_sb->GetDBParams()};
        budget_params.wipe_data = false;
        governance->m_sb->CloseDB();
        struct ReopenBudget {
            CDBWrapper& db;
            ~ReopenBudget() { db.OpenDB(); }
        } reopen{*governance->m_sb};
        {
            CEvoDB<uint256, CAmount, StaticSaltedHasher> persisted{budget_params, 0};
            BOOST_CHECK_EQUAL(persisted.Read(tip->GetBlockHash(), stored), fail_sync);
            if (fail_sync) BOOST_CHECK_EQUAL(stored, budget);
        }
        const auto coins_path{chainstate.CoinsDB().StoragePath()};
        BOOST_REQUIRE(coins_path);
        chainstate.ResetCoinsViews();
        chainstate.InitCoinsDB(1U << 20, /*in_memory=*/false,
                              /*should_wipe=*/false, *coins_path);
        BOOST_CHECK(chainstate.CoinsDB().GetBestBlock() == tip->pprev->GetBlockHash());
        BOOST_CHECK(chainstate.CoinsDB().GetHeadBlocks().empty());
        chainstate.InitCoinsCache(1U << 20);
    }

    void CheckFullFlushBudget(bool metadata_first)
    {
        auto& chainman{*Assert(m_node.chainman)};
        // A separate cache without mempool headroom makes pressure-triggered
        // full flushing deterministic, as in validation_flush_tests.
        Chainstate chainstate{/*mempool=*/nullptr, chainman.m_blockman, chainman};
        chainstate.InitCoinsDB(1U << 20, /*in_memory=*/true,
                              /*should_wipe=*/true, "budget-full-flush");
        LOCK(::cs_main);
        chainstate.InitCoinsCache(1U << 20);
        CBlockIndex* tip{chainman.ActiveTip()};
        BOOST_REQUIRE(tip);
        BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(tip->nHeight));
        chainstate.m_chain.SetTip(*tip);
        const uint256 durable_best{chainman.GetConsensus().hashGenesisBlock};
        chainstate.CoinsTip().SetBestBlock(durable_best);
        BOOST_REQUIRE(chainstate.CoinsDB().FlushWithSync(chainstate.CoinsTip()));
        const COutPoint pending_coin{AddTestCoin(chainstate.CoinsTip())};
        chainstate.CoinsTip().SetBestBlock(tip->GetBlockHash());
        BOOST_REQUIRE(chainstate.GetCoinsCacheSizeState() == CoinsCacheSizeState::OK);

        CAmount persisted{0};
        BOOST_REQUIRE(!governance->m_sb->Read(tip->GetBlockHash(), persisted));
        const CAmount budget{CSuperblock::SUPERBLOCK_BUDGET *
            CSuperblock::SHIFT_DOWN / CSuperblock::SHIFT};
        {
            auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
            struct RestoreRules {
                Consensus::Params& consensus;
                int dip3_height{consensus.DIP0003Height};
                int sync_mode{masternodeSync.GetAssetID()};
                ~RestoreRules()
                {
                    consensus.DIP0003Height = dip3_height;
                    masternodeSync.SetSyncMode(sync_mode);
                }
            } restore{consensus};
            consensus.DIP0003Height = 1;
            masternodeSync.SetSyncMode(MASTERNODE_SYNC_GOVERNANCE);
            CBlock block;
            BOOST_REQUIRE(chainman.m_blockman.ReadBlockFromDisk(block, *tip));
            std::string error;
            BOOST_REQUIRE_MESSAGE(IsBlockValueValid(
                block, tip, block.vtx.front()->GetValueOut() - COIN, error,
                /*fJustCheck=*/false, /*check_superblock=*/false), error);
            BOOST_REQUIRE_EQUAL(CSuperblock::GetPaymentsLimit(tip), budget);
        }

        struct RestoreFlushState {
            Chainstate& chainstate;
            node::KernelNotifications& notifications;
            std::atomic<int>& exit_status;
            bool shutdown_on_error;
            int previous_exit_status;
            ~RestoreFlushState()
            {
                LOCK(::cs_main);
                chainstate.CoinsDB().SetWriteBatchCallbackForTesting({});
                // Also consume an unobserved injection when testing old code
                // that omitted the barrier, so fixture destruction stays safe.
                try { governance->FlushCacheToDisk(/*fSync=*/true); }
                catch (const dbwrapper_error&) {}
                notifications.m_shutdown_on_fatal_error = shutdown_on_error;
                exit_status.store(previous_exit_status);
            }
        } restore{chainstate, *m_node.notifications, m_node.exit_status,
            m_node.notifications->m_shutdown_on_fatal_error, m_node.exit_status.load()};
        m_node.notifications->m_shutdown_on_fatal_error = false;
        std::size_t coin_batches{0};
        chainstate.CoinsDB().SetWriteBatchCallbackForTesting([&](bool) {
            ++coin_batches;
            CAmount observed{0};
            BOOST_CHECK(governance->m_sb->Read(tip->GetBlockHash(), observed));
            BOOST_CHECK_EQUAL(observed, budget);
            return true;
        });
        governance->m_sb->FailNextSynchronousFlushBatchForTesting();

        // A healthy IF_NEEDED call must neither flush the budget nor consume
        // its synchronous failure while the coins cache has enough room.
        BlockValidationState healthy;
        BOOST_REQUIRE(chainstate.FlushStateToDisk(healthy, FlushStateMode::IF_NEEDED));
        BOOST_CHECK_EQUAL(coin_batches, 0U);
        BOOST_CHECK(!governance->m_sb->Read(tip->GetBlockHash(), persisted));
        BOOST_CHECK_GT(governance->m_sb->GetReadWriteCacheSize(), 0U);
        if (metadata_first) {
            // Age only the metadata timer: PERIODIC must write B asynchronously
            // and retain the pending sync failure with an empty dirty cache.
            node::test::AgeMetadataWriteForTesting(chainstate);
            BlockValidationState metadata;
            BOOST_REQUIRE(chainstate.FlushStateToDisk(metadata, FlushStateMode::PERIODIC));
            BOOST_CHECK_EQUAL(coin_batches, 0U);
            BOOST_REQUIRE(governance->m_sb->Read(tip->GetBlockHash(), persisted));
            BOOST_CHECK_EQUAL(persisted, budget);
            BOOST_CHECK_EQUAL(governance->m_sb->GetReadWriteCacheSize(), 0U);
            BOOST_CHECK(chainstate.CoinsDB().GetBestBlock() == durable_best);
        }

        chainstate.m_coinstip_cache_size_bytes = 1;
        BOOST_REQUIRE(chainstate.GetCoinsCacheSizeState() == CoinsCacheSizeState::CRITICAL);
        BlockValidationState refused;
        BOOST_CHECK(!chainstate.FlushStateToDisk(refused, FlushStateMode::IF_NEEDED));
        BOOST_CHECK(refused.IsError());
        BOOST_CHECK_EQUAL(m_node.exit_status.load(), EXIT_FAILURE);
        BOOST_CHECK_EQUAL(coin_batches, 0U);
        BOOST_CHECK(chainstate.CoinsDB().GetBestBlock() == durable_best);
        BOOST_CHECK(!chainstate.CoinsDB().HaveCoin(pending_coin));
        BOOST_CHECK(chainstate.CoinsTip().HaveCoin(pending_coin));
        BOOST_CHECK(chainstate.CoinsTip().GetBestBlock() == tip->GetBlockHash());

        // The consumed one-shot failure leaves the same full flush retryable.
        BlockValidationState retried;
        BOOST_REQUIRE(chainstate.FlushStateToDisk(retried, FlushStateMode::IF_NEEDED));
        BOOST_CHECK_EQUAL(coin_batches, 1U);
        BOOST_CHECK(chainstate.CoinsDB().GetBestBlock() == tip->GetBlockHash());
        BOOST_CHECK(chainstate.CoinsDB().HaveCoin(pending_coin));
        BOOST_REQUIRE(governance->m_sb->Read(tip->GetBlockHash(), persisted));
        BOOST_CHECK_EQUAL(persisted, budget);
    }
};

BOOST_FIXTURE_TEST_CASE(superblock_budget_retirement_waits_for_parent_coins,
                        SuperblockBudgetRollbackSetup)
{
    CheckBudgetRetirement(/*fail_sync=*/false);
}

BOOST_FIXTURE_TEST_CASE(superblock_budget_survives_failed_parent_coins_sync,
                        SuperblockBudgetRollbackSetup)
{
    CheckBudgetRetirement(/*fail_sync=*/true);
}

BOOST_FIXTURE_TEST_CASE(full_coins_flush_syncs_cached_superblock_budget,
                        SuperblockBudgetRollbackSetup)
{
    CheckFullFlushBudget(/*metadata_first=*/false);
}

BOOST_FIXTURE_TEST_CASE(full_coins_flush_syncs_previously_async_superblock_budget,
                        SuperblockBudgetRollbackSetup)
{
    CheckFullFlushBudget(/*metadata_first=*/true);
}
// SYSCOIN END: Budget retirement on rollback without a NEVM coins barrier.

BOOST_FIXTURE_TEST_CASE(superblock_chainlock_requires_exact_governance_provenance,
                        TestChainDIP3V19Setup)
{
    struct SyncModeGuard {
        const int old_mode;
        ~SyncModeGuard() { masternodeSync.SetSyncMode(old_mode); }
    } sync_mode_guard{masternodeSync.GetAssetID()};

    const CBlockIndex* pindex;
    {
        LOCK(::cs_main);
        pindex = m_node.chainman->ActiveChain().Tip();
    }
    BOOST_REQUIRE(pindex != nullptr);
    BOOST_REQUIRE(pindex->nHeight >= Params().GetConsensus().DIP0003Height);
    BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(pindex->nHeight));

    const CAmount regular_reward =
        GetBlockSubsidy(pindex->nHeight, Params().GetConsensus());
    const CAmount unbacked_issuance = COIN;

    BOOST_REQUIRE(!m_coinbase_txns.empty());
    CMutableTransaction coinbase{*m_coinbase_txns.back()};
    coinbase.vout.emplace_back(unbacked_issuance, CScript() << OP_TRUE);

    CBlock block;
    block.vtx.emplace_back(MakeTransactionRef(coinbase));

    CAmount mn_seniority = 0;
    CAmount mn_floor_diff = 0;
    {
        LOCK(::cs_main);
        BOOST_REQUIRE(IsBlockPayeeValid(m_node.chainman->ActiveChain(),
                                        *block.vtx[0], pindex->nHeight,
                                        regular_reward, /*fees=*/0, mn_seniority,
                                        mn_floor_diff));
    }
    const CAmount value_limit =
        regular_reward + mn_seniority + mn_floor_diff;
    BOOST_REQUIRE_EQUAL(m_coinbase_txns.back()->GetValueOut(), value_limit);
    BOOST_REQUIRE_EQUAL(block.vtx[0]->GetValueOut(),
                        value_limit + unbacked_issuance);
    BOOST_REQUIRE(pindex->pprev != nullptr);

    std::string error;
    bool exact_superblock_validation{true};

    // The historical sync fallback remains bounded by the adaptive cap, but
    // must not produce exact-governance provenance for ChainLock signing.
    masternodeSync.SetSyncMode(MASTERNODE_SYNC_GOVERNANCE);
    BOOST_REQUIRE(masternodeSync.IsBlockchainSynced());
    BOOST_REQUIRE(!masternodeSync.IsSynced());
    BOOST_CHECK(IsBlockValueValid(block, pindex, value_limit, error,
                                  /*fJustCheck=*/true,
                                  /*check_superblock=*/true,
                                  &exact_superblock_validation));
    BOOST_CHECK(!exact_superblock_validation);

    BOOST_REQUIRE(governance != nullptr);
    BOOST_REQUIRE(governance_tests::PublishGovernanceReadyForTest(
        *governance, *pindex->pprev));
    masternodeSync.SetSyncMode(MASTERNODE_SYNC_FINISHED);
    error.clear();
    exact_superblock_validation = false;
    BOOST_CHECK(!IsBlockValueValid(block, pindex, value_limit, error,
                                   /*fJustCheck=*/true,
                                   /*check_superblock=*/true,
                                   &exact_superblock_validation));
    BOOST_CHECK(exact_superblock_validation);

    // Equal height is not historical: the ChainLocked block itself must take
    // the exact path. Only a strict ancestor may set this predicate false.
    const int best_chainlock_height = pindex->nHeight;
    const bool check_superblock =
        best_chainlock_height <= pindex->nHeight;
    BOOST_REQUIRE(check_superblock);

    error.clear();
    exact_superblock_validation = false;
    BOOST_CHECK(!IsBlockValueValid(block, pindex, value_limit, error,
                                   /*fJustCheck=*/true, check_superblock,
                                   &exact_superblock_validation));
    BOOST_CHECK(exact_superblock_validation);

    error.clear();
    exact_superblock_validation = true;
    BOOST_CHECK(IsBlockValueValid(block, pindex, value_limit, error,
                                  /*fJustCheck=*/true,
                                  /*check_superblock=*/false,
                                  &exact_superblock_validation));
    BOOST_CHECK(!exact_superblock_validation);
}

BOOST_FIXTURE_TEST_CASE(superblock_payment_replay_requires_committed_provenance,
                        TestChainDIP3V19Setup)
{
    struct SyncModeGuard {
        const int old_mode{masternodeSync.GetAssetID()};
        ~SyncModeGuard() { masternodeSync.SetSyncMode(old_mode); }
    } sync_mode_guard;
    LOCK(::cs_main);
    const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip != nullptr && tip->pprev != nullptr);
    BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(tip->nHeight));
    BOOST_REQUIRE(governance != nullptr);
    BOOST_REQUIRE(!m_coinbase_txns.empty());
    masternodeSync.SetSyncMode(MASTERNODE_SYNC_FINISHED);
    BOOST_REQUIRE(governance_tests::PublishGovernanceReadyForTest(
        *governance, *tip->pprev));

    CBlock block{tip->GetBlockHeader()};
    block.vtx.emplace_back(m_coinbase_txns.back());
    block.hashMerkleRoot = BlockMerkleRoot(block);
    const uint256 block_hash{block.GetHash()};
    CBlockIndex index{block};
    index.nHeight = tip->nHeight;
    index.pprev = tip->pprev;
    index.phashBlock = &block_hash;
    index.BuildSkip();
    const CAmount value_limit{block.vtx[0]->GetValueOut()};
    std::string error;
    bool exact{false};
    BOOST_REQUIRE(IsBlockValueValid(
        block, &index, value_limit, error, /*fJustCheck=*/true,
        /*check_superblock=*/true, &exact));
    BOOST_REQUIRE(exact);
    BOOST_CHECK(!HasValidatedSuperblockPayments(block, index));
    index.nStatus |= BLOCK_GOVERNANCE_VALIDATED;
    BOOST_REQUIRE(HasValidatedSuperblockPayments(block, index));

    // A prior exact decision remains usable when the live view is unavailable.
    // Reuse neither creates a new attestation nor writes a budget in check mode.
    governance->ObserveChainTip(nullptr);
    BOOST_REQUIRE(!governance->IsReadyForTip(index.pprev));
    bool available{false};
    CAmount budget{0};
    governance->m_sb->EraseCache(block_hash);
    BOOST_CHECK(IsBlockValueValid(
        block, &index, value_limit, error, /*fJustCheck=*/true,
        /*check_superblock=*/true, &exact, nullptr, &available));
    BOOST_CHECK(!exact);
    BOOST_CHECK(available);
    BOOST_CHECK(!governance->m_sb->ReadCache(block_hash, budget));
    BOOST_CHECK(IsBlockValueValid(
        block, &index, value_limit, error, /*fJustCheck=*/false,
        /*check_superblock=*/true, &exact));
    BOOST_CHECK(governance->m_sb->ReadCache(block_hash, budget));
    BOOST_CHECK_EQUAL(budget, CSuperblock::GetPaymentsLimit(
        index.GetAncestor(index.nHeight -
            Params().GetConsensus().SuperBlockCycle(index.nHeight))));

    index.nStatus &= ~BLOCK_GOVERNANCE_VALIDATED;
    BOOST_CHECK(!HasValidatedSuperblockPayments(block, index));
    BOOST_CHECK(!IsBlockValueValid(
        block, &index, value_limit, error, /*fJustCheck=*/true,
        /*check_superblock=*/true, &exact, nullptr, &available));
    BOOST_CHECK(!available);
    BOOST_CHECK(!exact);
    index.nStatus |= BLOCK_GOVERNANCE_VALIDATED;

    // A stale fChecked flag must not authorize different payment bytes.
    CBlock changed{block};
    changed.fChecked = true;
    CMutableTransaction different_payment{*changed.vtx[0]};
    different_payment.vout[0].scriptPubKey = CScript() << OP_FALSE;
    changed.vtx[0] = MakeTransactionRef(different_payment);
    BOOST_CHECK(!HasValidatedSuperblockPayments(changed, index));
    BOOST_CHECK(!IsBlockValueValid(
        changed, &index, value_limit, error, /*fJustCheck=*/true,
        /*check_superblock=*/true, nullptr, nullptr, &available));
    BOOST_CHECK(!available);
    changed.hashMerkleRoot = BlockMerkleRoot(changed);
    BOOST_CHECK(!HasValidatedSuperblockPayments(changed, index));
    changed = block;
    ++changed.nNonce;
    BOOST_CHECK(!HasValidatedSuperblockPayments(changed, index));
    index.nStatus |= BLOCK_FAILED_VALID;
    BOOST_CHECK(!HasValidatedSuperblockPayments(block, index));
    index.nStatus &= ~BLOCK_FAILED_VALID;
    index.pprev = tip->pprev->pprev;
    BOOST_CHECK(!HasValidatedSuperblockPayments(block, index));
    index.pprev = tip->pprev;

    // A duplicate Merkle leaf must not inherit the original block's decision.
    CBlock duplicated{block};
    CMutableTransaction transaction;
    transaction.vin.resize(1);
    transaction.vin[0].prevout = COutPoint{uint256{1}, 0};
    transaction.vout.emplace_back(1, CScript() << OP_TRUE);
    duplicated.vtx.emplace_back(MakeTransactionRef(transaction));
    transaction.vin[0].prevout.n = 1;
    duplicated.vtx.emplace_back(MakeTransactionRef(transaction));
    duplicated.hashMerkleRoot = BlockMerkleRoot(duplicated);
    const uint256 duplicated_hash{duplicated.GetHash()};
    CBlockIndex duplicate_index{duplicated};
    duplicate_index.nHeight = index.nHeight;
    duplicate_index.pprev = index.pprev;
    duplicate_index.nStatus = index.nStatus;
    duplicate_index.phashBlock = &duplicated_hash;
    BOOST_REQUIRE(HasValidatedSuperblockPayments(duplicated, duplicate_index));
    duplicated.vtx.emplace_back(duplicated.vtx.back());
    BOOST_REQUIRE(BlockMerkleRoot(duplicated) == duplicated.hashMerkleRoot);
    BOOST_CHECK(!HasValidatedSuperblockPayments(duplicated, duplicate_index));

    BOOST_REQUIRE(governance_tests::PublishGovernanceReadyForTest(
        *governance, *tip->pprev));
    governance->m_sb->EraseCache(block_hash);
}

BOOST_FIXTURE_TEST_CASE(chainlock_enforcement_provenance_mode_matrix,
                        TestChainDIP3V19Setup)
{
    using Provenance = ChainLockEnforcementProvenance;

    auto& chainstate{m_node.chainman->ActiveChainstate()};
    CBlockIndex* target;
    uint32_t original_status;
    {
        LOCK(::cs_main);
        target = m_node.chainman->ActiveChain().Tip();
        BOOST_REQUIRE(target != nullptr);
        BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(target->nHeight));
        original_status = target->nStatus;
    }
    struct RestoreStatus {
        CBlockIndex* target;
        uint32_t status;
        ~RestoreStatus()
        {
            LOCK(::cs_main);
            target->nStatus = status;
        }
    } restore{target, original_status};

    const auto enforce = [&](uint32_t status, Provenance provenance) {
        {
            LOCK(::cs_main);
            target->nStatus = status;
        }
        BlockValidationState state;
        return chainstate.EnforceBlock(
            state, target, target->pprev, provenance);
    };
    constexpr uint32_t usable{
        BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA};

    // Exact local finality requires both the legacy exact-governance/BTCC bit
    // and the independently reconstructed full-receipt bit.
    BOOST_CHECK(enforce(
        usable | BLOCK_PQ_BTCC_INDEX_VALIDATED |
            BLOCK_PQ_RECEIPT_INDEX_VALIDATED |
            BLOCK_GOVERNANCE_VALIDATED,
        Provenance::EXACT_LOCAL));
    BOOST_CHECK(!enforce(
        usable | BLOCK_PQ_BTCC_INDEX_VALIDATED |
            BLOCK_GOVERNANCE_VALIDATED,
        Provenance::EXACT_LOCAL));
    BOOST_CHECK(!enforce(
        usable | BLOCK_PQ_RECEIPT_INDEX_VALIDATED |
            BLOCK_GOVERNANCE_VALIDATED,
        Provenance::EXACT_LOCAL));
    BOOST_CHECK(!enforce(
        usable | BLOCK_PQ_BTCC_INDEX_VALIDATED |
            BLOCK_PQ_RECEIPT_INDEX_VALIDATED,
        Provenance::EXACT_LOCAL));

    // A fully reverified durable certificate supplies historical governance,
    // but never the locally reconstructed receipt provenance represented by
    // 4096. Legacy 2048 cannot substitute for it in this mode.
    BOOST_CHECK(enforce(
        usable | BLOCK_PQ_RECEIPT_INDEX_VALIDATED,
        Provenance::VERIFIED_DURABLE_CERTIFICATE));
    BOOST_CHECK(!enforce(
        usable | BLOCK_PQ_BTCC_INDEX_VALIDATED |
            BLOCK_GOVERNANCE_VALIDATED,
        Provenance::VERIFIED_DURABLE_CERTIFICATE));

    BOOST_CHECK(!enforce(
        usable | BLOCK_PQ_RECEIPT_INDEX_VALIDATED | BLOCK_ASSUMED_VALID,
        Provenance::VERIFIED_DURABLE_CERTIFICATE));
    BOOST_CHECK(!enforce(
        usable | BLOCK_PQ_RECEIPT_INDEX_VALIDATED | BLOCK_FAILED_VALID,
        Provenance::VERIFIED_DURABLE_CERTIFICATE));
    // Pruning the body cannot prevent restart from recognizing a fully
    // validated durable target that is already on the active chain. A real
    // reorg still requires the candidate's block data below.
    BOOST_CHECK(enforce(
        BLOCK_VALID_SCRIPTS | BLOCK_PQ_RECEIPT_INDEX_VALIDATED,
        Provenance::VERIFIED_DURABLE_CERTIFICATE));
    CBlockIndex detached;
    const uint256 detached_hash{InsecureRand256()};
    detached.phashBlock = &detached_hash;
    detached.nHeight = target->nHeight;
    {
        LOCK(::cs_main);
        detached.nStatus =
            BLOCK_VALID_SCRIPTS | BLOCK_PQ_RECEIPT_INDEX_VALIDATED;
    }
    BlockValidationState detached_state;
    BOOST_CHECK(!chainstate.EnforceBlock(
        detached_state, &detached, target->pprev,
        Provenance::VERIFIED_DURABLE_CERTIFICATE));
    BOOST_CHECK(!enforce(
        BLOCK_VALID_TRANSACTIONS | BLOCK_HAVE_DATA |
            BLOCK_PQ_RECEIPT_INDEX_VALIDATED,
        Provenance::VERIFIED_DURABLE_CERTIFICATE));
}

// SYSCOIN BEGIN: Batched ChainLock-conflict correctness and work bounds.
BOOST_FIXTURE_TEST_CASE(
    active_chainlock_marks_preindexed_interval_siblings,
    TestChain100Setup)
{
    using Provenance = ChainLockEnforcementProvenance;

    auto& chainman{*Assert(m_node.chainman)};
    auto& chainstate{chainman.ActiveChainstate()};
    CBlockIndex* target;
    CBlockIndex* predecessor;
    CBlockIndex* sibling;
    CBlockIndex* sibling_child;
    CBlockIndex* earlier_sibling;
    CBlockIndex* earlier_sibling_child;
    uint32_t original_status;
    {
        LOCK(::cs_main);
        target = chainman.ActiveChain().Tip();
        BOOST_REQUIRE(target != nullptr);
        predecessor = target->pprev;
        BOOST_REQUIRE(predecessor != nullptr);
        BOOST_REQUIRE(predecessor->pprev != nullptr);
        original_status = target->nStatus;
        target->nStatus |= BLOCK_PQ_RECEIPT_INDEX_VALIDATED;

        const auto add_header = [&](const CBlockIndex& parent,
                                    uint32_t time_offset)
            EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
            CBlockHeader header;
            header.nVersion = 4;
            header.hashPrevBlock = parent.GetBlockHash();
            header.hashMerkleRoot = InsecureRand256();
            header.nTime = parent.nTime + time_offset;
            header.nBits = parent.nBits;
            return chainman.m_blockman.AddToBlockIndex(
                header, chainman.m_best_header);
        };
        sibling = add_header(*predecessor, 1);
        sibling_child = add_header(*sibling, 1);
        earlier_sibling = add_header(*predecessor->pprev, 1);
        earlier_sibling_child = add_header(*earlier_sibling, 1);
        BOOST_REQUIRE(!(sibling->nStatus & BLOCK_CONFLICT_CHAINLOCK));
        BOOST_REQUIRE(!(sibling_child->nStatus & BLOCK_CONFLICT_CHAINLOCK));
        BOOST_REQUIRE(!(earlier_sibling->nStatus &
                        BLOCK_CONFLICT_CHAINLOCK));
        BOOST_REQUIRE(!(earlier_sibling_child->nStatus &
                        BLOCK_CONFLICT_CHAINLOCK));
        chainstate.ResetChainLockConflictMarkingStatsForTesting();
    }
    struct RestoreStatus {
        CBlockIndex* target;
        uint32_t status;
        ~RestoreStatus()
        {
            LOCK(::cs_main);
            target->nStatus = status;
        }
    } restore{target, original_status};

    BlockValidationState state;
    BOOST_REQUIRE(chainstate.EnforceBlock(
        state, target, predecessor,
        Provenance::VERIFIED_DURABLE_CERTIFICATE));
    ChainLockConflictMarkingStatsForTesting first_stats;
    {
        LOCK(::cs_main);
        BOOST_CHECK(sibling->nStatus & BLOCK_CONFLICT_CHAINLOCK);
        BOOST_CHECK(sibling_child->nStatus & BLOCK_CONFLICT_CHAINLOCK);
        BOOST_CHECK(earlier_sibling->nStatus & BLOCK_CONFLICT_CHAINLOCK);
        BOOST_CHECK(earlier_sibling_child->nStatus &
                    BLOCK_CONFLICT_CHAINLOCK);
        BOOST_CHECK(!(target->nStatus & BLOCK_CONFLICT_CHAINLOCK));
        BOOST_CHECK(chainman.m_best_header == target);
        first_stats =
            chainstate.GetChainLockConflictMarkingStatsForTesting();
        BOOST_CHECK_EQUAL(first_stats.batch_calls, 1U);
        BOOST_CHECK_EQUAL(first_stats.input_roots, 2U);
        BOOST_CHECK_EQUAL(first_stats.visited_blocks, 4U);
        BOOST_CHECK_EQUAL(first_stats.block_index_scans, 1U);
        BOOST_CHECK_EQUAL(first_stats.disconnect_tip_calls, 0U);
        BOOST_CHECK_EQUAL(first_stats.tip_publications, 1U);
    }

    BlockValidationState repeat_state;
    BOOST_REQUIRE(chainstate.EnforceBlock(
        repeat_state, target, predecessor,
        Provenance::VERIFIED_DURABLE_CERTIFICATE));
    {
        LOCK(::cs_main);
        const auto repeat_stats{
            chainstate.GetChainLockConflictMarkingStatsForTesting()};
        BOOST_CHECK_EQUAL(repeat_stats.batch_calls, first_stats.batch_calls);
        BOOST_CHECK_EQUAL(repeat_stats.input_roots, first_stats.input_roots);
        BOOST_CHECK_EQUAL(repeat_stats.visited_blocks,
                          first_stats.visited_blocks);
        BOOST_CHECK_EQUAL(repeat_stats.block_index_scans,
                          first_stats.block_index_scans);
        BOOST_CHECK_EQUAL(repeat_stats.tip_publications,
                          first_stats.tip_publications);
    }
    SyncWithValidationInterfaceQueue();
}

BOOST_FIXTURE_TEST_CASE(
    inactive_chainlock_conflict_batch_is_mempool_lock_safe,
    TestChain100Setup)
{
    auto& chainman{*Assert(m_node.chainman)};
    auto& chainstate{chainman.ActiveChainstate()};
    LOCK(::cs_main);
    CBlockIndex* const tip{chainman.ActiveChain().Tip()};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE(tip->pprev != nullptr);

    const auto add_header = [&](const CBlockIndex& parent,
                                uint32_t time_offset)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        CBlockHeader header;
        header.nVersion = 4;
        header.hashPrevBlock = parent.GetBlockHash();
        header.hashMerkleRoot = InsecureRand256();
        header.nTime = parent.nTime + time_offset;
        header.nBits = parent.nBits;
        return chainman.m_blockman.AddToBlockIndex(
            header, chainman.m_best_header);
    };
    CBlockIndex* const root{add_header(*tip->pprev, 1)};
    CBlockIndex* const child{add_header(*root, 1)};
    chainstate.ResetChainLockConflictMarkingStatsForTesting();

    std::array<CBlockIndex*, 1> roots{root};
    BlockValidationState state;
    {
        LOCK(chainstate.MempoolMutex());
        BOOST_REQUIRE(
            chainstate.MarkConflictingBlocksInactive(state, roots));
    }
    BOOST_CHECK(root->nStatus & BLOCK_CONFLICT_CHAINLOCK);
    BOOST_CHECK(child->nStatus & BLOCK_CONFLICT_CHAINLOCK);
    const auto stats{
        chainstate.GetChainLockConflictMarkingStatsForTesting()};
    BOOST_CHECK_EQUAL(stats.batch_calls, 1U);
    BOOST_CHECK_EQUAL(stats.input_roots, 1U);
    BOOST_CHECK_EQUAL(stats.visited_blocks, 2U);
    BOOST_CHECK_EQUAL(stats.block_index_scans, 1U);
    BOOST_CHECK_EQUAL(stats.disconnect_tip_calls, 0U);
    BOOST_CHECK_EQUAL(stats.tip_publications, 0U);

    std::array<CBlockIndex*, 1> active_root{tip};
    BlockValidationState active_state;
    {
        LOCK(chainstate.MempoolMutex());
        BOOST_CHECK(!chainstate.MarkConflictingBlocksInactive(
            active_state, active_root));
    }
    BOOST_CHECK(active_state.IsError());
    BOOST_CHECK(!(tip->nStatus & BLOCK_CONFLICT_CHAINLOCK));
    const auto rejected_stats{
        chainstate.GetChainLockConflictMarkingStatsForTesting()};
    BOOST_CHECK_EQUAL(rejected_stats.batch_calls, stats.batch_calls);
    BOOST_CHECK_EQUAL(rejected_stats.block_index_scans,
                      stats.block_index_scans);
}
// SYSCOIN END: Batched ChainLock-conflict correctness and work bounds.

// SYSCOIN BEGIN: Preparation remains open only to PQ-authenticated tx86.
BOOST_AUTO_TEST_CASE(pq_activation_quarantine_provider_version_policy)
{
    BOOST_CHECK(IsPQActivationQuarantinedProviderTxVersion(
        SYSCOIN_TX_VERSION_MN_REGISTER));
    BOOST_CHECK(IsPQActivationQuarantinedProviderTxVersion(
        SYSCOIN_TX_VERSION_MN_UPDATE_SERVICE));
    BOOST_CHECK(IsPQActivationQuarantinedProviderTxVersion(
        SYSCOIN_TX_VERSION_MN_UPDATE_REGISTRAR));
    BOOST_CHECK(IsPQActivationQuarantinedProviderTxVersion(
        SYSCOIN_TX_VERSION_MN_UPDATE_REVOKE));
    BOOST_CHECK(IsMasternodeTx(SYSCOIN_TX_VERSION_PQ_GLOBAL_KEY));
    BOOST_CHECK(!IsPQActivationQuarantinedProviderTxVersion(
        SYSCOIN_TX_VERSION_PQ_GLOBAL_KEY));
    BOOST_CHECK(!IsPQActivationQuarantinedProviderTxVersion(
        CTransaction::CURRENT_VERSION));
}
// SYSCOIN END: Preparation remains open only to PQ-authenticated tx86.

BOOST_FIXTURE_TEST_CASE(
    past_superblock_trigger_and_funding_vote_are_rejected,
    TestChainDIP3V19Setup)
{
    const CBlockIndex* tip =
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(tip != nullptr);
    const int event_height = tip->nHeight;
    BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(event_height));

    const CTxDestination destination =
        PKHash(coinbaseKey.GetPubKey());
    const auto make_trigger = [&](const int trigger_height,
                                  const uint256& proposal_hash) {
        std::vector<CGovernancePayment> payments;
        payments.emplace_back(destination, COIN, proposal_hash);
        CSuperblock schedule{trigger_height, std::move(payments)};
        return CGovernanceObject{
            uint256{},
            /*revision=*/1,
            GetTime<std::chrono::seconds>().count(),
            uint256{},
            schedule.GetHexStrData()};
    };

    uint256 late_trigger_hash;
    BOOST_CHECK(
        !governance_tests::CGovernanceManagerTestAccess::
            AddTriggerAtHeight(
                *governance,
                event_height - 1,
                make_trigger(event_height, InsecureRand256()),
                late_trigger_hash));

    const int future_event_height =
        event_height +
        Params().GetConsensus().SuperBlockCycle(event_height);
    BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(future_event_height));
    uint256 future_trigger_hash;
    BOOST_REQUIRE(
        governance_tests::CGovernanceManagerTestAccess::
            AddTriggerAtHeight(
                *governance,
                event_height - 1,
                make_trigger(future_event_height, InsecureRand256()),
                future_trigger_hash));

    uint256 on_time_trigger_hash;
    BOOST_REQUIRE(
        governance_tests::CGovernanceManagerTestAccess::
            InsertPreviouslyAdmittedTrigger(
                *governance,
                make_trigger(event_height, InsecureRand256()),
                on_time_trigger_hash));

    // Retaining an earlier vote for rollback must not reopen admission for
    // a new vote once this trigger's event height has been reached.
    CGovernanceVote retained_funding_vote{
        COutPoint{InsecureRand256(), 0},
        on_time_trigger_hash,
        VOTE_SIGNAL_FUNDING,
        VOTE_OUTCOME_YES};
    BOOST_REQUIRE(
        governance_tests::CGovernanceManagerTestAccess::
            InsertVoteForSerializationTest(
                *governance, on_time_trigger_hash, retained_funding_vote));

    CGovernanceVote late_funding_vote{
        COutPoint{InsecureRand256(), 0},
        on_time_trigger_hash,
        VOTE_SIGNAL_FUNDING,
        VOTE_OUTCOME_YES};
    CGovernanceException exception;
    BOOST_CHECK(
        !governance_tests::CGovernanceManagerTestAccess::
            ProcessVoteAtHeight(
                *governance,
                event_height - 1,
                late_funding_vote,
                exception,
                *m_node.connman));
    BOOST_CHECK_EQUAL(
        exception.GetType(), GOVERNANCE_EXCEPTION_WARNING);
    BOOST_CHECK_EQUAL(exception.GetNodePenalty(), 0);
    BOOST_CHECK(
        std::string{exception.what()}.find("event height has passed") !=
        std::string::npos);
    BOOST_CHECK(
        !governance_tests::CGovernanceManagerTestAccess::ObjectHasVote(
            *governance, on_time_trigger_hash, late_funding_vote.GetHash()));
    BOOST_CHECK(
        governance_tests::CGovernanceManagerTestAccess::ObjectHasVote(
            *governance, on_time_trigger_hash,
            retained_funding_vote.GetHash()));
}

BOOST_FIXTURE_TEST_CASE(
    governance_yes_trigger_is_excluded_from_no_funding_candidates,
    TestChainDIP3V19Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    BOOST_REQUIRE(governance != nullptr);

    constexpr int active_height{100};
    const int trigger_height{active_height + 1};
    const uint256 chosen_trigger{InsecureRand256()};
    uint256 competing_trigger{InsecureRand256()};
    while (competing_trigger == chosen_trigger) {
        competing_trigger = InsecureRand256();
    }
    Access::InsertFutureTriggerForVoting(
        *governance, chosen_trigger, trigger_height);
    Access::InsertFutureTriggerForVoting(
        *governance, competing_trigger, trigger_height);
    Access::SetVotedFundingYesTrigger(*governance, chosen_trigger);

    const auto candidates{
        Access::NoFundingTriggerHashes(*governance, active_height)};
    BOOST_CHECK(
        std::find(candidates.begin(), candidates.end(), chosen_trigger) ==
        candidates.end());
    BOOST_CHECK(
        std::find(candidates.begin(), candidates.end(), competing_trigger) !=
        candidates.end());

    Access::SetVotedFundingYesTrigger(*governance, std::nullopt);
    const auto candidates_after_reset{
        Access::NoFundingTriggerHashes(*governance, active_height)};
    BOOST_CHECK(
        std::find(candidates_after_reset.begin(),
                  candidates_after_reset.end(), chosen_trigger) !=
        candidates_after_reset.end());
}

BOOST_FIXTURE_TEST_CASE(
    governance_required_outputs_are_matched_once,
    TestChainDIP3V19Setup)
{
    const CBlockIndex* tip =
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(tip != nullptr);
    const int event_height = tip->nHeight;
    BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(event_height));

    const CTxDestination destination = PKHash(coinbaseKey.GetPubKey());
    std::vector<CGovernancePayment> payments;
    payments.emplace_back(destination, COIN, InsecureRand256());
    payments.emplace_back(destination, COIN, InsecureRand256());
    CSuperblock schedule{event_height, std::move(payments)};
    CGovernanceObject trigger{
        uint256{},
        /*revision=*/1,
        GetTime<std::chrono::seconds>().count(),
        uint256{},
        schedule.GetHexStrData()};

    uint256 trigger_hash;
    BOOST_REQUIRE(
        governance_tests::CGovernanceManagerTestAccess::
            InsertPreviouslyAdmittedTrigger(
                *governance, std::move(trigger), trigger_hash));
    const auto superblock =
        governance_tests::CGovernanceManagerTestAccess::
            GetTrigger(*governance, trigger_hash);
    BOOST_REQUIRE(superblock != nullptr);

    const CTxOut miner_output{10 * COIN, CScript{}};
    const CTxOut required_output{
        COIN, GetScriptForDestination(destination)};
    CMutableTransaction tx;
    tx.vout = {miner_output, required_output};

    BOOST_CHECK(
        !superblock->IsValid(
            CTransaction{tx},
            event_height,
            /*blockReward=*/10 * COIN,
            /*nGovernanceBudget=*/2 * COIN));

    tx.vout.push_back(required_output);
    BOOST_CHECK(
        superblock->IsValid(
            CTransaction{tx},
            event_height,
            /*blockReward=*/10 * COIN,
            /*nGovernanceBudget=*/2 * COIN));

    std::vector<bool> previously_matched(tx.vout.size());
    previously_matched[1] = true;
    BOOST_CHECK(
        !superblock->IsValid(
            CTransaction{tx},
            event_height,
            /*blockReward=*/11 * COIN,
            /*nGovernanceBudget=*/2 * COIN,
            &previously_matched));

    tx.vout.push_back(required_output);
    previously_matched.resize(tx.vout.size());
    BOOST_CHECK(
        superblock->IsValid(
            CTransaction{tx},
            event_height,
            /*blockReward=*/11 * COIN,
            /*nGovernanceBudget=*/2 * COIN,
            &previously_matched));

    // Exact governance payments remain additional to the reduced ordinary
    // allocation when the authenticated PQ payment set has no payee.
    constexpr CAmount empty_subsidy{40 * COIN + 1};
    constexpr CAmount empty_fees{5};
    constexpr CAmount empty_miner_subsidy{10 * COIN + 1};
    constexpr CAmount expected_empty_limit{empty_miner_subsidy + empty_fees};
    const CAmount empty_limit{GetBlockPaymentValueLimit(
        MasternodePaymentStatus::PQ_NO_PAYEE, empty_subsidy, empty_fees,
        /*mnSeniority=*/100 * COIN, /*mnFloorDiff=*/100 * COIN)};
    BOOST_CHECK_EQUAL(empty_limit, expected_empty_limit);
    tx.vout = {CTxOut{expected_empty_limit, CScript{}}, required_output,
               required_output};
    BOOST_CHECK_EQUAL(CTransaction{tx}.GetValueOut() - empty_fees,
                      empty_miner_subsidy + 2 * COIN);
    std::vector<bool> empty_mn_matches(tx.vout.size(), false);
    BOOST_CHECK(superblock->IsValid(
        CTransaction{tx}, event_height, empty_limit,
        /*nGovernanceBudget=*/2 * COIN, &empty_mn_matches));
    ++tx.vout[0].nValue;
    BOOST_CHECK(!superblock->IsValid(
        CTransaction{tx}, event_height, empty_limit,
        /*nGovernanceBudget=*/2 * COIN, &empty_mn_matches));
}

BOOST_FIXTURE_TEST_CASE(
    proposal_operator_signals_reject_delegated_voting_key,
    TestChain100Setup)
{
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    BOOST_REQUIRE(tip != nullptr);

    auto state{std::make_shared<CDeterministicMNState>()};
    state->keyIDOwner = coinbaseKey.GetPubKey().GetID();
    state->keyIDVoting = coinbaseKey.GetPubKey().GetID();
    auto dmn{std::make_shared<CDeterministicMN>(1)};
    dmn->proTxHash = InsecureRand256();
    dmn->collateralOutpoint = COutPoint{InsecureRand256(), 0};
    dmn->pdmnState = std::move(state);
    CDeterministicMNList mn_list{
        tip->GetBlockHash(), tip->nHeight, /*total_registered_count=*/0};
    mn_list.AddMN(dmn);

    // {"type":1} is sufficient here because ProcessVote exercises vote
    // authorization, not proposal collateral or schema validation.
    CGovernanceObject proposal{
        uint256{}, /*revision=*/1,
        GetTime<std::chrono::seconds>().count(), uint256{},
        "7b2274797065223a317d"};
    BOOST_REQUIRE_EQUAL(
        proposal.GetObjectType(), GOVERNANCE_OBJECT_PROPOSAL);

    CGovernanceVote funding{
        dmn->collateralOutpoint, proposal.GetHash(),
        VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    BOOST_REQUIRE(funding.Sign(
        coinbaseKey, coinbaseKey.GetPubKey().GetID()));
    BOOST_REQUIRE(funding.IsValid(mn_list));
    CGovernanceException funding_exception;
    BOOST_CHECK(proposal.ProcessVote(
        *tip, mn_list, funding, funding_exception));

    for (const auto signal : {VOTE_SIGNAL_VALID, VOTE_SIGNAL_DELETE,
                              VOTE_SIGNAL_ENDORSED}) {
        CGovernanceVote operator_vote{
            dmn->collateralOutpoint, proposal.GetHash(), signal,
            VOTE_OUTCOME_YES};
        BOOST_REQUIRE(operator_vote.Sign(
            coinbaseKey, coinbaseKey.GetPubKey().GetID()));
        // This is a valid delegated-key signature, so rejection proves the
        // object/signal authorization boundary rather than malformed input.
        BOOST_REQUIRE(operator_vote.IsValid(mn_list));
        CGovernanceException exception;
        BOOST_CHECK(!proposal.ProcessVote(
            *tip, mn_list, operator_vote, exception,
            /*pq_signature_preverified=*/false));
        BOOST_CHECK(
            std::string{exception.what()}.find(
                "requires preverified SLH authorization") !=
            std::string::npos);
    }
    BOOST_CHECK_EQUAL(proposal.GetVoteFile().GetVoteCount(), 1);
}

BOOST_FIXTURE_TEST_CASE(
    governance_upload_precharge_bounds_wire_serialization,
    TestChain100Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    BOOST_REQUIRE(governance != nullptr);
    Access::SetReady(*governance, true);

    CGovernanceObject proposal{
        uint256{}, /*revision=*/1, /*time=*/100,
        InsecureRand256(), "7b2274797065223a317d"};
    const std::size_t expected_object_size{
        ::GetSerializeSize(proposal, PROTOCOL_VERSION, SER_NETWORK)};
    const uint256 proposal_hash{
        Access::InsertObject(*governance, std::move(proposal))};
    const auto object_size{governance->GetObjectSerializedSizeForHash(
        proposal_hash, PROTOCOL_VERSION)};
    BOOST_REQUIRE(object_size);
    BOOST_CHECK_EQUAL(*object_size, expected_object_size);
    CDataStream object_stream{SER_NETWORK, PROTOCOL_VERSION};
    BOOST_REQUIRE(governance->SerializeObjectForHash(
        proposal_hash, object_stream));
    BOOST_CHECK_EQUAL(object_stream.size(), *object_size);

    CGovernanceVote stored_vote{
        COutPoint{InsecureRand256(), 0}, proposal_hash,
        VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    stored_vote.SetTime(101);
    stored_vote.SetSignature(std::vector<unsigned char>{0x01});
    BOOST_REQUIRE(Access::InsertVoteForSerializationTest(
        *governance, proposal_hash, stored_vote));
    const auto vote_bound{
        governance->GetVoteSerializedSizeUpperBoundForHash(
            stored_vote.GetHash(), PROTOCOL_VERSION)};
    BOOST_REQUIRE(vote_bound);
    CDataStream vote_stream{SER_NETWORK, PROTOCOL_VERSION};
    BOOST_REQUIRE(governance->SerializeVoteForHash(
        stored_vote.GetHash(), vote_stream));
    BOOST_CHECK_LE(vote_stream.size(), *vote_bound);

    // Vote signatures are omitted from the logical hash. The precharge must
    // therefore cover the largest canonical signature that could replace the
    // stored variant between sizing and serialization.
    CGovernanceVote largest_same_hash{stored_vote};
    largest_same_hash.SetSignature(std::vector<unsigned char>(
        MAX_GOVERNANCE_SIGNATURE_SIZE, 0x02));
    BOOST_CHECK(largest_same_hash.GetHash() == stored_vote.GetHash());
    BOOST_CHECK_LE(
        ::GetSerializeSize(
            largest_same_hash, PROTOCOL_VERSION, SER_NETWORK),
        *vote_bound);

    uint256 missing{InsecureRand256()};
    while (missing == proposal_hash ||
           missing == stored_vote.GetHash()) {
        missing = InsecureRand256();
    }
    BOOST_CHECK(!governance->GetObjectSerializedSizeForHash(
        missing, PROTOCOL_VERSION));
    BOOST_CHECK(!governance->GetVoteSerializedSizeUpperBoundForHash(
        missing, PROTOCOL_VERSION));
}

BOOST_FIXTURE_TEST_CASE(
    governance_object_pages_are_exact_sorted_and_view_bound,
    TestChain100Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    BOOST_REQUIRE(governance != nullptr);
    Access::SetReady(*governance, true);

    std::set<uint256> expected;
    for (int i{0}; i < 5; ++i) {
        CGovernanceObject proposal{
            uint256{}, /*revision=*/i + 1,
            /*time=*/100 + i, InsecureRand256(),
            "7b2274797065223a317d"};
        BOOST_REQUIRE_EQUAL(
            proposal.GetObjectType(), GOVERNANCE_OBJECT_PROPOSAL);
        expected.insert(Access::InsertObject(
            *governance, std::move(proposal)));
    }

    CGovernancePageRequest request;
    request.nonce = 1;
    std::vector<uint256> received;
    std::optional<CGovernancePageResponse> first_page;
    std::shared_ptr<const GovernancePageImmutableSnapshot> snapshot;
    while (true) {
        const auto page{governance->BuildGovernancePage(
            request, snapshot)};
        BOOST_REQUIRE(page);
        const auto& response{page->response};
        BOOST_REQUIRE(IsValidGovernancePageResponse(request, response));
        BOOST_CHECK_EQUAL(response.status, GOVERNANCE_PAGE_OK);
        BOOST_CHECK_EQUAL(response.total_count, expected.size());
        BOOST_REQUIRE_EQUAL(
            page->entry_indices.size(), response.inventory.size());
        BOOST_REQUIRE(page->snapshot);
        if (!first_page) first_page = response;
        if (!snapshot) snapshot = page->snapshot;
        BOOST_CHECK(page->snapshot == snapshot);

        for (std::size_t i{0}; i < response.inventory.size(); ++i) {
            BOOST_CHECK_EQUAL(
                response.inventory[i].type, MSG_GOVERNANCE_OBJECT);
            received.push_back(response.inventory[i].hash);
            const auto& entry{page->snapshot->Entries()[
                page->entry_indices[i]]};
            BOOST_CHECK(entry.inv == response.inventory[i]);
            CDataStream stream{
                Span<const uint8_t>{entry.payload}, SER_NETWORK,
                GOVERNANCE_PAGE_PROTO_VERSION};
            CGovernanceObject decoded;
            stream >> decoded;
            BOOST_CHECK(decoded.GetHash() == response.inventory[i].hash);
            BOOST_CHECK(stream.empty());
        }
        if (response.done) break;
        request.cursor = response.next_cursor;
        request.view_id = response.view_id;
        ++request.nonce;
    }

    BOOST_REQUIRE_EQUAL(received.size(), expected.size());
    BOOST_CHECK(std::equal(
        received.begin(), received.end(), expected.begin()));
    const auto local_hashes{
        governance->GetGovernancePageObjectHashes()};
    BOOST_REQUIRE_EQUAL(local_hashes.status, GOVERNANCE_PAGE_OK);
    BOOST_CHECK_EQUAL_COLLECTIONS(
        local_hashes.hashes.begin(), local_hashes.hashes.end(),
        expected.begin(), expected.end());
    BOOST_REQUIRE(first_page);

    CGovernancePageRequest restart_request;
    restart_request.nonce = request.nonce + 1;
    const auto restarted{governance->BuildGovernancePage(
        restart_request, snapshot)};
    BOOST_REQUIRE(restarted);
    BOOST_REQUIRE(IsValidGovernancePageResponse(
        restart_request, restarted->response));
    BOOST_CHECK_EQUAL(restarted->response.status, GOVERNANCE_PAGE_OK);
    BOOST_CHECK(restarted->snapshot == snapshot);
    BOOST_CHECK(restarted->response.view_id == first_page->view_id);
    BOOST_CHECK(restarted->response.inventory == first_page->inventory);

    const CBlockIndex* active_tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    BOOST_REQUIRE(active_tip != nullptr);
    BOOST_REQUIRE(Access::PublishReadyForTip(
        *governance, *active_tip,
        /*advance_validation_context=*/true));
    CGovernancePageRequest stale_context_request;
    stale_context_request.nonce = restart_request.nonce + 1;
    const auto stale_context{governance->BuildGovernancePage(
        stale_context_request, snapshot)};
    BOOST_REQUIRE(stale_context);
    BOOST_REQUIRE(IsValidGovernancePageResponse(
        stale_context_request, stale_context->response));
    BOOST_CHECK_EQUAL(
        stale_context->response.status,
        GOVERNANCE_PAGE_RESTART_REQUIRED);
    BOOST_CHECK(!stale_context->snapshot);

    CGovernancePageRequest context_request;
    context_request.nonce = stale_context_request.nonce + 1;
    const auto new_context{governance->BuildGovernancePage(
        context_request)};
    BOOST_REQUIRE(new_context);
    BOOST_REQUIRE(IsValidGovernancePageResponse(
        context_request, new_context->response));
    BOOST_REQUIRE(new_context->snapshot);
    BOOST_CHECK(new_context->snapshot != snapshot);
    BOOST_CHECK(new_context->response.view_id == first_page->view_id);
    BOOST_CHECK_EQUAL(
        new_context->snapshot->ValidationContextEpoch(),
        snapshot->ValidationContextEpoch() + 1);

    CGovernanceObject later{
        uint256{}, /*revision=*/99, /*time=*/999,
        InsecureRand256(), "7b2274797065223a317d"};
    expected.insert(Access::InsertObject(
        *governance, std::move(later)));
    Access::InvalidateObjectPage(*governance);

    CGovernancePageRequest fresh_request;
    fresh_request.nonce = context_request.nonce + 1;
    const auto fresh{governance->BuildGovernancePage(
        fresh_request)};
    BOOST_REQUIRE(fresh);
    BOOST_REQUIRE(IsValidGovernancePageResponse(
        fresh_request, fresh->response));
    BOOST_CHECK_EQUAL(fresh->response.status, GOVERNANCE_PAGE_OK);
    BOOST_REQUIRE(fresh->snapshot);
    BOOST_CHECK(fresh->snapshot != snapshot);
    BOOST_CHECK(fresh->response.view_id != first_page->view_id);
    BOOST_CHECK_EQUAL(fresh->response.total_count, expected.size());
    BOOST_CHECK_EQUAL(snapshot->TotalCount(), expected.size() - 1);
}

BOOST_FIXTURE_TEST_CASE(
    governance_object_pages_complete_large_local_scope,
    TestChain100Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    BOOST_REQUIRE(governance != nullptr);
    Access::SetReady(*governance, true);
    constexpr int version{GOVERNANCE_PAGE_PROTO_VERSION};
    constexpr uint32_t count{43'300};
    const std::string json{
        "{\"type\":1,\"name\":\"page-fixture\",\"start_epoch\":1,"
        "\"end_epoch\":2,\"payment_amount\":1,\"payment_address\":\"" +
        EncodeDestination(PKHash(coinbaseKey.GetPubKey())) +
        "\",\"url\":\"https://example.com/proposal\"}"};
    const std::string data{HexStr(json)};
    CProposalValidator validator{data};
    BOOST_REQUIRE(validator.Validate(/*fCheckExpiration=*/false));

    // Model stored proposals through the same local cache seam as the small
    // page fixture. Each proposal has ordinary schema and bounded wire data.
    std::set<uint256> expected;
    for (uint32_t i{0}; i < count; ++i) {
        CGovernanceObject proposal{
            uint256{}, static_cast<int>(i + 1), 100 + i, uint256{}, data};
        expected.insert(Access::InsertObject(*governance, std::move(proposal)));
    }
    BOOST_REQUIRE_EQUAL(expected.size(), count);

    CGovernancePageRequest request;
    request.nonce = 1;
    std::shared_ptr<const GovernancePageImmutableSnapshot> snapshot;
    std::vector<uint256> received;
    CGovernancePageViewHasher hasher{uint256{}, count};
    do {
        const auto page{governance->BuildGovernancePage(
            request, snapshot)};
        BOOST_REQUIRE(page);
        BOOST_REQUIRE_EQUAL(page->response.status, GOVERNANCE_PAGE_OK);
        BOOST_REQUIRE(IsValidGovernancePageResponse(request, page->response));
        BOOST_REQUIRE_EQUAL(page->response.total_count, count);
        BOOST_REQUIRE(page->snapshot);
        if (!snapshot) snapshot = page->snapshot;
        BOOST_REQUIRE(page->snapshot == snapshot);
        BOOST_REQUIRE_EQUAL(page->entry_indices.size(), page->response.inventory.size());
        for (std::size_t i{0}; i < page->entry_indices.size(); ++i) {
            const auto& inv{page->response.inventory[i]};
            BOOST_REQUIRE(hasher.Append(inv));
            received.push_back(inv.hash);
            std::vector<unsigned char> payload;
            BOOST_REQUIRE(snapshot->ReadPayload(page->entry_indices[i], payload));
            CDataStream wire{Span<const uint8_t>{payload}, SER_NETWORK, version};
            CGovernanceObject decoded;
            wire >> decoded;
            BOOST_CHECK(decoded.GetHash() == inv.hash);
            BOOST_CHECK(wire.empty());
        }
        if (page->response.done) break;
        request.cursor = page->response.next_cursor;
        request.view_id = page->response.view_id;
        ++request.nonce;
    } while (received.size() < count);
    BOOST_REQUIRE_EQUAL(received.size(), count);
    BOOST_CHECK_EQUAL_COLLECTIONS(
        received.begin(), received.end(), expected.begin(), expected.end());
    const auto commitment{hasher.Finalize()};
    BOOST_REQUIRE(commitment);
    BOOST_CHECK(*commitment == snapshot->ViewId());
    const auto local{governance->GetGovernancePageObjectHashes()};
    BOOST_REQUIRE_EQUAL(local.status, GOVERNANCE_PAGE_OK);
    BOOST_CHECK_EQUAL_COLLECTIONS(
        local.hashes.begin(), local.hashes.end(), expected.begin(), expected.end());

    // A pinned successful generation must not turn resource exhaustion into
    // permanent scope rejection, and all provisional reservations roll back.
    const auto budget{Access::PageBudget(*governance)};
    const std::size_t pinned{budget->Retained()};
    Access::InvalidateObjectPage(*governance);
    request = {};
    request.nonce = 100'000;
    {
        GovernancePageSnapshotReservation occupied{budget};
        BOOST_REQUIRE(occupied.Reserve(
            GovernancePageSnapshotBudget::MAX_RETAINED_BYTES - pinned));
        const auto unavailable{governance->BuildGovernancePage(
            request)};
        BOOST_REQUIRE(unavailable);
        BOOST_CHECK_EQUAL(unavailable->response.status,
                          GOVERNANCE_PAGE_TEMPORARILY_UNAVAILABLE);
        BOOST_CHECK(!unavailable->snapshot);
    }
    BOOST_CHECK_EQUAL(budget->Retained(), pinned);
    const auto recovered{governance->BuildGovernancePage(
        request)};
    BOOST_REQUIRE(recovered);
    BOOST_CHECK_EQUAL(recovered->response.status, GOVERNANCE_PAGE_OK);
}

BOOST_FIXTURE_TEST_CASE(
    governance_page_client_filters_vote_sources_and_seeds_local_objects,
    TestChain100Setup)
{
    using GovernanceAccess =
        governance_tests::CGovernanceManagerTestAccess;
    using SyncAccess =
        masternode_sync_tests::CMasternodeSyncTestAccess;
    BOOST_REQUIRE(governance != nullptr);
    GovernanceAccess::SetReady(*governance, true);

    CGovernanceObject local_proposal{
        uint256{}, /*revision=*/1, /*time=*/100,
        InsecureRand256(), "7b2274797065223a317d"};
    const uint256 local_hash{GovernanceAccess::InsertObject(
        *governance, std::move(local_proposal))};
    uint256 remote_hash{InsecureRand256()};
    while (remote_hash == local_hash) remote_hash = InsecureRand256();

    CMasternodeSync sync;
    const std::vector<int64_t> cohort{11, 12, 13};
    SyncAccess::StartObjectPass(sync, cohort);
    const auto first{SyncAccess::AdvanceObjectSource(
        sync, /*success=*/true, remote_hash)};
    BOOST_CHECK(!first.restart_state && !first.complete &&
                !first.temporarily_unavailable &&
                !first.unserviceable);
    const auto failed{SyncAccess::AdvanceObjectSource(
        sync, /*success=*/false)};
    BOOST_CHECK(!failed.restart_state && !failed.complete &&
                !failed.temporarily_unavailable &&
                !failed.unserviceable);
    const auto last{SyncAccess::AdvanceObjectSource(
        sync, /*success=*/true)};
    BOOST_CHECK(!last.restart_state && !last.complete &&
                !last.temporarily_unavailable &&
                !last.unserviceable);

    const std::vector<int64_t> expected_vote_sources{11, 13};
    const auto vote_sources{SyncAccess::Sources(sync)};
    BOOST_CHECK_EQUAL_COLLECTIONS(
        vote_sources.begin(), vote_sources.end(),
        expected_vote_sources.begin(), expected_vote_sources.end());
    const auto vote_scopes{SyncAccess::VoteScopes(sync)};
    BOOST_CHECK(std::binary_search(
        vote_scopes.begin(), vote_scopes.end(), local_hash));
    BOOST_CHECK(std::binary_search(
        vote_scopes.begin(), vote_scopes.end(), remote_hash));

    const auto reconciled{SyncAccess::CompleteFinalVoteScope(sync)};
    BOOST_CHECK(!reconciled.restart_state && !reconciled.complete &&
                !reconciled.temporarily_unavailable &&
                !reconciled.unserviceable);
    BOOST_CHECK(SyncAccess::IsObjectReconciliation(sync));
    const auto reconciliation_sources{SyncAccess::Sources(sync)};
    BOOST_CHECK_EQUAL_COLLECTIONS(
        reconciliation_sources.begin(), reconciliation_sources.end(),
        cohort.begin(), cohort.end());
}

BOOST_FIXTURE_TEST_CASE(
    governance_page_client_regtest_syncs_sporks_at_genesis,
    RegTestingSetup)
{
    SetMockTime(1598887952);
    auto& chainman{*Assert(m_node.chainman)};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    auto& peerman{*Assert(m_node.peerman)};
    BOOST_REQUIRE(fRegTest);
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(chainman.ActiveHeight(), 0);
        BOOST_REQUIRE(chainman.ActiveTip() == chainman.m_best_header);
    }
    BOOST_REQUIRE(chainman.IsInitialBlockDownload());

    auto* peer = new CNode{
        /*id=*/102, /*sock=*/nullptr, CAddress{},
        /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/1, CAddress{},
        /*addrNameIn=*/std::string{}, ConnectionType::OUTBOUND_FULL_RELAY,
        /*inbound_onion=*/false};
    peer->nVersion = GOVERNANCE_PAGE_PROTO_VERSION - 1;
    peer->SetCommonVersion(GOVERNANCE_PAGE_PROTO_VERSION - 1);
    peer->fSuccessfullyConnected = true;
    connman.AddTestNode(*peer);
    struct ClearPeers {
        ConnmanTestMsg& connman;
        ~ClearPeers() { connman.ClearTestNodes(); }
    } clear_peers{connman};

    // An idle genesis chain has no missing known blocks. It must still
    // request cached spork shares after a reset, without mining a block.
    CMasternodeSync sync;
    sync.Reset(/*fForce=*/true, /*fNotifyReset=*/false);
    BOOST_REQUIRE(!sync.ReachedBestHeader());
    SetMockTime(GetTime() + MASTERNODE_SYNC_TICK_SECONDS);
    sync.ProcessTick(connman, peerman, chainman);
    BOOST_CHECK_EQUAL(sync.GetAssetID(), MASTERNODE_SYNC_GOVERNANCE);
    BOOST_CHECK(chainman.IsInitialBlockDownload());
    {
        LOCK(peer->cs_vSend);
        const auto& [data, more, message_type]{
            peer->m_transport->GetBytesToSend(!peer->vSendMsg.empty())};
        BOOST_CHECK(!data.empty());
        BOOST_CHECK_EQUAL(message_type, NetMsgType::GETSPORKS);
    }
}

BOOST_FIXTURE_TEST_CASE(
    governance_page_client_regtest_waits_for_current_chain,
    TestChain100Setup)
{
    using SyncAccess =
        masternode_sync_tests::CMasternodeSyncTestAccess;
    auto& chainman{*Assert(m_node.chainman)};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    auto& peerman{*Assert(m_node.peerman)};
    BOOST_REQUIRE(fRegTest);
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    auto* peer = new CNode{
        /*id=*/101, /*sock=*/nullptr, CAddress{},
        /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/1, CAddress{},
        /*addrNameIn=*/std::string{}, ConnectionType::OUTBOUND_FULL_RELAY,
        /*inbound_onion=*/false};
    peer->nVersion = GOVERNANCE_PAGE_PROTO_VERSION - 1;
    peer->SetCommonVersion(GOVERNANCE_PAGE_PROTO_VERSION - 1);
    peer->fSuccessfullyConnected = true;
    connman.AddTestNode(*peer);
    struct ClearPeers {
        ConnmanTestMsg& connman;
        ~ClearPeers() { connman.ClearTestNodes(); }
    } clear_peers{connman};

    CMasternodeSync sync;
    const auto tick = [&] {
        SetMockTime(GetTime() + MASTERNODE_SYNC_TICK_SECONDS);
        sync.ProcessTick(connman, peerman, chainman);
    };

    // A reset after catching up must progress without another block callback.
    sync.Reset(/*fForce=*/true, /*fNotifyReset=*/false);
    BOOST_REQUIRE(!sync.ReachedBestHeader());
    tick();
    BOOST_REQUIRE_EQUAL(sync.GetAssetID(), MASTERNODE_SYNC_GOVERNANCE);

    CBlockIndex* original_best_header;
    {
        LOCK(cs_main);
        original_best_header = chainman.m_best_header;
        BOOST_REQUIRE(original_best_header == chainman.ActiveTip());
        CBlockHeader header;
        header.nVersion = 4;
        header.hashPrevBlock = original_best_header->GetBlockHash();
        header.hashMerkleRoot = InsecureRand256();
        header.nTime = original_best_header->nTime + 1;
        header.nBits = original_best_header->nBits;
        const auto* ahead{chainman.m_blockman.AddToBlockIndex(
            header, chainman.m_best_header)};
        BOOST_REQUIRE(chainman.m_best_header == ahead);
        BOOST_REQUIRE(chainman.ActiveTip() != ahead);
    }
    struct RestoreBestHeader {
        ChainstateManager& chainman;
        CBlockIndex* original;
        ~RestoreBestHeader()
        {
            LOCK(cs_main);
            chainman.m_best_header = original;
        }
    } restore_header{chainman, original_best_header};

    // Public IBD remains latched false after a newer header arrives. The
    // active-chain comparison must independently hold the quick transition.
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    sync.Reset(/*fForce=*/true, /*fNotifyReset=*/false);
    tick();
    BOOST_REQUIRE_EQUAL(sync.GetAssetID(), MASTERNODE_SYNC_BLOCKCHAIN);
    tick();
    BOOST_CHECK_EQUAL(sync.GetAssetID(), MASTERNODE_SYNC_BLOCKCHAIN);

    // Header lag also drains an existing page pass without deferring the
    // next initial or periodic attempt.
    (void)SyncAccess::PrepareInitialPagePump(sync);
    SyncAccess::StartObjectPass(sync, {peer->GetId()});
    const auto initial_attempt{SyncAccess::NextInitialPageAttempt(sync)};
    tick();
    BOOST_CHECK_EQUAL(sync.GetAssetID(), MASTERNODE_SYNC_GOVERNANCE);
    BOOST_CHECK(SyncAccess::IsIdleAndEmpty(sync));
    BOOST_CHECK_EQUAL(SyncAccess::NextInitialPageAttempt(sync), initial_attempt);

    (void)SyncAccess::PreparePeriodicPagePump(sync);
    SyncAccess::StartObjectPass(sync, {peer->GetId()});
    const auto periodic_attempt{SyncAccess::NextPeriodicPageAttempt(sync)};
    tick();
    BOOST_CHECK_EQUAL(sync.GetAssetID(), MASTERNODE_SYNC_FINISHED);
    BOOST_CHECK(SyncAccess::IsIdleAndEmpty(sync));
    BOOST_CHECK_EQUAL(SyncAccess::NextPeriodicPageAttempt(sync), periodic_attempt);
}

BOOST_AUTO_TEST_CASE(governance_page_client_reset_generation_is_terminal)
{
    using SyncAccess =
        masternode_sync_tests::CMasternodeSyncTestAccess;
    CMasternodeSync sync;
    const uint64_t generation{SyncAccess::PrepareInitialPagePump(sync)};
    BOOST_REQUIRE(
        SyncAccess::IsInitialPagePumpEligible(sync, generation));

    sync.Reset(/*fForce=*/true, /*fNotifyReset=*/false);
    BOOST_CHECK(SyncAccess::ResetDrainPending(sync));
    BOOST_CHECK(
        !SyncAccess::IsInitialPagePumpEligible(sync, generation));

    // Consuming the tracker-drain marker cannot make the stale pump token
    // eligible again; the generation is the ABA guard.
    SyncAccess::ConsumeResetMarker(sync);
    BOOST_CHECK(!SyncAccess::ResetDrainPending(sync));
    BOOST_CHECK(
        !SyncAccess::IsInitialPagePumpEligible(sync, generation));

    const uint64_t periodic_generation{
        SyncAccess::PreparePeriodicPagePump(sync)};
    BOOST_REQUIRE(SyncAccess::IsPeriodicPagePumpEligible(
        sync, periodic_generation));
    SyncAccess::DeferPeriodicPagePump(sync);
    BOOST_CHECK(!SyncAccess::IsPeriodicPagePumpEligible(
        sync, periodic_generation));
}

BOOST_AUTO_TEST_CASE(
    governance_page_client_retains_admitted_same_netgroup_source)
{
    using SyncAccess =
        masternode_sync_tests::CMasternodeSyncTestAccess;
    constexpr uint64_t keyed_net_group{77};
    const CAddress address;
    const auto make_manual_node = [&](NodeId id) {
        return std::make_unique<CNode>(
            id, /*sock=*/nullptr, address, keyed_net_group,
            /*nLocalHostNonceIn=*/0, CAddress{}, /*addrNameIn=*/"",
            ConnectionType::MANUAL, /*inbound_onion=*/false);
    };
    auto admitted{make_manual_node(9)};
    auto replacement{make_manual_node(11)};
    const std::vector<CNode*> eligible{
        admitted.get(), replacement.get()};

    const auto cohort{SyncAccess::DeduplicatePageCandidates(eligible)};
    BOOST_REQUIRE_EQUAL(cohort.size(), 1U);
    BOOST_CHECK_EQUAL(cohort.front()->GetId(), replacement->GetId());
    BOOST_CHECK(
        SyncAccess::FindPageSource(eligible, admitted->GetId()) ==
        admitted.get());
    BOOST_CHECK(
        SyncAccess::FindPageSource(cohort, admitted->GetId()) == nullptr);
}

BOOST_AUTO_TEST_CASE(governance_page_candidates_preserve_priority_and_identity)
{
    using SyncAccess = masternode_sync_tests::CMasternodeSyncTestAccess;
    std::vector<std::unique_ptr<CNode>> nodes;
    std::vector<CNode*> candidates;
    const auto add_node = [&](NodeId id, ConnectionType type,
                              uint64_t netgroup, const uint256& identity = {}) {
        auto node{std::make_unique<CNode>(
            id, /*sock=*/nullptr, CAddress{}, netgroup,
            /*nLocalHostNonceIn=*/0, CAddress{}, /*addrNameIn=*/"",
            type, /*inbound_onion=*/false)};
        if (!identity.IsNull()) {
            node->SetVerifiedMasternode(identity, uint256{99}, 1);
        }
        candidates.push_back(node.get());
        nodes.push_back(std::move(node));
    };
    add_node(3, ConnectionType::OUTBOUND_FULL_RELAY, 30, uint256{1});
    add_node(6, ConnectionType::OUTBOUND_FULL_RELAY, 77, uint256{1});
    add_node(4, ConnectionType::OUTBOUND_FULL_RELAY, 31, uint256{2});
    add_node(5, ConnectionType::BLOCK_RELAY, 31, uint256{3});
    add_node(99, ConnectionType::OUTBOUND_FULL_RELAY, 100);
    add_node(1, ConnectionType::INBOUND, 0, uint256{4});
    add_node(7, ConnectionType::MANUAL, 200, uint256{5});
    add_node(1001, ConnectionType::INBOUND, 100);
    add_node(999, ConnectionType::INBOUND, 999);
    add_node(1002, ConnectionType::MANUAL, 998);
    add_node(8, ConnectionType::INBOUND, 0);
    add_node(9, ConnectionType::INBOUND, 0);

    // Authenticated identity beats netgroup identity; otherwise retain one
    // representative per netgroup, with separate NodeId fallbacks for zero.
    // MANUAL keeps its existing non-outbound rank even when authenticated.
    const std::vector<NodeId> expected{6, 5, 4, 99, 7, 1, 999, 1002, 9, 8};
    for (const bool reverse : {false, true}) {
        if (reverse) std::reverse(candidates.begin(), candidates.end());
        std::vector<NodeId> selected;
        for (CNode* node : SyncAccess::DeduplicatePageCandidates(candidates)) {
            selected.push_back(node->GetId());
        }
        BOOST_CHECK_EQUAL_COLLECTIONS(selected.begin(), selected.end(),
                                      expected.begin(), expected.end());
    }
    BOOST_CHECK(SyncAccess::DeduplicatePageCandidates({}).empty());
}

BOOST_AUTO_TEST_CASE(governance_page_candidates_freeze_authentication_per_pass)
{
    using SyncAccess = masternode_sync_tests::CMasternodeSyncTestAccess;
    const auto make_node = [](NodeId id, uint64_t netgroup) {
        return std::make_unique<CNode>(
            id, /*sock=*/nullptr, CAddress{}, netgroup,
            /*nLocalHostNonceIn=*/0, CAddress{}, /*addrNameIn=*/"",
            ConnectionType::OUTBOUND_FULL_RELAY, /*inbound_onion=*/false);
    };
    auto authenticated{make_node(1, 10)};
    auto completing_auth{make_node(2, 20)};
    auto same_group{make_node(3, 20)};
    authenticated->SetVerifiedMasternode(uint256{1}, uint256{11}, 1);
    const std::vector<CNode*> candidates{
        authenticated.get(), completing_auth.get(), same_group.get()};
    auto captured{SyncAccess::CapturePageCandidates(candidates)};

    // A normal MNAUTH completion after capture affects the next pass, not
    // the ordering or identity deduplication of the pass already captured.
    completing_auth->SetVerifiedMasternode(uint256{2}, uint256{12}, 1);
    const std::vector<CNode*> expected_frozen{
        authenticated.get(), same_group.get()};
    BOOST_CHECK(SyncAccess::SelectPageCandidates(std::move(captured)) ==
                expected_frozen);
    const std::vector<CNode*> expected_fresh{
        completing_auth.get(), authenticated.get(), same_group.get()};
    BOOST_CHECK(SyncAccess::DeduplicatePageCandidates(candidates) ==
                expected_fresh);

    // A second connection authenticating as an existing operator likewise
    // changes deduplication only after recapture, using the same ranking keys.
    captured = SyncAccess::CapturePageCandidates(candidates);
    same_group->SetVerifiedMasternode(uint256{1}, uint256{11}, 1);
    BOOST_CHECK(SyncAccess::SelectPageCandidates(std::move(captured)) ==
                expected_fresh);
    const std::vector<CNode*> expected_duplicate{
        same_group.get(), completing_auth.get()};
    BOOST_CHECK(SyncAccess::DeduplicatePageCandidates(candidates) ==
                expected_duplicate);
}

BOOST_FIXTURE_TEST_CASE(
    governance_page_client_waits_for_page_capable_peer,
    TestChain100Setup)
{
    using SyncAccess =
        masternode_sync_tests::CMasternodeSyncTestAccess;

    BOOST_CHECK(
        SyncAccess::NoUsablePageCandidatesAreTemporary(
            /*has_capable_peer=*/true));
    BOOST_CHECK(
        !SyncAccess::NoUsablePageCandidatesAreTemporary(
            /*has_capable_peer=*/false));

    auto& chainman{*Assert(m_node.chainman)};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    auto& peerman{*Assert(m_node.peerman)};
    auto* peer = new CNode{
        /*id=*/103, /*sock=*/nullptr, CAddress{},
        /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/1, CAddress{},
        /*addrNameIn=*/std::string{}, ConnectionType::OUTBOUND_FULL_RELAY,
        /*inbound_onion=*/false};
    peer->nVersion = GOVERNANCE_PAGE_PROTO_VERSION - 1;
    peer->SetCommonVersion(GOVERNANCE_PAGE_PROTO_VERSION - 1);
    peer->fSuccessfullyConnected = true;
    connman.AddTestNode(*peer);
    struct ClearPeers {
        ConnmanTestMsg& connman;
        ~ClearPeers() { connman.ClearTestNodes(); }
    } clear_peers{connman};
    CMasternodeSync sync;
    (void)SyncAccess::PrepareInitialPagePump(sync);
    const int64_t start{GetTime()};
    sync.ProcessTick(connman, peerman, chainman);
    BOOST_CHECK_EQUAL(sync.GetAssetID(), MASTERNODE_SYNC_GOVERNANCE);
    BOOST_CHECK_EQUAL(SyncAccess::NextInitialPageAttempt(sync), start + 30);
    BOOST_CHECK(SyncAccess::IsIdleAndEmpty(sync));
    BOOST_CHECK_EQUAL(sync.GetAttempt(), 0);

    // An old transport cannot complete governance sync, even after the old
    // quiet-period timeout. The client waits without issuing bulk requests.
    SetMockTime(start + 60);
    sync.ProcessTick(connman, peerman, chainman);
    BOOST_CHECK_EQUAL(sync.GetAssetID(), MASTERNODE_SYNC_GOVERNANCE);
    BOOST_CHECK_EQUAL(SyncAccess::NextInitialPageAttempt(sync), start + 90);
    {
        LOCK(peer->cs_vSend);
        BOOST_CHECK(peer->vSendMsg.empty());
    }
    SyncAccess::StartObjectPass(sync, {1, 2});
    BOOST_CHECK_EQUAL(sync.GetAttempt(), 1);
    (void)SyncAccess::AdvanceObjectSource(sync, /*success=*/false);
    BOOST_CHECK_EQUAL(sync.GetAttempt(), 2);
}

BOOST_AUTO_TEST_CASE(
    governance_page_client_latches_outstanding_metadata_request)
{
    using SyncAccess =
        masternode_sync_tests::CMasternodeSyncTestAccess;
    CMasternodeSync sync;
    SyncAccess::StartObjectPass(sync, {11});

    BOOST_REQUIRE(SyncAccess::SetMetadataRequestOutstanding(sync));
    BOOST_CHECK(SyncAccess::MetadataRequestOutstanding(sync));
    BOOST_CHECK(!SyncAccess::SetMetadataRequestOutstanding(sync));

    // A tracker result releases the metadata lane for the next cursor. The
    // traversal state itself stays live until that result is interpreted.
    SyncAccess::FinishMetadataRequest(sync);
    BOOST_CHECK(!SyncAccess::MetadataRequestOutstanding(sync));
    BOOST_CHECK(SyncAccess::SetMetadataRequestOutstanding(sync));

    sync.Reset(/*fForce=*/true, /*fNotifyReset=*/false);
    BOOST_CHECK(!SyncAccess::MetadataRequestOutstanding(sync));
    BOOST_CHECK(SyncAccess::IsIdleAndEmpty(sync));
}

BOOST_AUTO_TEST_CASE(
    governance_page_client_bounds_dormant_session_admission)
{
    using SyncAccess =
        masternode_sync_tests::CMasternodeSyncTestAccess;
    CMasternodeSync sync;
    const std::vector<int64_t> cohort{11, 12};
    SyncAccess::StartObjectPass(sync, cohort);
    const auto start{std::chrono::seconds{90}};

    const auto first{SyncAccess::ScheduleSessionAdmissionFailure(
        sync, start)};
    BOOST_CHECK(!first.advance_scope);
    BOOST_CHECK_EQUAL(first.source_index, 0U);
    BOOST_CHECK_EQUAL(first.session_admission_retries, 1U);
    BOOST_CHECK(first.retry_not_before ==
                start + std::chrono::seconds{1});

    const auto rotated{SyncAccess::ScheduleSessionAdmissionFailure(
        sync, first.retry_not_before)};
    BOOST_CHECK(rotated.advance_scope);
    BOOST_CHECK(!rotated.restart_state);
    BOOST_CHECK(!rotated.temporarily_unavailable);
    BOOST_CHECK_EQUAL(rotated.source_index, 1U);
    BOOST_CHECK_EQUAL(rotated.session_admission_retries, 0U);

    const auto second_first{SyncAccess::ScheduleSessionAdmissionFailure(
        sync, first.retry_not_before + std::chrono::seconds{1})};
    BOOST_CHECK(!second_first.advance_scope);
    BOOST_CHECK_EQUAL(second_first.source_index, 1U);
    BOOST_CHECK_EQUAL(second_first.session_admission_retries, 1U);

    const auto exhausted{SyncAccess::ScheduleSessionAdmissionFailure(
        sync, second_first.retry_not_before)};
    BOOST_CHECK(exhausted.advance_scope);
    BOOST_CHECK(exhausted.restart_state);
    BOOST_CHECK(exhausted.temporarily_unavailable);
    BOOST_CHECK_EQUAL(exhausted.session_admission_retries, 0U);
}

BOOST_AUTO_TEST_CASE(
    governance_page_client_separates_resource_and_view_retries)
{
    using SyncAccess =
        masternode_sync_tests::CMasternodeSyncTestAccess;
    CMasternodeSync sync;
    const std::vector<int64_t> cohort{11, 12};
    SyncAccess::StartObjectPass(sync, cohort);
    SyncAccess::SetTrackerSession(sync, cohort.front());

    const auto start{std::chrono::seconds{100}};
    for (std::size_t retry{1};
         retry <= SyncAccess::ImmediateTemporaryRetries(); ++retry) {
        const auto result{SyncAccess::ScheduleTemporaryUnavailable(
            sync, start + std::chrono::seconds{static_cast<int64_t>(retry)})};
        BOOST_REQUIRE(!result.advance_scope);
        BOOST_REQUIRE(!result.release_tracker_session);
    }
    const auto parked{SyncAccess::ScheduleTemporaryUnavailable(
        sync, start + std::chrono::seconds{
            static_cast<int64_t>(SyncAccess::ImmediateTemporaryRetries() + 1)})};
    BOOST_REQUIRE(parked.release_tracker_session);
    SyncAccess::SetTrackerSession(sync, cohort.front());
    SyncAccess::SetPartialPageProgress(sync);

    // Honest resource depletion followed by a valid partial page must not
    // turn the first expired view into repeated source-attributable churn.
    BOOST_REQUIRE(SyncAccess::RestartView(sync));

    // The view restart must also preserve the exhausted resource budget:
    // another TEMP rotates sources instead of starting a fresh retry cycle.
    const auto exhausted{SyncAccess::ScheduleTemporaryUnavailable(
        sync, parked.retry_not_before)};
    BOOST_REQUIRE(exhausted.advance_scope);
    BOOST_CHECK_EQUAL(exhausted.source_index, 1U);
    BOOST_CHECK_EQUAL(exhausted.restarts, 0U);
    BOOST_CHECK_EQUAL(exhausted.resource_retries, 0U);

    // Interleaving TEMP replies and partial progress cannot reset the view
    // churn bound for the new source, or consume it ahead of actual restarts.
    SyncAccess::SetTrackerSession(sync, cohort.back());
    for (std::size_t restart{1};
         restart <= SyncAccess::MaximumViewRestarts(); ++restart) {
        SyncAccess::SetPartialPageProgress(sync);
        BOOST_REQUIRE(SyncAccess::RestartView(sync));
        const auto result{SyncAccess::ScheduleTemporaryUnavailable(
            sync, parked.retry_not_before +
                std::chrono::seconds{static_cast<int64_t>(restart)})};
        BOOST_CHECK(!result.advance_scope);
        BOOST_CHECK(!result.release_tracker_session);
        BOOST_CHECK_EQUAL(result.restarts, restart);
        BOOST_CHECK_EQUAL(result.resource_retries, restart);
    }
    SyncAccess::SetPartialPageProgress(sync);
    BOOST_CHECK(!SyncAccess::RestartView(sync));
}

BOOST_AUTO_TEST_CASE(
    governance_page_client_bounds_temporary_unavailability)
{
    using SyncAccess =
        masternode_sync_tests::CMasternodeSyncTestAccess;
    CMasternodeSync sync;
    const std::vector<int64_t> cohort{11, 12};
    SyncAccess::StartObjectPass(sync, cohort);
    SyncAccess::SetTrackerSession(sync, cohort.front());

    const auto start{std::chrono::seconds{100}};
    for (std::size_t retry{1};
         retry <= SyncAccess::ImmediateTemporaryRetries(); ++retry) {
        const auto retry_time{
            start + std::chrono::seconds{static_cast<int64_t>(retry)}};
        const auto result{SyncAccess::ScheduleTemporaryUnavailable(
            sync, retry_time)};
        BOOST_CHECK(!result.release_tracker_session);
        BOOST_CHECK(!result.advance_scope);
        BOOST_CHECK(result.tracker_session_active);
        BOOST_CHECK_EQUAL(result.tracker_source, cohort.front());
        BOOST_CHECK_EQUAL(result.source_index, 0U);
        BOOST_CHECK_EQUAL(result.restarts, 0U);
        BOOST_CHECK_EQUAL(result.resource_retries, retry);
        BOOST_CHECK(result.retry_not_before ==
                    std::chrono::microseconds{0});
    }

    const auto depleted_at{start + std::chrono::seconds{
        static_cast<int64_t>(
            SyncAccess::ImmediateTemporaryRetries() + 1)}};
    const auto parked{
        SyncAccess::ScheduleTemporaryUnavailable(sync, depleted_at)};
    BOOST_CHECK(parked.release_tracker_session);
    BOOST_CHECK(!parked.advance_scope);
    BOOST_CHECK(!parked.tracker_session_active);
    BOOST_CHECK_EQUAL(parked.tracker_source, -1);
    BOOST_CHECK_EQUAL(parked.source_index, 0U);
    BOOST_CHECK_EQUAL(parked.restarts, 0U);
    BOOST_CHECK_EQUAL(
        parked.resource_retries,
        SyncAccess::ImmediateTemporaryRetries() + 1);
    const auto refill_delay{std::chrono::seconds{
        static_cast<int64_t>(
            (GovernancePageBuildRateLimiter::TOKEN_CAPACITY +
             GovernancePageBuildRateLimiter::REFILL_BYTES_PER_SECOND - 1) /
            GovernancePageBuildRateLimiter::REFILL_BYTES_PER_SECOND) + 1}};
    BOOST_CHECK(parked.retry_not_before == depleted_at + refill_delay);

    // A source gets one retry after the bounded refill interval. A second TEMP
    // advances without cooling instead of holding initial sync indefinitely.
    SyncAccess::SetTrackerSession(sync, cohort.front());
    const auto exhausted{SyncAccess::ScheduleTemporaryUnavailable(
        sync, parked.retry_not_before)};
    BOOST_CHECK(!exhausted.release_tracker_session);
    BOOST_CHECK(exhausted.advance_scope);
    BOOST_CHECK(!exhausted.restart_state);
    BOOST_CHECK(!exhausted.temporarily_unavailable);
    BOOST_CHECK(exhausted.tracker_session_active);
    BOOST_CHECK_EQUAL(exhausted.source_index, 1U);
    BOOST_CHECK_EQUAL(exhausted.resource_retries, 0U);
    BOOST_CHECK(exhausted.retry_not_before ==
                std::chrono::microseconds{0});

    const auto second_start{parked.retry_not_before};
    SyncAccess::SetTrackerSession(sync, cohort.back());
    for (std::size_t retry{1};
         retry <= SyncAccess::ImmediateTemporaryRetries(); ++retry) {
        const auto result{SyncAccess::ScheduleTemporaryUnavailable(
            sync, second_start + std::chrono::seconds{
                static_cast<int64_t>(retry)})};
        BOOST_CHECK(!result.advance_scope);
    }
    const auto second_depleted_at{
        second_start + std::chrono::seconds{
            static_cast<int64_t>(
                SyncAccess::ImmediateTemporaryRetries() + 1)}};
    const auto second_parked{
        SyncAccess::ScheduleTemporaryUnavailable(
            sync, second_depleted_at)};
    BOOST_CHECK(second_parked.release_tracker_session);
    BOOST_CHECK(!second_parked.advance_scope);
    SyncAccess::SetTrackerSession(sync, cohort.back());
    const auto all_sources_exhausted{
        SyncAccess::ScheduleTemporaryUnavailable(
            sync, second_parked.retry_not_before)};
    BOOST_CHECK(all_sources_exhausted.advance_scope);
    BOOST_CHECK(all_sources_exhausted.restart_state);
    BOOST_CHECK(all_sources_exhausted.temporarily_unavailable);
    BOOST_CHECK(all_sources_exhausted.release_tracker_session);
    BOOST_CHECK(!all_sources_exhausted.tracker_session_active);

    CMasternodeSync failed_request_sync;
    SyncAccess::StartObjectPass(failed_request_sync, cohort);
    SyncAccess::SetTrackerSession(
        failed_request_sync, cohort.front());
    const auto request_failed{SyncAccess::ParkFailedPageRequest(
        failed_request_sync, start)};
    BOOST_CHECK(request_failed.release_tracker_session);
    BOOST_CHECK(!request_failed.advance_scope);
    BOOST_CHECK(!request_failed.tracker_session_active);
    BOOST_CHECK_EQUAL(request_failed.tracker_source, -1);
    BOOST_CHECK_EQUAL(request_failed.source_index, 0U);
    BOOST_CHECK_EQUAL(request_failed.session_admission_retries, 1U);
    BOOST_CHECK(request_failed.retry_not_before ==
                start + std::chrono::seconds{1});

    SyncAccess::SetTrackerSession(
        failed_request_sync, cohort.front());
    const auto request_failed_again{
        SyncAccess::ParkFailedPageRequest(
            failed_request_sync, request_failed.retry_not_before)};
    BOOST_CHECK(request_failed_again.release_tracker_session);
    BOOST_CHECK(request_failed_again.advance_scope);
    BOOST_CHECK(!request_failed_again.restart_state);
    BOOST_CHECK_EQUAL(request_failed_again.source_index, 1U);
    BOOST_CHECK_EQUAL(
        request_failed_again.session_admission_retries, 0U);

    SyncAccess::SetTrackerSession(
        failed_request_sync, cohort.back());
    const auto final_source_first{
        SyncAccess::ParkFailedPageRequest(
            failed_request_sync,
            request_failed.retry_not_before + std::chrono::seconds{1})};
    BOOST_CHECK(final_source_first.release_tracker_session);
    BOOST_CHECK(!final_source_first.advance_scope);
    SyncAccess::SetTrackerSession(
        failed_request_sync, cohort.back());
    const auto final_source_exhausted{
        SyncAccess::ParkFailedPageRequest(
            failed_request_sync, final_source_first.retry_not_before)};
    BOOST_CHECK(final_source_exhausted.release_tracker_session);
    BOOST_CHECK(final_source_exhausted.advance_scope);
    BOOST_CHECK(final_source_exhausted.restart_state);
    BOOST_CHECK(final_source_exhausted.temporarily_unavailable);

    failed_request_sync.Reset(
        /*fForce=*/true, /*fNotifyReset=*/false);
    BOOST_CHECK(SyncAccess::IsIdleAndEmpty(failed_request_sync));
}

BOOST_AUTO_TEST_CASE(governance_page_build_work_is_globally_bounded)
{
    GovernancePageBuildRateLimiter limiter;
    const auto start{std::chrono::seconds{100}};

    BOOST_REQUIRE(limiter.Begin(start));
    BOOST_REQUIRE(limiter.Charge(
        GovernancePageBuildRateLimiter::TOKEN_CAPACITY));
    BOOST_CHECK(!limiter.Begin(
        start + GovernancePageBuildRateLimiter::MIN_BUILD_INTERVAL));
    BOOST_CHECK(!limiter.Begin(start + std::chrono::seconds{1}));
    BOOST_REQUIRE(limiter.Begin(start + std::chrono::seconds{64}));

    GovernancePageBuildRateLimiter small;
    BOOST_REQUIRE(small.Begin(start));
    BOOST_REQUIRE(small.Charge(
        GovernancePageBuildRateLimiter::MINIMUM_BUILD_CHARGE));
    BOOST_CHECK(!small.Begin(
        start + GovernancePageBuildRateLimiter::MIN_BUILD_INTERVAL));
    BOOST_REQUIRE(small.Begin(start + std::chrono::seconds{1}));

    GovernancePageBuildRateLimiter oversized;
    BOOST_REQUIRE(oversized.Begin(start));
    BOOST_REQUIRE(oversized.Charge(
        GovernancePageBuildRateLimiter::TOKEN_CAPACITY + 1));
    BOOST_CHECK(!oversized.Begin(start));
    BOOST_CHECK(!oversized.Begin(start + std::chrono::seconds{1}));
    BOOST_CHECK(!oversized.Begin(start + std::chrono::seconds{64}));
    BOOST_REQUIRE(oversized.Begin(start + std::chrono::seconds{65}));

    GovernancePageBuildRateLimiter scalable;
    constexpr std::size_t large_charge{
        3 * GovernancePageBuildRateLimiter::TOKEN_CAPACITY};
    const auto full_refill{std::chrono::seconds{
        large_charge / GovernancePageBuildRateLimiter::REFILL_BYTES_PER_SECOND}};
    BOOST_REQUIRE(scalable.Begin(start));
    BOOST_REQUIRE(scalable.Charge(large_charge));
    BOOST_CHECK(!scalable.Charge(large_charge));
    BOOST_CHECK(!scalable.Begin(start + std::chrono::seconds{64}));
    BOOST_CHECK(!scalable.Begin(start + full_refill - std::chrono::microseconds{1}));
    BOOST_REQUIRE(scalable.Begin(start + full_refill));
    BOOST_REQUIRE(scalable.Charge(
        GovernancePageBuildRateLimiter::MINIMUM_BUILD_CHARGE));
    BOOST_CHECK(!scalable.Begin(start + full_refill +
                               GovernancePageBuildRateLimiter::MIN_BUILD_INTERVAL));
    BOOST_REQUIRE(scalable.Begin(start + full_refill + std::chrono::seconds{1}));
}

BOOST_AUTO_TEST_CASE(governance_page_payload_authorization_is_byte_bounded)
{
    GovernancePageServeRateLimiter relay_limiter;
    GovernancePageServeRateLimiter limiter;
    const auto start{std::chrono::seconds{200}};
    const uint64_t netgroup{17};

    // Ordinary relay credits use the same byte budget without first consuming
    // a page-request token.
    BOOST_REQUIRE(relay_limiter.ConsumePayloadBytes(
        2, {}, netgroup + 1, 1, start));

    using RequestResult = GovernancePageServeRateLimiter::RequestResult;
    BOOST_CHECK(limiter.Consume(1, {}, netgroup, start) ==
                RequestResult::ACCEPTED);
    BOOST_REQUIRE(limiter.ConsumePayloadBytes(
        1, {}, netgroup,
        GovernancePageServeRateLimiter::SOURCE_BYTE_CAPACITY, start));

    const auto half_second{start + std::chrono::milliseconds{500}};
    BOOST_CHECK(limiter.Consume(1, {}, netgroup, half_second) ==
                RequestResult::ACCEPTED);
    BOOST_CHECK(!limiter.ConsumePayloadBytes(
        1, {}, netgroup, 1, half_second));

    const auto one_second{start + std::chrono::seconds{1}};
    BOOST_CHECK(limiter.Consume(1, {}, netgroup, one_second) ==
                RequestResult::ACCEPTED);
    BOOST_REQUIRE(limiter.ConsumePayloadBytes(
        1, {}, netgroup,
        GovernancePageServeRateLimiter::SOURCE_BYTE_REFILL_PER_SECOND,
        one_second));
    BOOST_CHECK(!limiter.ConsumePayloadBytes(
        1, {}, netgroup,
        GovernancePageServeRateLimiter::SOURCE_BYTE_CAPACITY + 1,
        one_second));

    GovernancePageServeRateLimiter concurrent;
    const uint256 first_identity{uint256S("a001")};
    const uint256 second_identity{uint256S("a002")};
    const uint256 third_identity{uint256S("a003")};
    const uint256 fourth_identity{uint256S("a004")};
    BOOST_CHECK(concurrent.Consume(
                    10, first_identity, netgroup, start) ==
                RequestResult::ACCEPTED);
    BOOST_CHECK(concurrent.Consume(
                    11, second_identity, netgroup, start) ==
                RequestResult::GLOBAL_BUSY);
    BOOST_CHECK(concurrent.Consume(
                    12, third_identity, netgroup, start) ==
                RequestResult::GLOBAL_BUSY);
    BOOST_CHECK(concurrent.Consume(
                    11, second_identity, netgroup, start) ==
                RequestResult::GLOBAL_BUSY);
    BOOST_CHECK(concurrent.Consume(
                    11, second_identity, netgroup, start) ==
                RequestResult::SOURCE_LIMITED);
    BOOST_CHECK(concurrent.Consume(
                    12, third_identity, netgroup,
                    start + GovernancePageServeRateLimiter::
                                GLOBAL_MIN_INTERVAL) ==
                RequestResult::ACCEPTED);
    BOOST_CHECK(concurrent.Consume(
                    13, fourth_identity, netgroup,
                    start + 2 * GovernancePageServeRateLimiter::
                                    GLOBAL_MIN_INTERVAL) ==
                RequestResult::SOURCE_LIMITED);
    BOOST_CHECK(concurrent.Consume(
                    11, second_identity, netgroup, half_second) ==
                RequestResult::ACCEPTED);

    GovernancePageServeRateLimiter authenticated_bytes;
    const std::size_t half_source_bytes{
        GovernancePageServeRateLimiter::SOURCE_BYTE_CAPACITY / 2};
    BOOST_REQUIRE(authenticated_bytes.ConsumePayloadBytes(
        14, first_identity, netgroup, half_source_bytes, start));
    BOOST_REQUIRE(authenticated_bytes.ConsumePayloadBytes(
        15, second_identity, netgroup, half_source_bytes, start));
    BOOST_CHECK(!authenticated_bytes.ConsumePayloadBytes(
        16, third_identity, netgroup, 1, start));

    GovernancePageServeRateLimiter shared_netgroup;
    BOOST_CHECK(shared_netgroup.Consume(20, {}, netgroup, start) ==
                RequestResult::ACCEPTED);
    BOOST_CHECK(shared_netgroup.Consume(21, {}, netgroup, start) ==
                RequestResult::GLOBAL_BUSY);
    BOOST_CHECK(shared_netgroup.Consume(22, {}, netgroup, start) ==
                RequestResult::SOURCE_LIMITED);

    GovernancePageServeRateLimiter full_table;
    constexpr uint64_t target_netgroup{5000};
    BOOST_CHECK(full_table.Consume(
                    30, {}, target_netgroup, start) ==
                RequestResult::ACCEPTED);
    for (std::size_t i{0};
         i < GovernancePageServeRateLimiter::MAX_SOURCE_RECORDS - 1;
         ++i) {
        BOOST_CHECK(full_table.Consume(
                        static_cast<int64_t>(31 + i), {},
                        6000 + i, start) ==
                    RequestResult::GLOBAL_BUSY);
    }
    BOOST_CHECK(full_table.Consume(
                    30, {}, target_netgroup,
                    start + std::chrono::microseconds{1}) ==
                RequestResult::GLOBAL_BUSY);
    BOOST_CHECK(full_table.Consume(
                    2000, {}, 9000,
                    start + std::chrono::microseconds{2}) ==
                RequestResult::GLOBAL_BUSY);
    BOOST_CHECK(full_table.Consume(
                    30, {}, target_netgroup,
                    start + std::chrono::microseconds{3}) ==
                RequestResult::SOURCE_LIMITED);

    GovernancePageServeRateLimiter full_byte_table;
    BOOST_REQUIRE(full_byte_table.ConsumePayloadBytes(
        3000, {}, target_netgroup,
        GovernancePageServeRateLimiter::SOURCE_BYTE_CAPACITY, start));
    for (std::size_t i{0};
         i < GovernancePageServeRateLimiter::MAX_SOURCE_RECORDS - 1;
         ++i) {
        BOOST_REQUIRE(full_byte_table.ConsumePayloadBytes(
            static_cast<int64_t>(3001 + i), {}, 10000 + i, 1, start));
    }
    BOOST_CHECK(!full_byte_table.ConsumePayloadBytes(
        3000, {}, target_netgroup, 1,
        start + std::chrono::microseconds{1}));
    BOOST_REQUIRE(full_byte_table.ConsumePayloadBytes(
        5000, {}, 12000, 1,
        start + std::chrono::microseconds{2}));
    BOOST_CHECK(!full_byte_table.ConsumePayloadBytes(
        3000, {}, target_netgroup, 1,
        start + std::chrono::microseconds{3}));
}

BOOST_AUTO_TEST_CASE(
    governance_authority_delta_tracks_rotation_revocation_and_pose)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;

    uint256 tip_hash{InsecureRand256()};
    CBlockIndex tip;
    tip.nHeight = 101;
    tip.phashBlock = &tip_hash;

    const uint256 pro_tx_hash{InsecureRand256()};
    const COutPoint collateral{InsecureRand256(), 1};
    const auto make_list = [&](bool pose_banned, bool include_member) {
        CDeterministicMNList list{
            tip_hash, tip.nHeight, /*total_registered_count=*/1};
        if (!include_member) return list;

        auto state{std::make_shared<CDeterministicMNState>()};
        state->keyIDOwner.begin()[0] = 1;
        state->nRegisteredHeight = 1;
        if (pose_banned) state->BanIfNotBanned(tip.nHeight);
        auto member{std::make_shared<CDeterministicMN>(1)};
        member->proTxHash = pro_tx_hash;
        member->collateralOutpoint = collateral;
        member->pdmnState = std::move(state);
        list.AddMN(member, /*fBumpTotalCount=*/false);
        return list;
    };
    const auto make_snapshot = [&](uint32_t key_version, bool active) {
        llmq::pq::PQRegistrySnapshot snapshot;
        snapshot.height = tip.nHeight;
        snapshot.block_hash = tip_hash;
        auto state{
            llmq::pq::OperatorKeyState::ForOperator(pro_tx_hash)};
        state.has_global_key = 1;
        state.global_key_active = active ? 1 : 0;
        state.global_key.key_version = key_version;
        snapshot.operator_states.push_back(std::move(state));
        return snapshot;
    };

    std::string error;
    Access::AuthorityView initial;
    BOOST_REQUIRE(Access::BuildAuthorityView(
        tip, make_list(/*pose_banned=*/false, /*include_member=*/true),
        make_snapshot(/*key_version=*/1, /*active=*/true), initial,
        error));
    BOOST_REQUIRE_EQUAL(initial.size(), 1U);
    BOOST_CHECK(initial.at(collateral).first == pro_tx_hash);
    BOOST_CHECK_EQUAL(initial.at(collateral).second, 1U);

    Access::AuthorityView unchanged;
    BOOST_REQUIRE(Access::BuildAuthorityView(
        tip, make_list(false, true), make_snapshot(1, true), unchanged,
        error));
    BOOST_CHECK_EQUAL(
        Access::ChangedAuthorityCount(initial, unchanged), 0U);

    Access::AuthorityView rotated;
    BOOST_REQUIRE(Access::BuildAuthorityView(
        tip, make_list(false, true), make_snapshot(2, true), rotated,
        error));
    BOOST_CHECK_EQUAL(rotated.at(collateral).second, 2U);
    BOOST_CHECK_EQUAL(
        Access::ChangedAuthorityCount(initial, rotated), 1U);

    for (const auto& [list, snapshot] : {
             std::pair{make_list(false, true), make_snapshot(2, false)},
             std::pair{make_list(true, true), make_snapshot(2, true)},
             std::pair{make_list(false, false), make_snapshot(2, true)}}) {
        Access::AuthorityView removed;
        BOOST_REQUIRE(Access::BuildAuthorityView(
            tip, list, snapshot, removed, error));
        BOOST_CHECK(removed.empty());
        BOOST_CHECK_EQUAL(
            Access::ChangedAuthorityCount(initial, removed), 1U);
    }

    auto wrong_snapshot{make_snapshot(1, true)};
    wrong_snapshot.block_hash = InsecureRand256();
    Access::AuthorityView rejected;
    BOOST_CHECK(!Access::BuildAuthorityView(
        tip, make_list(false, true), wrong_snapshot, rejected, error));
    BOOST_CHECK(rejected.empty());
    BOOST_CHECK(error.find("exact tip") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(governance_delegated_authority_delta_tracks_voting_record)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    const uint256 tip_hash{uint256{201}};
    CBlockIndex tip;
    tip.nHeight = 101;
    tip.phashBlock = &tip_hash;
    const uint256 pro_tx_hash{uint256{202}};
    const COutPoint collateral{uint256{203}, 0};
    llmq::pq::PQRegistrySnapshot snapshot;
    snapshot.height = tip.nHeight;
    snapshot.block_hash = tip_hash;
    llmq::pq::VotingKeyRecord voting_key;
    voting_key.commitment[0] = 1;
    voting_key.key_version = 1;
    voting_key.activated_height = 100;
    const auto make_list = [&](const llmq::pq::VotingKeyRecord& key,
                               const uint256& identity) {
        CDeterministicMNList list{tip_hash, tip.nHeight, 1};
        auto state{std::make_shared<CDeterministicMNState>()};
        state->keyIDOwner.begin()[0] = 1;
        state->pqVotingKey = key;
        auto member{std::make_shared<CDeterministicMN>(1)};
        member->proTxHash = identity;
        member->collateralOutpoint = collateral;
        member->pdmnState = std::move(state);
        list.AddMN(member, false);
        return list;
    };
    const auto original{make_list(voting_key, pro_tx_hash)};
    BOOST_CHECK_EQUAL(Access::ChangedDelegatedAuthorityCount(
        tip, original, make_list(voting_key, pro_tx_hash), snapshot), 0U);
    auto rotated{voting_key};
    rotated.commitment[0] = 2;
    ++rotated.key_version;
    rotated.activated_height = 101;
    auto revoked{rotated};
    revoked.commitment = {};
    for (const auto& changed : {rotated, revoked, llmq::pq::VotingKeyRecord{}}) {
        BOOST_CHECK_EQUAL(Access::ChangedDelegatedAuthorityCount(
            tip, original, make_list(changed, pro_tx_hash), snapshot), 1U);
    }
    BOOST_CHECK_EQUAL(Access::ChangedDelegatedAuthorityCount(
        tip, original, make_list(voting_key, uint256{204}), snapshot), 1U);
}

BOOST_AUTO_TEST_CASE(
    governance_authority_maps_fail_closed_for_reindex_sentinel)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;

    uint256 tip_hash{InsecureRand256()};
    CBlockIndex tip;
    tip.nHeight = 1;
    tip.phashBlock = &tip_hash;
    llmq::pq::PQRegistrySnapshot registry_snapshot;
    registry_snapshot.height = tip.nHeight;
    registry_snapshot.block_hash = tip_hash;

    std::string error;
    Access::AuthorityView pq_authorities;
    BOOST_CHECK(!Access::BuildAuthorityView(
        tip, CDeterministicMNList{}, registry_snapshot, pq_authorities,
        error));
    BOOST_CHECK(pq_authorities.empty());
    BOOST_CHECK(error.find("exact tip") != std::string::npos);

    std::size_t delegated_authority_count{1};
    BOOST_CHECK(!Access::BuildDelegatedAuthorityView(
        tip, CDeterministicMNList{}, registry_snapshot,
        delegated_authority_count, error));
    BOOST_CHECK_EQUAL(delegated_authority_count, 0U);
    BOOST_CHECK(error.find("exact tip") != std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(
    governance_authority_reorg_requires_one_full_pass,
    TestChain100Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    BOOST_REQUIRE(governance != nullptr);

    uint256 parent_hash{InsecureRand256()};
    uint256 main_hash{InsecureRand256()};
    uint256 next_hash{InsecureRand256()};
    uint256 fork_hash{InsecureRand256()};
    CBlockIndex parent;
    parent.nHeight = 50;
    parent.phashBlock = &parent_hash;
    CBlockIndex main;
    main.nHeight = 51;
    main.pprev = &parent;
    main.phashBlock = &main_hash;
    CBlockIndex next;
    next.nHeight = 52;
    next.pprev = &main;
    next.phashBlock = &next_hash;
    CBlockIndex fork;
    fork.nHeight = 51;
    fork.pprev = &parent;
    fork.phashBlock = &fork_hash;

    const COutPoint collateral{InsecureRand256(), 0};
    const Access::AuthorityView authorities{
        {collateral, {InsecureRand256(), 1}}};

    Access::RememberAuthorityTip(*governance, parent, authorities);
    BOOST_CHECK(Access::IsRememberedTip(*governance, parent));
    BOOST_CHECK(Access::IsStraightExtension(*governance, main));

    Access::RememberAuthorityTip(*governance, main, authorities);
    BOOST_CHECK(Access::IsRememberedTip(*governance, main));
    BOOST_CHECK(Access::IsStraightExtension(*governance, next));
    BOOST_CHECK(!Access::IsStraightExtension(*governance, fork));

    // Recovery deliberately forces one full pass even on the next child.
    Access::RememberAuthorityTip(
        *governance, main, authorities, /*snapshot_valid=*/false);
    BOOST_CHECK(!Access::IsRememberedTip(*governance, main));
    BOOST_CHECK(!Access::IsStraightExtension(*governance, next));
}

// SYSCOIN BEGIN: exact governance authority snapshot cache coverage.
BOOST_FIXTURE_TEST_CASE(
    governance_authority_content_reuse_is_constant_time_and_branch_safe,
    TestChain100Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    BOOST_REQUIRE(governance != nullptr);
    CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE(tip->pprev != nullptr);

    const uint256 dmn_content_hash{InsecureRand256()};
    const uint256 registry_state_root{InsecureRand256()};
    BOOST_REQUIRE(!dmn_content_hash.IsNull());
    BOOST_REQUIRE(!registry_state_root.IsNull());
    Access::RememberAuthorityContent(
        *governance, *tip, dmn_content_hash, registry_state_root);
    governance->ObserveChainTip(tip);
    BOOST_REQUIRE(Access::PublishReadyForTip(*governance, *tip));

    const auto initial_context{
        Access::ValidationContextEpoch(*governance)};
    BOOST_REQUIRE(initial_context);
    const auto before{Access::AuthoritySnapshotStats(*governance)};
    BOOST_CHECK(Access::TryReuseAuthorityContent(
        *governance, *tip, dmn_content_hash, registry_state_root));
    BOOST_CHECK(Access::TryReuseAuthorityContent(
        *governance, *tip, dmn_content_hash, registry_state_root));
    const auto repeated{Access::AuthoritySnapshotStats(*governance)};
    BOOST_CHECK_EQUAL(repeated.builds, before.builds);
    BOOST_CHECK_EQUAL(repeated.reuses, before.reuses + 2);

    uint256 child_hash{InsecureRand256()};
    CBlockIndex child;
    child.nHeight = tip->nHeight + 1;
    child.pprev = tip;
    child.phashBlock = &child_hash;
    governance->ObserveChainTip(&child);
    BOOST_REQUIRE(Access::TryReuseAuthorityContent(
        *governance, child, dmn_content_hash, registry_state_root));
    BOOST_CHECK(Access::IsRememberedTip(*governance, child));
    BOOST_CHECK_EQUAL(governance->GetCachedBlockHeight(), child.nHeight);
    BOOST_REQUIRE(Access::ValidationContextEpoch(*governance));
    BOOST_CHECK_EQUAL(
        *Access::ValidationContextEpoch(*governance), *initial_context);

    // Crossing a trigger height keeps the immutable authority maps but must
    // invalidate queued validation/page contexts.
    uint256 trigger_hash{InsecureRand256()};
    Access::InsertFutureTriggerForVoting(
        *governance, trigger_hash, child.nHeight + 1);
    uint256 boundary_hash{InsecureRand256()};
    CBlockIndex boundary;
    boundary.nHeight = child.nHeight + 1;
    boundary.pprev = &child;
    boundary.phashBlock = &boundary_hash;
    governance->ObserveChainTip(&boundary);
    BOOST_REQUIRE(Access::TryReuseAuthorityContent(
        *governance, boundary, dmn_content_hash, registry_state_root));
    BOOST_REQUIRE(Access::ValidationContextEpoch(*governance));
    BOOST_CHECK_EQUAL(
        *Access::ValidationContextEpoch(*governance),
        *initial_context + 1);

    // Either authenticated content identity changing rejects the shortcut;
    // the caller consequently takes the normal one-scan rebuild path.
    uint256 changed_hash{InsecureRand256()};
    CBlockIndex changed;
    changed.nHeight = boundary.nHeight + 1;
    changed.pprev = &boundary;
    changed.phashBlock = &changed_hash;
    governance->ObserveChainTip(&changed);
    BOOST_CHECK(!Access::TryReuseAuthorityContent(
        *governance, changed, InsecureRand256(), registry_state_root));

    Access::RememberAuthorityContent(
        *governance, boundary, dmn_content_hash, registry_state_root);
    governance->ObserveChainTip(&boundary);
    BOOST_REQUIRE(Access::PublishReadyForTip(*governance, boundary));
    governance->ObserveChainTip(&changed);
    BOOST_CHECK(!Access::TryReuseAuthorityContent(
        *governance, changed, dmn_content_hash, InsecureRand256()));

    Access::RememberAuthorityContent(
        *governance, boundary, dmn_content_hash, registry_state_root);
    governance->ObserveChainTip(&boundary);
    BOOST_REQUIRE(Access::PublishReadyForTip(*governance, boundary));
    uint256 sibling_hash{InsecureRand256()};
    CBlockIndex sibling;
    sibling.nHeight = boundary.nHeight + 1;
    sibling.pprev = &boundary;
    sibling.phashBlock = &sibling_hash;
    governance->ObserveChainTip(&sibling);
    governance->ObserveChainTip(&boundary);
    // Observing another branch and returning A-B-A must not revive A's former
    // publication without the normal recovery rebuild.
    BOOST_CHECK(!Access::TryReuseAuthorityContent(
        *governance, boundary, dmn_content_hash, registry_state_root));

    // Nor may an unvalidated branch observation be skipped as A-B-C merely
    // because C happens to be another direct child of remembered A.
    uint256 alternate_hash{InsecureRand256()};
    CBlockIndex alternate;
    alternate.nHeight = sibling.nHeight;
    alternate.pprev = &boundary;
    alternate.phashBlock = &alternate_hash;
    governance->ObserveChainTip(&sibling);
    governance->ObserveChainTip(&alternate);
    BOOST_CHECK(!Access::TryReuseAuthorityContent(
        *governance, alternate, dmn_content_hash, registry_state_root));

    const auto invalidated{Access::AuthoritySnapshotStats(*governance)};
    BOOST_CHECK_EQUAL(invalidated.builds, before.builds);
    BOOST_CHECK_EQUAL(invalidated.reuses, repeated.reuses + 2);
}

BOOST_FIXTURE_TEST_CASE(governance_activation_blocks_unchanged_authority_reuse,
                        TestChain100Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    BOOST_REQUIRE(governance != nullptr);
    const auto* tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    BOOST_REQUIRE(tip != nullptr);
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreConsensus {
        Consensus::Params& consensus;
        const Consensus::Params saved;
        ~RestoreConsensus() { consensus = saved; }
    } restore{consensus, consensus};
    consensus.DIP0003Height = 1;
    consensus.nPQActivationHeight = tip->nHeight + 1;
    const uint256 dmn_hash{uint256{205}};
    const uint256 registry_root{uint256{206}};
    Access::RememberAuthorityContent(*governance, *tip, dmn_hash, registry_root);
    governance->ObserveChainTip(tip);
    BOOST_REQUIRE(Access::PublishReadyForTip(*governance, *tip));
    BOOST_REQUIRE(Access::TryReuseAuthorityContent(*governance, *tip, dmn_hash, registry_root));
    const uint256 child_hash{uint256{207}};
    CBlockIndex child;
    child.nHeight = tip->nHeight + 1;
    child.pprev = const_cast<CBlockIndex*>(tip);
    child.phashBlock = &child_hash;
    governance->ObserveChainTip(&child);
    BOOST_CHECK(!Access::TryReuseAuthorityContent(*governance, child, dmn_hash, registry_root));
    BOOST_CHECK(!Access::IsRememberedTip(*governance, child));
    governance->ObserveChainTip(tip);
}

// SYSCOIN: Share authenticated disk snapshots between vote-height and fresh
// template controls without bypassing the production governance rebuild.
static void CheckGovernanceFutureVotes(TestChain100Setup& fixture,
                                      bool check_templates,
                                      bool check_read_errors = false,
                                      bool check_signing_read_errors = false,
                                      bool check_mining_caches = false)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    using namespace llmq::pq;
    BOOST_REQUIRE(governance != nullptr);
    BOOST_REQUIRE(deterministicMNManager != nullptr);
    auto& chainman{*fixture.m_node.chainman};
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    constexpr int preparation_height{1295};
    // Templates need a real payment epoch as well as post-activation signing
    // heights. The original vote-height profile remains before epoch zero.
    const bool payment_epoch{check_templates || check_signing_read_errors || check_mining_caches};
    const int creator_height{payment_epoch ? 1446 : 1296};
    const int vote_height{payment_epoch ? 1448 : 1298};
    const int final_height{check_signing_read_errors ? 1452 : payment_epoch ? 1449 : 1299};
    std::vector<uint256> hashes(final_height + 1);
    std::vector<CBlockIndex> indices(final_height + 1);
    for (int height{0}; height <= final_height; ++height) {
        WriteLE32(hashes[height].begin(), 900'000 + height);
        indices[height].nHeight = height;
        indices[height].pprev = height == 0 ? nullptr : &indices[height - 1];
        indices[height].phashBlock = &hashes[height];
        indices[height].BuildSkip();
    }
    uint256 alternate_hash{uint256{160}};
    CBlockIndex alternate;
    alternate.nHeight = vote_height;
    alternate.pprev = &indices[vote_height - 1];
    alternate.phashBlock = &alternate_hash;
    alternate.BuildSkip();

    struct RestoreFixtureState {
        ChainstateManager& chainman;
        Consensus::Params& consensus;
        const Consensus::Params original_consensus;
        CBlockIndex* original_tip;
        const uint256 original_coins_tip;
        std::unique_ptr<CDeterministicMNManager> original_manager;
        ~RestoreFixtureState()
        {
            LOCK(::cs_main);
            governance->ObserveChainTip(nullptr);
            chainman.ActiveChain().SetTip(*original_tip);
            chainman.ActiveChainstate().CoinsTip().SetBestBlock(original_coins_tip);
            deterministicMNManager = std::move(original_manager);
            consensus = original_consensus;
        }
    } restore{chainman, consensus, consensus,
              WITH_LOCK(::cs_main, return chainman.ActiveTip()),
              WITH_LOCK(::cs_main, return chainman.ActiveChainstate().CoinsTip().GetBestBlock()),
              std::move(deterministicMNManager)};
    BOOST_REQUIRE(restore.original_tip != nullptr);
    if (check_mining_caches) {
        // The cache regression uses the normal assembler validity checks.
        // Its empty candidate needs a consistent header ancestry and parent
        // coins marker alongside the exact authenticated DMN/registry state.
        for (auto& index : indices) {
            index.nVersion = restore.original_tip->nVersion;
            index.nBits = restore.original_tip->nBits;
            index.nTime = restore.original_tip->nTime - final_height + index.nHeight;
        }
        LOCK(::cs_main);
        chainman.ActiveChainstate().CoinsTip().SetBestBlock(hashes[final_height]);
    }
    consensus.DIP0003Height = preparation_height - 1;
    consensus.DIP0003EnforcementHeight = preparation_height - 1;
    consensus.nPQPreparationHeight = preparation_height;
    consensus.nPQActivationHeight = creator_height;
    consensus.nPQChainLockEpochOrigin = 1440;
    consensus.nPQRegistrationCutoffBlocks = 144;
    consensus.nPQFutureHorizonEpochs = 8;
    consensus.nGovernanceMinQuorum = 1;
    PQRegistryConfig registry_config;
    BOOST_REQUIRE(GetPQRegistryConfig(consensus, registry_config) ==
                  PQRegistryDeploymentResult::VALID);

    const uint256 pro_tx_hash{uint256{161}};
    const COutPoint collateral{uint256{162}, 0};
    std::shared_ptr<LocalOperatorKeyManager> signing_keys;
    if (check_signing_read_errors || check_mining_caches) {
        slhdsa::KeyGenerationSeed key_seed{};
        key_seed[0] = 0x75;
        auto global_key{slhdsa::GenerateSecretKey(key_seed)};
        BOOST_REQUIRE(global_key);
        ChainLockMasterSeed master_seed{};
        master_seed[0] = 0x76;
        signing_keys = std::make_shared<LocalOperatorKeyManager>(
            std::move(*global_key), std::move(master_seed));
        BOOST_REQUIRE(signing_keys->IsValid());
    }
    auto member{std::make_shared<CDeterministicMN>(1)};
    member->proTxHash = pro_tx_hash;
    member->collateralOutpoint = collateral;
    auto member_state{std::make_shared<CDeterministicMNState>()};
    member_state->keyIDOwner = fixture.coinbaseKey.GetPubKey().GetID();
    member_state->keyIDVoting = fixture.coinbaseKey.GetPubKey().GetID();
    BOOST_REQUIRE(member_state->pqOwnerKey.UpdateCommitment(GlobalPublicKey{2}, preparation_height));
    if (payment_epoch) {
        member_state->scriptPayout = GetScriptForDestination(
            WitnessV0KeyHash(fixture.coinbaseKey.GetPubKey()));
        // Payment eligibility also requires an enrolled voting delegate.
        BOOST_REQUIRE(member_state->pqVotingKey.UpdateCommitment(GlobalPublicKey{3}, preparation_height));
    }
    member_state->nRegisteredHeight = preparation_height - 1;
    // SYSCOIN: model collateral created with registration, as BuildNewList
    // does for an internal collateral. The default -1 is not a payable MN.
    member_state->nCollateralHeight = preparation_height - 1;
    member->pdmnState = std::move(member_state);

    OperatorKeyState operator_state{OperatorKeyState::ForOperator(pro_tx_hash)};
    const auto initial_schedule{DeriveOperatorKeyScheduleView(
        registry_config.schedule, preparation_height,
        registry_config.registration_cutoff_blocks,
        registry_config.future_horizon_epochs)};
    BOOST_REQUIRE(initial_schedule);
    operator_state.schedule_initialized = 1;
    operator_state.schedule = OperatorKeyScheduleState::FromView(*initial_schedule);
    operator_state.has_global_key = 1;
    operator_state.global_key_active = 1;
    operator_state.global_key.key_version = 1;
    operator_state.global_key.public_key[0] = 1;
    if (signing_keys) {
        operator_state.global_key.public_key = signing_keys->GetGlobalPublicKey();
    }
    operator_state.global_key.activated_height = preparation_height;
    operator_state.global_key.child_key_commitment.generation = 1;
    operator_state.global_key.child_key_commitment.first_epoch = 0;
    const auto tree_id{GetChildKeyTreeId(
        consensus.hashGenesisBlock, pro_tx_hash,
        operator_state.global_key.child_key_commitment.generation,
        operator_state.global_key.child_key_commitment.first_epoch)};
    BOOST_REQUIRE(tree_id);
    operator_state.global_key.child_key_commitment.tree_id = *tree_id;
    operator_state.global_key.child_key_commitment.root = uint256{164};
    BOOST_REQUIRE(operator_state.IsStructurallyValid());

    const DBParams dmn_db_params{
        .path = fixture.m_path_root / "governance_future_votes_evodb",
        .cache_bytes = 1 << 20,
        .memory_only = false,
        .wipe_data = false,
    };
    DBParams registry_db_params{dmn_db_params};
    registry_db_params.path =
        fixture.m_path_root / "governance_future_votes_evodb_pq_registry";
    registry_db_params.cache_bytes /= 2;
    std::vector<uint256> registry_roots(final_height + 1);
    const auto empty_root{
        PQRegistrySnapshot{}.RecomputeConsensusStateRoot(
            consensus.hashGenesisBlock)};
    BOOST_REQUIRE(empty_root);
    registry_roots[preparation_height - 1] = *empty_root;
    {
        // Seed ordinary authenticated registry records through the existing
        // persistence seam, then let the production deterministic manager
        // reopen and authenticate them during RevalidatePQGovernance.
        PQRegistryManager writer{
            registry_db_params, consensus.hashGenesisBlock, registry_config,
            evo::MakeAuxiliaryHistoryGCDeployment(consensus).configuration_id};
        std::optional<OperatorKeyState> previous_state;
        for (int height{preparation_height}; height <= final_height; ++height) {
            const auto schedule{DeriveOperatorKeyScheduleView(
                registry_config.schedule, height,
                registry_config.registration_cutoff_blocks,
                registry_config.future_horizon_epochs)};
            BOOST_REQUIRE(schedule);
            BOOST_REQUIRE(operator_state.Advance(*schedule) ==
                          OperatorKeyStateResult::OK);
            PQRegistrySnapshot snapshot;
            snapshot.operator_states.push_back(operator_state);
            const auto root{snapshot.RecomputeConsensusStateRoot(
                consensus.hashGenesisBlock)};
            BOOST_REQUIRE(root);
            registry_roots[height] = *root;
            PQRegistryDiskSnapshot disk;
            disk.is_checkpoint = height == preparation_height;
            disk.height = height;
            disk.block_hash = hashes[height];
            disk.previous_block_hash = hashes[height - 1];
            disk.previous_consensus_state_root = registry_roots[height - 1];
            if (!previous_state || *previous_state != operator_state) {
                disk.operator_states.push_back(operator_state);
            }
            if (disk.is_checkpoint != 0) {
                disk.checkpoint_operator_states.push_back(operator_state);
            }
            disk.consensus_state_root = *root;
            BOOST_REQUIRE(writer.WriteExactSnapshotForTesting(
                disk.block_hash, disk));
            previous_state = operator_state;
        }
        PQRegistryDiskSnapshot alternate_disk;
        alternate_disk.height = alternate.nHeight;
        alternate_disk.block_hash = alternate.GetBlockHash();
        alternate_disk.previous_block_hash = alternate.pprev->GetBlockHash();
        alternate_disk.previous_consensus_state_root =
            registry_roots[vote_height - 1];
        alternate_disk.consensus_state_root = registry_roots[vote_height];
        BOOST_REQUIRE(writer.WriteExactSnapshotForTesting(
            alternate_disk.block_hash, alternate_disk));
    }
    BOOST_REQUIRE(registry_roots[creator_height] == registry_roots[final_height]);
    deterministicMNManager =
        std::make_unique<CDeterministicMNManager>(dmn_db_params);
    const auto seed_member = [&](const CBlockIndex& tip) {
        CDeterministicMNList list{tip.GetBlockHash(), tip.nHeight, 1};
        list.AddMN(member, /*fBumpTotalCount=*/false);
        deterministicMNManager->m_evoDb->WriteCache(tip.GetBlockHash(), list);
    };
    for (int height{creator_height}; height <= final_height; ++height) {
        seed_member(indices[height]);
    }
    seed_member(alternate);

    int previous_superblock{0};
    int event_height{0};
    CSuperblock::GetNearestSuperblocksHeights(
        final_height, previous_superblock, event_height);
    BOOST_REQUIRE_GT(event_height, final_height);
    const auto encoded_authorization = [&](const CBlockIndex& signing_block) {
        GovernanceAuthorization authorization;
        authorization.signed_height = signing_block.nHeight;
        authorization.signed_block_hash = signing_block.GetBlockHash();
        authorization.pro_tx_hash = pro_tx_hash;
        authorization.global_key_version = 1;
        authorization.signature[0] = 1;
        std::vector<unsigned char> encoded;
        BOOST_REQUIRE(EncodeGovernanceAuthorization(authorization, encoded));
        return encoded;
    };
    const auto signed_authorization = [&](const CBlockIndex& signing_block,
                                          const uint256& signature_hash,
                                          GovernanceAuthPurpose purpose) {
        BOOST_REQUIRE(signing_keys);
        GovernanceAuthorization authorization;
        authorization.signed_height = signing_block.nHeight;
        authorization.signed_block_hash = signing_block.GetBlockHash();
        authorization.pro_tx_hash = pro_tx_hash;
        authorization.global_key_version = 1;
        const auto digest{GetGovernanceAuthorizationHash(
            consensus.hashGenesisBlock, operator_state.global_key,
            authorization, purpose, signature_hash)};
        BOOST_REQUIRE(digest);
        BOOST_REQUIRE(purpose == GovernanceAuthPurpose::TRIGGER
            ? signing_keys->SignGovernanceTrigger(*digest, authorization.signature)
            : signing_keys->SignGovernanceVote(*digest, authorization.signature));
        std::vector<unsigned char> encoded;
        BOOST_REQUIRE(EncodeGovernanceAuthorization(authorization, encoded));
        return encoded;
    };
    const auto insert_admitted_trigger = [&](int signed_height,
                                             uint256 proposal_hash) {
        std::vector<CGovernancePayment> payments;
        payments.emplace_back(
            PKHash(fixture.coinbaseKey.GetPubKey()), COIN, proposal_hash);
        CSuperblock schedule{event_height, std::move(payments)};
        CGovernanceObject trigger{
            uint256{}, /*revision=*/1,
            GetTime<std::chrono::seconds>().count(), uint256{},
            schedule.GetHexStrData()};
        trigger.SetMasternodeOutpoint(collateral);
        Governance::Object wire{trigger.Object()};
        wire.masternodeOutpoint = collateral;
        wire.vchSig = check_mining_caches
            ? signed_authorization(indices[signed_height], trigger.GetSignatureHash(),
                                   GovernanceAuthPurpose::TRIGGER)
            : encoded_authorization(indices[signed_height]);
        CDataStream stream{SER_NETWORK, PROTOCOL_VERSION};
        stream << wire;
        CGovernanceObject decoded;
        stream >> decoded;
        return Access::InsertObject(*governance, std::move(decoded));
    };
    const uint256 trigger_hash{
        insert_admitted_trigger(creator_height, uint256{165})};
    if (check_mining_caches) {
        BOOST_REQUIRE(fixture.m_node.mempool);
        BOOST_REQUIRE(fixture.m_node.connman);
        auto& mempool{*fixture.m_node.mempool};
        const auto& tip{indices[final_height]};
        BOOST_REQUIRE_EQUAL(event_height, final_height + 1);
        BOOST_REQUIRE(AreSuperblocksEnabled());
        Access::SetInitialized(*governance, true);
        governance->ObserveChainTip(nullptr);
        {
            LOCK(::cs_main);
            chainman.ActiveChain().SetTip(indices[final_height]);
        }
        if (chainman.IsInitialBlockDownload()) {
            static_cast<TestChainstateManager&>(chainman).JumpOutOfIbd();
        }
        masternodeSync.SetSyncMode(MASTERNODE_SYNC_FINISHED);
        BOOST_REQUIRE(governance->RevalidatePQGovernance(tip));
        BOOST_REQUIRE(governance->IsReadyForTip(&tip));
        BOOST_REQUIRE(CSuperblockManager::GetSuperblockTriggerState(
            event_height, &tip) == SuperblockTriggerState::NOT_TRIGGERED);
        const auto trigger{WITH_LOCK(governance->cs,
            return *governance->FindConstGovernanceObject(trigger_hash))};
        std::string authorization_error;
        BOOST_REQUIRE(trigger.CheckPQSignature(tip,
            deterministicMNManager->GetListForBlock(&tip), authorization_error) ==
            GovernanceAuthResult::VALID);

        const CScript payout{GetScriptForDestination(PKHash(fixture.coinbaseKey.GetPubKey()))};
        const CTxOut payment{COIN, payout};
        const std::array<CScript, 2> miner_scripts{
            CScript{} << OP_TRUE, CScript{} << OP_TRUE << OP_TRUE};
        auxpow_tests::AuxpowMinerForTest miner;
        const auto aux_block = [&](std::size_t script_index) {
            uint256 target;
            LOCK(miner.cs);
            return miner.getCurrentBlock(chainman, mempool,
                miner_scripts[script_index], target);
        };
        const auto block_bytes = [](const CBlock& block) {
            // Advertised AuxPoW work has the version bit but no proof until
            // submission. Preserve every stored wire field without invoking
            // CBlockHeader's serializer, which requires a completed proof.
            BOOST_REQUIRE(block.auxpow == nullptr);
            CDataStream stream{SER_NETWORK, PROTOCOL_VERSION};
            stream << static_cast<const CPureBlockHeader&>(block)
                   << block.vtx << block.vchNEVMBlockData;
            return std::vector<std::byte>{stream.begin(), stream.end()};
        };
        const auto get_template = [&](const std::optional<std::string>& longpoll = std::nullopt) {
            node::JSONRPCRequest request;
            request.context = &fixture.m_node;
            request.strMethod = "getblocktemplate";
            request.params = UniValue{UniValue::VARR};
            UniValue options{UniValue::VOBJ};
            UniValue rules{UniValue::VARR};
            rules.push_back("segwit");
            options.pushKV("rules", rules);
            if (longpoll) options.pushKV("longpollid", *longpoll);
            request.params.push_back(options);
            return tableRPC.execute(request);
        };
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        std::atomic<unsigned> assemblies{0};
        DebugLogHelper count_assemblies{"CreateNewBlock(): block weight", [&](const std::string* line) {
            if (line) ++assemblies;
            return false;
        }};
        const auto transaction_updates{mempool.GetTransactionsUpdated()};
        const auto template_time{GetTime()};
        const auto check_unchanged_inputs = [&] {
            BOOST_CHECK(WITH_LOCK(::cs_main, return chainman.ActiveTip()) == &tip);
            BOOST_CHECK_EQUAL(mempool.GetTransactionsUpdated(), transaction_updates);
            BOOST_CHECK_EQUAL(GetTime(), template_time);
        };
        const auto check_gbt_payment = [&](const UniValue& result, bool funded) {
            BOOST_CHECK_EQUAL(result["previousblockhash"].get_str(), tip.GetBlockHash().GetHex());
            const auto& payments{result["superblock"].get_array()};
            BOOST_REQUIRE_EQUAL(payments.size(), funded ? 1U : 0U);
            if (funded) {
                BOOST_CHECK_EQUAL(payments[0]["script"].get_str(), HexStr(payout));
                BOOST_CHECK_EQUAL(payments[0]["amount"].getInt<int64_t>(), COIN);
            }
        };
        const auto initial_gbt{get_template()};
        check_gbt_payment(initial_gbt, false);
        std::array<const CBlock*, 2> old_blocks{};
        std::array<std::vector<std::byte>, 2> old_bytes;
        std::array<uint256, 2> old_hashes;
        for (std::size_t i{0}; i < old_blocks.size(); ++i) {
            old_blocks[i] = aux_block(i);
            BOOST_REQUIRE(old_blocks[i]);
            BOOST_CHECK_EQUAL(std::count(old_blocks[i]->vtx[0]->vout.begin(),
                                        old_blocks[i]->vtx[0]->vout.end(), payment), 0);
            old_hashes[i] = old_blocks[i]->GetHash();
            old_bytes[i] = block_bytes(*old_blocks[i]);
        }
        BOOST_REQUIRE_EQUAL(assemblies.load(), 3U);
        BOOST_CHECK_EQUAL(get_template().write(), initial_gbt.write());
        for (std::size_t i{0}; i < old_blocks.size(); ++i) BOOST_CHECK(aux_block(i) == old_blocks[i]);
        BOOST_CHECK_EQUAL(assemblies.load(), 3U);

        const auto make_vote = [&](vote_signal_enum_t signal) {
            CGovernanceVote vote{collateral, trigger_hash, signal, VOTE_OUTCOME_YES};
            vote.SetSignature(signed_authorization(indices[vote_height],
                vote.GetSignatureHash(), GovernanceAuthPurpose::TRIGGER_VOTE));
            return vote;
        };
        const auto funding_vote{make_vote(VOTE_SIGNAL_FUNDING)};
        const auto unchanged_payment_vote{make_vote(VOTE_SIGNAL_VALID)};
        const auto admit = [&](const CGovernanceVote& vote) {
            CGovernanceException exception;
            BOOST_REQUIRE_MESSAGE(Access::ProcessVote(*governance, vote, exception,
                *fixture.m_node.connman), exception.what());
            const auto retained{Access::RetainedVote(*governance, trigger_hash, vote.GetHash())};
            BOOST_REQUIRE(retained);
            BOOST_CHECK(retained->HasSameWireEncoding(vote));
        };

        // The existing longpoll id must observe a payment change without a
        // block/mempool notification. Cleanup alone changes g_best_block so
        // a failed wake assertion cannot leave a blocked worker behind.
        struct LongpollCleanup {
            const uint256 original_best{WITH_LOCK(g_best_block_mutex, return g_best_block)};
            const bool original_running{IsRPCRunning()};
            std::future<UniValue> pending;
            ~LongpollCleanup()
            {
                if (pending.valid()) {
                    WITH_LOCK(g_best_block_mutex, g_best_block.SetNull());
                    g_best_block_cv.notify_all();
                    pending.wait();
                }
                WITH_LOCK(g_best_block_mutex, g_best_block = original_best);
                if (!original_running) InterruptRPC();
            }
        } longpoll;
        if (!longpoll.original_running) StartRPC();
        WITH_LOCK(g_best_block_mutex, g_best_block = tip.GetBlockHash());
        longpoll.pending = std::async(std::launch::async, [&] {
            return get_template(initial_gbt["longpollid"].get_str());
        });
        BOOST_REQUIRE(longpoll.pending.wait_for(std::chrono::milliseconds{100}) ==
                      std::future_status::timeout);
        admit(funding_vote);
        check_unchanged_inputs();
        BOOST_REQUIRE(longpoll.pending.wait_for(std::chrono::seconds{10}) ==
                      std::future_status::ready);
        const auto funded_gbt{longpoll.pending.get()};
        check_gbt_payment(funded_gbt, true);
        BOOST_CHECK_EQUAL(assemblies.load(), 4U);
        // A client may start longpoll only after the vote was admitted. Its
        // old id must still name the old payment decision, rather than take
        // a fresh baseline and wait for another change.
        longpoll.pending = std::async(std::launch::async, [&] {
            return get_template(initial_gbt["longpollid"].get_str());
        });
        BOOST_REQUIRE(longpoll.pending.wait_for(std::chrono::seconds{10}) ==
                      std::future_status::ready);
        BOOST_CHECK_EQUAL(longpoll.pending.get().write(), funded_gbt.write());
        BOOST_CHECK_EQUAL(assemblies.load(), 4U);
        BOOST_CHECK_EQUAL(get_template().write(), funded_gbt.write());
        std::array<const CBlock*, 2> funded_blocks{};
        for (std::size_t i{0}; i < funded_blocks.size(); ++i) {
            funded_blocks[i] = aux_block(i);
            BOOST_REQUIRE(funded_blocks[i]);
            BOOST_CHECK(funded_blocks[i] != old_blocks[i]);
            BOOST_CHECK(funded_blocks[i]->GetHash() != old_hashes[i]);
            BOOST_CHECK_EQUAL(std::count(funded_blocks[i]->vtx[0]->vout.begin(),
                                        funded_blocks[i]->vtx[0]->vout.end(), payment), 1);
        }
        BOOST_CHECK_EQUAL(assemblies.load(), 6U);
        longpoll.pending = std::async(std::launch::async, [&] {
            try {
                return get_template(funded_gbt["longpollid"].get_str());
            } catch (const UniValue& error) {
                // Finish exception teardown on this worker before publishing
                // its copied error value for the main thread to inspect.
                return error;
            }
        });
        BOOST_REQUIRE(longpoll.pending.wait_for(std::chrono::milliseconds{100}) ==
                      std::future_status::timeout);
        admit(unchanged_payment_vote);
        check_unchanged_inputs();
        check_gbt_payment(get_template(), true);
        for (std::size_t i{0}; i < funded_blocks.size(); ++i) BOOST_CHECK(aux_block(i) == funded_blocks[i]);
        BOOST_CHECK_EQUAL(assemblies.load(), 6U);
        BOOST_REQUIRE(longpoll.pending.wait_for(std::chrono::milliseconds{1200}) ==
                      std::future_status::timeout);

        {
            struct RestoreInitialization {
                ~RestoreInitialization() { Access::SetInitialized(*governance, true); }
            } restore_initialization;
            Access::SetInitialized(*governance, false);
            governance->ObserveChainTip(nullptr);
            const auto unavailable = [](const UniValue& error) {
                return error["message"].get_str().find("unavailable") != std::string::npos;
            };
            BOOST_REQUIRE(longpoll.pending.wait_for(std::chrono::seconds{10}) ==
                          std::future_status::ready);
            BOOST_CHECK(unavailable(longpoll.pending.get()));
            BOOST_CHECK_EXCEPTION(get_template(), UniValue, unavailable);
            for (std::size_t i{0}; i < funded_blocks.size(); ++i) {
                BOOST_CHECK_EXCEPTION(aux_block(i), UniValue, unavailable);
            }
            BOOST_CHECK_EQUAL(assemblies.load(), 6U);
        }
        check_gbt_payment(get_template(), true);
        for (std::size_t i{0}; i < funded_blocks.size(); ++i) {
            BOOST_CHECK(aux_block(i) == funded_blocks[i]);
            LOCK(miner.cs);
            BOOST_CHECK(miner.lookupSavedBlock(old_hashes[i].GetHex()) == old_blocks[i]);
            BOOST_CHECK(block_bytes(*old_blocks[i]) == old_bytes[i]);
        }
        BOOST_CHECK_EQUAL(assemblies.load(), 6U);
        check_unchanged_inputs();
        return;
    }
    CGovernanceVote vote{
        collateral, trigger_hash, VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    vote.SetTime(100);
    vote.SetSignature(encoded_authorization(indices[vote_height]));
    Access::InsertRetainedVoteForSerializationTest(*governance, trigger_hash, vote);
    Access::SetReady(*governance, true);
    governance->ObserveChainTip(nullptr);
    const uint64_t retained_bytes{Access::PersistedVoteBytes(*governance)};
    BOOST_REQUIRE_GT(retained_bytes, 0U);
    const auto revalidate_at = [&](CBlockIndex& tip) {
        {
            LOCK(::cs_main);
            chainman.ActiveChain().SetTip(tip);
        }
        BOOST_REQUIRE(governance->RevalidatePQGovernance(tip));
        BOOST_REQUIRE(governance->IsReady());
    };
    const auto check_vote = [&](const CGovernanceVote* expected) {
        BOOST_CHECK_EQUAL(governance->HaveVoteForHash(vote.GetHash()),
                          expected != nullptr);
        CDataStream wire{SER_NETWORK, PROTOCOL_VERSION};
        BOOST_CHECK_EQUAL(governance->SerializeVoteForHash(vote.GetHash(), wire),
                          expected != nullptr);
        if (expected != nullptr) {
            CGovernanceVote decoded;
            wire >> decoded;
            BOOST_CHECK(decoded.HasSameWireEncoding(*expected));
        }
        BOOST_CHECK(wire.empty());
        CGovernancePageRequest request;
        request.nonce = 1;
        request.scope_hash = trigger_hash;
        const auto page{governance->BuildGovernancePage(request)};
        BOOST_REQUIRE(page);
        BOOST_REQUIRE_EQUAL(page->response.status, GOVERNANCE_PAGE_OK);
        BOOST_CHECK_EQUAL(page->response.total_count,
                          expected != nullptr ? 1U : 0U);
        LOCK(governance->cs);
        const auto* object{governance->FindConstGovernanceObject(trigger_hash)};
        BOOST_REQUIRE(object != nullptr);
        BOOST_CHECK_EQUAL(object->GetAbsoluteYesCount(VOTE_SIGNAL_FUNDING),
                          expected != nullptr ? 1 : 0);
    };

    revalidate_at(indices[final_height]);
    check_vote(&vote);
    if (check_signing_read_errors) {
        BOOST_REQUIRE(fixture.m_node.connman);
        BOOST_REQUIRE(fixture.m_node.peerman);
        auto& connman{*fixture.m_node.connman};
        auto& peerman{*fixture.m_node.peerman};
        const CBlockIndex& signing_tip{indices[final_height - 6]};
        BOOST_REQUIRE_EQUAL(signing_tip.nHeight, creator_height);
        struct RestoreActiveIdentity {
            bool original_mode;
            CActiveMasternodeInfo original;
            ~RestoreActiveIdentity()
            {
                LOCK(activeMasternodeInfoCs);
                const auto next_generation{activeMasternodeInfo.identityGeneration + 1};
                activeMasternodeInfo = std::move(original);
                activeMasternodeInfo.identityGeneration = next_generation;
                fMasternodeMode = original_mode;
            }
        } restore_identity{fMasternodeMode, WITH_LOCK(activeMasternodeInfoCs,
            return std::move(activeMasternodeInfo))};
        {
            LOCK(activeMasternodeInfoCs);
            activeMasternodeInfo = {};
            activeMasternodeInfo.operatorKeyManager = signing_keys;
            activeMasternodeInfo.proTxHash = pro_tx_hash;
            activeMasternodeInfo.globalKeyVersion = 1;
            activeMasternodeInfo.outpoint = collateral;
            activeMasternodeInfo.identityGeneration =
                restore_identity.original.identityGeneration + 1;
            fMasternodeMode = true;
        }
        const auto identity_generation{WITH_LOCK(activeMasternodeInfoCs,
            return activeMasternodeInfo.identityGeneration)};
        const auto ready_epoch{Access::ValidationContextEpoch(*governance)};
        BOOST_REQUIRE(ready_epoch);
        const auto check_current_authority = [&] {
            BOOST_CHECK(governance->IsReadyForTip(&indices[final_height]));
            BOOST_CHECK(Access::ValidationContextEpoch(*governance) == ready_epoch);
            uint256 identity;
            uint32_t version{0};
            GlobalPublicKey public_key{};
            CService service;
            BOOST_REQUIRE(GetActiveMasternodeIdentity(
                identity, version, public_key, service));
            BOOST_CHECK(identity == pro_tx_hash);
            BOOST_CHECK_EQUAL(version, 1U);
            BOOST_CHECK(public_key == signing_keys->GetGlobalPublicKey());
            LOCK(activeMasternodeInfoCs);
            BOOST_CHECK_EQUAL(activeMasternodeInfo.identityGeneration,
                              identity_generation);
        };
        const auto fail_registry = [&] {
            llmq::pq::test::PQRegistryReadErrorTestAccess::FailNextRead(
                *deterministicMNManager);
        };
        const auto fail_dmn = [&] {
            deterministicMNManager->m_evoDb->EraseCache(uint256{});
            deterministicMNManager->m_evoDb->FailNextFlushBatchForTesting();
        };
        const std::size_t original_objects{Access::ObjectCount(*governance)};
        const auto check_retained = [&] {
            BOOST_CHECK(governance->HaveObjectForHash(trigger_hash));
            BOOST_CHECK(Access::ObjectHasVote(*governance, trigger_hash, vote.GetHash()));
            const auto retained{Access::RetainedVote(
                *governance, trigger_hash, vote.GetHash())};
            BOOST_REQUIRE(retained);
            BOOST_CHECK(retained->HasSameWireEncoding(vote));
            check_current_authority();
        };

        // Readiness authenticates height 1452. Both fresh signing callers
        // must independently refuse a local read failure at height 1446.
        CGovernanceObject unsigned_trigger{
            uint256{}, 1, GetTime<std::chrono::seconds>().count(), uint256{},
            "7b2274797065223a317d"};
        unsigned_trigger.SetMasternodeOutpoint(collateral);
        fail_registry();
        bool signed_object{true};
        BOOST_CHECK_NO_THROW(signed_object = unsigned_trigger.SignPQ(
            signing_tip, pro_tx_hash, 1));
        BOOST_CHECK(!signed_object);
        BOOST_CHECK(unsigned_trigger.Object().vchSig.empty());
        CGovernanceVote unsigned_vote{
            collateral, trigger_hash, VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_NO};
        fail_registry();
        bool signed_vote{true};
        BOOST_CHECK_NO_THROW(signed_vote = unsigned_vote.SignPQ(
            signing_tip, pro_tx_hash, 1, GovernanceAuthPurpose::TRIGGER_VOTE));
        BOOST_CHECK(!signed_vote);
        BOOST_CHECK_EQUAL(unsigned_vote.GetSignatureSize(), 0U);
        BOOST_CHECK_EQUAL(Access::ObjectCount(*governance), original_objects);
        BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), retained_bytes);
        check_retained();

        // Warm only current payment eligibility so the injected registry
        // failure belongs to trigger signing, after automatic payee selection.
        CDeterministicMNCPtr payee;
        BOOST_REQUIRE(deterministicMNManager->GetMNPayeeForBlock(
            &indices[final_height], payee));
        BOOST_REQUIRE(payee);
        BOOST_REQUIRE(payee->proTxHash == pro_tx_hash);
        std::vector<CGovernancePayment> new_payments;
        new_payments.emplace_back(
            PKHash(fixture.coinbaseKey.GetPubKey()), COIN, uint256{167});
        CSuperblock candidate{event_height, std::move(new_payments)};
        fail_registry();
        bool created{true};
        {
            ASSERT_DEBUG_LOG("failed to sign PQ trigger");
            BOOST_CHECK_NO_THROW(created = Access::CreateTrigger(
                *governance, candidate, indices[final_height], peerman).has_value());
        }
        BOOST_CHECK(!created);
        BOOST_CHECK_EQUAL(Access::ObjectCount(*governance), original_objects);
        BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), retained_bytes);
        check_retained();

        // Reuse the admitted creator-envelope fixture for a new future
        // trigger; only its fresh funding vote is signed and admitted below.
        const uint256 candidate_hash{
            insert_admitted_trigger(creator_height, uint256{168})};
        governance->ObserveChainTip(nullptr);
        revalidate_at(indices[final_height]);
        const auto candidate_object{WITH_LOCK(governance->cs,
            return *governance->FindConstGovernanceObject(candidate_hash))};
        const auto signing_ready_epoch{Access::ValidationContextEpoch(*governance)};
        const auto check_signing_failure = [&] {
            BOOST_CHECK(!Access::VotedFundingYesTrigger(*governance));
            BOOST_CHECK_EQUAL(governance->GetVoteCount(), 1);
            BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), retained_bytes);
            BOOST_CHECK(governance->GetCurrentVotes(candidate_hash, collateral).empty());
            BOOST_CHECK(governance->IsReadyForTip(&indices[final_height]));
            BOOST_CHECK(Access::ValidationContextEpoch(*governance) == signing_ready_epoch);
            BOOST_CHECK(Access::ObjectHasVote(*governance, trigger_hash, vote.GetHash()));
            check_vote(&vote);
            LOCK(activeMasternodeInfoCs);
            BOOST_CHECK_EQUAL(activeMasternodeInfo.identityGeneration,
                              identity_generation);
        };
        for (const bool registry_failure : {true, false}) {
            BOOST_TEST_CONTEXT("historical registry failure=" << registry_failure) {
                if (registry_failure) fail_registry();
                else fail_dmn();
                BOOST_CHECK_NO_THROW(Access::VoteTriggers(
                    *governance, candidate_object, connman, peerman));
                check_signing_failure();
            }
        }

        // The real tip callback can still authenticate its current roster
        // while the distinct historical roster is unavailable. It must reach
        // the maintenance tail without admitting any automatic NO votes.
        deterministicMNManager->m_evoDb->EraseCache(signing_tip.GetBlockHash());
        {
            ASSERT_DEBUG_LOG("UpdatedBlockTip -- nCachedBlockHeight:");
            BOOST_CHECK_NO_THROW(governance->UpdatedBlockTip(
                &indices[final_height], connman, peerman));
        }
        check_signing_failure();
        seed_member(signing_tip);

        // NotifyGovernanceVote is synchronous after vote-file admission.
        // Arm the next read here to fail only relay's current-tip DMN read.
        class RelayReadFailure final : public CValidationInterface {
        public:
            std::optional<uint256> admitted_vote;
            void NotifyGovernanceVote(const uint256& hash) override
            {
                if (admitted_vote) return;
                admitted_vote = hash;
                deterministicMNManager->m_evoDb->EraseCache(uint256{});
                deterministicMNManager->m_evoDb->FailNextFlushBatchForTesting();
            }
        } relay_failure;
        struct UnregisterObserver {
            CValidationInterface* observer;
            ~UnregisterObserver() { UnregisterValidationInterface(observer); }
        } unregister{&relay_failure};
        RegisterValidationInterface(&relay_failure);
        {
            ASSERT_DEBUG_LOG("admitted but not relayed");
            BOOST_CHECK_NO_THROW(Access::VoteTriggers(
                *governance, candidate_object, connman, peerman));
        }
        BOOST_REQUIRE(relay_failure.admitted_vote);
        BOOST_REQUIRE(Access::VotedFundingYesTrigger(*governance) == candidate_hash);
        const auto admitted{Access::RetainedVote(
            *governance, candidate_hash, *relay_failure.admitted_vote)};
        BOOST_REQUIRE(admitted);
        BOOST_CHECK(admitted->GetOutcome() == VOTE_OUTCOME_YES);
        BOOST_CHECK_EQUAL(admitted->GetSignatureSize(), GovernanceAuthorization::WIRE_SIZE);
        std::string authorization_error;
        BOOST_CHECK(admitted->CheckPQSignature(
            indices[final_height], deterministicMNManager->GetListForBlock(
                &indices[final_height]), GovernanceAuthPurpose::TRIGGER_VOTE,
            authorization_error) == GovernanceAuthResult::VALID);
        BOOST_CHECK(governance->IsReadyForTip(&indices[final_height]));
        BOOST_CHECK(Access::ValidationContextEpoch(*governance) == signing_ready_epoch);
        {
            // Successful automatic production also replaces the baseline's
            // active YES with NO. Its admitted wire remains in stored history.
            bool original_vote_retained{false};
            LOCK(governance->cs);
            const auto* original{governance->FindConstGovernanceObject(trigger_hash)};
            BOOST_REQUIRE(original);
            original->GetVoteFile().ForEachStoredVote([&](const CGovernanceVote& stored) {
                if (stored.HasSameWireEncoding(vote)) original_vote_retained = true;
                return !original_vote_retained;
            });
            BOOST_CHECK(original_vote_retained);
        }
        const auto votes_after_admission{governance->GetVoteCount()};
        BOOST_CHECK_NO_THROW(governance->UpdatedBlockTip(
            &indices[final_height], connman, peerman));
        BOOST_CHECK(Access::VotedFundingYesTrigger(*governance) == candidate_hash);
        BOOST_CHECK_EQUAL(governance->GetVoteCount(), votes_after_admission);
        BOOST_CHECK(Access::ObjectHasVote(
            *governance, candidate_hash, *relay_failure.admitted_vote));

        // The shared RPC-facing operation still reports relay failure while
        // exposing admission separately. A different signal avoids replacing
        // the funding YES whose reservation is being protected above.
        CGovernanceVote direct_vote{
            collateral, candidate_hash, VOTE_SIGNAL_VALID, VOTE_OUTCOME_YES};
        BOOST_REQUIRE(direct_vote.SignPQ(
            signing_tip, pro_tx_hash, 1, GovernanceAuthPurpose::TRIGGER_VOTE));
        const auto current_list{deterministicMNManager->GetListForBlock(
            &indices[final_height])};
        relay_failure.admitted_vote.reset();
        bool vote_admitted{false};
        bool relayed{true};
        CGovernanceException relay_error;
        BOOST_CHECK_NO_THROW(relayed = governance->ProcessVoteAndRelay(
            direct_vote, current_list, relay_error, connman, peerman, &vote_admitted));
        BOOST_CHECK(!relayed);
        BOOST_CHECK(vote_admitted);
        BOOST_CHECK(relay_error.GetType() == GOVERNANCE_EXCEPTION_TEMPORARY_ERROR);
        BOOST_CHECK_EQUAL(relay_error.GetNodePenalty(), 0);
        BOOST_CHECK(Access::ObjectHasVote(*governance, candidate_hash, direct_vote.GetHash()));
        BOOST_CHECK(Access::VotedFundingYesTrigger(*governance) == candidate_hash);
        BOOST_CHECK(!governance->ProcessVoteAndRelay(
            direct_vote, current_list, relay_error, connman, peerman, &vote_admitted));
        BOOST_CHECK(!vote_admitted);
        return;
    }
    if (check_read_errors) {
        enum class RevalidationEntry { READY_TIP, NEW_TIP, INIT_ON_LOAD };
        for (const bool registry_failure : {true, false}) {
            for (const auto entry : {RevalidationEntry::READY_TIP,
                                     RevalidationEntry::NEW_TIP,
                                     RevalidationEntry::INIT_ON_LOAD}) {
                BOOST_TEST_CONTEXT("registry_failure=" << registry_failure
                                   << " entry=" << static_cast<int>(entry)) {
                    revalidate_at(indices[vote_height]);
                    if (entry != RevalidationEntry::NEW_TIP) {
                        revalidate_at(indices[final_height]);
                    }
                    check_vote(&vote);
                    const auto old_epoch{Access::ValidationContextEpoch(*governance)};
                    BOOST_REQUIRE(old_epoch);
                    const auto before{Access::AuthoritySnapshotStats(*governance)};
                    const auto objects{Access::ObjectCount(*governance)};
                    {
                        LOCK(::cs_main);
                        chainman.ActiveChain().SetTip(indices[final_height]);
                    }
                    if (registry_failure) {
                        llmq::pq::test::PQRegistryReadErrorTestAccess::FailNextRead(
                            *deterministicMNManager);
                    } else {
                        deterministicMNManager->m_evoDb->EraseCache(uint256{});
                        deterministicMNManager->m_evoDb->FailNextFlushBatchForTesting();
                    }
                    bool available{true};
                    {
                        ASSERT_DEBUG_LOG(registry_failure
                            ? "unable to read PQ registry: injected EvoDB flush-batch failure"
                            : "unable to read deterministic masternode snapshot: injected EvoDB flush-batch failure");
                        BOOST_CHECK_NO_THROW(available = entry == RevalidationEntry::INIT_ON_LOAD
                            ? governance->InitOnLoad()
                            : governance->RevalidatePQGovernance(indices[final_height]));
                    }
                    BOOST_CHECK(!available);
                    BOOST_CHECK(governance->IsValid());
                    BOOST_CHECK(!governance->IsReady());
                    BOOST_CHECK(!governance->IsReadyForTip(&indices[final_height]));
                    BOOST_CHECK(!Access::ValidationContextEpoch(*governance));
                    BOOST_CHECK(!governance->HaveObjectForHash(trigger_hash));
                    BOOST_CHECK(!governance->HaveVoteForHash(vote.GetHash()));
                    CDataStream hidden{SER_NETWORK, PROTOCOL_VERSION};
                    BOOST_CHECK(!governance->SerializeObjectForHash(trigger_hash, hidden));
                    BOOST_CHECK(!governance->SerializeVoteForHash(vote.GetHash(), hidden));
                    BOOST_CHECK(hidden.empty());
                    BOOST_CHECK_EQUAL(Access::ObjectCount(*governance), objects);
                    BOOST_CHECK(Access::ObjectHasVote(*governance, trigger_hash, vote.GetHash()));
                    BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), retained_bytes);
                    const auto retained_vote{Access::RetainedVote(
                        *governance, trigger_hash, vote.GetHash())};
                    BOOST_REQUIRE(retained_vote);
                    BOOST_CHECK(retained_vote->HasSameWireEncoding(vote));
                    const auto remembered{Access::RememberedAuthorityTip(*governance)};
                    BOOST_CHECK_EQUAL(remembered.first, final_height);
                    BOOST_CHECK(remembered.second == indices[final_height].GetBlockHash());
                    BOOST_CHECK(!Access::IsRememberedTip(*governance, indices[final_height]));
                    const auto failed{Access::AuthoritySnapshotStats(*governance)};
                    BOOST_CHECK_EQUAL(failed.builds, before.builds);
                    BOOST_CHECK_EQUAL(failed.reuses, before.reuses);

                    // Recovery must authenticate and rebuild, even though the
                    // original authority content and admitted vote are unchanged.
                    revalidate_at(indices[final_height]);
                    check_vote(&vote);
                    BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), retained_bytes);
                    const auto recovered{Access::AuthoritySnapshotStats(*governance)};
                    BOOST_CHECK_EQUAL(recovered.builds, before.builds + 1);
                    BOOST_CHECK_EQUAL(recovered.reuses, before.reuses);
                    const auto recovered_epoch{Access::ValidationContextEpoch(*governance)};
                    BOOST_REQUIRE(recovered_epoch);
                    BOOST_CHECK_GT(*recovered_epoch, *old_epoch);
                }
            }
        }
        return;
    }
    if (check_templates) {
        BOOST_REQUIRE_EQUAL(event_height, final_height + 1);
        BOOST_REQUIRE(AreSuperblocksEnabled());
        BOOST_REQUIRE(governance->IsReadyForTip(&indices[final_height]));
        BOOST_REQUIRE(CSuperblockManager::GetSuperblockTriggerState(
            event_height, &indices[final_height]) ==
            SuperblockTriggerState::TRIGGERED);
        const CScript payout{GetScriptForDestination(
            PKHash(fixture.coinbaseKey.GetPubKey()))};
        const std::vector<CTxOut> expected_payments{CTxOut{COIN, payout}};
        // Advancing the persisted registry through epoch zero freezes the
        // member's child-key commitment. Exercise its real PQ MN payment
        // alongside the separately funded governance output.
        CDeterministicMNCPtr mn_payee;
        BOOST_REQUIRE(deterministicMNManager->GetMNPayeeForBlock(
            &indices[final_height], mn_payee));
        BOOST_REQUIRE(mn_payee);
        BOOST_REQUIRE(mn_payee->proTxHash == pro_tx_hash);
        BOOST_REQUIRE_EQUAL(mn_payee->pdmnState->nCollateralHeight,
                            preparation_height - 1);
        // These are production templates and payment builders over the exact
        // synthetic parent. Skip only final block consensus validation: this
        // fixture supplies admitted authorization envelopes, not block/UTXO
        // history or fresh SLH signature verification. The paired rollback
        // regression separately exercises CreateNewBlock with full validity.
        node::BlockAssembler::Options options;
        options.test_block_validity = false;
        const auto make_template = [&]() {
            return node::BlockAssembler{chainman.ActiveChainstate(), nullptr, options}
                .CreateNewBlock(payout);
        };
        const auto check_payments = [&](const node::CBlockTemplate& block_template) {
            BOOST_CHECK(block_template.block.hashPrevBlock ==
                        indices[final_height].GetBlockHash());
            BOOST_CHECK(block_template.voutSuperblockPayments == expected_payments);
            BOOST_REQUIRE_EQUAL(block_template.voutMasternodePayments.size(), 1U);
            BOOST_CHECK(block_template.voutMasternodePayments.front().scriptPubKey ==
                        member->pdmnState->scriptPayout);
            const auto& outputs{block_template.block.vtx[0]->vout};
            BOOST_CHECK_EQUAL(std::count(outputs.begin(), outputs.end(),
                                         expected_payments.front()), 1);
            BOOST_CHECK(governance->IsReadyForTip(&indices[final_height]));
        };
        const auto ready_stats{Access::AuthoritySnapshotStats(*governance)};
        check_payments(*make_template());
        BOOST_CHECK_EQUAL(Access::AuthoritySnapshotStats(*governance).builds,
                          ready_stats.builds);
        BOOST_CHECK_EQUAL(Access::AuthoritySnapshotStats(*governance).reuses,
                          ready_stats.reuses);

        governance->ObserveChainTip(nullptr);
        {
            LOCK(::cs_main);
            chainman.ActiveChain().SetTip(indices[final_height - 1]);
        }
        BOOST_REQUIRE(!CSuperblock::IsValidBlockHeight(final_height));
        const auto ordinary_template{make_template()};
        BOOST_CHECK(ordinary_template->voutSuperblockPayments.empty());
        BOOST_CHECK(!governance->IsReady());
        BOOST_CHECK_EQUAL(Access::AuthoritySnapshotStats(*governance).builds,
                          ready_stats.builds);
        BOOST_CHECK_EQUAL(Access::AuthoritySnapshotStats(*governance).reuses,
                          ready_stats.reuses);
        {
            LOCK(::cs_main);
            chainman.ActiveChain().SetTip(indices[final_height]);
        }
        const auto unavailable_error = [](const std::runtime_error& error) {
            return std::string{error.what()} ==
                "Payment or governance state is unavailable for block template";
        };
        {
            struct RestoreManager {
                std::unique_ptr<CDeterministicMNManager> original{
                    std::move(deterministicMNManager)};
                ~RestoreManager()
                {
                    deterministicMNManager = std::move(original);
                }
            } restore_manager;
            BOOST_CHECK_EXCEPTION(make_template(), std::runtime_error,
                                  unavailable_error);
            BOOST_CHECK(!governance->IsReady());
        }
        {
            struct RestoreInitialization {
                ~RestoreInitialization()
                {
                    Access::SetInitialized(*governance, true);
                }
            } restore_initialization;
            Access::SetInitialized(*governance, false);
            const auto unavailable_stats{Access::AuthoritySnapshotStats(*governance)};
            BOOST_CHECK_EXCEPTION(make_template(), std::runtime_error,
                                  unavailable_error);
            BOOST_CHECK(!governance->IsValid());
            BOOST_CHECK(!governance->IsReady());
            BOOST_CHECK_EQUAL(Access::AuthoritySnapshotStats(*governance).builds,
                              unavailable_stats.builds);
            BOOST_CHECK_EQUAL(Access::AuthoritySnapshotStats(*governance).reuses,
                              unavailable_stats.reuses);
        }
        // No readiness publication or funding override follows closure. The
        // fresh template must rebuild from the same retained local authority,
        // trigger and vote, then include the exact governance payment.
        BOOST_REQUIRE(governance->IsValid());
        BOOST_REQUIRE(!governance->IsReady());
        std::unique_ptr<node::CBlockTemplate> recovered;
        BOOST_REQUIRE_NO_THROW(recovered = make_template());
        BOOST_REQUIRE(recovered);
        check_payments(*recovered);
        check_vote(&vote);

        governance->DeleteGovernanceObject(trigger_hash);
        governance->ObserveChainTip(nullptr);
        BOOST_REQUIRE(!governance->IsReady());
        const auto untriggered{make_template()};
        BOOST_CHECK(untriggered->voutSuperblockPayments.empty());
        BOOST_CHECK(governance->IsReadyForTip(&indices[final_height]));
        BOOST_CHECK(CSuperblockManager::GetSuperblockTriggerState(
            event_height, &indices[final_height]) ==
            SuperblockTriggerState::NOT_TRIGGERED);
        return;
    }
    revalidate_at(indices[creator_height]);
    check_vote(nullptr);
    BOOST_CHECK((Access::TriggerStateCounts(*governance) ==
                 std::pair<std::size_t, std::size_t>{1, 0}));
    const auto before{Access::AuthoritySnapshotStats(*governance)};
    const uint64_t checks_before{Access::VoteContextChecks(*governance)};
    const auto context_before{Access::ValidationContextEpoch(*governance)};
    BOOST_REQUIRE(context_before);

    revalidate_at(indices[vote_height - 1]);
    check_vote(nullptr);
    const auto intermediate{Access::AuthoritySnapshotStats(*governance)};
    BOOST_CHECK_EQUAL(intermediate.builds, before.builds);
    BOOST_CHECK_EQUAL(intermediate.reuses, before.reuses + 1);
    BOOST_CHECK_EQUAL(Access::VoteContextChecks(*governance), checks_before);
    BOOST_CHECK(Access::ValidationContextEpoch(*governance) == context_before);

    revalidate_at(indices[vote_height]);
    check_vote(&vote);
    const auto restored{Access::AuthoritySnapshotStats(*governance)};
    BOOST_CHECK_EQUAL(restored.builds, intermediate.builds + 1);
    BOOST_CHECK_EQUAL(restored.reuses, intermediate.reuses);
    BOOST_CHECK_GT(Access::VoteContextChecks(*governance), checks_before);
    BOOST_REQUIRE(Access::ValidationContextEpoch(*governance));
    BOOST_CHECK_GT(*Access::ValidationContextEpoch(*governance), *context_before);
    BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), retained_bytes);
    const uint64_t checks_restored{Access::VoteContextChecks(*governance)};
    revalidate_at(indices[final_height]);
    BOOST_CHECK_EQUAL(Access::VoteContextChecks(*governance), checks_restored);

    // A different valid authorization for the same logical vote must change
    // direct serving as well as the tally and page view, then restore A again.
    revalidate_at(alternate);
    check_vote(nullptr);
    CGovernanceVote alternate_vote{vote};
    alternate_vote.SetSignature(encoded_authorization(alternate));
    Access::InsertRetainedVoteForSerializationTest(
        *governance, trigger_hash, alternate_vote);
    governance->ObserveChainTip(nullptr);
    revalidate_at(alternate);
    check_vote(&alternate_vote);
    BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), 2 * retained_bytes);
    revalidate_at(indices[vote_height]);
    check_vote(&vote);

    // A creator authorization can also lie above the rollback point. Its
    // earlier boundary must reactivate the object before the vote boundary.
    governance->DeleteGovernanceObject(trigger_hash);
    const uint256 later_trigger{
        insert_admitted_trigger(vote_height - 1, uint256{166})};
    CGovernanceVote later_vote{
        collateral, later_trigger, VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    later_vote.SetTime(100);
    later_vote.SetSignature(encoded_authorization(indices[vote_height]));
    Access::InsertRetainedVoteForSerializationTest(
        *governance, later_trigger, later_vote);
    governance->ObserveChainTip(nullptr);
    revalidate_at(indices[final_height]);
    BOOST_REQUIRE(governance->HaveObjectForHash(later_trigger));
    revalidate_at(indices[creator_height]);
    BOOST_CHECK(!governance->HaveObjectForHash(later_trigger));
    revalidate_at(indices[vote_height - 1]);
    BOOST_CHECK(governance->HaveObjectForHash(later_trigger));
    BOOST_CHECK(!governance->HaveVoteForHash(later_vote.GetHash()));
    revalidate_at(indices[vote_height]);
    BOOST_CHECK(governance->HaveVoteForHash(later_vote.GetHash()));
}

BOOST_FIXTURE_TEST_CASE(
    governance_future_vote_height_blocks_reuse_and_restores_exact_wire,
    TestChain100Setup)
{
    CheckGovernanceFutureVotes(*this, /*check_templates=*/false);
}

BOOST_FIXTURE_TEST_CASE(
    governance_authority_read_errors_close_readiness_and_recover_retained_votes,
    TestChain100Setup)
{
    CheckGovernanceFutureVotes(*this, /*check_templates=*/false,
                              /*check_read_errors=*/true);
}

BOOST_FIXTURE_TEST_CASE(
    governance_historical_signing_read_errors_preserve_ready_identity_and_yes_admission,
    TestChain100Setup)
{
    CheckGovernanceFutureVotes(*this, /*check_templates=*/false,
                              /*check_read_errors=*/false,
                              /*check_signing_read_errors=*/true);
}

BOOST_FIXTURE_TEST_CASE(
    superblock_templates_revalidate_available_governance_before_payments,
    TestChain100Setup)
{
    CheckGovernanceFutureVotes(*this, /*check_templates=*/true);
}

BOOST_FIXTURE_TEST_CASE(
    superblock_mining_caches_follow_admitted_votes_and_wake_longpoll,
    TestChain100Setup)
{
    CheckGovernanceFutureVotes(*this, /*check_templates=*/false,
                              /*check_read_errors=*/false,
                              /*check_signing_read_errors=*/false,
                              /*check_mining_caches=*/true);
    // The helper's longpoll cleanup must restore RPC before another fixture
    // registers commands, including after an earlier node interruption.
    BOOST_CHECK(!IsRPCRunning());
}

BOOST_FIXTURE_TEST_CASE(
    governance_validation_context_is_hidden_during_pq_quarantine,
    TestingSetup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    BOOST_REQUIRE(governance != nullptr);
    BOOST_REQUIRE(!m_node.chainman->IsPQParticipationAllowed());

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    BOOST_REQUIRE(tip != nullptr);

    // Preserve the exact race shape: readiness was published before the
    // activation handoff revoked public participation.
    Access::SetReady(*governance, true);
    BOOST_CHECK(!governance->IsReady());
    BOOST_CHECK(
        !governance->GetPQGovernanceValidationContextEpoch().has_value());
}
// SYSCOIN END: exact governance authority snapshot cache coverage.

BOOST_FIXTURE_TEST_CASE(
    governance_startup_snapshot_failure_is_fail_closed_and_recoverable,
    TestChain100Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    BOOST_REQUIRE(governance != nullptr);
    BOOST_CHECK_EQUAL(
        Access::CacheVersion(), "CGovernanceManager-Version-17");
    BOOST_CHECK(Access::OldCacheVersionIsIgnored());

    Access::SetReady(*governance, true);
    CGovernanceObject proposal{
        uint256{}, /*revision=*/1,
        GetTime<std::chrono::seconds>().count(), uint256{},
        "7b2274797065223a317d"};
    const uint256 proposal_hash{
        Access::InsertObject(*governance, std::move(proposal))};
    Access::InsertActiveTriggerMarker(*governance, proposal_hash);
    BOOST_REQUIRE(governance->HaveObjectForHash(proposal_hash));
    BOOST_REQUIRE_EQUAL(Access::ActiveTriggerCount(*governance), 1U);

    // The default unit-test chain has no PQ registry deployment, which is the
    // startup failure mode this gate must survive without exposing cache data.
    BOOST_CHECK(!governance->InitOnLoad());
    BOOST_CHECK(!governance->IsReady());
    BOOST_CHECK(!governance->HaveObjectForHash(proposal_hash));
    BOOST_CHECK_EQUAL(governance->GetVoteCount(), 0);
    BOOST_CHECK_EQUAL(Access::ActiveTriggerCount(*governance), 0U);
    BOOST_CHECK(!governance->ToJson()["ready"].get_bool());

    CDataStream serialized{SER_NETWORK, PROTOCOL_VERSION};
    BOOST_CHECK(!governance->SerializeObjectForHash(
        proposal_hash, serialized));
    std::vector<CGovernanceObject> objects;
    governance->GetAllNewerThan(objects, /*nMoreThanTime=*/0);
    BOOST_CHECK(objects.empty());

    const std::size_t retained{Access::ObjectCount(*governance)};
    governance->CheckAndRemove();
    BOOST_CHECK_EQUAL(Access::ObjectCount(*governance), retained);

    const CBlockIndex* active_tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    BOOST_REQUIRE(active_tip != nullptr);
    const auto remembered{Access::RememberedAuthorityTip(*governance)};
    BOOST_CHECK_EQUAL(remembered.first, active_tip->nHeight);
    BOOST_CHECK(remembered.second == active_tip->GetBlockHash());

    // A later exact snapshot uses the same idempotent startup/reorg rebuild
    // before publication; no cache reload or permanent trigger mutation is
    // required to recover from the earlier local availability failure.
    CDeterministicMNList recovered_list{
        active_tip->GetBlockHash(), active_tip->nHeight,
        /*total_registered_count=*/0};
    llmq::pq::PQRegistrySnapshot recovered_snapshot;
    recovered_snapshot.height = active_tip->nHeight;
    recovered_snapshot.block_hash = active_tip->GetBlockHash();
    BOOST_REQUIRE(Access::RebuildIndexes(*governance));
    BOOST_REQUIRE(Access::RebuildTriggerState(
        *governance, *active_tip, recovered_list, recovered_snapshot));
    Access::RememberAuthorityTip(
        *governance, *active_tip, Access::AuthorityView{});
    governance->ObserveChainTip(active_tip);
    BOOST_REQUIRE(Access::PublishReadyForTip(
        *governance, *active_tip));
    BOOST_CHECK(governance->HaveObjectForHash(proposal_hash));
    BOOST_CHECK_EQUAL(Access::ActiveTriggerCount(*governance), 0U);
}

BOOST_FIXTURE_TEST_CASE(
    governance_disconnect_and_stale_tip_transitions_fail_closed,
    TestChain100Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    BOOST_REQUIRE(governance != nullptr);
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE(tip->pprev != nullptr);

    Access::SetReady(*governance, true);
    CGovernanceObject retained{
        uint256{}, /*revision=*/1,
        GetTime<std::chrono::seconds>().count(), uint256{},
        "7b2274797065223a317d"};
    const uint256 retained_hash{
        Access::InsertObject(*governance, std::move(retained))};
    BOOST_REQUIRE(governance->HaveObjectForHash(retained_hash));

    // UndoSpecialTxs runs before CChain publishes the parent. The rollback
    // callback must close all governance reads during that mixed-state gap.
    BOOST_REQUIRE(governance->UndoBlock(tip));
    BOOST_CHECK(!governance->IsReady());
    BOOST_CHECK(!governance->HaveObjectForHash(retained_hash));

    CGovernanceObject rejected{
        uint256{}, /*revision=*/2,
        GetTime<std::chrono::seconds>().count(), uint256{},
        "7b2274797065223a317d"};
    const std::size_t before{Access::ObjectCount(*governance)};
    BOOST_CHECK(
        Access::AddObject(*governance, rejected, *m_node.peerman) ==
        GovernanceObjectAdmissionResult::UNAVAILABLE);
    BOOST_CHECK_EQUAL(Access::ObjectCount(*governance), before);

    governance->ObserveChainTip(tip->pprev);
    BOOST_REQUIRE(Access::PublishReadyForTip(*governance, *tip->pprev));
    BOOST_CHECK(governance->IsReadyForTip(tip->pprev));
    // The parent publication is internally consistent, but public reads still
    // resolve readiness against the active child until CChain disconnects it.
    BOOST_CHECK(!governance->HaveObjectForHash(retained_hash));
    BOOST_CHECK_EQUAL(Access::ObjectCount(*governance), before);

    governance->ObserveChainTip(tip);
    BOOST_CHECK(!governance->IsReadyForTip(tip));
    BOOST_REQUIRE(Access::PublishReadyForTip(*governance, *tip));
    BOOST_CHECK(governance->HaveObjectForHash(retained_hash));

    uint256 stale_hash{InsecureRand256()};
    CBlockIndex stale;
    stale.nHeight = tip->nHeight;
    stale.pprev = tip->pprev;
    stale.phashBlock = &stale_hash;
    stale.BuildSkip();

    BOOST_CHECK(!governance->RevalidatePQGovernance(stale));
    BOOST_CHECK(governance->IsReadyForTip(tip));

    governance->ObserveChainTip(&stale);
    BOOST_CHECK(!governance->IsReady());
    BOOST_CHECK(!Access::PublishReadyForTip(*governance, *tip));
    BOOST_CHECK(!governance->IsReady());

    governance->ObserveChainTip(tip);
    // Returning A-B-A must not resurrect A's earlier readiness publication;
    // the active snapshot has to be rebuilt and published again.
    BOOST_CHECK(!governance->IsReadyForTip(tip));
    BOOST_REQUIRE(Access::PublishReadyForTip(*governance, *tip));
    BOOST_CHECK(governance->IsReadyForTip(tip));
}

BOOST_FIXTURE_TEST_CASE(
    governance_validation_context_epoch_is_atomic_with_readiness,
    TestChain100Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    BOOST_REQUIRE(governance != nullptr);
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE(tip->pprev != nullptr);

    Access::SetReady(*governance, true);
    const auto initial{Access::ValidationContextEpoch(*governance)};
    BOOST_REQUIRE(initial);

    governance->ObserveChainTip(tip->pprev);
    BOOST_CHECK(!Access::ValidationContextEpoch(*governance));
    BOOST_REQUIRE(Access::PublishReadyForTip(
        *governance, *tip->pprev));
    BOOST_CHECK_EQUAL(
        *Access::ValidationContextEpoch(*governance), *initial);

    BOOST_REQUIRE(Access::PublishReadyForTip(
        *governance, *tip->pprev,
        /*advance_validation_context=*/true));
    const auto advanced{Access::ValidationContextEpoch(*governance)};
    BOOST_REQUIRE(advanced);
    BOOST_CHECK_EQUAL(*advanced, *initial + 1);

    governance->ObserveChainTip(nullptr);
    BOOST_CHECK(!Access::ValidationContextEpoch(*governance));
    governance->ObserveChainTip(tip);
    BOOST_REQUIRE(Access::PublishReadyForTip(*governance, *tip));
    const auto after_disconnect{
        Access::ValidationContextEpoch(*governance)};
    BOOST_REQUIRE(after_disconnect);
    BOOST_CHECK_EQUAL(*after_disconnect, *advanced + 1);
}

BOOST_FIXTURE_TEST_CASE(
    governance_readiness_publication_is_atomic_across_stale_callbacks,
    TestChain100Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    BOOST_REQUIRE(governance != nullptr);
    const CBlockIndex* active_tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    BOOST_REQUIRE(active_tip != nullptr);

    uint256 branch_hash{InsecureRand256()};
    CBlockIndex branch_tip;
    branch_tip.nHeight = active_tip->nHeight;
    branch_tip.pprev = active_tip->pprev;
    branch_tip.phashBlock = &branch_hash;
    branch_tip.BuildSkip();

    governance->ObserveChainTip(active_tip);
    BOOST_REQUIRE(Access::PublishReadyForTip(*governance, *active_tip));

    std::promise<void> branch_observed_promise;
    std::shared_future<void> branch_observed{
        branch_observed_promise.get_future()};
    std::promise<void> stale_publication_attempted_promise;
    std::shared_future<void> stale_publication_attempted{
        stale_publication_attempted_promise.get_future()};
    std::atomic<bool> stale_publication{true};

    std::thread observer{[&] {
        governance->ObserveChainTip(&branch_tip);
        branch_observed_promise.set_value();
        stale_publication_attempted.wait();
        governance->ObserveChainTip(active_tip);
    }};
    std::thread stale_callback{[&] {
        branch_observed.wait();
        stale_publication.store(
            Access::PublishReadyForTip(*governance, *active_tip),
            std::memory_order_release);
        stale_publication_attempted_promise.set_value();
    }};
    observer.join();
    stale_callback.join();

    BOOST_CHECK(!stale_publication.load(std::memory_order_acquire));
    BOOST_CHECK(!governance->IsReadyForTip(active_tip));
    BOOST_REQUIRE(Access::PublishReadyForTip(*governance, *active_tip));
    BOOST_CHECK(governance->IsReadyForTip(active_tip));
}

BOOST_FIXTURE_TEST_CASE(
    governance_trigger_quarantine_restores_on_a_b_a,
    TestChain100Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    using namespace llmq::pq;
    BOOST_REQUIRE(governance != nullptr);

    auto& consensus{
        const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct ActivationRestore {
        Consensus::Params& consensus;
        int height{consensus.nPQActivationHeight};
        int min_quorum{consensus.nGovernanceMinQuorum};
        ~ActivationRestore()
        {
            consensus.nPQActivationHeight = height;
            consensus.nGovernanceMinQuorum = min_quorum;
        }
    } restore{consensus};
    // Keep the initial DELETE vote below threshold; the test lowers this to
    // one only after the trigger has entered the reversible quarantine.
    consensus.nGovernanceMinQuorum = 2;

    std::array<uint256, 6> hashes{
        uint256{90}, uint256{91}, uint256{92}, uint256{93},
        uint256{94}, uint256{101}};
    BOOST_REQUIRE_GE(consensus.DIP0003Height, 0);
    std::vector<uint256> anchor_hashes(
        static_cast<std::size_t>(consensus.DIP0003Height) + 1);
    std::vector<CBlockIndex> anchor_chain(
        static_cast<std::size_t>(consensus.DIP0003Height) + 1);
    for (int height{0}; height <= consensus.DIP0003Height; ++height) {
        CBlockIndex& block{anchor_chain[height]};
        WriteLE32(anchor_hashes[height].begin(),
                  static_cast<uint32_t>(height) + 1);
        block.nHeight = height;
        block.pprev = height == 0 ? nullptr : &anchor_chain[height - 1];
        block.phashBlock = &anchor_hashes[height];
        block.BuildSkip();
    }
    CBlockIndex& anchor{anchor_chain.back()};
    anchor_hashes.back() = hashes[0];
    CBlockIndex signed_a;
    signed_a.nHeight = anchor.nHeight + 1;
    signed_a.pprev = &anchor;
    signed_a.phashBlock = &hashes[1];
    signed_a.BuildSkip();
    CBlockIndex tip_a;
    tip_a.nHeight = signed_a.nHeight + 1;
    tip_a.pprev = &signed_a;
    tip_a.phashBlock = &hashes[2];
    tip_a.BuildSkip();
    CBlockIndex signed_b;
    signed_b.nHeight = anchor.nHeight + 1;
    signed_b.pprev = &anchor;
    signed_b.phashBlock = &hashes[3];
    signed_b.BuildSkip();
    CBlockIndex tip_b;
    tip_b.nHeight = signed_b.nHeight + 1;
    tip_b.pprev = &signed_b;
    tip_b.phashBlock = &hashes[4];
    tip_b.BuildSkip();
    CBlockIndex tip_reactivated;
    tip_reactivated.nHeight = tip_a.nHeight + 1;
    tip_reactivated.pprev = &tip_a;
    tip_reactivated.phashBlock = &hashes[5];
    tip_reactivated.BuildSkip();

    consensus.nPQActivationHeight = signed_a.nHeight;

    const uint256 pro_tx_hash{uint256{95}};
    const COutPoint collateral{uint256{96}, 0};
    auto dmn_state{std::make_shared<CDeterministicMNState>()};
    dmn_state->keyIDOwner.begin()[0] = 1;
    dmn_state->nRegisteredHeight = 1;
    BOOST_REQUIRE(dmn_state->pqOwnerKey.UpdateCommitment(GlobalPublicKey{0x51}, anchor.nHeight));
    auto dmn{std::make_shared<CDeterministicMN>(1)};
    dmn->proTxHash = pro_tx_hash;
    dmn->collateralOutpoint = collateral;
    dmn->pdmnState = std::move(dmn_state);

    const uint256 voter_pro_tx_hash{uint256{102}};
    const COutPoint voter_collateral{uint256{103}, 0};
    auto voter_state{std::make_shared<CDeterministicMNState>()};
    voter_state->keyIDOwner.begin()[0] = 2;
    voter_state->nRegisteredHeight = 1;
    BOOST_REQUIRE(voter_state->pqOwnerKey.UpdateCommitment(GlobalPublicKey{0x52}, anchor.nHeight));
    auto voter{std::make_shared<CDeterministicMN>(2)};
    voter->proTxHash = voter_pro_tx_hash;
    voter->collateralOutpoint = voter_collateral;
    voter->pdmnState = std::move(voter_state);

    OperatorKeyState operator_state{
        OperatorKeyState::ForOperator(pro_tx_hash)};
    operator_state.has_global_key = 1;
    operator_state.global_key_active = 1;
    operator_state.global_key.key_version = 1;
    operator_state.global_key.public_key[0] = 1;
    operator_state.global_key.activated_height = 1;
    operator_state.global_key.child_key_commitment.generation = 1;
    operator_state.global_key.child_key_commitment.first_epoch = 0;
    operator_state.global_key.child_key_commitment.tree_id = uint256{97};
    operator_state.global_key.child_key_commitment.root = uint256{98};
    BOOST_REQUIRE(IsStoredGlobalKeyRecordStructurallyValid(
        operator_state.global_key));

    OperatorKeyState voter_operator_state{
        OperatorKeyState::ForOperator(voter_pro_tx_hash)};
    voter_operator_state.has_global_key = 1;
    voter_operator_state.global_key_active = 1;
    voter_operator_state.global_key = operator_state.global_key;
    voter_operator_state.global_key.public_key[0] = 2;
    voter_operator_state.global_key.child_key_commitment.tree_id =
        uint256{104};
    voter_operator_state.global_key.child_key_commitment.root =
        uint256{105};
    BOOST_REQUIRE(IsStoredGlobalKeyRecordStructurallyValid(
        voter_operator_state.global_key));

    const auto make_context = [&](const CBlockIndex& tip,
                                  bool include_voter,
                                  std::size_t extra_members = 0) {
        CDeterministicMNList list{
            tip.GetBlockHash(), tip.nHeight,
            /*total_registered_count=*/
                static_cast<uint32_t>(
                    (include_voter ? 2 : 1) + extra_members)};
        list.AddMN(dmn, /*fBumpTotalCount=*/false);
        if (include_voter) {
            list.AddMN(voter, /*fBumpTotalCount=*/false);
        }
        for (std::size_t i{0}; i < extra_members; ++i) {
            auto extra_state{
                std::make_shared<CDeterministicMNState>()};
            extra_state->keyIDOwner.begin()[0] =
                static_cast<unsigned char>(10 + i);
            extra_state->nRegisteredHeight = 1;
            BOOST_REQUIRE(extra_state->pqOwnerKey.UpdateCommitment(GlobalPublicKey{static_cast<uint8_t>(60 + i)}, anchor.nHeight));
            auto extra{std::make_shared<CDeterministicMN>(10 + i)};
            extra->proTxHash =
                uint256{static_cast<uint8_t>(200 + i)};
            extra->collateralOutpoint =
                COutPoint{
                    uint256{static_cast<uint8_t>(220 + i)}, 0};
            extra->pdmnState = std::move(extra_state);
            list.AddMN(extra, /*fBumpTotalCount=*/false);
        }
        PQRegistrySnapshot snapshot;
        snapshot.height = tip.nHeight;
        snapshot.block_hash = tip.GetBlockHash();
        snapshot.operator_states.push_back(operator_state);
        if (include_voter) {
            snapshot.operator_states.push_back(voter_operator_state);
        }
        return std::pair{std::move(list), std::move(snapshot)};
    };
    const auto [list_a, snapshot_a]{
        make_context(tip_a, /*include_voter=*/true)};
    const auto [list_b, snapshot_b]{
        make_context(tip_b, /*include_voter=*/false)};
    const auto [list_reactivated, snapshot_reactivated]{
        make_context(tip_reactivated, /*include_voter=*/false)};
    const auto [list_b_high_threshold, snapshot_b_high_threshold]{
        make_context(tip_b, /*include_voter=*/true,
                     /*extra_members=*/4)};
    const auto [list_reactivated_high_threshold,
                snapshot_reactivated_high_threshold]{
        make_context(tip_reactivated, /*include_voter=*/true,
                     /*extra_members=*/4)};

    const auto make_trigger = [&](uint256 proposal_hash,
                                  bool canonical) {
        std::vector<CGovernancePayment> payments;
        payments.emplace_back(
            PKHash(coinbaseKey.GetPubKey()), COIN, proposal_hash);
        const int event_height{
            tip_a.nHeight +
            (Params().GetConsensus().SuperBlockCycle(tip_a.nHeight) -
             tip_a.nHeight %
                 Params().GetConsensus().SuperBlockCycle(tip_a.nHeight))};
        CSuperblock schedule{event_height, std::move(payments)};
        CGovernanceObject trigger{
            uint256{}, /*revision=*/1,
            GetTime<std::chrono::seconds>().count(), uint256{},
            schedule.GetHexStrData()};
        Governance::Object wire{trigger.Object()};
        wire.masternodeOutpoint = collateral;
        GovernanceAuthorization authorization;
        authorization.signed_height = signed_a.nHeight;
        authorization.signed_block_hash = signed_a.GetBlockHash();
        authorization.pro_tx_hash = pro_tx_hash;
        authorization.global_key_version = 1;
        authorization.signature[0] = 1;
        if (canonical) {
            BOOST_REQUIRE(EncodeGovernanceAuthorization(
                authorization, wire.vchSig));
        } else {
            wire.vchSig.assign(GovernanceAuthorization::WIRE_SIZE, 0);
        }
        CDataStream encoded{SER_NETWORK, PROTOCOL_VERSION};
        encoded << wire;
        CGovernanceObject decoded;
        encoded >> decoded;
        return decoded;
    };

    const auto make_trigger_with_delete_vote =
        [&](uint256 proposal_hash, const COutPoint& vote_collateral,
            const uint256& vote_pro_tx_hash) {
            CGovernanceObject trigger{
                make_trigger(proposal_hash, /*canonical=*/true)};
            CGovernanceVote vote{
                vote_collateral, trigger.GetHash(), VOTE_SIGNAL_DELETE,
                VOTE_OUTCOME_YES};
            vote.SetTime(GetTime<std::chrono::seconds>().count());
            GovernanceAuthorization vote_authorization;
            vote_authorization.signed_height = signed_a.nHeight;
            vote_authorization.signed_block_hash = signed_a.GetBlockHash();
            vote_authorization.pro_tx_hash = vote_pro_tx_hash;
            vote_authorization.global_key_version = 1;
            vote_authorization.signature[0] = 1;
            std::vector<unsigned char> encoded_vote_authorization;
            BOOST_REQUIRE(EncodeGovernanceAuthorization(
                vote_authorization, encoded_vote_authorization));
            vote.SetSignature(std::move(encoded_vote_authorization));

            CGovernanceObjectVoteFile vote_file;
            vote_file.AddVote(vote);
            CGovernanceObject::vote_m_t current_votes;
            vote_rec_t vote_record;
            vote_record.mapInstances.emplace(
                VOTE_SIGNAL_DELETE,
                vote_instance_t{VOTE_OUTCOME_YES,
                                /*last_update=*/0,
                                vote.GetTimestamp()});
            current_votes.emplace(
                vote_collateral, std::move(vote_record));
            CDataStream disk_object{SER_DISK, PROTOCOL_VERSION};
            disk_object << trigger.Object() << int64_t{0} << false
                        << current_votes << vote_file;
            CGovernanceObject trigger_with_vote;
            disk_object >> trigger_with_vote;
            return std::pair{std::move(trigger_with_vote),
                             std::move(vote)};
        };

    auto [trigger_with_vote, vote]{make_trigger_with_delete_vote(
        uint256{99}, voter_collateral, voter_pro_tx_hash)};

    const uint256 trigger_hash{Access::InsertObject(
        *governance, std::move(trigger_with_vote))};
    BOOST_REQUIRE(Access::RebuildIndexes(*governance));
    BOOST_REQUIRE(Access::ObjectHasVote(
        *governance, trigger_hash, vote.GetHash()));
    BOOST_REQUIRE(Access::RebuildTriggerState(
        *governance, tip_a, list_a, snapshot_a));
    BOOST_CHECK((Access::TriggerStateCounts(*governance) ==
                 std::pair<std::size_t, std::size_t>{1, 0}));
    BOOST_CHECK(!Access::IsCachedDelete(*governance, trigger_hash));
    Access::SetTriggerStatus(
        *governance, trigger_hash, SeenObjectStatus::Executed);
    BOOST_REQUIRE(Access::RebuildTriggerState(
        *governance, tip_a, list_a, snapshot_a));
    BOOST_CHECK(Access::TriggerStatus(*governance, trigger_hash) ==
                SeenObjectStatus::Valid);

    BOOST_REQUIRE(Access::RebuildTriggerState(
        *governance, tip_b, list_b, snapshot_b));
    BOOST_CHECK((Access::TriggerStateCounts(*governance) ==
                 std::pair<std::size_t, std::size_t>{1, 1}));
    BOOST_CHECK(!Access::IsCachedDelete(*governance, trigger_hash));

    BOOST_REQUIRE(Access::RebuildTriggerState(
        *governance, tip_a, list_a, snapshot_a));
    BOOST_CHECK((Access::TriggerStateCounts(*governance) ==
                 std::pair<std::size_t, std::size_t>{1, 0}));
    BOOST_CHECK(!Access::IsCachedDelete(*governance, trigger_hash));

    // The voter becomes invalid while the trigger is branch-quarantined.
    // That delta is deliberately skipped so A-B-A recovery can retain votes
    // which may become valid again on the restored branch.
    BOOST_REQUIRE(Access::RebuildTriggerState(
        *governance, tip_b, list_b, snapshot_b));
    consensus.nGovernanceMinQuorum = 1;
    Access::RefreshObjectFlags(
        *governance, trigger_hash, list_b);
    BOOST_REQUIRE(Access::IsCachedDeleteByVotes(
        *governance, trigger_hash));
    Access::ReconcileResult inactive_result;
    BOOST_REQUIRE(Access::ReconcileAuthorityDeltas(
        *governance, tip_b, list_b, snapshot_b,
        /*changed_pq_operators=*/{voter_collateral},
        /*changed_delegated_operators=*/{},
        /*reactivated_triggers=*/{}, inactive_result));
    BOOST_CHECK_EQUAL(inactive_result.checked_pq_votes, 0U);
    BOOST_REQUIRE(Access::ObjectHasVote(
        *governance, trigger_hash, vote.GetHash()));

    // Reactivating on A's descendant must force a complete per-object pass:
    // the old voter delta has already been consumed and cannot be rediscovered
    // from the current authority-map transition.
    std::set<uint256> reactivated;
    BOOST_REQUIRE(Access::RebuildTriggerState(
        *governance, tip_reactivated, list_reactivated,
        snapshot_reactivated,
        /*recompute_cached_flags=*/false, &reactivated));
    BOOST_REQUIRE_EQUAL(reactivated.size(), 1U);
    BOOST_CHECK(reactivated.contains(trigger_hash));
    BOOST_CHECK((Access::TriggerStateCounts(*governance) ==
                 std::pair<std::size_t, std::size_t>{0, 0}));
    BOOST_REQUIRE(Access::IsCachedDeleteByVotes(
        *governance, trigger_hash));
    Access::ReconcileResult reactivated_result;
    BOOST_REQUIRE(Access::ReconcileAuthorityDeltas(
        *governance, tip_reactivated, list_reactivated,
        snapshot_reactivated,
        /*changed_pq_operators=*/{},
        /*changed_delegated_operators=*/{}, reactivated,
        reactivated_result));
    BOOST_CHECK_EQUAL(reactivated_result.checked_pq_votes, 1U);
    BOOST_CHECK(reactivated_result.refreshed_objects.contains(
        trigger_hash));
    BOOST_CHECK(!Access::ObjectHasVote(
        *governance, trigger_hash, vote.GetHash()));
    BOOST_REQUIRE(Access::RebuildTriggerState(
        *governance, tip_reactivated, list_reactivated,
        snapshot_reactivated));
    BOOST_CHECK((Access::TriggerStateCounts(*governance) ==
                 std::pair<std::size_t, std::size_t>{1, 0}));

    const uint256 malformed_hash{Access::InsertObject(
        *governance, make_trigger(uint256{100}, /*canonical=*/false))};
    BOOST_REQUIRE(Access::RebuildTriggerState(
        *governance, tip_a, list_a, snapshot_a));
    BOOST_CHECK(Access::IsCachedDelete(*governance, malformed_hash));
    BOOST_CHECK((Access::TriggerStateCounts(*governance) ==
                 std::pair<std::size_t, std::size_t>{1, 0}));

    // A second trigger keeps a valid DELETE vote while its creator is
    // quarantined. The larger roster raises the threshold during that
    // interval, and this remembered count is already current when the creator
    // becomes active again.
    governance->DeleteGovernanceObject(trigger_hash);
    auto [threshold_trigger, threshold_vote]{
        make_trigger_with_delete_vote(
            uint256{106}, collateral, pro_tx_hash)};
    const uint256 threshold_trigger_hash{Access::InsertObject(
        *governance, std::move(threshold_trigger))};
    BOOST_REQUIRE(Access::RebuildIndexes(*governance));
    BOOST_REQUIRE(Access::RebuildTriggerState(
        *governance, tip_a, list_a, snapshot_a));
    BOOST_REQUIRE(Access::IsCachedDeleteByVotes(
        *governance, threshold_trigger_hash));
    BOOST_CHECK((Access::TriggerStateCounts(*governance) ==
                 std::pair<std::size_t, std::size_t>{0, 0}));

    BOOST_REQUIRE(Access::RebuildTriggerState(
        *governance, tip_b, list_b_high_threshold,
        snapshot_b_high_threshold));
    BOOST_CHECK((Access::TriggerStateCounts(*governance) ==
                 std::pair<std::size_t, std::size_t>{1, 1}));
    Access::RememberValidMNCount(
        *governance, list_b_high_threshold.GetValidMNsCount());
    BOOST_REQUIRE_EQUAL(
        Access::RememberedValidMNCount(*governance),
        list_reactivated_high_threshold.GetValidMNsCount());

    std::set<uint256> threshold_reactivated;
    BOOST_REQUIRE(Access::RebuildTriggerState(
        *governance, tip_reactivated,
        list_reactivated_high_threshold,
        snapshot_reactivated_high_threshold,
        /*recompute_cached_flags=*/false,
        &threshold_reactivated));
    BOOST_REQUIRE_EQUAL(threshold_reactivated.size(), 1U);
    BOOST_CHECK(threshold_reactivated.contains(
        threshold_trigger_hash));
    BOOST_REQUIRE(Access::IsCachedDeleteByVotes(
        *governance, threshold_trigger_hash));

    Access::ReconcileResult threshold_result;
    BOOST_REQUIRE(Access::ReconcileAuthorityDeltas(
        *governance, tip_reactivated,
        list_reactivated_high_threshold,
        snapshot_reactivated_high_threshold,
        /*changed_pq_operators=*/{},
        /*changed_delegated_operators=*/{},
        threshold_reactivated, threshold_result));
    BOOST_CHECK_EQUAL(threshold_result.checked_pq_votes, 1U);
    BOOST_CHECK(threshold_result.refreshed_objects.contains(
        threshold_trigger_hash));
    BOOST_REQUIRE(Access::ObjectHasVote(
        *governance, threshold_trigger_hash,
        threshold_vote.GetHash()));

    Access::RefreshObjectFlags(
        *governance, threshold_trigger_hash,
        list_reactivated_high_threshold);
    BOOST_CHECK(!Access::IsCachedDelete(
        *governance, threshold_trigger_hash));
    BOOST_REQUIRE(Access::RebuildTriggerState(
        *governance, tip_reactivated,
        list_reactivated_high_threshold,
        snapshot_reactivated_high_threshold,
        /*recompute_cached_flags=*/false));
    const auto incremental_state{
        Access::TriggerStateCounts(*governance)};
    BOOST_CHECK((incremental_state ==
                 std::pair<std::size_t, std::size_t>{1, 0}));

    // A complete cached-flag rebuild must now be idempotent: incremental
    // reactivation converged to exactly the full-rebuild state.
    BOOST_REQUIRE(Access::RebuildTriggerState(
        *governance, tip_reactivated,
        list_reactivated_high_threshold,
        snapshot_reactivated_high_threshold));
    BOOST_CHECK(Access::TriggerStateCounts(*governance) ==
                incremental_state);
    BOOST_CHECK(!Access::IsCachedDelete(
        *governance, threshold_trigger_hash));
}

BOOST_FIXTURE_TEST_CASE(
    governance_executed_trigger_survives_superblock_reorg,
    TestChain100Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    using namespace llmq::pq;
    BOOST_REQUIRE(governance != nullptr);
    BOOST_REQUIRE(deterministicMNManager != nullptr);
    BOOST_REQUIRE(AreSuperblocksEnabled());

    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct StateRestore {
        Consensus::Params& consensus;
        int activation{consensus.nPQActivationHeight};
        int quorum{consensus.nGovernanceMinQuorum};
        int sync_mode{masternodeSync.GetAssetID()};
        ~StateRestore()
        {
            consensus.nPQActivationHeight = activation;
            consensus.nGovernanceMinQuorum = quorum;
            masternodeSync.SetSyncMode(sync_mode);
        }
    } restore{consensus};
    consensus.nGovernanceMinQuorum = 1;
    masternodeSync.SetSyncMode(MASTERNODE_SYNC_FINISHED);

    int previous_superblock{0};
    int event_height{0};
    CSuperblock::GetNearestSuperblocksHeights(
        std::max(consensus.DIP0003Height,
                 consensus.nSuperblockStartBlock) + 2,
        previous_superblock, event_height);
    const int retention{consensus.SuperBlockCycle(event_height)};
    BOOST_REQUIRE_GT(retention, 2);
    BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(event_height));
    const int creator_height{event_height - 3};
    const int vote_height{event_height - 2};
    consensus.nPQActivationHeight = creator_height;

    // A complete branch lets the authorization and exact superblock value
    // checks resolve their normal ancestors at every intermediate tip.
    std::vector<uint256> hashes(event_height + retention + 2);
    std::vector<CBlockIndex> indices(hashes.size());
    for (std::size_t height{0}; height < indices.size(); ++height) {
        WriteLE32(hashes[height].begin(), 700'000 + height);
        indices[height].nHeight = static_cast<int>(height);
        indices[height].pprev = height == 0 ? nullptr : &indices[height - 1];
        indices[height].phashBlock = &hashes[height];
        indices[height].BuildSkip();
    }

    const uint256 pro_tx_hash{uint256{120}};
    const COutPoint collateral{uint256{121}, 0};
    auto dmn_state{std::make_shared<CDeterministicMNState>()};
    dmn_state->keyIDOwner.begin()[0] = 1;
    dmn_state->nRegisteredHeight = 1;
    BOOST_REQUIRE(dmn_state->pqOwnerKey.UpdateCommitment(GlobalPublicKey{0x53}, creator_height));
    auto dmn{std::make_shared<CDeterministicMN>(1)};
    dmn->proTxHash = pro_tx_hash;
    dmn->collateralOutpoint = collateral;
    dmn->pdmnState = std::move(dmn_state);

    OperatorKeyState operator_state{OperatorKeyState::ForOperator(pro_tx_hash)};
    operator_state.has_global_key = 1;
    operator_state.global_key_active = 1;
    operator_state.global_key.key_version = 1;
    operator_state.global_key.public_key[0] = 1;
    operator_state.global_key.activated_height = 1;
    operator_state.global_key.child_key_commitment.generation = 1;
    operator_state.global_key.child_key_commitment.first_epoch = 0;
    operator_state.global_key.child_key_commitment.tree_id = uint256{122};
    operator_state.global_key.child_key_commitment.root = uint256{123};
    BOOST_REQUIRE(IsStoredGlobalKeyRecordStructurallyValid(
        operator_state.global_key));

    // As in the quarantine test, model an already-admitted trigger and vote.
    // Rebuild checks their exact branch/key context, without re-signing them.
    GovernanceAuthorization authorization;
    authorization.signed_height = creator_height;
    authorization.signed_block_hash = hashes[creator_height];
    authorization.pro_tx_hash = pro_tx_hash;
    authorization.global_key_version = 1;
    authorization.signature[0] = 1;
    std::vector<unsigned char> encoded_authorization;
    BOOST_REQUIRE(EncodeGovernanceAuthorization(
        authorization, encoded_authorization));
    const CTxDestination destination{PKHash(coinbaseKey.GetPubKey())};
    std::vector<CGovernancePayment> payments;
    payments.emplace_back(destination, COIN, uint256{124});
    CSuperblock schedule{event_height, std::move(payments)};
    CGovernanceObject trigger{
        uint256{}, 1, GetTime<std::chrono::seconds>().count(),
        uint256{}, schedule.GetHexStrData()};
    Governance::Object wire{trigger.Object()};
    wire.masternodeOutpoint = collateral;
    wire.vchSig = encoded_authorization;
    CDataStream network_object{SER_NETWORK, PROTOCOL_VERSION};
    network_object << wire;
    CGovernanceObject authorized_trigger;
    network_object >> authorized_trigger;
    CGovernanceVote vote{
        collateral, authorized_trigger.GetHash(),
        VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    vote.SetTime(GetTime<std::chrono::seconds>().count());
    authorization.signed_height = vote_height;
    authorization.signed_block_hash = hashes[vote_height];
    BOOST_REQUIRE(EncodeGovernanceAuthorization(
        authorization, encoded_authorization));
    vote.SetSignature(encoded_authorization);
    CGovernanceObjectVoteFile vote_file;
    vote_file.AddVote(vote);
    CGovernanceObject::vote_m_t current_votes;
    vote_rec_t vote_record;
    vote_record.mapInstances.emplace(
        VOTE_SIGNAL_FUNDING,
        vote_instance_t{VOTE_OUTCOME_YES, vote.GetTimestamp(),
                        vote.GetTimestamp()});
    current_votes.emplace(collateral, std::move(vote_record));
    CDataStream admitted_object{SER_DISK, PROTOCOL_VERSION};
    admitted_object << authorized_trigger.Object() << int64_t{0} << false
                    << current_votes << vote_file;
    CGovernanceObject admitted;
    admitted_object >> admitted;
    const uint256 trigger_hash{Access::InsertObject(
        *governance, std::move(admitted))};
    BOOST_REQUIRE(Access::RebuildIndexes(*governance));

    const auto rebuild_at = [&](const CBlockIndex& tip) {
        LOCK(::cs_main);
        CDeterministicMNList list{tip.GetBlockHash(), tip.nHeight, 1};
        list.AddMN(dmn, /*fBumpTotalCount=*/false);
        deterministicMNManager->m_evoDb->WriteCache(tip.GetBlockHash(), list);
        PQRegistrySnapshot snapshot;
        snapshot.height = tip.nHeight;
        snapshot.block_hash = tip.GetBlockHash();
        snapshot.operator_states.push_back(operator_state);
        governance->ObserveChainTip(&tip);
        Access::SetCachedHeight(*governance, tip.nHeight);
        std::set<uint256> reactivated_triggers;
        BOOST_REQUIRE(Access::RebuildTriggerState(
            *governance, tip, list, snapshot,
            /*recompute_cached_flags=*/false, &reactivated_triggers));
        Access::ReconcileResult reconciled;
        BOOST_REQUIRE(Access::ReconcileAllVotes(
            *governance, tip, list, snapshot,
            reactivated_triggers, reconciled));
        BOOST_REQUIRE(Access::RebuildTriggerState(
            *governance, tip, list, snapshot));
        BOOST_REQUIRE(Access::PublishReadyForTip(*governance, tip));
        BOOST_CHECK(!Access::IsCachedDelete(*governance, trigger_hash));
        if (tip.nHeight >= vote_height) {
            BOOST_CHECK_MESSAGE(Access::ObjectHasVote(
                *governance, trigger_hash, vote.GetHash()),
                "Funding vote missing at restored height " << tip.nHeight);
        }
        {
            LOCK(governance->cs);
            const auto* object{governance->FindConstGovernanceObject(trigger_hash)};
            BOOST_REQUIRE(object != nullptr);
            vote_rec_t current;
            const bool has_active_vote{object->GetCurrentMNVotes(collateral, current)};
            BOOST_CHECK_EQUAL(has_active_vote, tip.nHeight >= vote_height);
            if (has_active_vote) {
                // Reconciliation and inactive disk reloads preserve the
                // original admission rate timestamp without a fresh rate slot.
                BOOST_CHECK_EQUAL(current.mapInstances.at(VOTE_SIGNAL_FUNDING).nTime,
                                  vote.GetTimestamp());
            }
        }
        BOOST_CHECK_EQUAL(Access::IsPageObjectEligible(
            *governance, trigger_hash, tip.nHeight),
            tip.nHeight < event_height);
    };

    const CAmount regular_reward{100 * COIN};
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vout.emplace_back(regular_reward, CScript() << OP_TRUE);
    coinbase.vout.emplace_back(COIN, GetScriptForDestination(destination));
    CBlock block;
    block.vtx.emplace_back(MakeTransactionRef(coinbase));
    const auto check_exact_payment = [&](const CBlockIndex& index) {
        LOCK(::cs_main);
        std::string error;
        bool exact{false};
        BOOST_CHECK_MESSAGE(IsBlockValueValid(
            block, &index, regular_reward, error, /*fJustCheck=*/true,
            /*check_superblock=*/true, &exact), error);
        BOOST_CHECK(exact);
        CBlock missing_payment{block};
        CMutableTransaction missing{coinbase};
        missing.vout.pop_back();
        missing_payment.vtx[0] = MakeTransactionRef(missing);
        BOOST_CHECK(!IsBlockValueValid(
            missing_payment, &index, regular_reward, error,
            /*fJustCheck=*/true, /*check_superblock=*/true));
    };

    rebuild_at(indices[event_height - 1]);
    check_exact_payment(indices[event_height]);
    WITH_LOCK(cs_main,
        indices[event_height].nStatus |= BLOCK_GOVERNANCE_VALIDATED);
    rebuild_at(indices[event_height]);
    CSuperblockManager::ExecuteBestSuperblock(
        event_height, &indices[event_height]);
    rebuild_at(indices[event_height + 1]);
    rebuild_at(indices[event_height + 2]);
    BOOST_CHECK(Access::TriggerStatus(*governance, trigger_hash) ==
                SeenObjectStatus::Executed);
    CDataStream recent_past_cache{SER_DISK, PROTOCOL_VERSION};
    {
        LOCK(governance->cs);
        const auto* object{governance->FindConstGovernanceObject(trigger_hash)};
        BOOST_REQUIRE(object != nullptr);
        recent_past_cache << *object;
    }

    // Disconnect S+2 -> S+1 -> S -> S-1. The first intermediate rebuild used
    // to permanently delete the still-needed trigger and suppress peer retry.
    for (int height{event_height + 1}; height >= event_height - 1; --height) {
        rebuild_at(indices[height]);
    }
    BOOST_CHECK(Access::TriggerStatus(*governance, trigger_hash) ==
                SeenObjectStatus::Valid);
    uint256 replacement_hash{uint256{125}};
    CBlockIndex replacement;
    replacement.nHeight = event_height;
    replacement.pprev = &indices[event_height - 1];
    replacement.phashBlock = &replacement_hash;
    replacement.BuildSkip();
    check_exact_payment(replacement);

    // A deeper disconnect crosses the vote's signing height while leaving
    // the earlier trigger authorization valid. Returning to the same branch
    // must restore the vote and accept the same previously valid block S.
    rebuild_at(indices[vote_height]);
    rebuild_at(indices[creator_height]);
    BOOST_CHECK((Access::TriggerStateCounts(*governance) ==
                 std::pair<std::size_t, std::size_t>{1, 0}));
    {
        LOCK(governance->cs);
        const auto* object{governance->FindConstGovernanceObject(trigger_hash)};
        BOOST_REQUIRE(object != nullptr);
        BOOST_CHECK_EQUAL(object->GetAbsoluteYesCount(VOTE_SIGNAL_FUNDING), 0);
    }
    rebuild_at(indices[vote_height]);
    rebuild_at(indices[event_height - 1]);
    BOOST_CHECK((Access::TriggerStateCounts(*governance) ==
                 std::pair<std::size_t, std::size_t>{1, 0}));
    check_exact_payment(indices[event_height]);

    // Persist while the vote is branch-inactive. A cache reload must retain
    // its authorization without counting it until the original branch is
    // restored, just as the in-memory rollback above does.
    rebuild_at(indices[vote_height]);
    rebuild_at(indices[creator_height]);
    CDataStream inactive_vote_cache{SER_DISK, PROTOCOL_VERSION};
    {
        LOCK(governance->cs);
        const auto* object{governance->FindConstGovernanceObject(trigger_hash)};
        BOOST_REQUIRE(object != nullptr);
        BOOST_CHECK_EQUAL(object->GetAbsoluteYesCount(VOTE_SIGNAL_FUNDING), 0);
        inactive_vote_cache << *object;
    }
    governance->DeleteGovernanceObject(trigger_hash);
    CGovernanceObject reloaded_inactive;
    inactive_vote_cache >> reloaded_inactive;
    BOOST_CHECK(inactive_vote_cache.empty());
    BOOST_REQUIRE(Access::InsertObject(
        *governance, std::move(reloaded_inactive)) == trigger_hash);
    BOOST_REQUIRE(Access::RebuildIndexes(*governance));
    rebuild_at(indices[creator_height]);
    {
        LOCK(governance->cs);
        const auto* object{governance->FindConstGovernanceObject(trigger_hash)};
        BOOST_REQUIRE(object != nullptr);
        BOOST_CHECK_EQUAL(object->GetAbsoluteYesCount(VOTE_SIGNAL_FUNDING), 0);
    }
    rebuild_at(indices[vote_height]);
    rebuild_at(indices[event_height - 1]);
    check_exact_payment(indices[event_height]);

    // A recent-past cache reload reconstructs Valid status, as on startup,
    // and must preserve its original funding vote for the same rollback.
    governance->DeleteGovernanceObject(trigger_hash);
    CGovernanceObject reloaded;
    recent_past_cache >> reloaded;
    BOOST_CHECK(Access::InsertObject(*governance, std::move(reloaded)) ==
                trigger_hash);
    BOOST_REQUIRE(Access::RebuildIndexes(*governance));
    rebuild_at(indices[event_height + 1]);
    BOOST_CHECK(Access::TriggerStatus(*governance, trigger_hash) ==
                SeenObjectStatus::Valid);
    rebuild_at(indices[event_height]);
    rebuild_at(indices[event_height - 1]);
    check_exact_payment(replacement);

    // Retention still ends at the existing Valid-trigger expiry boundary.
    const int expiry_height{event_height + std::min(576, retention)};
    rebuild_at(indices[expiry_height]);
    WITH_LOCK(governance->cs, governance->CleanAndRemoveTriggers());
    BOOST_REQUIRE(Access::GetTrigger(*governance, trigger_hash));
    rebuild_at(indices[expiry_height + 1]);
    WITH_LOCK(governance->cs, governance->CleanAndRemoveTriggers());
    BOOST_CHECK(!Access::GetTrigger(*governance, trigger_hash));
    BOOST_CHECK(Access::IsCachedDelete(*governance, trigger_hash));
}

BOOST_FIXTURE_TEST_CASE(
    governance_persisted_vote_budget_is_atomic_at_boundary,
    TestChain100Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    const uint256 parent{uint256{110}};
    CGovernanceVote first{
        COutPoint{uint256{111}, 0}, parent,
        VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    first.SetTime(1);
    first.SetSignature(std::vector<unsigned char>{0x01});
    const uint64_t vote_bytes{Access::VoteBytes(first)};
    const uint64_t limit{Access::MaxPersistedVoteBytes()};
    BOOST_REQUIRE_LT(vote_bytes, limit);

    Access::SetPersistedVoteBytes(*governance, limit);
    BOOST_CHECK(!Access::StoreOrphanVote(
        *governance, parent, first,
        GetTime<std::chrono::seconds>().count() + 60));
    BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 0U);
    BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), limit);

    Access::SetPersistedVoteBytes(*governance, limit - vote_bytes);
    BOOST_REQUIRE(Access::StoreOrphanVote(
        *governance, parent, first,
        GetTime<std::chrono::seconds>().count() + 60));
    BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), limit);

    CGovernanceVote overflow{
        COutPoint{uint256{112}, 0}, parent,
        VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    overflow.SetTime(2);
    BOOST_CHECK(!Access::StoreOrphanVote(
        *governance, parent, overflow,
        GetTime<std::chrono::seconds>().count() + 60));
    BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 1U);
    BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), limit);

    Access::ClearOrphanVotes(*governance);
    BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), 0U);
}

BOOST_FIXTURE_TEST_CASE(
    governance_orphan_cleanup_preserves_live_vote_accounting,
    TestChain100Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    const int64_t now{GetTime<std::chrono::seconds>().count()};
    const uint256 first_parent{uint256{113}};
    const uint256 second_parent{uint256{114}};
    CGovernanceVote expired{
        COutPoint{uint256{115}, 0}, first_parent,
        VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    CGovernanceVote at_boundary{
        COutPoint{uint256{116}, 0}, first_parent,
        VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    CGovernanceVote live{
        COutPoint{uint256{117}, 0}, second_parent,
        VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    const uint64_t expired_bytes{Access::VoteBytes(expired)};
    const uint64_t boundary_bytes{Access::VoteBytes(at_boundary)};
    const uint64_t live_bytes{Access::VoteBytes(live)};

    BOOST_REQUIRE(Access::StoreOrphanVote(
        *governance, first_parent, expired, now - 1));
    BOOST_REQUIRE(Access::StoreOrphanVote(
        *governance, first_parent, at_boundary, now));
    BOOST_REQUIRE(Access::StoreOrphanVote(
        *governance, second_parent, live, now + 60));
    BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 3U);
    BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance),
                      expired_bytes + boundary_bytes + live_bytes);

    // Expiry is strict: the vote at the current time survives this round.
    Access::CleanOrphanObjects(*governance);
    BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 2U);
    BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance),
                      boundary_bytes + live_bytes);
    Access::CleanOrphanObjects(*governance);
    BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 2U);
    BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance),
                      boundary_bytes + live_bytes);

    SetMockTime(now + 1);
    Access::CleanOrphanObjects(*governance);
    BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 1U);
    BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), live_bytes);

    SetMockTime(now + 61);
    Access::CleanOrphanObjects(*governance);
    BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 0U);
    BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), 0U);
    Access::CleanOrphanObjects(*governance);
    BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 0U);
    BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), 0U);
}

BOOST_FIXTURE_TEST_CASE(
    verified_orphan_vote_reports_retention_and_rejects_corrupt_variant,
    TestChainDIP3V19Setup)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    BOOST_REQUIRE(tip != nullptr);

    const uint256 tip_hash{tip->GetBlockHash()};
    const CDeterministicMNList original_list{
        deterministicMNManager->GetListForBlock(tip)};
    struct RestoreMNList {
        uint256 tip_hash;
        CDeterministicMNList list;
        ~RestoreMNList()
        {
            deterministicMNManager->m_evoDb->WriteCache(
                tip_hash, std::move(list));
        }
    } restore{tip_hash, original_list};

    CKey voting_key;
    voting_key.MakeNewKey(/*fCompressed=*/true);
    auto state{std::make_shared<CDeterministicMNState>()};
    state->keyIDOwner = voting_key.GetPubKey().GetID();
    state->keyIDVoting = voting_key.GetPubKey().GetID();
    state->nRegisteredHeight = 1;
    uint64_t internal_id{1};
    while (original_list.GetMNByInternalId(internal_id)) ++internal_id;
    auto dmn{std::make_shared<CDeterministicMN>(internal_id)};
    dmn->proTxHash = InsecureRand256();
    dmn->collateralOutpoint = COutPoint{InsecureRand256(), 0};
    dmn->pdmnState = std::move(state);
    CDeterministicMNList validation_mn_list{original_list};
    validation_mn_list.AddMN(dmn);
    deterministicMNManager->m_evoDb->WriteCache(
        tip_hash, validation_mn_list);

    CGovernanceVote vote{
        dmn->collateralOutpoint, InsecureRand256(),
        VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    BOOST_REQUIRE(vote.Sign(
        voting_key, voting_key.GetPubKey().GetID()));
    BOOST_REQUIRE(vote.IsValid(validation_mn_list));

    bool orphan_vote_retained{false};
    CGovernanceException orphan_exception;
    BOOST_CHECK(!Access::ProcessVoteAtHeight(
        *governance, tip->nHeight, vote, orphan_exception,
        *m_node.connman, &orphan_vote_retained));
    BOOST_CHECK(orphan_vote_retained);
    BOOST_CHECK_EQUAL(
        orphan_exception.GetType(), GOVERNANCE_EXCEPTION_WARNING);
    BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 1U);

    bool duplicate_vote_retained{false};
    CGovernanceException duplicate_exception;
    BOOST_CHECK(!Access::ProcessVoteAtHeight(
        *governance, tip->nHeight, vote, duplicate_exception,
        *m_node.connman, &duplicate_vote_retained));
    BOOST_CHECK(duplicate_vote_retained);
    BOOST_CHECK_EQUAL(
        duplicate_exception.GetType(), GOVERNANCE_EXCEPTION_WARNING);
    BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 1U);

    CGovernanceVote corrupt{vote};
    corrupt.SetSignature(std::vector<unsigned char>(
        CPubKey::COMPACT_SIGNATURE_SIZE, 0));
    bool corrupt_vote_retained{true};
    CGovernanceException corrupt_exception;
    BOOST_CHECK(!Access::ProcessVoteAtHeight(
        *governance, tip->nHeight, corrupt, corrupt_exception,
        *m_node.connman, &corrupt_vote_retained));
    BOOST_CHECK(!corrupt_vote_retained);
    BOOST_CHECK_EQUAL(
        corrupt_exception.GetType(),
        GOVERNANCE_EXCEPTION_PERMANENT_ERROR);
    BOOST_CHECK_EQUAL(corrupt_exception.GetNodePenalty(), 20);
    BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 1U);
}

static void CheckGovernancePQOrphanAdmission(
    TestChain100Setup& fixture, bool check_read_failures)
{
    using Access = governance_tests::CGovernanceManagerTestAccess;
    using namespace llmq::pq;
    BOOST_REQUIRE(governance != nullptr);
    BOOST_REQUIRE(deterministicMNManager != nullptr);
    auto& chainman{*fixture.m_node.chainman};
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    constexpr int preparation_height{1295};
    constexpr int activation_height{1296};
    constexpr int tip_height{1297};
    std::vector<uint256> hashes(tip_height + 1);
    std::vector<CBlockIndex> indices(tip_height + 1);
    for (int height{0}; height <= tip_height; ++height) {
        WriteLE32(hashes[height].begin(), 910'000 + height);
        indices[height].nHeight = height;
        indices[height].pprev = height == 0 ? nullptr : &indices[height - 1];
        indices[height].phashBlock = &hashes[height];
        indices[height].BuildSkip();
    }
    struct RestoreFixtureState {
        ChainstateManager& chainman;
        Consensus::Params& consensus;
        const Consensus::Params original_consensus;
        CBlockIndex* original_tip;
        std::unique_ptr<CDeterministicMNManager> original_manager;
        ~RestoreFixtureState()
        {
            LOCK(::cs_main);
            governance->ObserveChainTip(nullptr);
            chainman.ActiveChain().SetTip(*original_tip);
            deterministicMNManager = std::move(original_manager);
            consensus = original_consensus;
        }
    } restore{chainman, consensus, consensus,
              WITH_LOCK(::cs_main, return chainman.ActiveTip()),
              std::move(deterministicMNManager)};
    BOOST_REQUIRE(restore.original_tip != nullptr);
    consensus.DIP0003Height = preparation_height - 1;
    consensus.DIP0003EnforcementHeight = preparation_height - 1;
    consensus.nPQPreparationHeight = preparation_height;
    consensus.nPQActivationHeight = activation_height;
    consensus.nPQChainLockEpochOrigin = 1440;
    consensus.nPQRegistrationCutoffBlocks = 144;
    consensus.nPQFutureHorizonEpochs = 8;
    consensus.nGovernanceMinQuorum = 1;
    PQRegistryConfig registry_config;
    BOOST_REQUIRE(GetPQRegistryConfig(consensus, registry_config) ==
                  PQRegistryDeploymentResult::VALID);

    slhdsa::KeyGenerationSeed operator_seed{};
    slhdsa::KeyGenerationSeed voting_seed{};
    operator_seed[0] = 1;
    voting_seed[0] = 2;
    auto operator_key{slhdsa::GenerateSecretKey(operator_seed)};
    auto voting_key{slhdsa::GenerateSecretKey(voting_seed)};
    BOOST_REQUIRE(operator_key);
    BOOST_REQUIRE(voting_key);
    const uint256 pro_tx_hash{uint256{208}};
    const COutPoint collateral{uint256{209}, 0};
    VotingKeyRecord voting_record;
    GlobalPublicKey voting_public{};
    BOOST_REQUIRE(voting_key->GetPublicKey(voting_public));
    voting_record.commitment = VotingAuthorityCommitment(consensus.hashGenesisBlock, voting_public);
    voting_record.key_version = 1;
    voting_record.activated_height = activation_height;
    BOOST_REQUIRE(voting_record.HasActiveKey());
    auto member{std::make_shared<CDeterministicMN>(1)};
    member->proTxHash = pro_tx_hash;
    member->collateralOutpoint = collateral;
    auto member_state{std::make_shared<CDeterministicMNState>()};
    member_state->keyIDOwner = fixture.coinbaseKey.GetPubKey().GetID();
    member_state->keyIDVoting = fixture.coinbaseKey.GetPubKey().GetID();
    member_state->nRegisteredHeight = preparation_height - 1;
    member_state->pqVotingKey = voting_record;
    BOOST_REQUIRE(member_state->pqOwnerKey.UpdateCommitment(GlobalPublicKey{0x54}, preparation_height));
    member->pdmnState = std::move(member_state);

    OperatorKeyState operator_state{OperatorKeyState::ForOperator(pro_tx_hash)};
    const auto initial_schedule{DeriveOperatorKeyScheduleView(
        registry_config.schedule, preparation_height,
        registry_config.registration_cutoff_blocks,
        registry_config.future_horizon_epochs)};
    BOOST_REQUIRE(initial_schedule);
    operator_state.schedule_initialized = 1;
    operator_state.schedule = OperatorKeyScheduleState::FromView(*initial_schedule);
    operator_state.has_global_key = 1;
    operator_state.global_key_active = 1;
    operator_state.global_key.key_version = 1;
    BOOST_REQUIRE(operator_key->GetPublicKey(operator_state.global_key.public_key));
    operator_state.global_key.activated_height = preparation_height;
    operator_state.global_key.child_key_commitment.generation = 1;
    operator_state.global_key.child_key_commitment.first_epoch = 0;
    const auto tree_id{GetChildKeyTreeId(
        consensus.hashGenesisBlock, pro_tx_hash,
        operator_state.global_key.child_key_commitment.generation,
        operator_state.global_key.child_key_commitment.first_epoch)};
    BOOST_REQUIRE(tree_id);
    operator_state.global_key.child_key_commitment.tree_id = *tree_id;
    operator_state.global_key.child_key_commitment.root = uint256{210};
    BOOST_REQUIRE(operator_state.IsStructurallyValid());

    const DBParams dmn_db_params{
        .path = fixture.m_path_root / "governance_pq_orphans_evodb",
        .cache_bytes = 1 << 20,
        .memory_only = false,
        .wipe_data = false,
    };
    DBParams registry_db_params{dmn_db_params};
    registry_db_params.path =
        fixture.m_path_root / "governance_pq_orphans_evodb_pq_registry";
    registry_db_params.cache_bytes /= 2;
    auto previous_root{PQRegistrySnapshot{}.RecomputeConsensusStateRoot(
        consensus.hashGenesisBlock)};
    BOOST_REQUIRE(previous_root);
    {
        PQRegistryManager writer{
            registry_db_params, consensus.hashGenesisBlock, registry_config,
            evo::MakeAuxiliaryHistoryGCDeployment(consensus).configuration_id};
        std::optional<OperatorKeyState> previous_state;
        for (int height{preparation_height}; height <= tip_height; ++height) {
            const auto schedule{DeriveOperatorKeyScheduleView(
                registry_config.schedule, height,
                registry_config.registration_cutoff_blocks,
                registry_config.future_horizon_epochs)};
            BOOST_REQUIRE(schedule);
            BOOST_REQUIRE(operator_state.Advance(*schedule) ==
                          OperatorKeyStateResult::OK);
            PQRegistrySnapshot snapshot;
            snapshot.operator_states.push_back(operator_state);
            const auto root{snapshot.RecomputeConsensusStateRoot(
                consensus.hashGenesisBlock)};
            BOOST_REQUIRE(root);
            PQRegistryDiskSnapshot disk;
            disk.is_checkpoint = height == preparation_height;
            disk.height = height;
            disk.block_hash = hashes[height];
            disk.previous_block_hash = hashes[height - 1];
            disk.previous_consensus_state_root = *previous_root;
            if (!previous_state || *previous_state != operator_state) {
                disk.operator_states.push_back(operator_state);
            }
            if (disk.is_checkpoint != 0) {
                disk.checkpoint_operator_states.push_back(operator_state);
            }
            disk.consensus_state_root = *root;
            BOOST_REQUIRE(writer.WriteExactSnapshotForTesting(disk.block_hash, disk));
            previous_state = operator_state;
            previous_root = root;
        }
    }
    deterministicMNManager =
        std::make_unique<CDeterministicMNManager>(dmn_db_params);
    CDeterministicMNList validation_mn_list{hashes[tip_height], tip_height, 1};
    validation_mn_list.AddMN(member, /*fBumpTotalCount=*/false);
    deterministicMNManager->m_evoDb->WriteCache(
        hashes[tip_height], validation_mn_list);
    {
        LOCK(::cs_main);
        chainman.ActiveChain().SetTip(indices[tip_height]);
    }
    Access::SetReady(*governance, true);
    BOOST_REQUIRE(IsPQGovernanceEnabledAtHeight(tip_height));
    BOOST_REQUIRE_EQUAL(Access::OrphanVoteCount(*governance), 0U);
    BOOST_REQUIRE_EQUAL(Access::PersistedVoteBytes(*governance), 0U);
    int previous_superblock{0};
    int event_height{0};
    CSuperblock::GetNearestSuperblocksHeights(
        tip_height, previous_superblock, event_height);
    BOOST_REQUIRE_GT(event_height, tip_height);
    uint64_t accepted_bytes{0};
    int revision{0};

    if (check_read_failures) {
        using ReadAccess = llmq::pq::test::PQRegistryReadErrorTestAccess;
        auto& connman{*fixture.m_node.connman};
        auto& peerman{*fixture.m_node.peerman};
        const auto ready_epoch{Access::ValidationContextEpoch(*governance)};
        BOOST_REQUIRE(ready_epoch);
        const auto check_ready = [&] {
            BOOST_CHECK(WITH_LOCK(::cs_main,
                return chainman.ActiveTip() == &indices[tip_height]));
            BOOST_CHECK(governance->IsReadyForTip(&indices[tip_height]));
            BOOST_CHECK(Access::ValidationContextEpoch(*governance) == ready_epoch);
        };
        const auto make_parent = [&](bool proposal) {
            std::vector<CGovernancePayment> payments;
            payments.emplace_back(
                PKHash(fixture.coinbaseKey.GetPubKey()), COIN, pro_tx_hash);
            CSuperblock schedule{event_height, std::move(payments)};
            return CGovernanceObject{
                uint256{}, ++revision, GetTime<std::chrono::seconds>().count(),
                uint256{}, proposal ? "7b2274797065223a317d" : schedule.GetHexStrData()};
        };
        const auto insert_parent = [&](CGovernanceObject&& parent) {
            const uint256 hash{parent.GetHash()};
            if (parent.GetObjectType() == GOVERNANCE_OBJECT_PROPOSAL) {
                BOOST_REQUIRE(Access::InsertObject(*governance, std::move(parent)) == hash);
            } else {
                uint256 inserted;
                BOOST_REQUIRE(Access::InsertPreviouslyAdmittedTrigger(
                    *governance, std::move(parent), inserted));
                BOOST_REQUIRE(inserted == hash);
            }
        };
        const auto make_vote = [&](const uint256& parent,
                                   GovernanceAuthPurpose purpose,
                                   vote_signal_enum_t signal = VOTE_SIGNAL_FUNDING) {
            CGovernanceVote vote{collateral, parent, signal, VOTE_OUTCOME_YES};
            vote.SetTime(100 + revision);
            GovernanceAuthorization authorization;
            authorization.signed_height = tip_height;
            authorization.signed_block_hash = hashes[tip_height];
            authorization.pro_tx_hash = pro_tx_hash;
            authorization.global_key_version = 1;
            const bool funding{purpose == GovernanceAuthPurpose::PROPOSAL_FUNDING_VOTE};
            if (funding) {
                authorization.signer_type = GovernanceSigner::FUNDING_VOTER;
                authorization.voting_public_key = voting_public;
                authorization.voting_leaf_version = p2mr::SLH_LEAF_VERSION;
            }
            const auto digest{funding
                ? GetGovernanceFundingAuthorizationHash(
                      consensus.hashGenesisBlock, voting_record, authorization,
                      vote.GetSignatureHash())
                : GetGovernanceAuthorizationHash(
                      consensus.hashGenesisBlock, operator_state.global_key,
                      authorization, purpose, vote.GetSignatureHash())};
            BOOST_REQUIRE(digest);
            BOOST_REQUIRE(slhdsa::SignDeterministic(
                funding ? *voting_key : *operator_key,
                std::span<const uint8_t>{digest->begin(), digest->size()},
                GetGlobalAuthContext(funding
                    ? GlobalAuthPurpose::GOVERNANCE_PROPOSAL_FUNDING_VOTE
                    : GlobalAuthPurpose::GOVERNANCE_VOTE), authorization.signature));
            std::vector<unsigned char> encoded;
            BOOST_REQUIRE(EncodeGovernanceAuthorization(authorization, encoded));
            vote.SetSignature(std::move(encoded));
            return vote;
        };
        const auto admit_orphan = [&](const CGovernanceVote& vote) {
            bool retained{false};
            CGovernanceException exception;
            BOOST_CHECK(!Access::ProcessVote(
                *governance, vote, exception, connman, &retained));
            BOOST_REQUIRE_MESSAGE(retained, exception.what());
            BOOST_CHECK_EQUAL(exception.GetType(), GOVERNANCE_EXCEPTION_WARNING);
            const auto stored{Access::OrphanVotes(*governance, vote.GetParentHash())};
            const auto it{std::find_if(stored.begin(), stored.end(), [&](const auto& pair) {
                return pair.first.HasSameWireEncoding(vote);
            })};
            BOOST_REQUIRE(it != stored.end());
            return *it;
        };
        const auto check_only_orphan = [&](const vote_time_pair_t& expected) {
            const auto stored{Access::OrphanVotes(*governance, expected.first.GetParentHash())};
            BOOST_REQUIRE_EQUAL(stored.size(), 1U);
            BOOST_CHECK(stored.front().first.HasSameWireEncoding(expected.first));
            BOOST_CHECK_EQUAL(stored.front().second, expected.second);
            BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 1U);
            BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance),
                              accepted_bytes + Access::VoteBytes(expected.first));
            BOOST_CHECK(!governance->HaveVoteForHash(expected.first.GetHash()));
            check_ready();
        };
        const auto check_promoted = [&](const CGovernanceVote& vote,
                                        std::size_t expected_votes = 1) {
            Access::CheckOrphanVotes(*governance, vote.GetParentHash(), peerman);
            accepted_bytes += Access::VoteBytes(vote);
            BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 0U);
            const auto stored{Access::RetainedVote(
                *governance, vote.GetParentHash(), vote.GetHash())};
            BOOST_REQUIRE(stored);
            BOOST_CHECK(stored->HasSameWireEncoding(vote));
            BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), accepted_bytes);
            Access::CheckOrphanVotes(*governance, vote.GetParentHash(), peerman);
            BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), accepted_bytes);
            {
                LOCK(governance->cs);
                const auto* object{governance->FindConstGovernanceObject(vote.GetParentHash())};
                BOOST_REQUIRE(object);
                BOOST_CHECK_EQUAL(object->GetVoteFile().GetVoteCount(), expected_votes);
            }
            check_ready();
        };
        enum class ReadFailure { MISSING_REGISTRY, THROWING_REGISTRY, THROWING_DMN };
        const auto failure_name = [](ReadFailure failure) {
            switch (failure) {
            case ReadFailure::MISSING_REGISTRY: return "missing registry snapshot";
            case ReadFailure::THROWING_REGISTRY: return "throwing registry read";
            case ReadFailure::THROWING_DMN: return "throwing DMN read";
            }
            return "unknown read failure";
        };
        const auto with_read_failure = [&](ReadFailure failure, const auto& action) {
            if (failure == ReadFailure::THROWING_DMN) {
                deterministicMNManager->m_evoDb->EraseCache(uint256{});
                deterministicMNManager->m_evoDb->FailNextFlushBatchForTesting();
                action();
            } else if (failure == ReadFailure::THROWING_REGISTRY) {
                ReadAccess::FailNextRead(*deterministicMNManager);
                action();
            } else {
                ReadAccess::ScopedMissingSnapshot missing{
                    *deterministicMNManager, hashes[tip_height]};
                PQRegistryReadView view;
                std::string error;
                bool available{true};
                BOOST_CHECK_NO_THROW(available = deterministicMNManager->GetPQRegistryReadView(
                    &indices[tip_height], view, error));
                BOOST_REQUIRE(!available);
                BOOST_CHECK(error.find("snapshot-not-found") != std::string::npos);
                action();
                BOOST_REQUIRE(missing.Restore());
            }
            check_ready();
        };

        // A stable, published authority epoch does not make a missing local
        // registry record evidence that an already retained signature is bad.
        for (const auto failure : {ReadFailure::MISSING_REGISTRY, ReadFailure::THROWING_DMN}) {
            BOOST_TEST_CONTEXT("retained orphan, " << failure_name(failure)) {
                auto parent{make_parent(true)};
                const auto vote{make_vote(parent.GetHash(),
                    GovernanceAuthPurpose::PROPOSAL_FUNDING_VOTE)};
                const auto retained{admit_orphan(vote)};
                insert_parent(std::move(parent));
                with_read_failure(failure, [&] {
                    BOOST_CHECK_NO_THROW(Access::CheckOrphanVotes(
                        *governance, vote.GetParentHash(), peerman));
                    check_only_orphan(retained);
                });
                check_promoted(vote);
            }
        }

        // One unavailable result must not poison the other candidates in a
        // batch: later valid votes promote and established invalid votes drop.
        {
            BOOST_TEST_CONTEXT("mixed orphan batch, one throwing registry read") {
                auto parent{make_parent(false)};
                const auto first{make_vote(parent.GetHash(), GovernanceAuthPurpose::TRIGGER_VOTE)};
                const auto second{make_vote(parent.GetHash(), GovernanceAuthPurpose::TRIGGER_VOTE,
                                            VOTE_SIGNAL_VALID)};
                auto invalid{make_vote(parent.GetHash(), GovernanceAuthPurpose::TRIGGER_VOTE,
                                       VOTE_SIGNAL_DELETE)};
                invalid.SetTime(invalid.GetTimestamp() + 1); // Preserve the envelope but break its signature.
                const auto retained{admit_orphan(first)};
                (void)admit_orphan(second);
                BOOST_REQUIRE(first < second);
                BOOST_REQUIRE(second < invalid);
                BOOST_REQUIRE(Access::StoreOrphanVote(
                    *governance, parent.GetHash(), invalid, retained.second));
                insert_parent(std::move(parent));
                with_read_failure(ReadFailure::THROWING_REGISTRY, [&] {
                    BOOST_CHECK_NO_THROW(Access::CheckOrphanVotes(
                        *governance, first.GetParentHash(), peerman));
                });
                accepted_bytes += Access::VoteBytes(second);
                BOOST_CHECK(Access::ObjectHasVote(*governance, second.GetParentHash(), second.GetHash()));
                BOOST_CHECK(!governance->HaveVoteForHash(invalid.GetHash()));
                check_only_orphan(retained);
                check_promoted(first, 2);
            }
        }

        // A log emitted by a later basic-invalid candidate occurs after the
        // first vote's full verification, but before its locked context check.
        // Injecting the existing one-shot read fault there exercises transfer
        // failure without a production callback or an asynchronous race.
        {
            BOOST_TEST_CONTEXT("orphan commit-context read failure") {
                auto parent{make_parent(false)};
                const auto vote{make_vote(parent.GetHash(), GovernanceAuthPurpose::TRIGGER_VOTE)};
                const auto retained{admit_orphan(vote)};
                CGovernanceVote invalid{collateral, parent.GetHash(), VOTE_SIGNAL_VALID,
                    VOTE_OUTCOME_NO};
                invalid.SetTime(TicksSinceEpoch<std::chrono::seconds>(GetAdjustedTime()) + 3601);
                BOOST_REQUIRE(vote < invalid);
                BOOST_REQUIRE(Access::StoreOrphanVote(
                    *governance, parent.GetHash(), invalid, retained.second));
                insert_parent(std::move(parent));
                bool injected{false};
                {
                    DebugLogHelper inject{
                        "vote is too far ahead of current time",
                        [&](const std::string* line) {
                            if (line == nullptr) return false;
                            injected = true;
                            ReadAccess::FailNextRead(*deterministicMNManager);
                            return true;
                        }};
                    BOOST_CHECK_NO_THROW(Access::CheckOrphanVotes(
                        *governance, vote.GetParentHash(), peerman));
                }
                BOOST_REQUIRE(injected);
                check_only_orphan(retained);
                check_promoted(vote);
            }
        }

        for (const bool known_parent : {false, true}) {
            for (const auto failure : {ReadFailure::MISSING_REGISTRY,
                                       ReadFailure::THROWING_REGISTRY, ReadFailure::THROWING_DMN}) {
                BOOST_TEST_CONTEXT("fresh vote, known_parent=" << known_parent
                                   << ", " << failure_name(failure)) {
                    auto parent{make_parent(true)};
                    const auto vote{make_vote(parent.GetHash(),
                        GovernanceAuthPurpose::PROPOSAL_FUNDING_VOTE)};
                    if (known_parent) insert_parent(std::move(parent));
                    with_read_failure(failure, [&] {
                        bool retained{true};
                        bool admitted{true};
                        CGovernanceException exception;
                        BOOST_CHECK_NO_THROW(admitted = Access::ProcessVote(
                            *governance, vote, exception, connman, &retained));
                        BOOST_CHECK(!admitted);
                        BOOST_CHECK(!retained);
                        BOOST_CHECK_EQUAL(exception.GetType(), GOVERNANCE_EXCEPTION_TEMPORARY_ERROR);
                        BOOST_CHECK_EQUAL(exception.GetNodePenalty(), 0);
                        BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 0U);
                        BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), accepted_bytes);
                    });
                    if (known_parent) {
                        CGovernanceException exception;
                        BOOST_REQUIRE_MESSAGE(Access::ProcessVote(
                            *governance, vote, exception, connman), exception.what());
                        accepted_bytes += Access::VoteBytes(vote);
                        BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), accepted_bytes);
                    } else {
                        (void)admit_orphan(vote);
                        insert_parent(std::move(parent));
                        check_promoted(vote);
                    }
                }
            }
        }

        // Actual signature corruption and a revoked delegated voting key
        // still carry permanent rejection and release retained orphan bytes.
        for (const bool revoked : {false, true}) {
            BOOST_TEST_CONTEXT("invalid control, revoked=" << revoked) {
                auto parent{make_parent(true)};
                auto vote{make_vote(parent.GetHash(), GovernanceAuthPurpose::PROPOSAL_FUNDING_VOTE)};
                const auto retained{admit_orphan(vote)};
                if (revoked) {
                    auto revoked_state{std::make_shared<CDeterministicMNState>(*member->pdmnState)};
                    revoked_state->pqVotingKey.commitment = {};
                    auto revoked_member{std::make_shared<CDeterministicMN>(*member)};
                    revoked_member->pdmnState = std::move(revoked_state);
                    CDeterministicMNList revoked_list{hashes[tip_height], tip_height, 1};
                    revoked_list.AddMN(revoked_member, false);
                    deterministicMNManager->m_evoDb->WriteCache(hashes[tip_height], revoked_list);
                } else {
                    Access::ClearOrphanVotes(*governance);
                    vote.SetTime(vote.GetTimestamp() + 1);
                    BOOST_REQUIRE(Access::StoreOrphanVote(
                        *governance, parent.GetHash(), vote, retained.second));
                }
                insert_parent(std::move(parent));
                CGovernanceException exception;
                BOOST_CHECK(!Access::ProcessVote(*governance, vote, exception, connman));
                BOOST_CHECK_EQUAL(exception.GetType(), GOVERNANCE_EXCEPTION_PERMANENT_ERROR);
                BOOST_CHECK_EQUAL(exception.GetNodePenalty(), 20);
                Access::CheckOrphanVotes(*governance, vote.GetParentHash(), peerman);
                BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 0U);
                BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), accepted_bytes);
                BOOST_CHECK(!governance->HaveVoteForHash(vote.GetHash()));
                deterministicMNManager->m_evoDb->WriteCache(hashes[tip_height], validation_mn_list);
                check_ready();
            }
        }
        return;
    }

    for (const bool proposal_parent : {true, false}) {
        for (const bool voting_authority : {true, false}) {
            BOOST_TEST_CONTEXT("proposal_parent=" << proposal_parent
                               << ", voting_authority=" << voting_authority) {
                ++revision;
                std::vector<CGovernancePayment> payments;
                payments.emplace_back(
                    PKHash(fixture.coinbaseKey.GetPubKey()), COIN, pro_tx_hash);
                CSuperblock schedule{event_height, std::move(payments)};
                // Parent admission is separate from the orphan's signature
                // verification; the minimal proposal keeps this role test focused.
                CGovernanceObject parent{
                    uint256{}, revision,
                    GetTime<std::chrono::seconds>().count(), uint256{},
                    proposal_parent ? "7b2274797065223a317d" : schedule.GetHexStrData()};
                BOOST_REQUIRE_EQUAL(parent.GetObjectType(),
                    proposal_parent ? GOVERNANCE_OBJECT_PROPOSAL : GOVERNANCE_OBJECT_TRIGGER);
                const uint256 parent_hash{parent.GetHash()};
                CGovernanceVote vote{
                    collateral, parent_hash, VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
                vote.SetTime(100 + revision);
                GovernanceAuthorization authorization;
                authorization.signed_height = tip_height;
                authorization.signed_block_hash = hashes[tip_height];
                authorization.pro_tx_hash = pro_tx_hash;
                authorization.global_key_version = 1;
                if (voting_authority) {
                    authorization.signer_type = GovernanceSigner::FUNDING_VOTER;
                    authorization.voting_public_key = voting_public;
                    authorization.voting_leaf_version = p2mr::SLH_LEAF_VERSION;
                }
                const auto digest{voting_authority
                    ? GetGovernanceFundingAuthorizationHash(
                          consensus.hashGenesisBlock, voting_record,
                          authorization, vote.GetSignatureHash())
                    : GetGovernanceAuthorizationHash(
                          consensus.hashGenesisBlock, operator_state.global_key,
                          authorization, GovernanceAuthPurpose::TRIGGER_VOTE,
                          vote.GetSignatureHash())};
                BOOST_REQUIRE(digest);
                BOOST_REQUIRE(slhdsa::SignDeterministic(
                    voting_authority ? *voting_key : *operator_key,
                    std::span<const uint8_t>{digest->begin(), digest->size()},
                    GetGlobalAuthContext(voting_authority
                        ? GlobalAuthPurpose::GOVERNANCE_PROPOSAL_FUNDING_VOTE
                        : GlobalAuthPurpose::GOVERNANCE_VOTE),
                    authorization.signature));
                std::vector<unsigned char> encoded;
                BOOST_REQUIRE(EncodeGovernanceAuthorization(authorization, encoded));
                vote.SetSignature(std::move(encoded));
                const uint64_t vote_bytes{Access::VoteBytes(vote)};
                bool retained{false};
                CGovernanceException exception;
                BOOST_CHECK(!Access::ProcessVoteAtHeight(
                    *governance, tip_height, vote, exception,
                    *fixture.m_node.connman, &retained));
                BOOST_REQUIRE_MESSAGE(retained, exception.what());
                BOOST_CHECK_EQUAL(exception.GetType(), GOVERNANCE_EXCEPTION_WARNING);
                BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 1U);
                BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance),
                                  accepted_bytes + vote_bytes);

                if (proposal_parent) {
                    BOOST_REQUIRE(Access::InsertObject(*governance, std::move(parent)) ==
                                  parent_hash);
                } else {
                    uint256 inserted_hash;
                    BOOST_REQUIRE(Access::InsertPreviouslyAdmittedTrigger(
                        *governance, std::move(parent), inserted_hash));
                    BOOST_REQUIRE(inserted_hash == parent_hash);
                }
                Access::CheckOrphanVotes(*governance, parent_hash, *fixture.m_node.peerman);
                const bool accepted{proposal_parent == voting_authority};
                if (accepted) accepted_bytes += vote_bytes;
                BOOST_CHECK_EQUAL(Access::OrphanVoteCount(*governance), 0U);
                BOOST_CHECK_EQUAL(Access::PersistedVoteBytes(*governance), accepted_bytes);
                BOOST_CHECK_EQUAL(governance->HaveVoteForHash(vote.GetHash()), accepted);
                LOCK(governance->cs);
                const auto* object{governance->FindConstGovernanceObject(parent_hash)};
                BOOST_REQUIRE(object != nullptr);
                BOOST_CHECK_EQUAL(object->GetVoteFile().GetVoteCount(), accepted ? 1 : 0);
                BOOST_CHECK_EQUAL(object->GetAbsoluteYesCount(VOTE_SIGNAL_FUNDING),
                                  accepted ? 1 : 0);
            }
        }
    }
}

BOOST_FIXTURE_TEST_CASE(
    governance_pq_orphan_funding_promotion_requires_matching_parent_authority,
    TestChain100Setup)
{
    CheckGovernancePQOrphanAdmission(*this, false);
}

BOOST_FIXTURE_TEST_CASE(
    governance_registry_unavailability_preserves_orphans_and_vote_retries,
    TestChain100Setup)
{
    CheckGovernancePQOrphanAdmission(*this, true);
}

// SYSCOIN: invalid orphan votes never consume retained admission capacity.
BOOST_FIXTURE_TEST_CASE(
    invalid_orphan_governance_votes_are_rejected_and_storage_is_bounded,
    TestChain100Setup)
{
    const uint256 unknown_parent{InsecureRand256()};
    CGovernanceVote invalid{
        COutPoint{InsecureRand256(), 0}, unknown_parent,
        VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    invalid.SetSignature(std::vector<unsigned char>(
        CPubKey::COMPACT_SIGNATURE_SIZE, 0));
    CGovernanceException exception;
    BOOST_CHECK(
        !governance_tests::CGovernanceManagerTestAccess::
            ProcessVoteAtHeight(
                *governance, /*observed_height=*/1000, invalid,
                exception, *m_node.connman));
    BOOST_CHECK_EQUAL(
        exception.GetType(), GOVERNANCE_EXCEPTION_PERMANENT_ERROR);
    BOOST_CHECK_EQUAL(exception.GetNodePenalty(), 20);
    BOOST_CHECK_EQUAL(
        governance_tests::CGovernanceManagerTestAccess::
            OrphanVoteCount(*governance),
        0U);

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    BOOST_REQUIRE(tip != nullptr);
    const int future_event_height{
        tip->nHeight + Params().GetConsensus().SuperBlockCycle(tip->nHeight)};
    BOOST_REQUIRE(CSuperblock::IsValidBlockHeight(future_event_height));
    std::vector<CGovernancePayment> payments;
    payments.emplace_back(
        PKHash(coinbaseKey.GetPubKey()), COIN, InsecureRand256());
    CSuperblock schedule{future_event_height, std::move(payments)};
    CGovernanceObject trigger{
        uint256{}, /*revision=*/1,
        GetTime<std::chrono::seconds>().count(), uint256{},
        schedule.GetHexStrData()};
    const uint256 intended_trigger_hash{trigger.GetHash()};
    CGovernanceVote invalid_pq{
        COutPoint{InsecureRand256(), 0}, intended_trigger_hash,
        VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    invalid_pq.SetSignature(std::vector<unsigned char>(
        llmq::pq::GovernanceAuthorization::WIRE_SIZE, 0));
    const auto validation_mn_list{
        deterministicMNManager->GetListForBlock(tip)};
    CGovernanceException preverification_required;
    BOOST_CHECK(!trigger.ProcessVote(
        *tip, validation_mn_list, invalid_pq,
        preverification_required,
        /*pq_signature_preverified=*/false));
    BOOST_CHECK(
        std::string{preverification_required.what()}.find(
            "requires preverified SLH authorization") !=
        std::string::npos);

    uint256 trigger_hash;
    BOOST_REQUIRE(
        governance_tests::CGovernanceManagerTestAccess::
            InsertPreviouslyAdmittedTrigger(
                *governance, std::move(trigger), trigger_hash));
    BOOST_CHECK(trigger_hash == intended_trigger_hash);
    const int64_t orphan_expiry{
        GetTime<std::chrono::seconds>().count() +
        GOVERNANCE_ORPHAN_EXPIRATION_TIME};
    BOOST_REQUIRE(
        governance_tests::CGovernanceManagerTestAccess::StoreOrphanVote(
            *governance, trigger_hash, invalid_pq, orphan_expiry));
    governance_tests::CGovernanceManagerTestAccess::CheckOrphanVotes(
        *governance, trigger_hash, *m_node.peerman);
    BOOST_CHECK_EQUAL(
        governance_tests::CGovernanceManagerTestAccess::
            OrphanVoteCount(*governance),
        0U);

    const auto per_object{
        governance_tests::CGovernanceManagerTestAccess::
            MaxOrphanVotesPerObject()};
    const auto total{
        governance_tests::CGovernanceManagerTestAccess::MaxOrphanVotes()};
    const int64_t expiry{orphan_expiry};
    const auto hash_for = [](uint64_t value) {
        uint256 hash;
        WriteLE64(hash.begin(), value);
        return hash;
    };
    for (std::size_t i{0}; i < per_object; ++i) {
        CGovernanceVote vote{
            COutPoint{hash_for(i + 1), 0},
            unknown_parent, VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
        vote.SetTime(static_cast<int64_t>(i + 1));
        const bool stored{
            governance_tests::CGovernanceManagerTestAccess::StoreOrphanVote(
                *governance, unknown_parent, vote,
                expiry + static_cast<int64_t>(i))};
        BOOST_REQUIRE_MESSAGE(
            stored,
            "orphan index=" << i << ", total="
                            << governance_tests::
                                   CGovernanceManagerTestAccess::
                                   OrphanVoteCount(*governance));
    }
    CGovernanceVote overflow{
        COutPoint{hash_for(per_object + 1), 0},
        unknown_parent, VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    overflow.SetTime(static_cast<int64_t>(per_object + 1));
    BOOST_CHECK(
        !governance_tests::CGovernanceManagerTestAccess::StoreOrphanVote(
            *governance, unknown_parent, overflow,
            expiry + static_cast<int64_t>(per_object)));

    for (std::size_t i{per_object}; i < total; ++i) {
        const uint256 parent{hash_for(i + 1)};
        CGovernanceVote vote{
            COutPoint{hash_for(total + i + 1), 0},
            parent, VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
        vote.SetTime(static_cast<int64_t>(i + 1));
        BOOST_REQUIRE(
            governance_tests::CGovernanceManagerTestAccess::
                StoreOrphanVote(*governance, parent, vote, expiry));
    }
    BOOST_CHECK_EQUAL(
        governance_tests::CGovernanceManagerTestAccess::
            OrphanVoteCount(*governance),
        total);
    CGovernanceVote global_overflow{
        COutPoint{hash_for(2 * total + 1), 0},
        hash_for(total + 1),
        VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    BOOST_CHECK(
        !governance_tests::CGovernanceManagerTestAccess::StoreOrphanVote(
            *governance, global_overflow.GetParentHash(),
            global_overflow, expiry));
}

// SYSCOIN END: fork governance and PQ finality chainstate regressions.
BOOST_AUTO_TEST_SUITE_END()
