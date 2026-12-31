// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <validation.h>

#include <kernel/chain.h>
#include <kernel/coinstats.h>
#include <kernel/mempool_persist.h>

#include <arith_uint256.h>
#include <auxpow.h>
#include <chain.h>
#include <checkqueue.h>
#include <clientversion.h>
#include <common/args.h>
#include <llmq/pq_btcc.h> // SYSCOIN: branch-bound BTCC receipt validation.
#include <llmq/pq_recovery_refresh.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/pq_migration_config.h> // SYSCOIN: provider mempool era transition.
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <cuckoocache.h>
#include <flatfile.h>
#include <hash.h>
#include <kernel/chainparams.h>
#include <kernel/disconnected_transactions.h>
#include <kernel/mempool_entry.h>
#include <kernel/messagestartchars.h>
#include <kernel/notifications_interface.h>
#include <logging.h>
#include <logging/timer.h>
#include <node/blockconnection.h>
#include <node/blockstorage.h>
#include <node/btcheader_state.h> // SYSCOIN: narrow managed-helper state API.
#include <node/geth_startup.h>
#include <node/utxo_snapshot.h>
#include <policy/policy.h>
#include <policy/rbf.h>
#include <policy/settings.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <reverse_iterator.h>
#include <script/p2mr.h> // SYSCOIN
#include <script/script.h>
#include <script/sigcache.h>
#include <signet.h>
#include <tinyformat.h>
#include <txdb.h>
#include <txmempool.h>
#include <uint256.h>
#include <univalue.h> // SYSCOIN: managed Bitcoin-header RPC responses.
#include <undo.h>
#include <util/check.h> // For NDEBUG compile time check
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/hasher.h>
#include <util/moneystr.h>
#include <util/readwritefile.h> // SYSCOIN: durable managed-helper ownership records.
#include <util/rbf.h>
#include <util/signalinterrupt.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <util/trace.h>
#include <util/translation.h>
#include <validationinterface.h>
#include <warnings.h>

#include <algorithm>
#include <array> // SYSCOIN: fixed managed-helper policy fields.
#include <atomic>
#include <cassert>
#include <chrono>
#include <deque>
#include <limits> // SYSCOIN: bounded PQ receipt and helper state.
#include <numeric>
#include <optional>
#include <string>
#include <string_view> // SYSCOIN: managed-helper argument validation.
#include <tuple>
#include <unordered_set> // SYSCOIN: Batched ChainLock-conflict traversal.
#include <utility>
// SYSCOIN
#include <masternode/masternodepayments.h>
#include <masternode/masternodesync.h>
#include <evo/specialtx.h>
#include <evo/deterministicmns.h>
#include <llmq/quorums_chainlocks.h>
#include <llmq/btc_header_policy.h>
#include <services/nevmconsensus.h>
#include <llmq/quorums_blockprocessor.h>
#include <governance/governance.h>
#include <governance/governanceclasses.h>
#include <services/assetconsensus.h>
#include <fstream>
#include <cachemultimap.h>
#include <nevm/rlp.h> // SYSCOIN: authenticate committed ancestry after a failed retry.
#include <nevm/sha3.h>
#include <native/proof.h>
#include <core_io.h>
#ifndef WIN32
#include <sys/wait.h>
#include <sys/types.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <unistd.h>
extern char** environ;
#endif
// SYSCOIN
#if ENABLE_ZMQ
#include <zmq/zmqabstractnotifier.h>
#include <zmq/zmqnotificationinterface.h>
#include <zmq/zmqrpc.h>
#endif
#ifdef MAC_OSX
    #include <mach-o/dyld.h>
    #include <limits.h>
#endif
#ifdef WIN32
using ManagedProcessId = int;
#else
using ManagedProcessId = pid_t;
#endif
ManagedProcessId gethpid = -1;
ManagedProcessId btcheaderpid = -1;
RecursiveMutex cs_geth;
RecursiveMutex cs_btcheader;
static const char* GETH_STATE_BOOTSTRAP_STATUS_FILENAME = "state-bootstrap.status";
NEVMMintTxSet setMintTxsMempool;
// SYSCOIN: Retained ZDAG conflict identities now belong to each CTxMemPool.
std::map<uint256, int64_t> mapRejectedBlocks GUARDED_BY(cs_main);

static bool IsManagedGethStarted()
{
    LOCK(cs_geth);
    return gethpid > 0;
}

using kernel::CCoinsStats;
using kernel::CoinStatsHashType;
using kernel::ComputeUTXOStats;
using kernel::Notifications;

using fsbridge::FopenFn;
using node::BlockManager;
using node::BlockMap;
using node::CBlockIndexHeightOnlyComparator;
using node::CBlockIndexWorkComparator;
using node::fReindex;
using node::SnapshotMetadata;

/** Time to wait between writing blocks/block index to disk. */
static constexpr std::chrono::hours DATABASE_WRITE_INTERVAL{1};
/** Time to wait between flushing chainstate to disk. */
static constexpr std::chrono::hours DATABASE_FLUSH_INTERVAL{24};
/** Maximum age of our tip for us to be considered current for fee estimation */
static constexpr std::chrono::hours MAX_FEE_ESTIMATION_TIP_AGE{3};
const std::vector<std::string> CHECKLEVEL_DOC {
    "level 0 reads the blocks from disk",
    "level 1 verifies block validity",
    "level 2 verifies undo data",
    "level 3 checks disconnection of tip blocks",
    "level 4 tries to reconnect the blocks",
    "each level includes the checks of the previous levels",
};
/** The number of blocks to keep below the deepest prune lock.
 *  There is nothing special about this number. It is higher than what we
 *  expect to see in regular mainnet reorgs, but not so high that it would
 *  noticeably interfere with the pruning mechanism.
 * */
static constexpr int PRUNE_LOCK_BUFFER{10};

GlobalMutex g_best_block_mutex;
std::condition_variable g_best_block_cv;
uint256 g_best_block;
// SYSCOIN
std::atomic_bool fReindexGeth(false);
unsigned int fRPCSerialVersion;
std::vector<std::string> g_managed_btcheader_rpc_args;
bool g_managed_btcheader_adopted GUARDED_BY(cs_btcheader){false};
std::string g_managed_btcheader_owner_token GUARDED_BY(cs_btcheader);
fs::path g_managed_btcheader_owner_path GUARDED_BY(cs_btcheader);
int64_t g_btcheader_last_probe_time GUARDED_BY(cs_btcheader){0};
int64_t g_btcheader_last_restart_time GUARDED_BY(cs_btcheader){0};
std::optional<int64_t> g_btcheader_startup_time GUARDED_BY(cs_btcheader);
int64_t g_btcheader_last_progress_time GUARDED_BY(cs_btcheader){0};
int64_t g_btcheader_last_tip_height GUARDED_BY(cs_btcheader){-1};
uint256 g_btcheader_last_tip_hash GUARDED_BY(cs_btcheader);
int32_t g_btcheader_restart_failures GUARDED_BY(cs_btcheader){0};
bool g_btcheader_reindex_attempted GUARDED_BY(cs_btcheader){false};
bool g_btcheader_last_probe_healthy GUARDED_BY(cs_btcheader){false};
std::string g_btcheader_last_probe_reason GUARDED_BY(cs_btcheader);

bool GetManagedBTCHeaderRPCCommandArgs(std::vector<std::string>& args_out)
{
#ifdef WIN32
    args_out.clear();
    return false;
#else
    LOCK(cs_btcheader);
    if (g_managed_btcheader_rpc_args.empty()) return false;
    args_out = g_managed_btcheader_rpc_args;
    return true;
#endif
}
const CBlockIndex* Chainstate::FindForkInGlobalIndex(const CBlockLocator& locator) const
{
    AssertLockHeld(cs_main);

    // Find the latest block common to locator and chain - we expect that
    // locator.vHave is sorted descending by height.
    for (const uint256& hash : locator.vHave) {
        const CBlockIndex* pindex{m_blockman.LookupBlockIndex(hash)};
        if (pindex) {
            if (m_chain.Contains(pindex)) {
                return pindex;
            }
            if (pindex->GetAncestor(m_chain.Height()) == m_chain.Tip()) {
                return m_chain.Tip();
            }
        }
    }
    return m_chain.Genesis();
}

bool CheckInputScripts(const CTransaction& tx, TxValidationState& state,
                       const CCoinsViewCache& inputs, unsigned int flags, bool cacheSigStore,
                       bool cacheFullScriptStore, PrecomputedTransactionData& txdata,
                       std::vector<CScriptCheck>* pvChecks = nullptr)
                       EXCLUSIVE_LOCKS_REQUIRED(cs_main);

bool CheckFinalTxAtTip(const CBlockIndex& active_chain_tip, const CTransaction& tx)
{
    AssertLockHeld(cs_main);

    // CheckFinalTxAtTip() uses active_chain_tip.Height()+1 to evaluate
    // nLockTime because when IsFinalTx() is called within
    // AcceptBlock(), the height of the block *being*
    // evaluated is what is used. Thus if we want to know if a
    // transaction can be part of the *next* block, we need to call
    // IsFinalTx() with one more than active_chain_tip.Height().
    const int nBlockHeight = active_chain_tip.nHeight + 1;

    // BIP113 requires that time-locked transactions have nLockTime set to
    // less than the median time of the previous block they're contained in.
    // When the next block is created its previous block will be the current
    // chain tip, so we use that to calculate the median time passed to
    // IsFinalTx().
    const int64_t nBlockTime{active_chain_tip.GetMedianTimePast()};

    return IsFinalTx(tx, nBlockHeight, nBlockTime);
}

namespace {
/**
 * A helper which calculates heights of inputs of a given transaction.
 *
 * @param[in] tip    The current chain tip. If an input belongs to a mempool
 *                   transaction, we assume it will be confirmed in the next block.
 * @param[in] coins  Any CCoinsView that provides access to the relevant coins.
 * @param[in] tx     The transaction being evaluated.
 *
 * @returns A vector of input heights or nullopt, in case of an error.
 */
std::optional<std::vector<int>> CalculatePrevHeights(
    const CBlockIndex& tip,
    const CCoinsView& coins,
    const CTransaction& tx)
{
    std::vector<int> prev_heights;
    prev_heights.resize(tx.vin.size());
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const CTxIn& txin = tx.vin[i];
        Coin coin;
        if (!coins.GetCoin(txin.prevout, coin)) {
            LogPrintf("ERROR: %s: Missing input %d in transaction \'%s\'\n", __func__, i, tx.GetHash().GetHex());
            return std::nullopt;
        }
        if (coin.nHeight == MEMPOOL_HEIGHT) {
            // Assume all mempool transaction confirm in the next block.
            prev_heights[i] = tip.nHeight + 1;
        } else {
            prev_heights[i] = coin.nHeight;
        }
    }
    return prev_heights;
}
} // namespace

std::optional<LockPoints> CalculateLockPointsAtTip(
    CBlockIndex* tip,
    const CCoinsView& coins_view,
    const CTransaction& tx)
{
    assert(tip);

    auto prev_heights{CalculatePrevHeights(*tip, coins_view, tx)};
    if (!prev_heights.has_value()) return std::nullopt;

    CBlockIndex next_tip;
    next_tip.pprev = tip;
    // When SequenceLocks() is called within ConnectBlock(), the height
    // of the block *being* evaluated is what is used.
    // Thus if we want to know if a transaction can be part of the
    // *next* block, we need to use one more than active_chainstate.m_chain.Height()
    next_tip.nHeight = tip->nHeight + 1;
    const auto [min_height, min_time] = CalculateSequenceLocks(tx, STANDARD_LOCKTIME_VERIFY_FLAGS, prev_heights.value(), next_tip);

    // Also store the hash of the block with the highest height of
    // all the blocks which have sequence locked prevouts.
    // This hash needs to still be on the chain
    // for these LockPoint calculations to be valid
    // Note: It is impossible to correctly calculate a maxInputBlock
    // if any of the sequence locked inputs depend on unconfirmed txs,
    // except in the special case where the relative lock time/height
    // is 0, which is equivalent to no sequence lock. Since we assume
    // input height of tip+1 for mempool txs and test the resulting
    // min_height and min_time from CalculateSequenceLocks against tip+1.
    int max_input_height{0};
    for (const int height : prev_heights.value()) {
        // Can ignore mempool inputs since we'll fail if they had non-zero locks
        if (height != next_tip.nHeight) {
            max_input_height = std::max(max_input_height, height);
        }
    }

    // tip->GetAncestor(max_input_height) should never return a nullptr
    // because max_input_height is always less than the tip height.
    // It would, however, be a bad bug to continue execution, since a
    // LockPoints object with the maxInputBlock member set to nullptr
    // signifies no relative lock time.
    return LockPoints{min_height, min_time, Assert(tip->GetAncestor(max_input_height))};
}

bool CheckSequenceLocksAtTip(CBlockIndex* tip,
                             const LockPoints& lock_points)
{
    assert(tip != nullptr);

    CBlockIndex index;
    index.pprev = tip;
    // CheckSequenceLocksAtTip() uses active_chainstate.m_chain.Height()+1 to evaluate
    // height based locks because when SequenceLocks() is called within
    // ConnectBlock(), the height of the block *being*
    // evaluated is what is used.
    // Thus if we want to know if a transaction can be part of the
    // *next* block, we need to use one more than active_chainstate.m_chain.Height()
    index.nHeight = tip->nHeight + 1;

    return EvaluateSequenceLocks(index, {lock_points.height, lock_points.time});
}

// Returns the script flags which should be checked for a given block
static unsigned int GetBlockScriptFlags(const CBlockIndex& block_index, const ChainstateManager& chainman);

// SYSCOIN: Reserve room for ZDAG evidence published after transaction trimming.
static void LimitMempoolSize(CTxMemPool& pool, CCoinsViewCache& coins_cache,
                             size_t reserved_bytes = 0)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main, pool.cs)
{
    AssertLockHeld(::cs_main);
    AssertLockHeld(pool.cs);
    int expired = pool.Expire(GetTime<std::chrono::seconds>() - pool.m_expiry);
    if (expired != 0) {
        LogPrint(BCLog::MEMPOOL, "Expired %i transactions from the memory pool\n", expired);
    }

    std::vector<COutPoint> vNoSpendsRemaining;
    // SYSCOIN BEGIN: Charge deferred ZDAG records against the shared memory budget.
    const size_t max_size{static_cast<size_t>(std::max<int64_t>(0, pool.m_max_size_bytes))};
    pool.TrimToSize(max_size - std::min(max_size, reserved_bytes), &vNoSpendsRemaining);
    // SYSCOIN END: Charge deferred ZDAG records against the shared memory budget.
    for (const COutPoint& removed : vNoSpendsRemaining)
        coins_cache.Uncache(removed);
}

static bool IsCurrentForFeeEstimation(Chainstate& active_chainstate) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    if (active_chainstate.m_chainman.IsInitialBlockDownload()) {
        return false;
    }
    if (active_chainstate.m_chain.Tip()->GetBlockTime() < count_seconds(GetTime<std::chrono::seconds>() - MAX_FEE_ESTIMATION_TIP_AGE))
        return false;
    if (active_chainstate.m_chain.Height() < active_chainstate.m_chainman.m_best_header->nHeight - 1) {
        return false;
    }
    return true;
}

// SYSCOIN: Provider authorization is derived from the active deterministic
// masternode branch, so these transactions cannot be resurrected across reorgs.
static bool IsBranchBoundProviderMempoolTransaction(
    const CTransaction& tx) noexcept
{
    return tx.nVersion == SYSCOIN_TX_VERSION_MN_REGISTER ||
           tx.nVersion == SYSCOIN_TX_VERSION_MN_UPDATE_SERVICE ||
           tx.nVersion == SYSCOIN_TX_VERSION_MN_UPDATE_REGISTRAR ||
           tx.nVersion == SYSCOIN_TX_VERSION_MN_UPDATE_REVOKE ||
           tx.nVersion == SYSCOIN_TX_VERSION_PQ_GLOBAL_KEY ||
           tx.nVersion == SYSCOIN_TX_VERSION_PQ_RECOVERY_READINESS;
}

// SYSCOIN BEGIN: Public activation-quarantine provider policy.
bool IsPQActivationQuarantinedProviderTxVersion(int32_t version) noexcept
{
    return version == SYSCOIN_TX_VERSION_MN_REGISTER ||
           version == SYSCOIN_TX_VERSION_MN_UPDATE_SERVICE ||
           version == SYSCOIN_TX_VERSION_MN_UPDATE_REGISTRAR ||
           version == SYSCOIN_TX_VERSION_MN_UPDATE_REVOKE ||
           version == SYSCOIN_TX_VERSION_PQ_RECOVERY_READINESS;
}
// SYSCOIN END: Public activation-quarantine provider policy.

void Chainstate::MaybeUpdateMempoolForReorg(
    DisconnectedBlockTransactions& disconnectpool,
    bool fAddToMempool)
{
    if (!m_mempool) return;

    AssertLockHeld(cs_main);
    AssertLockHeld(m_mempool->cs);
    std::vector<uint256> vHashUpdate;
    {
        // disconnectpool is ordered so that the front is the most recently-confirmed
        // transaction (the last tx of the block at the tip) in the disconnected chain.
        // Iterate disconnectpool in reverse, so that we add transactions
        // back to the mempool starting with the earliest transaction that had
        // been previously seen in a block.
        const auto queuedTx = disconnectpool.take();
        auto it = queuedTx.rbegin();
        while (it != queuedTx.rend()) {
            // ignore validation errors in resurrected transactions
            if (!fAddToMempool || (*it)->IsCoinBase() ||
                // SYSCOIN: Reorg policy drops branch-bound entries below. Avoid
                // needlessly re-running SHRINCS/provider authorization under the
                // global locks only to evict the transaction immediately.
                IsBranchBoundProviderMempoolTransaction(**it) ||
                AcceptToMemoryPool(*this, *it, GetTime(),
                    /*bypass_limits=*/true, /*test_accept=*/false).m_result_type !=
                        MempoolAcceptResult::ResultType::VALID) {
                // If the transaction doesn't make it in to the mempool, remove any
                // transactions that depend on it (which would now be orphans).
                m_mempool->removeRecursive(**it, MemPoolRemovalReason::REORG);
            } else if (m_mempool->exists(GenTxid::Txid((*it)->GetHash()))) {
                vHashUpdate.push_back((*it)->GetHash());
            }
            ++it;
        }
    }

    // AcceptToMemoryPool/addUnchecked all assume that new mempool entries have
    // no in-mempool children, which is generally not true when adding
    // previously-confirmed transactions back to the mempool.
    // UpdateTransactionsFromBlock finds descendants of any transactions in
    // the disconnectpool that were added back and cleans up the mempool state.
    m_mempool->UpdateTransactionsFromBlock(vHashUpdate);

    // Predicate to use for filtering transactions in removeForReorg.
    // Checks whether the transaction is still final and, if it spends a coinbase output, mature.
    // Also updates valid entries' cached LockPoints if needed.
    // If false, the tx is still valid and its lockpoints are updated.
    // If true, the tx would be invalid in the next block; remove this entry and all of its descendants.
    const auto filter_final_and_mature = [this](CTxMemPool::txiter it)
        EXCLUSIVE_LOCKS_REQUIRED(m_mempool->cs, ::cs_main) {
        AssertLockHeld(m_mempool->cs);
        AssertLockHeld(::cs_main);
        const CTransaction& tx = it->GetTx();

        // SYSCOIN: A reorg below preparation must not leave a protected output
        // queued for an earlier block where its locking rule is unenforced.
        // Only entries admitted under the active rules need the prevout scan.
        const int preparation{m_chainman.GetConsensus().nPQPreparationHeight};
        if (!p2mr::IsActive(preparation, m_chain.Height() + 1) &&
            p2mr::IsActive(preparation, static_cast<int>(it->GetHeight()) + 1)) {
            if (m_mempool->m_require_standard && std::any_of(tx.vout.begin(), tx.vout.end(),
                [](const CTxOut& out) { return p2mr::IsOutput(out.scriptPubKey); })) return true;
            CCoinsViewMemPool inputs{&CoinsTip(), *m_mempool};
            for (const CTxIn& input : tx.vin) {
                Coin coin;
                if (inputs.GetCoin(input.prevout, coin) && p2mr::IsOutput(coin.out.scriptPubKey)) return true;
            }
        }

        // The transaction must be final.
        if (!CheckFinalTxAtTip(*Assert(m_chain.Tip()), tx)) return true;

        const LockPoints& lp = it->GetLockPoints();
        // CheckSequenceLocksAtTip checks if the transaction will be final in the next block to be
        // created on top of the new chain.
        if (TestLockPointValidity(m_chain, lp)) {
            if (!CheckSequenceLocksAtTip(m_chain.Tip(), lp)) {
                return true;
            }
        } else {
            const CCoinsViewMemPool view_mempool{&CoinsTip(), *m_mempool};
            const std::optional<LockPoints> new_lock_points{CalculateLockPointsAtTip(m_chain.Tip(), view_mempool, tx)};
            if (new_lock_points.has_value() && CheckSequenceLocksAtTip(m_chain.Tip(), *new_lock_points)) {
                // Now update the mempool entry lockpoints as well.
                m_mempool->mapTx.modify(it, [&new_lock_points](CTxMemPoolEntry& e) { e.UpdateLockPoints(*new_lock_points); });
            } else {
                return true;
            }
        }

        // If the transaction spends any coinbase outputs, it must be mature.
        if (it->GetSpendsCoinbase()) {
            for (const CTxIn& txin : tx.vin) {
                auto it2 = m_mempool->mapTx.find(txin.prevout.hash);
                if (it2 != m_mempool->mapTx.end())
                    continue;
                const Coin& coin{CoinsTip().AccessCoin(txin.prevout)};
                assert(!coin.IsSpent());
                const auto mempool_spend_height{m_chain.Tip()->nHeight + 1};
                if (coin.IsCoinBase() && mempool_spend_height - coin.nHeight < COINBASE_MATURITY) {
                    return true;
                }
            }
        }

        // Transaction is still valid and cached LockPoints are updated.
        return false;
    };

    // We also need to remove any now-immature transactions
    m_mempool->removeForReorg(m_chain, filter_final_and_mature);
    // SYSCOIN: Provider authentication and membership are branch-bound. Evict before
    // capacity reclassification so an invalid old reservation cannot displace
    // a valid later entry. Peers may relay still-valid transactions again.
    m_mempool->RemoveProviderTransactionsForReorg();
    // The active branch can change whether a pending tx86 consumes a new
    // operator slot. Reclassify before admitting another transaction so
    // permanent registry capacity is reserved against the exact new tip.
    m_mempool->RebuildPQRegistryReservations(m_chain.Tip());
    // Re-limit mempool size, in case we added any transactions
    LimitMempoolSize(*m_mempool, this->CoinsTip());
}

/**
* Checks to avoid mempool polluting consensus critical paths since cached
* signature and script validity results will be reused if we validate this
* transaction again during block validation.
* */
static bool CheckInputsFromMempoolAndCache(const CTransaction& tx, TxValidationState& state,
                const CCoinsViewCache& view, const CTxMemPool& pool,
                unsigned int flags, PrecomputedTransactionData& txdata, CCoinsViewCache& coins_tip)
                EXCLUSIVE_LOCKS_REQUIRED(cs_main, pool.cs)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pool.cs);

    assert(!tx.IsCoinBase());
    for (const CTxIn& txin : tx.vin) {
        const Coin& coin = view.AccessCoin(txin.prevout);

        // This coin was checked in PreChecks and MemPoolAccept
        // has been holding cs_main since then.
        Assume(!coin.IsSpent());
        if (coin.IsSpent()) return false;

        // If the Coin is available, there are 2 possibilities:
        // it is available in our current ChainstateActive UTXO set,
        // or it's a UTXO provided by a transaction in our mempool.
        // Ensure the scriptPubKeys in Coins from CoinsView are correct.
        const CTransactionRef& txFrom = pool.get(txin.prevout.hash);
        if (txFrom) {
            assert(txFrom->GetHash() == txin.prevout.hash);
            assert(txFrom->vout.size() > txin.prevout.n);
            assert(txFrom->vout[txin.prevout.n] == coin.out);
        } else {
            const Coin& coinFromUTXOSet = coins_tip.AccessCoin(txin.prevout);
            assert(!coinFromUTXOSet.IsSpent());
            assert(coinFromUTXOSet.out == coin.out);
        }
    }

    // Call CheckInputScripts() to cache signature and script validity against current tip consensus rules.
    return CheckInputScripts(tx, state, view, flags, /* cacheSigStore= */ true, /* cacheFullScriptStore= */ true, txdata);
}

namespace {

class MemPoolAccept
{
public:
    explicit MemPoolAccept(CTxMemPool& mempool, Chainstate& active_chainstate) :
        m_pool(mempool),
        m_view(&m_dummy),
        m_viewmempool(&active_chainstate.CoinsTip(), m_pool),
        m_active_chainstate(active_chainstate)
    {
    }

    // We put the arguments we're handed into a struct, so we can pass them
    // around easier.
    struct ATMPArgs {
        const CChainParams& m_chainparams;
        const int64_t m_accept_time;
        const bool m_bypass_limits;
        /*
         * Return any outpoints which were not previously present in the coins
         * cache, but were added as a result of validating the tx for mempool
         * acceptance. This allows the caller to optionally remove the cache
         * additions if the associated transaction ends up being rejected by
         * the mempool.
         */
        std::vector<COutPoint>& m_coins_to_uncache;
        const bool m_test_accept;
        /** Whether we allow transactions to replace mempool transactions by BIP125 rules. If false,
         * any transaction spending the same inputs as a transaction in the mempool is considered
         * a conflict. */
        const bool m_allow_replacement;
        /** When true, the mempool will not be trimmed when any transactions are submitted in
         * Finalize(). Instead, limits should be enforced at the end to ensure the package is not
         * partially submitted.
         */
        const bool m_package_submission;
        /** When true, use package feerates instead of individual transaction feerates for fee-based
         * policies such as mempool min fee and min relay fee.
         */
        const bool m_package_feerates;

        /** Parameters for single transaction mempool validation. */
        static ATMPArgs SingleAccept(const CChainParams& chainparams, int64_t accept_time,
                                     bool bypass_limits, std::vector<COutPoint>& coins_to_uncache,
                                     bool test_accept) {
            return ATMPArgs{/* m_chainparams */ chainparams,
                            /* m_accept_time */ accept_time,
                            /* m_bypass_limits */ bypass_limits,
                            /* m_coins_to_uncache */ coins_to_uncache,
                            /* m_test_accept */ test_accept,
                            /* m_allow_replacement */ true,
                            /* m_package_submission */ false,
                            /* m_package_feerates */ false,
            };
        }

        /** Parameters for test package mempool validation through testmempoolaccept. */
        static ATMPArgs PackageTestAccept(const CChainParams& chainparams, int64_t accept_time,
                                          std::vector<COutPoint>& coins_to_uncache) {
            return ATMPArgs{/* m_chainparams */ chainparams,
                            /* m_accept_time */ accept_time,
                            /* m_bypass_limits */ false,
                            /* m_coins_to_uncache */ coins_to_uncache,
                            /* m_test_accept */ true,
                            /* m_allow_replacement */ false,
                            /* m_package_submission */ false, // not submitting to mempool
                            /* m_package_feerates */ false,
            };
        }

        /** Parameters for child-with-unconfirmed-parents package validation. */
        static ATMPArgs PackageChildWithParents(const CChainParams& chainparams, int64_t accept_time,
                                                std::vector<COutPoint>& coins_to_uncache) {
            return ATMPArgs{/* m_chainparams */ chainparams,
                            /* m_accept_time */ accept_time,
                            /* m_bypass_limits */ false,
                            /* m_coins_to_uncache */ coins_to_uncache,
                            /* m_test_accept */ false,
                            /* m_allow_replacement */ false,
                            /* m_package_submission */ true,
                            /* m_package_feerates */ true,
            };
        }

        /** Parameters for a single transaction within a package. */
        static ATMPArgs SingleInPackageAccept(const ATMPArgs& package_args) {
            return ATMPArgs{/* m_chainparams */ package_args.m_chainparams,
                            /* m_accept_time */ package_args.m_accept_time,
                            /* m_bypass_limits */ false,
                            /* m_coins_to_uncache */ package_args.m_coins_to_uncache,
                            /* m_test_accept */ package_args.m_test_accept,
                            /* m_allow_replacement */ true,
                            /* m_package_submission */ true, // do not LimitMempoolSize in Finalize()
                            /* m_package_feerates */ false, // only 1 transaction
            };
        }

    private:
        // Private ctor to avoid exposing details to clients and allowing the possibility of
        // mixing up the order of the arguments. Use static functions above instead.
        ATMPArgs(const CChainParams& chainparams,
                 int64_t accept_time,
                 bool bypass_limits,
                 std::vector<COutPoint>& coins_to_uncache,
                 bool test_accept,
                 bool allow_replacement,
                 bool package_submission,
                 bool package_feerates)
            : m_chainparams{chainparams},
              m_accept_time{accept_time},
              m_bypass_limits{bypass_limits},
              m_coins_to_uncache{coins_to_uncache},
              m_test_accept{test_accept},
              m_allow_replacement{allow_replacement},
              m_package_submission{package_submission},
              m_package_feerates{package_feerates}
        {
        }
    };

    // Single transaction acceptance
    MempoolAcceptResult AcceptSingleTransaction(const CTransactionRef& ptx, ATMPArgs& args) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
    * Multiple transaction acceptance. Transactions may or may not be interdependent, but must not
    * conflict with each other, and the transactions cannot already be in the mempool. Parents must
    * come before children if any dependencies exist.
    */
    PackageMempoolAcceptResult AcceptMultipleTransactions(const std::vector<CTransactionRef>& txns, ATMPArgs& args) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Submission of a subpackage.
     * If subpackage size == 1, calls AcceptSingleTransaction() with adjusted ATMPArgs to avoid
     * package policy restrictions like no CPFP carve out (PackageMempoolChecks) and disabled RBF
     * (m_allow_replacement), and creates a PackageMempoolAcceptResult wrapping the result.
     *
     * If subpackage size > 1, calls AcceptMultipleTransactions() with the provided ATMPArgs.
     *
     * Also cleans up all non-chainstate coins from m_view at the end.
    */
    PackageMempoolAcceptResult AcceptSubPackage(const std::vector<CTransactionRef>& subpackage, ATMPArgs& args)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    /**
     * Package (more specific than just multiple transactions) acceptance. Package must be a child
     * with all of its unconfirmed parents, and topologically sorted.
     */
    PackageMempoolAcceptResult AcceptPackage(const Package& package, ATMPArgs& args) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

private:
    // All the intermediate state that gets passed between the various levels
    // of checking a given transaction.
    struct Workspace {
        explicit Workspace(const CTransactionRef& ptx) : m_ptx(ptx), m_hash(ptx->GetHash()) {}
        /** Txids of mempool transactions that this transaction directly conflicts with. */
        std::set<uint256> m_conflicts;
        /** Txids of mempool asset transactions that this transaction directly conflicts with. */
        std::set<uint256> m_conflictsAsset;
        // SYSCOIN: A first ZDAG conflict is published only with successful admission.
        std::vector<std::pair<COutPoint, uint256>> m_zdag_conflicts;
        /** Iterators to mempool entries that this transaction directly conflicts with. */
        CTxMemPool::setEntries m_iters_conflicting;
        /** Iterators to mempool asset entries that this transaction directly conflicts with. */
        CTxMemPool::setEntries m_iters_conflictingAsset;
        /** Iterators to all mempool entries that would be replaced by this transaction, including
         * those it directly conflicts with and their descendants. */
        CTxMemPool::setEntries m_all_conflicting;
        /** All mempool ancestors of this transaction. */
        CTxMemPool::setEntries m_ancestors;
        /** Mempool entry constructed for this transaction. Constructed in PreChecks() but not
         * inserted into the mempool until Finalize(). */
        std::unique_ptr<CTxMemPoolEntry> m_entry;
        /** Pointers to the transactions that have been removed from the mempool and replaced by
         * this transaction, used to return to the MemPoolAccept caller. Only populated if
         * validation is successful and the original transactions are removed. */
        std::list<CTransactionRef> m_replaced_transactions;

        /** Virtual size of the transaction as used by the mempool, calculated using serialized size
         * of the transaction and sigops. */
        int64_t m_vsize;
        /** Fees paid by this transaction: total input amounts subtracted by total output amounts. */
        CAmount m_base_fees;
        /** Base fees + any fee delta set by the user with prioritisetransaction. */
        CAmount m_modified_fees;
        /** Total modified fees of all transactions being replaced. */
        CAmount m_conflicting_fees{0};
        /** Total virtual size of all transactions being replaced. */
        size_t m_conflicting_size{0};

        /** If we're doing package validation (i.e. m_package_feerates=true), the "effective"
         * package feerate of this transaction is the total fees divided by the total size of
         * transactions (which may include its ancestors and/or descendants). */
        CFeeRate m_package_feerate{0};

        const CTransactionRef& m_ptx;
        /** Txid. */
        const uint256& m_hash;
        TxValidationState m_state;
        // SYSCOIN: Prevent package admission from bypassing the post-script
        // special-transaction authorization pass.
        bool m_special_tx_auth_checked{false};
        // SYSCOIN: Resolved against the same explicit tip used by provider conflict
        // checks, so Finalize cannot publish a PQ mutation with a partial
        // collateral index after an EvoDB read failure.
        std::optional<COutPoint> m_pq_operator_collateral;
        /** A temporary cache containing serialized transaction data for signature verification.
         * Reused across PolicyScriptChecks and ConsensusScriptChecks. */
        PrecomputedTransactionData m_precomputed_txdata;
        // SYSCOIN
        PoDAMAPMemory mapPoDA;
    };

    // Run the policy checks on a given transaction, excluding any script checks.
    // Looks up inputs, calculates feerate, considers replacement, evaluates
    // package limits, etc. As this function can be invoked for "free" by a peer,
    // only tests that are fast should be done here (to avoid CPU DoS).
    bool PreChecks(ATMPArgs& args, Workspace& ws, NEVMMintTxSet& mint_txs) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Run checks for mempool replace-by-fee.
    bool ReplacementChecks(Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Enforce package mempool ancestor/descendant limits (distinct from individual
    // ancestor/descendant limits done in PreChecks).
    bool PackageMempoolChecks(const std::vector<CTransactionRef>& txns,
                              int64_t total_vsize,
                              PackageValidationState& package_state) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Run the script checks using our policy flags. As this can be slow, we should
    // only invoke this on transactions that have otherwise passed policy checks.
    bool PolicyScriptChecks(const ATMPArgs& args, Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // SYSCOIN: Verify special-transaction authorizations only after input
    // scripts have passed. SHRINCS verification is substantially more
    // expensive than the structural special-transaction prepass in PreChecks().
    bool SpecialTxAuthChecks(Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Re-run the script checks, using consensus flags, and try to cache the
    // result in the scriptcache. This should be done after
    // PolicyScriptChecks(). This requires that all inputs either be in our
    // utxo set or in the mempool.
    bool ConsensusScriptChecks(const ATMPArgs& args, Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Try to add the transaction to the mempool, removing any conflicts first.
    // Returns true if the transaction is in the mempool after any size
    // limiting is performed, false otherwise.
    bool Finalize(const ATMPArgs& args, Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Submit all transactions to the mempool and call ConsensusScriptChecks to add to the script
    // cache - should only be called after successful validation of all transactions in the package.
    // Does not call LimitMempoolSize(), so mempool max_size_bytes may be temporarily exceeded.
    bool SubmitPackage(const ATMPArgs& args, std::vector<Workspace>& workspaces, PackageValidationState& package_state,
                       std::map<uint256, MempoolAcceptResult>& results)
         EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

     // Compare a package's feerate against minimum allowed.
    bool CheckFeeRate(size_t package_size, CAmount package_fee, TxValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_pool.cs)
    {
        AssertLockHeld(::cs_main);
        AssertLockHeld(m_pool.cs);
        CAmount mempoolRejectFee = m_pool.GetMinFee().GetFee(package_size);
        if (mempoolRejectFee > 0 && package_fee < mempoolRejectFee) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "mempool min fee not met", strprintf("%d < %d", package_fee, mempoolRejectFee));
        }

        if (package_fee < m_pool.m_min_relay_feerate.GetFee(package_size)) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "min relay fee not met",
                                 strprintf("%d < %d", package_fee, m_pool.m_min_relay_feerate.GetFee(package_size)));
        }
        return true;
    }

    // SYSCOIN BEGIN: Reserve and publish only authenticated, retained ZDAG evidence.
    void PublishPackageZDAGConflicts() EXCLUSIVE_LOCKS_REQUIRED(m_pool.cs)
    {
        for (const auto& reservation : m_package_zdag_conflicts) {
            m_pool.RegisterZDAGConflict(reservation.outpoint, reservation.txid,
                                        reservation.first_seen);
        }
        m_package_zdag_conflicts.clear();
    }

    std::set<COutPoint> PendingZDAGConflictOutpoints() const EXCLUSIVE_LOCKS_REQUIRED(m_pool.cs)
    {
        std::set<COutPoint> outpoints;
        for (const auto& reservation : m_package_zdag_conflicts) {
            if (m_pool.exists(GenTxid::Txid(reservation.txid)) &&
                !m_pool.GetZDAGConflict(reservation.outpoint)) {
                outpoints.insert(reservation.outpoint);
            }
        }
        return outpoints;
    }

    bool CheckZDAGConflictCapacity(const ATMPArgs& args, Workspace& ws,
                                   std::set<COutPoint>& reservations)
        EXCLUSIVE_LOCKS_REQUIRED(m_pool.cs)
    {
        for (const auto& [outpoint, first_seen] : ws.m_zdag_conflicts) {
            if (!m_pool.GetZDAGConflict(outpoint)) reservations.insert(outpoint);
        }
        if (m_pool.HasZDAGConflictCapacity(reservations.size())) return true;
        // Only authenticated real admissions can make verification incomplete.
        // Test-only and invalid transactions must not change warning state.
        if (!args.m_test_accept) m_pool.MarkZDAGVerificationIncomplete();
        return ws.m_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                                   "zdag-conflict-evidence-full");
    }
    // SYSCOIN END: Reserve and publish only authenticated, retained ZDAG evidence.

private:
    CTxMemPool& m_pool;
    CCoinsViewCache m_view;
    CCoinsViewMemPool m_viewmempool;
    CCoinsView m_dummy;

    Chainstate& m_active_chainstate;

    /** Whether the transaction(s) would replace any mempool transactions. If so, RBF rules apply. */
    bool m_rbf{false};
    // SYSCOIN BEGIN: Retain package conflict identities until final trimming completes.
    struct ZDAGReservation {
        COutPoint outpoint;
        uint256 txid;
        uint256 first_seen;
    };
    std::vector<ZDAGReservation> m_package_zdag_conflicts;
    // SYSCOIN END: Retain package conflict identities until final trimming completes.
};

bool MemPoolAccept::PreChecks(ATMPArgs& args, Workspace& ws, NEVMMintTxSet& mint_txs)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const CTransactionRef& ptx = ws.m_ptx;
    const CTransaction& tx = *ws.m_ptx;
    const uint256& hash = ws.m_hash;

    // Copy/alias what we need out of args
    const int64_t nAcceptTime = args.m_accept_time;
    const bool bypass_limits = args.m_bypass_limits;
    std::vector<COutPoint>& coins_to_uncache = args.m_coins_to_uncache;

    // Alias what we need out of ws
    TxValidationState& state = ws.m_state;
    std::unique_ptr<CTxMemPoolEntry>& entry = ws.m_entry;

    if (!CheckTransaction(tx, state)) {
        return false; // state filled in by CheckTransaction
    }

    // Coinbase is only valid in a block, not as a loose transaction
    if (tx.IsCoinBase())
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "coinbase");

    // SYSCOIN BEGIN: A sync-only public node may replay provider mutations in
    // blocks, but must not originate, relay, or reserve them in its mempool.
    if (!m_active_chainstate.m_chainman.IsPQParticipationAllowed() &&
        IsPQActivationQuarantinedProviderTxVersion(tx.nVersion)) {
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                             "pq-activation-quarantine");
    }
    // SYSCOIN END: Public PQ activation provider-mempool gate.

    // SYSCOIN: Check the spending rules for the block this transaction can enter.
    const auto& consensus{m_active_chainstate.m_chainman.GetConsensus()};
    const int next_height{m_active_chainstate.m_chain.Height() + 1};
    const bool p2mr_active{p2mr::IsActive(consensus.nPQPreparationHeight, next_height)};
    const bool frame_mint_active{p2mr::IsActive(consensus.nPQActivationHeight, next_height) &&
                                 p2mr::IsActive(consensus.nBridgeV2StartBlock, next_height) &&
                                 p2mr::IsActive(consensus.nCLReceiptStartBlock, next_height)};
    // Rather not work on nonstandard transactions (unless -testnet/-regtest)
    std::string reason;
    if (m_pool.m_require_standard && !IsStandardTx(tx, m_pool.m_max_datacarrier_bytes, m_pool.m_permit_bare_multisig, m_pool.m_dust_relay_feerate, reason, p2mr_active,
            (p2mr::ExtraPaymentVerificationFlags(consensus, m_active_chainstate.m_chain.Height()) & SCRIPT_VERIFY_SHRINCS_OWNER) != 0, frame_mint_active)) {
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, reason);
    }

    // Transactions smaller than 65 non-witness bytes are not relayed to mitigate CVE-2017-12842.
    if (::GetSerializeSize(tx, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) < MIN_STANDARD_TX_NONWITNESS_SIZE)
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, "tx-size-small");

    // Only accept nLockTime-using transactions that can be mined in the next
    // block; we don't want our mempool filled up with transactions that can't
    // be mined yet.
    if (!CheckFinalTxAtTip(*Assert(m_active_chainstate.m_chain.Tip()), tx)) {
        return state.Invalid(TxValidationResult::TX_PREMATURE_SPEND, "non-final");
    }

    if (m_pool.exists(GenTxid::Wtxid(tx.GetWitnessHash()))) {
        // Exact transaction already exists in the mempool.
        return state.Invalid(TxValidationResult::TX_CONFLICT, "txn-already-in-mempool");
    } else if (m_pool.exists(GenTxid::Txid(tx.GetHash()))) {
        // Transaction with the same non-witness data but different witness (same txid, different
        // wtxid) already exists in the mempool.
        return state.Invalid(TxValidationResult::TX_CONFLICT, "txn-same-nonwitness-data-in-mempool");
    }
    
    // SYSCOIN
    // Check for conflicts with in-memory transactions
    const bool IsZTx = IsZdagTx(tx.nVersion);
    for (const CTxIn &txin : tx.vin)
    {
        // SYSCOIN BEGIN: Admit only the two spenders retained for a ZDAG outpoint.
        const auto known_conflict{m_pool.GetZDAGConflict(txin.prevout)};
        if (known_conflict && hash != known_conflict->first && hash != known_conflict->second) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "txn-mempool-conflict-zdag");
        }
        // SYSCOIN END: Admit only the two spenders retained for a ZDAG outpoint.
        const CTransaction* ptxConflicting = m_pool.GetConflictTx(txin.prevout);
        if (ptxConflicting) {
            if (!args.m_allow_replacement) {
                // Transaction conflicts with a mempool tx, but we're not allowing replacements.
                return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "bip125-replacement-disallowed");
            }
            // SYSCOIN BEGIN: Stage every ZDAG conflict without mutating retained evidence.
            // Every shared input needs its own reservation, even when several
            // inputs conflict with the same transaction.
            if (known_conflict || (!m_pool.m_full_rbf && !SignalsOptInRBF(*ptxConflicting))) {
                if (!IsZTx && !known_conflict) {
                    return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "txn-mempool-conflict");
                }
                if (!known_conflict) {
                    ws.m_zdag_conflicts.emplace_back(txin.prevout, ptxConflicting->GetHash());
                }
                ws.m_conflictsAsset.insert(ptxConflicting->GetHash());
                continue;
            }
            // SYSCOIN END: Stage every ZDAG conflict without mutating retained evidence.
            // SYSCOIN: ZDAG conflicts were staged above; deduplicate only ordinary RBF conflicts here.
            if (!ws.m_conflicts.count(ptxConflicting->GetHash()))
            {
                // Transactions that don't explicitly signal replaceability are
                // *not* replaceable with the current logic, even if one of their
                // unconfirmed ancestors signals replaceability. This diverges
                // from BIP125's inherited signaling description (see CVE-2021-31876).
                // Applications relying on first-seen mempool behavior should
                // check all unconfirmed ancestors; otherwise an opt-in ancestor
                // might be replaced, causing removal of this descendant.
                //
                // If replaceability signaling is ignored due to node setting,
                // replacement is always allowed.
                // SYSCOIN: Non-RBF ZDAG handling moved above; retain Bitcoin RBF processing here.
                // regardless of RBF flag this tx as per BTC policy but JFYI we don't want to limit asset allocation txs to use NON-RBF,
                // its still valid to send asset allocations with RBF for normal use-case, just that verifyzdag will flag it as a warning and shouldn't be accepted at point-of-sale
                ws.m_conflicts.insert(ptxConflicting->GetHash());
            }
        }
    }

    // SYSCOIN BEGIN: Validate PoDA sidecars before Bitcoin's missing-input checks.
    // Check sidecars after cheap policy checks, but before a missing-input
    // result can place an unusable representation in the identity-keyed orphanage.
    // A mempool claim targets the next block, even after a long stall.
    if (tx.IsNEVMData()) {
        const auto& chainman = m_active_chainstate.m_chainman;
        const auto tip_mtp = m_active_chainstate.m_chain.Tip()->GetMedianTimePast();
        const bool legacy = m_active_chainstate.m_chain.Height() + 1 < chainman.GetConsensus().nPQActivationHeight;
        const auto poda_result = ProcessNEVMData(
            m_active_chainstate.m_blockman, tx, tip_mtp,
            legacy ? TicksSinceEpoch<std::chrono::seconds>(chainman.m_options.adjusted_time_callback()) : tip_mtp,
            ws.mapPoDA, legacy);
        if (poda_result == ProcessNEVMDataResult::VERIFIER_UNAVAILABLE) return state.Error("native-verifier-unavailable");
        if (poda_result == ProcessNEVMDataResult::AUX_DATA_INVALID) {
            return state.Invalid(TxValidationResult::TX_AUX_DATA_INVALID, "bad-txns-poda-invalid");
        }
        if (poda_result == ProcessNEVMDataResult::CONSENSUS_INVALID) {
            return state.Invalid(TxValidationResult::TX_NOT_STANDARD, "bad-txns-poda-invalid");
        }
    }
    // SYSCOIN END: Validate PoDA sidecars before missing-input classification.

    m_view.SetBackend(m_viewmempool);

    const CCoinsViewCache& coins_cache = m_active_chainstate.CoinsTip();
    // do all inputs exist?
    for (const CTxIn& txin : tx.vin) {
        if (!coins_cache.HaveCoinInCache(txin.prevout)) {
            coins_to_uncache.push_back(txin.prevout);
        }
        // Note: this call may add txin.prevout to the coins cache
        // (coins_cache.cacheCoins) by way of FetchCoin(). It should be removed
        // later (via coins_to_uncache) if this tx turns out to be invalid.
        if (!m_view.HaveCoin(txin.prevout)) {
            // Are inputs missing because we already have the tx?
            for (size_t out = 0; out < tx.vout.size(); out++) {
                // Optimistically just do efficient check of cache for outputs
                if (coins_cache.HaveCoinInCache(COutPoint(hash, out))) {
                    return state.Invalid(TxValidationResult::TX_CONFLICT, "txn-already-known");
                }
            }
            // Otherwise assume this might be an orphan tx for which we just haven't seen parents yet
            return state.Invalid(TxValidationResult::TX_MISSING_INPUTS, "bad-txns-inputs-missingorspent");
        }
    }

    // This is const, but calls into the back end CoinsViews. The CCoinsViewDB at the bottom of the
    // hierarchy brings the best block into scope. See CCoinsViewDB::GetBestBlock().
    m_view.GetBestBlock();

    // we have all inputs cached now, so switch back to dummy (to protect
    // against bugs where we pull more inputs from disk that miss being added
    // to coins_to_uncache)
    m_view.SetBackend(m_dummy);

    assert(m_active_chainstate.m_blockman.LookupBlockIndex(m_view.GetBestBlock()) == m_active_chainstate.m_chain.Tip());

    // Only accept BIP68 sequence locked transactions that can be mined in the next
    // block; we don't want our mempool filled up with transactions that can't
    // be mined yet.
    // Pass in m_view which has all of the relevant inputs cached. Note that, since m_view's
    // backend was removed, it no longer pulls coins from the mempool.
    const std::optional<LockPoints> lock_points{CalculateLockPointsAtTip(m_active_chainstate.m_chain.Tip(), m_view, tx)};
    if (!lock_points.has_value() || !CheckSequenceLocksAtTip(m_active_chainstate.m_chain.Tip(), *lock_points)) {
        return state.Invalid(TxValidationResult::TX_PREMATURE_SPEND, "non-BIP68-final");
    }

    // SYSCOIN
    CAssetsMap mapAssetIn;
    CAssetsMap mapAssetOut;
    const auto& params = args.m_chainparams.GetConsensus();
    if (!Consensus::CheckTxInputs(tx, state, m_view, m_active_chainstate.m_chain.Height() + 1, ws.m_base_fees, mapAssetIn, mapAssetOut, params)) {
        return false; // state filled in by CheckTxInputs
    }

    // SYSCOIN
    if (!CheckSyscoinInputs(params, tx, hash, state, (uint32_t)m_active_chainstate.m_chain.Tip()->nHeight + 1, args.m_test_accept, mint_txs, mapAssetIn, mapAssetOut)) {
        return false; // state filled in by CheckSyscoinInputs
    }
    if (IsSyscoinMintTx(tx.nVersion)) {
        const CMintSyscoin mint(tx);
        if (!mint.IsNull() && setMintTxsMempool.count(mint.nTxHash)) {
            return state.Invalid(TxValidationResult::TX_MINT_DUPLICATE, "mint-duplicate-transfer");
        }
    }

    if (m_pool.m_require_standard && !AreInputsStandard(tx, m_view, p2mr_active)) {
        return state.Invalid(TxValidationResult::TX_INPUTS_NOT_STANDARD, "bad-txns-nonstandard-inputs");
    }


     // Check for non-standard witnesses.
    if (tx.HasWitness() && m_pool.m_require_standard && !IsWitnessStandard(tx, m_view)) {
        return state.Invalid(TxValidationResult::TX_WITNESS_MUTATED, "bad-witness-nonstandard");
    }

    int64_t nSigOpsCost = GetTransactionSigOpCost(tx, m_view, STANDARD_SCRIPT_VERIFY_FLAGS);

    // ws.m_modified_fees includes any fee deltas from PrioritiseTransaction
    ws.m_modified_fees = ws.m_base_fees;
    m_pool.ApplyDelta(hash, ws.m_modified_fees);

    // Keep track of transactions that spend a coinbase, which we re-scan
    // during reorgs to ensure COINBASE_MATURITY is still met.
    bool fSpendsCoinbase = false;
    for (const CTxIn &txin : tx.vin) {
        const Coin &coin = m_view.AccessCoin(txin.prevout);
        if (coin.IsCoinBase()) {
            fSpendsCoinbase = true;
            break;
        }
    }

    // Set entry_sequence to 0 when bypass_limits is used; this allows txs from a block
    // reorg to be marked earlier than any child txs that were already in the mempool.    
    const uint64_t entry_sequence = bypass_limits ? 0 : m_pool.GetSequence();
    entry.reset(new CTxMemPoolEntry(ptx, ws.m_base_fees, nAcceptTime, m_active_chainstate.m_chain.Height(), entry_sequence,
                                    fSpendsCoinbase, nSigOpsCost, lock_points.value()));
    // SYSCOIN only double fee-rate requirement for allocation spends if not RBF
    const bool isZDAGNoRBF = IsZTx && !SignalsOptInRBF(tx);
    if (isZDAGNoRBF) {
        const size_t txTotalSize = tx.GetTotalSize();
        if(txTotalSize > MAX_STANDARD_ZDAG_TX_SIZE) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "mempool-zdag-too-large", strprintf("%d > %d", txTotalSize, MAX_STANDARD_ZDAG_TX_SIZE));
        }
    }
    // ensure we apply double the bandwidth costs for zdag to account for 1 double-spend allowance per zdag tx
    ws.m_vsize = isZDAGNoRBF? entry->GetTxSize()*2: entry->GetTxSize();

    if (nSigOpsCost > MAX_STANDARD_TX_SIGOPS_COST)
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, "bad-txns-too-many-sigops",
                strprintf("%d", nSigOpsCost));

    // No individual transactions are allowed below the min relay feerate except from disconnected blocks.
    // This requirement, unlike CheckFeeRate, cannot be bypassed using m_package_feerates because,
    // while a tx could be package CPFP'd when entering the mempool, we do not have a DoS-resistant
    // method of ensuring the tx remains bumped. For example, the fee-bumping child could disappear
    // due to a replacement.
    if (!bypass_limits && ws.m_modified_fees < m_pool.m_min_relay_feerate.GetFee(ws.m_vsize)) {
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "min relay fee not met",
                             strprintf("%d < %d", ws.m_modified_fees, m_pool.m_min_relay_feerate.GetFee(ws.m_vsize)));
    }
    // No individual transactions are allowed below the mempool min feerate except from disconnected
    // blocks and transactions in a package. Package transactions will be checked using package
    // feerate later.
    if (!bypass_limits && !args.m_package_feerates && !CheckFeeRate(ws.m_vsize, ws.m_modified_fees, state)) return false;

    ws.m_iters_conflicting = m_pool.GetIterSet(ws.m_conflicts);

    // Note that these modifications are only applicable to single transaction scenarios;
    // carve-outs and package RBF are disabled for multi-transaction evaluations.
    CTxMemPool::Limits maybe_rbf_limits = m_pool.m_limits;

    // Calculate in-mempool ancestors, up to a limit.
    if (ws.m_conflicts.size() == 1) {
        // In general, when we receive an RBF transaction with mempool conflicts, we want to know whether we
        // would meet the chain limits after the conflicts have been removed. However, there isn't a practical
        // way to do this short of calculating the ancestor and descendant sets with an overlay cache of
        // changed mempool entries. Due to both implementation and runtime complexity concerns, this isn't
        // very realistic, thus we only ensure a limited set of transactions are RBF'able despite mempool
        // conflicts here. Importantly, we need to ensure that some transactions which were accepted using
        // the below carve-out are able to be RBF'ed, without impacting the security the carve-out provides
        // for off-chain contract systems (see link in the comment below).
        //
        // Specifically, the subset of RBF transactions which we allow despite chain limits are those which
        // conflict directly with exactly one other transaction (but may evict children of said transaction),
        // and which are not adding any new mempool dependencies. Note that the "no new mempool dependencies"
        // check is accomplished later, so we don't bother doing anything about it here, but if our
        // policy changes, we may need to move that check to here instead of removing it wholesale.
        //
        // Such transactions are clearly not merging any existing packages, so we are only concerned with
        // ensuring that (a) no package is growing past the package size (not count) limits and (b) we are
        // not allowing something to effectively use the (below) carve-out spot when it shouldn't be allowed
        // to.
        //
        // To check these we first check if we meet the RBF criteria, above, and increment the descendant
        // limits by the direct conflict and its descendants (as these are recalculated in
        // CalculateMempoolAncestors by assuming the new transaction being added is a new descendant, with no
        // removals, of each parent's existing dependent set). The ancestor count limits are unmodified (as
        // the ancestor limits should be the same for both our new transaction and any conflicts).
        // We don't bother incrementing m_limit_descendants by the full removal count as that limit never comes
        // into force here (as we're only adding a single transaction).
        assert(ws.m_iters_conflicting.size() == 1);
        CTxMemPool::txiter conflict = *ws.m_iters_conflicting.begin();

        maybe_rbf_limits.descendant_count += 1;
        maybe_rbf_limits.descendant_size_vbytes += conflict->GetSizeWithDescendants();
    }
    // SYSCOIN
    ws.m_iters_conflictingAsset = m_pool.GetIterSet(ws.m_conflictsAsset);
    // Calculate in-mempool ancestors, up to a limit.
    if (ws.m_conflictsAsset.size() == 1) {
        assert(ws.m_iters_conflictingAsset.size() == 1);
        CTxMemPool::txiter conflict = *ws.m_iters_conflictingAsset.begin();

        maybe_rbf_limits.descendant_count += 1;
        maybe_rbf_limits.descendant_size_vbytes += conflict->GetSizeWithDescendants();
    }
    auto ancestors{m_pool.CalculateMemPoolAncestors(*entry, maybe_rbf_limits)};
    if (!ancestors) {
        // If CalculateMemPoolAncestors fails second time, we want the original error string.
        // Contracting/payment channels CPFP carve-out:
        // If the new transaction is relatively small (up to 40k weight)
        // and has at most one ancestor (ie ancestor limit of 2, including
        // the new transaction), allow it if its parent has exactly the
        // descendant limit descendants.
        //
        // This allows protocols which rely on distrusting counterparties
        // being able to broadcast descendants of an unconfirmed transaction
        // to be secure by simply only having two immediately-spendable
        // outputs - one for each counterparty. For more info on the uses for
        // this, see https://lists.linuxfoundation.org/pipermail/bitcoin-dev/2018-November/016518.html
        CTxMemPool::Limits cpfp_carve_out_limits{
            .ancestor_count = 2,
            .ancestor_size_vbytes = maybe_rbf_limits.ancestor_size_vbytes,
            .descendant_count = maybe_rbf_limits.descendant_count + 1,
            .descendant_size_vbytes = maybe_rbf_limits.descendant_size_vbytes + EXTRA_DESCENDANT_TX_SIZE_LIMIT,
        };
        const auto error_message{util::ErrorString(ancestors).original};
        if (ws.m_vsize > EXTRA_DESCENDANT_TX_SIZE_LIMIT) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "too-long-mempool-chain", error_message);
        }
        ancestors = m_pool.CalculateMemPoolAncestors(*entry, cpfp_carve_out_limits);
        if (!ancestors) return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "too-long-mempool-chain", error_message);
    }

    // SYSCOIN: Validate special-TX encoding and branch state here, but defer
    // all signatures until the input scripts have screened unsolicited traffic.
    if (!CheckSpecialTx(m_active_chainstate.m_blockman, tx,
                        m_active_chainstate.m_chain.Tip(), state,
                        m_active_chainstate.CoinsTip(), /*fJustCheck=*/true,
                        /*check_sigs=*/false,
                        SpecialTxValidationContext::MEMPOOL_PRECHECK))
        return false;

    // SYSCOIN: Resolve provider and PQ registry conflicts against this exact tip.
    if (m_pool.existsProviderTxConflict(
            tx, m_active_chainstate.m_chain.Tip(),
            &ws.m_pq_operator_collateral)) {
        return state.Invalid(TxValidationResult::TX_CONFLICT, "protx-dup");
    }
    ws.m_ancestors = *ancestors;

    // A transaction that spends outputs that would be replaced by it is invalid. Now
    // that we have the set of all ancestors we can detect this
    // pathological case by making sure setConflicts/setConflictsAsset and setAncestors don't
    // intersect.
    // SYSCOIN
    if (const auto err_string{EntriesAndTxidsDisjoint(ws.m_ancestors, ws.m_conflicts, ws.m_conflictsAsset, hash)}) {
        // We classify this as a consensus error because a transaction depending on something it
        // conflicts with would be inconsistent.
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-spends-conflicting-tx", *err_string);
    }

    m_rbf = !ws.m_conflicts.empty();
    return true;
}

bool MemPoolAccept::ReplacementChecks(Workspace& ws)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);

    const CTransaction& tx = *ws.m_ptx;
    const uint256& hash = ws.m_hash;
    TxValidationState& state = ws.m_state;

    CFeeRate newFeeRate(ws.m_modified_fees, ws.m_vsize);
    // Enforce Rule #6. The replacement transaction must have a higher feerate than its direct conflicts.
    // - The motivation for this check is to ensure that the replacement transaction is preferable for
    //   block-inclusion, compared to what would be removed from the mempool.
    // - This logic predates ancestor feerate-based transaction selection, which is why it doesn't
    //   consider feerates of descendants.
    // - Note: Ancestor feerate-based transaction selection has made this comparison insufficient to
    //   guarantee that this is incentive-compatible for miners, because it is possible for a
    //   descendant transaction of a direct conflict to pay a higher feerate than the transaction that
    //   might replace them, under these rules.
    if (const auto err_string{PaysMoreThanConflicts(ws.m_iters_conflicting, newFeeRate, hash)}) {
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "insufficient fee", *err_string);
    }

    // Calculate all conflicting entries and enforce Rule #5.
    if (const auto err_string{GetEntriesForConflicts(tx, m_pool, ws.m_iters_conflicting, ws.m_all_conflicting)}) {
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                             "too many potential replacements", *err_string);
    }
    // Enforce Rule #2.
    if (const auto err_string{HasNoNewUnconfirmed(tx, m_pool, ws.m_iters_conflicting)}) {
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                             "replacement-adds-unconfirmed", *err_string);
    }
    // Check if it's economically rational to mine this transaction rather than the ones it
    // replaces and pays for its own relay fees. Enforce Rules #3 and #4.
    for (CTxMemPool::txiter it : ws.m_all_conflicting) {
        ws.m_conflicting_fees += it->GetModifiedFee();
        ws.m_conflicting_size += it->GetTxSize();
    }
    if (const auto err_string{PaysForRBF(ws.m_conflicting_fees, ws.m_modified_fees, ws.m_vsize,
                                         m_pool.m_incremental_relay_feerate, hash)}) {
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "insufficient fee", *err_string);
    }
    return true;
}

bool MemPoolAccept::PackageMempoolChecks(const std::vector<CTransactionRef>& txns,
                                         const int64_t total_vsize,
                                         PackageValidationState& package_state)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);

    // CheckPackageLimits expects the package transactions to not already be in the mempool.
    assert(std::all_of(txns.cbegin(), txns.cend(), [this](const auto& tx)
                       { return !m_pool.exists(GenTxid::Txid(tx->GetHash()));}));

    std::string err_string;
    if (!m_pool.CheckPackageLimits(txns, total_vsize, err_string)) {
        // This is a package-wide error, separate from an individual transaction error.
        return package_state.Invalid(PackageValidationResult::PCKG_POLICY, "package-mempool-limits", err_string);
    }
   return true;
}

bool MemPoolAccept::PolicyScriptChecks(const ATMPArgs& args, Workspace& ws)
{
    const CTransaction& tx = *ws.m_ptx;
    TxValidationState& state = ws.m_state;

    // SYSCOIN: Apply witness v2 semantics beginning with the preparation block.
    unsigned int scriptVerifyFlags = STANDARD_SCRIPT_VERIFY_FLAGS;
    if (!p2mr::IsActive(m_active_chainstate.m_chainman.GetConsensus().nPQPreparationHeight,
                         m_active_chainstate.m_chain.Height() + 1)) {
        scriptVerifyFlags &= ~SCRIPT_VERIFY_P2MR;
    } else {
        scriptVerifyFlags |= p2mr::ExtraPaymentVerificationFlags(m_active_chainstate.m_chainman.GetConsensus(), m_active_chainstate.m_chain.Height());
    }

    // SYSCOIN: Screen input scripts before any expensive special-transaction
    // authorization to limit CPU exhaustion denial-of-service attacks.
    if (!CheckInputScripts(tx, state, m_view, scriptVerifyFlags, true, false, ws.m_precomputed_txdata)) {
        // Identify witness stripping without re-running a potentially expensive script.
        if (!tx.HasWitness() && SpendsWitnessProgram(tx, m_view)) {
            state.Invalid(TxValidationResult::TX_WITNESS_STRIPPED,
                    state.GetRejectReason(), state.GetDebugMessage());
        }
        return false; // state filled in by CheckInputScripts
    }

    return true;
}

// SYSCOIN: Expensive fork-specific authorization follows ordinary script checks.
bool MemPoolAccept::SpecialTxAuthChecks(Workspace& ws)
{
    ws.m_special_tx_auth_checked = CheckSpecialTx(
        m_active_chainstate.m_blockman, *ws.m_ptx,
        m_active_chainstate.m_chain.Tip(), ws.m_state,
        m_active_chainstate.CoinsTip(), /*fJustCheck=*/true,
        /*check_sigs=*/true, SpecialTxValidationContext::NORMAL);
    return ws.m_special_tx_auth_checked;
}

bool MemPoolAccept::ConsensusScriptChecks(const ATMPArgs& args, Workspace& ws)
{
    const CTransaction& tx = *ws.m_ptx;
    const uint256& hash = ws.m_hash;
    TxValidationState& state = ws.m_state;
    // Check again against the current block tip's script verification
    // flags to cache our script execution flags. This is, of course,
    // useless if the next block has different script flags from the
    // previous one, but because the cache tracks script flags for us it
    // will auto-invalidate and we'll just have a few blocks of extra
    // misses on soft-fork activation.
    //
    // This is also useful in case of bugs in the standard flags that cause
    // transactions to pass as valid when they're actually invalid. For
    // instance the STRICTENC flag was incorrectly allowing certain
    // CHECKSIG NOT scripts to pass, even though they were invalid.
    //
    // There is a similar check in CreateNewBlock() to prevent creating
    // invalid blocks (using TestBlockValidity), however allowing such
    // transactions into the mempool can be exploited as a DoS attack.
    unsigned int currentBlockScriptVerifyFlags{GetBlockScriptFlags(*m_active_chainstate.m_chain.Tip(), m_active_chainstate.m_chainman)};
    // SYSCOIN: Include the boundary at which the next block first enforces P2MR.
    if (p2mr::IsActive(m_active_chainstate.m_chainman.GetConsensus().nPQPreparationHeight,
                        m_active_chainstate.m_chain.Height() + 1)) {
        currentBlockScriptVerifyFlags |= SCRIPT_VERIFY_P2MR;
        currentBlockScriptVerifyFlags |= p2mr::ExtraPaymentVerificationFlags(m_active_chainstate.m_chainman.GetConsensus(), m_active_chainstate.m_chain.Height());
    }
    if (!CheckInputsFromMempoolAndCache(tx, state, m_view, m_pool, currentBlockScriptVerifyFlags,
                                        ws.m_precomputed_txdata, m_active_chainstate.CoinsTip())) {
        LogPrintf("BUG! PLEASE REPORT THIS! CheckInputScripts failed against latest-block but not STANDARD flags %s, %s\n", hash.ToString(), state.ToString());
        return Assume(false);
    }
    return true;
}

bool MemPoolAccept::Finalize(const ATMPArgs& args, Workspace& ws)
{
    // SYSCOIN: Every fork-specific authorization must precede indexed admission.
    assert(ws.m_special_tx_auth_checked);
    const CTransaction& tx = *ws.m_ptx;
    const uint256& hash = ws.m_hash;
    TxValidationState& state = ws.m_state;
    const bool bypass_limits = args.m_bypass_limits;

    // SYSCOIN BEGIN: Check evidence capacity before any mempool mutation.
    auto zdag_reservations{PendingZDAGConflictOutpoints()};
    if (!CheckZDAGConflictCapacity(args, ws, zdag_reservations)) return false;
    // SYSCOIN END: Check evidence capacity before any mempool mutation.

    std::unique_ptr<CTxMemPoolEntry>& entry = ws.m_entry;
    // Remove conflicting transactions from the mempool
    for (CTxMemPool::txiter it : ws.m_all_conflicting)
    {
        LogPrint(BCLog::MEMPOOL, "replacing tx %s (wtxid=%s) with %s (wtxid=%s) for %s additional fees, %d delta bytes\n",
                it->GetTx().GetHash().ToString(),
                it->GetTx().GetWitnessHash().ToString(),
                hash.ToString(),
                tx.GetWitnessHash().ToString(),
                FormatMoney(ws.m_modified_fees - ws.m_conflicting_fees),
                (int)entry->GetTxSize() - (int)ws.m_conflicting_size);
        TRACE7(mempool, replaced,
                it->GetTx().GetHash().data(),
                it->GetTxSize(),
                it->GetFee(),
                std::chrono::duration_cast<std::chrono::duration<std::uint64_t>>(it->GetTime()).count(),
                hash.data(),
                entry->GetTxSize(),
                entry->GetFee()
        );
        ws.m_replaced_transactions.push_back(it->GetSharedTx());
    }
    // SYSCOIN BEGIN: Stage only fully validated sidecars, before removing the
    // predecessor. Equal hashes then share a live reference throughout RBF.
    if (pnevmdatadb && !ws.mapPoDA.empty()) {
        try {
            pnevmdatadb->FlushDataToCache(ws.mapPoDA, PoDAFlushSource::Mempool);
        } catch (const dbwrapper_error& e) {
            LogPrintf("%s: failed to store unconfirmed PoDA: %s\n", __func__, e.what());
            return state.Error("poda-storage-unavailable");
        }
    }
    // SYSCOIN END: Stage PoDA before replacement.
    m_pool.RemoveStaged(ws.m_all_conflicting, false, MemPoolRemovalReason::REPLACED);

    // This transaction should only count for fee estimation if:
    // - it's not being re-added during a reorg which bypasses typical mempool fee limits
    // - the node is not behind
    // - the transaction is not dependent on any other transactions in the mempool
    // - it's not part of a package. Since package relay is not currently supported, this
    // transaction has not necessarily been accepted to miners' mempools.
    bool validForFeeEstimation = !bypass_limits && !args.m_package_submission && IsCurrentForFeeEstimation(m_active_chainstate) && m_pool.HasNoInputsOf(tx);

    // Store transaction in memory
    // SYSCOIN: Publish the resolved branch-bound PQ reservation atomically
    // with the ordinary mempool entry.
    if (!m_pool.addUnchecked(*entry, ws.m_ancestors, validForFeeEstimation,
                             m_active_chainstate.m_chain.Tip(),
                             ws.m_pq_operator_collateral)) {
        // SYSCOIN: A failed index insertion cannot keep a staged reference.
        for (const auto& [key, meta] : ws.mapPoDA) {
            if (!EraseMempoolNEVMData(key, meta.txid)) LogPrintf("%s: deferred PoDA cleanup\n", __func__);
        }
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                             "protx-index-unavailable");
    }

    // trim mempool and check if tx was trimmed
    // If we are validating a package, don't trim here because we could evict a previous transaction
    // in the package. LimitMempoolSize() should be called at the very end to make sure the mempool
    // is still within limits and package submission happens atomically.
    if (!args.m_package_submission && !bypass_limits) {
        // SYSCOIN: Reserve the bytes needed by accepted but unpublished conflicts.
        LimitMempoolSize(m_pool, m_active_chainstate.CoinsTip(),
                         m_pool.ZDAGConflictMemoryUsage(zdag_reservations.size()));
        if (!m_pool.exists(GenTxid::Txid(hash)))
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "mempool full");
    }
    // SYSCOIN BEGIN: Publish successful single admissions or defer package evidence.
    for (const auto& [outpoint, first_seen] : ws.m_zdag_conflicts) {
        if (args.m_package_submission) {
            m_package_zdag_conflicts.push_back({outpoint, hash, first_seen});
        } else {
            m_pool.RegisterZDAGConflict(outpoint, hash, first_seen);
        }
    }
    // SYSCOIN END: Publish successful single admissions or defer package evidence.
    return true;
}

bool MemPoolAccept::SubmitPackage(const ATMPArgs& args, std::vector<Workspace>& workspaces,
                                  PackageValidationState& package_state,
                                  std::map<uint256, MempoolAcceptResult>& results)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    // Sanity check: none of the transactions should be in the mempool, and none of the transactions
    // should have a same-txid-different-witness equivalent in the mempool.
    assert(std::all_of(workspaces.cbegin(), workspaces.cend(), [this](const auto& ws){
        return !m_pool.exists(GenTxid::Txid(ws.m_ptx->GetHash())); }));

    bool all_submitted = true;
    // ConsensusScriptChecks adds to the script cache and is therefore consensus-critical;
    // CheckInputsFromMempoolAndCache asserts that transactions only spend coins available from the
    // mempool or UTXO set. Submit each transaction to the mempool immediately after calling
    // ConsensusScriptChecks to make the outputs available for subsequent transactions.
    for (Workspace& ws : workspaces) {
        if (!ConsensusScriptChecks(args, ws)) {
            results.emplace(ws.m_ptx->GetWitnessHash(), MempoolAcceptResult::Failure(ws.m_state));
            // Since PolicyScriptChecks() passed, this should never fail.
            Assume(false);
            all_submitted = false;
            package_state.Invalid(PackageValidationResult::PCKG_MEMPOOL_ERROR,
                                  strprintf("BUG! PolicyScriptChecks succeeded but ConsensusScriptChecks failed: %s",
                                            ws.m_ptx->GetHash().ToString()));
        }

        // Re-calculate mempool ancestors to call addUnchecked(). They may have changed since the
        // last calculation done in PreChecks, since package ancestors have already been submitted.
        {
            auto ancestors{m_pool.CalculateMemPoolAncestors(*ws.m_entry, m_pool.m_limits)};
            if(!ancestors) {
                results.emplace(ws.m_ptx->GetWitnessHash(), MempoolAcceptResult::Failure(ws.m_state));
                // Since PreChecks() and PackageMempoolChecks() both enforce limits, this should never fail.
                Assume(false);
                all_submitted = false;
                package_state.Invalid(PackageValidationResult::PCKG_MEMPOOL_ERROR,
                                    strprintf("BUG! Mempool ancestors or descendants were underestimated: %s",
                                                ws.m_ptx->GetHash().ToString()));
            }
            ws.m_ancestors = std::move(ancestors).value_or(ws.m_ancestors);
        }
        // If we call LimitMempoolSize() for each individual Finalize(), the mempool will not take
        // the transaction's descendant feerate into account because it hasn't seen them yet. Also,
        // we risk evicting a transaction that a subsequent package transaction depends on. Instead,
        // allow the mempool to temporarily bypass limits, the maximum package size) while
        // submitting transactions individually and then trim at the very end.
        if (!Finalize(args, ws)) {
            results.emplace(ws.m_ptx->GetWitnessHash(), MempoolAcceptResult::Failure(ws.m_state));
            // SYSCOIN: A local PoDA write error leaves this parent absent.
            // Continuing with its child would violate the script cache invariant.
            if (ws.m_state.IsError()) {
                package_state.Invalid(PackageValidationResult::PCKG_MEMPOOL_ERROR, ws.m_state.GetRejectReason());
                all_submitted = false;
                break;
            }
            // Since LimitMempoolSize() won't be called, this should never fail.
            Assume(false);
            all_submitted = false;
            package_state.Invalid(PackageValidationResult::PCKG_MEMPOOL_ERROR,
                                  strprintf("BUG! Adding to mempool failed: %s", ws.m_ptx->GetHash().ToString()));
        }
    }

    std::vector<uint256> all_package_wtxids;
    all_package_wtxids.reserve(workspaces.size());
    std::transform(workspaces.cbegin(), workspaces.cend(), std::back_inserter(all_package_wtxids),
                   [](const auto& ws) { return ws.m_ptx->GetWitnessHash(); });

    // Add successful results. The returned results may change later if LimitMempoolSize() evicts them.
    for (Workspace& ws : workspaces) {
        // SYSCOIN: Only the prefix preceding the storage failure was submitted.
        if (ws.m_state.IsError()) break;
        const auto effective_feerate = args.m_package_feerates ? ws.m_package_feerate :
            CFeeRate{ws.m_modified_fees, static_cast<uint32_t>(ws.m_vsize)};
        const auto effective_feerate_wtxids = args.m_package_feerates ? all_package_wtxids :
            std::vector<uint256>({ws.m_ptx->GetWitnessHash()});
        results.emplace(ws.m_ptx->GetWitnessHash(),
                        MempoolAcceptResult::Success(std::move(ws.m_replaced_transactions), ws.m_vsize,
                                         ws.m_base_fees, effective_feerate, effective_feerate_wtxids));
        GetMainSignals().TransactionAddedToMempool(ws.m_ptx, m_pool.GetAndIncrementSequence());
    }
    return all_submitted;
}

MempoolAcceptResult MemPoolAccept::AcceptSingleTransaction(const CTransactionRef& ptx, ATMPArgs& args)
{
    AssertLockHeld(cs_main);
    LOCK(m_pool.cs); // mempool "read lock" (held through GetMainSignals().TransactionAddedToMempool())

    Workspace ws(ptx);
    NEVMMintTxSet mint_txs;

    if (!PreChecks(args, ws, mint_txs)) return MempoolAcceptResult::Failure(ws.m_state);

    if (m_rbf && !ReplacementChecks(ws)) return MempoolAcceptResult::Failure(ws.m_state);

    // SYSCOIN: Perform the inexpensive checks first and avoid PQ
    // authorization work until ordinary transaction policy and scripts pass.
    if (!PolicyScriptChecks(args, ws)) return MempoolAcceptResult::Failure(ws.m_state);

    if (!SpecialTxAuthChecks(ws)) return MempoolAcceptResult::Failure(ws.m_state);

    if (!ConsensusScriptChecks(args, ws)) return MempoolAcceptResult::Failure(ws.m_state);

    const CFeeRate effective_feerate{ws.m_modified_fees, static_cast<uint32_t>(ws.m_vsize)};
    const std::vector<uint256> single_wtxid{ws.m_ptx->GetWitnessHash()};
    // Tx was accepted, but not added
    if (args.m_test_accept) {
        assert(ws.m_special_tx_auth_checked);
        // SYSCOIN BEGIN: Apply evidence limits in dry runs without publishing warnings.
        auto zdag_reservations{PendingZDAGConflictOutpoints()};
        if (!CheckZDAGConflictCapacity(args, ws, zdag_reservations)) {
            return MempoolAcceptResult::Failure(ws.m_state);
        }
        // SYSCOIN END: Apply evidence limits in dry runs without publishing warnings.
        return MempoolAcceptResult::Success(std::move(ws.m_replaced_transactions), ws.m_vsize,
                                            ws.m_base_fees, effective_feerate, single_wtxid);
    }

    if (!Finalize(args, ws)) return MempoolAcceptResult::Failure(ws.m_state);

    GetMainSignals().TransactionAddedToMempool(ptx, m_pool.GetAndIncrementSequence());

    return MempoolAcceptResult::Success(std::move(ws.m_replaced_transactions), ws.m_vsize, ws.m_base_fees,
                                        effective_feerate, single_wtxid);
}

// SYSCOIN: Preserve local failures through package wrapping and result merging.
static void SetPackageTransactionError(PackageValidationState& package_state, const TxValidationState& tx_state)
{
    if (tx_state.IsError()) {
        package_state.Invalid(PackageValidationResult::PCKG_MEMPOOL_ERROR, tx_state.GetRejectReason());
    } else if (package_state.GetResult() != PackageValidationResult::PCKG_MEMPOOL_ERROR) {
        package_state.Invalid(PackageValidationResult::PCKG_TX, "transaction failed");
    }
}

PackageMempoolAcceptResult MemPoolAccept::AcceptMultipleTransactions(const std::vector<CTransactionRef>& txns, ATMPArgs& args)
{
    AssertLockHeld(cs_main);

    // These context-free package limits can be done before taking the mempool lock.
    PackageValidationState package_state;
    if (!CheckPackage(txns, package_state)) return PackageMempoolAcceptResult(package_state, {});

    std::vector<Workspace> workspaces{};
    workspaces.reserve(txns.size());
    std::transform(txns.cbegin(), txns.cend(), std::back_inserter(workspaces),
                   [](const auto& tx) { return Workspace(tx); });
    std::map<uint256, MempoolAcceptResult> results;

    LOCK(m_pool.cs);

    // Each attempt owns its reservations; failed subpackages may be retried with different fees.
    NEVMMintTxSet mint_txs;
    // Do all PreChecks first and fail fast to avoid running expensive script checks when unnecessary.
    for (Workspace& ws : workspaces) {
        if (!PreChecks(args, ws, mint_txs)) {
            SetPackageTransactionError(package_state, ws.m_state);
            // Exit early to avoid doing pointless work. Update the failed tx result; the rest are unfinished.
            results.emplace(ws.m_ptx->GetWitnessHash(), MempoolAcceptResult::Failure(ws.m_state));
            return PackageMempoolAcceptResult(package_state, std::move(results));
        }
        // Make the coins created by this transaction available for subsequent transactions in the
        // package to spend. Since we already checked conflicts in the package and we don't allow
        // replacements, we don't need to track the coins spent. Note that this logic will need to be
        // updated if package replace-by-fee is allowed in the future.
        assert(!args.m_allow_replacement);
        m_viewmempool.PackageAddTransaction(ws.m_ptx);
    }

    // SYSCOIN: A package must not bypass provider/PQ registry uniqueness by
    // splitting mutually conflicting mutations across its members.
    if (const auto conflict_index{
            m_pool.FindPackageProviderTxConflict(
                txns, m_active_chainstate.m_chain.Tip())}) {
        Assume(*conflict_index < workspaces.size());
        Workspace& offender{workspaces.at(*conflict_index)};
        offender.m_state.Invalid(TxValidationResult::TX_CONFLICT,
                                 "protx-dup");
        package_state.Invalid(PackageValidationResult::PCKG_TX,
                              "transaction failed");
        results.emplace(offender.m_ptx->GetWitnessHash(),
                        MempoolAcceptResult::Failure(offender.m_state));
        return PackageMempoolAcceptResult(package_state,
                                          std::move(results));
    }

    // Transactions must meet two minimum feerates: the mempool minimum fee and min relay fee.
    // For transactions consisting of exactly one child and its parents, it suffices to use the
    // package feerate (total modified fees / total virtual size) to check this requirement.
    // Note that this is an aggregate feerate; this function has not checked that there are transactions
    // too low feerate to pay for themselves, or that the child transactions are higher feerate than
    // their parents. Using aggregate feerate may allow "parents pay for child" behavior and permit
    // a child that is below mempool minimum feerate. To avoid these behaviors, callers of
    // AcceptMultipleTransactions need to restrict txns topology (e.g. to ancestor sets) and check
    // the feerates of individuals and subsets.
    const auto m_total_vsize = std::accumulate(workspaces.cbegin(), workspaces.cend(), int64_t{0},
        [](int64_t sum, auto& ws) { return sum + ws.m_vsize; });
    const auto m_total_modified_fees = std::accumulate(workspaces.cbegin(), workspaces.cend(), CAmount{0},
        [](CAmount sum, auto& ws) { return sum + ws.m_modified_fees; });
    const CFeeRate package_feerate(m_total_modified_fees, m_total_vsize);
    TxValidationState placeholder_state;
    if (args.m_package_feerates &&
        !CheckFeeRate(m_total_vsize, m_total_modified_fees, placeholder_state)) {
        package_state.Invalid(PackageValidationResult::PCKG_POLICY, "package-fee-too-low");
        return PackageMempoolAcceptResult(package_state, {});
    }

    // Apply package mempool ancestor/descendant limits. Skip if there is only one transaction,
    // because it's unnecessary. Also, CPFP carve out can increase the limit for individual
    // transactions, but this exemption is not extended to packages in CheckPackageLimits().
    std::string err_string;
    if (txns.size() > 1 && !PackageMempoolChecks(txns, m_total_vsize, package_state)) {
        return PackageMempoolAcceptResult(package_state, std::move(results));
    }

    std::vector<uint256> all_package_wtxids;
    all_package_wtxids.reserve(workspaces.size());
    std::transform(workspaces.cbegin(), workspaces.cend(), std::back_inserter(all_package_wtxids),
                   [](const auto& ws) { return ws.m_ptx->GetWitnessHash(); });
    for (Workspace& ws : workspaces) {
        ws.m_package_feerate = package_feerate;
        // SYSCOIN: Package members follow the same scripts-before-SHRINCS ordering
        // as single-transaction admission so package relay cannot bypass the
        // expensive-authentication gate.
        if (!PolicyScriptChecks(args, ws)) {
            // Exit early to avoid doing pointless work. Update the failed tx result; the rest are unfinished.
            SetPackageTransactionError(package_state, ws.m_state);
            results.emplace(ws.m_ptx->GetWitnessHash(), MempoolAcceptResult::Failure(ws.m_state));
            return PackageMempoolAcceptResult(package_state, std::move(results));
        }
        if (!SpecialTxAuthChecks(ws)) {
            SetPackageTransactionError(package_state, ws.m_state);
            results.emplace(ws.m_ptx->GetWitnessHash(), MempoolAcceptResult::Failure(ws.m_state));
            return PackageMempoolAcceptResult(package_state, std::move(results));
        }
        if (args.m_test_accept) {
            assert(ws.m_special_tx_auth_checked);
            const auto effective_feerate = args.m_package_feerates ? ws.m_package_feerate :
                CFeeRate{ws.m_modified_fees, static_cast<uint32_t>(ws.m_vsize)};
            const auto effective_feerate_wtxids = args.m_package_feerates ? all_package_wtxids :
                std::vector<uint256>{ws.m_ptx->GetWitnessHash()};
            results.emplace(ws.m_ptx->GetWitnessHash(),
                            MempoolAcceptResult::Success(std::move(ws.m_replaced_transactions),
                                                         ws.m_vsize, ws.m_base_fees, effective_feerate,
                                                         effective_feerate_wtxids));
        }
    }

    // SYSCOIN BEGIN: Reserve evidence for the authenticated subpackage atomically.
    // Reserve the whole authenticated subpackage before any member is inserted.
    // Previously accepted subpackages may still have deferred conflict records.
    auto zdag_reservations{PendingZDAGConflictOutpoints()};
    for (Workspace& ws : workspaces) {
        if (!CheckZDAGConflictCapacity(args, ws, zdag_reservations)) {
            SetPackageTransactionError(package_state, ws.m_state);
            results.erase(ws.m_ptx->GetWitnessHash());
            results.emplace(ws.m_ptx->GetWitnessHash(), MempoolAcceptResult::Failure(ws.m_state));
            return PackageMempoolAcceptResult(package_state, std::move(results));
        }
    }
    // SYSCOIN END: Reserve evidence for the authenticated subpackage atomically.
    if (args.m_test_accept) return PackageMempoolAcceptResult(package_state, std::move(results));

    if (!SubmitPackage(args, workspaces, package_state, results)) {
        // PackageValidationState filled in by SubmitPackage().
        return PackageMempoolAcceptResult(package_state, std::move(results));
    }

    return PackageMempoolAcceptResult(package_state, std::move(results));
}

PackageMempoolAcceptResult MemPoolAccept::AcceptSubPackage(const std::vector<CTransactionRef>& subpackage, ATMPArgs& args)
{
    AssertLockHeld(::cs_main);
    AssertLockHeld(m_pool.cs);
    auto result = [&]() EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_pool.cs) {
        if (subpackage.size() > 1) {
            return AcceptMultipleTransactions(subpackage, args);
        }
        const auto& tx = subpackage.front();
        ATMPArgs single_args = ATMPArgs::SingleInPackageAccept(args);
        const auto single_res = AcceptSingleTransaction(tx, single_args);
        PackageValidationState package_state_wrapped;
        if (single_res.m_result_type != MempoolAcceptResult::ResultType::VALID) {
            SetPackageTransactionError(package_state_wrapped, single_res.m_state);
        }
        return PackageMempoolAcceptResult(package_state_wrapped, {{tx->GetWitnessHash(), single_res}});
    }();
    // Clean up m_view and m_viewmempool so that other subpackage evaluations don't have access to
    // coins they shouldn't. Keep some coins in order to minimize re-fetching coins from the UTXO set.
    //
    // There are 3 kinds of coins in m_view:
    // (1) Temporary coins from the transactions in subpackage, constructed by m_viewmempool.
    // (2) Mempool coins from transactions in the mempool, constructed by m_viewmempool.
    // (3) Confirmed coins fetched from our current UTXO set.
    //
    // (1) Temporary coins need to be removed, regardless of whether the transaction was submitted.
    // If the transaction was submitted to the mempool, m_viewmempool will be able to fetch them from
    // there. If it wasn't submitted to mempool, it is incorrect to keep them - future calls may try
    // to spend those coins that don't actually exist.
    // (2) Mempool coins also need to be removed. If the mempool contents have changed as a result
    // of submitting or replacing transactions, coins previously fetched from mempool may now be
    // spent or nonexistent. Those coins need to be deleted from m_view.
    // (3) Confirmed coins don't need to be removed. The chainstate has not changed (we are
    // holding cs_main and no blocks have been processed) so the confirmed tx cannot disappear like
    // a mempool tx can. The coin may now be spent after we submitted a tx to mempool, but
    // we have already checked that the package does not have 2 transactions spending the same coin.
    // Keeping them in m_view is an optimization to not re-fetch confirmed coins if we later look up
    // inputs for this transaction again.
    for (const auto& outpoint : m_viewmempool.GetNonBaseCoins()) {
        // In addition to resetting m_viewmempool, we also need to manually delete these coins from
        // m_view because it caches copies of the coins it fetched from m_viewmempool previously.
        m_view.Uncache(outpoint);
    }
    // This deletes the temporary and mempool coins.
    m_viewmempool.Reset();
    return result;
}

PackageMempoolAcceptResult MemPoolAccept::AcceptPackage(const Package& package, ATMPArgs& args)
{
    AssertLockHeld(cs_main);
    // Used if returning a PackageMempoolAcceptResult directly from this function.
    PackageValidationState package_state_quit_early;

    // Check that the package is well-formed. If it isn't, we won't try to validate any of the
    // transactions and thus won't return any MempoolAcceptResults, just a package-wide error.

    // Context-free package checks.
    if (!CheckPackage(package, package_state_quit_early)) return PackageMempoolAcceptResult(package_state_quit_early, {});

    // All transactions in the package must be a parent of the last transaction. This is just an
    // opportunity for us to fail fast on a context-free check without taking the mempool lock.
    if (!IsChildWithParents(package)) {
        package_state_quit_early.Invalid(PackageValidationResult::PCKG_POLICY, "package-not-child-with-parents");
        return PackageMempoolAcceptResult(package_state_quit_early, {});
    }

    // IsChildWithParents() guarantees the package is > 1 transactions.
    assert(package.size() > 1);
    // The package must be 1 child with all of its unconfirmed parents. The package is expected to
    // be sorted, so the last transaction is the child.
    const auto& child = package.back();
    std::unordered_set<uint256, SaltedTxidHasher> unconfirmed_parent_txids;
    std::transform(package.cbegin(), package.cend() - 1,
                   std::inserter(unconfirmed_parent_txids, unconfirmed_parent_txids.end()),
                   [](const auto& tx) { return tx->GetHash(); });

    // All child inputs must refer to a preceding package transaction or a confirmed UTXO. The only
    // way to verify this is to look up the child's inputs in our current coins view (not including
    // mempool), and enforce that all parents not present in the package be available at chain tip.
    // Since this check can bring new coins into the coins cache, keep track of these coins and
    // uncache them if we don't end up submitting this package to the mempool.
    const CCoinsViewCache& coins_tip_cache = m_active_chainstate.CoinsTip();
    for (const auto& input : child->vin) {
        if (!coins_tip_cache.HaveCoinInCache(input.prevout)) {
            args.m_coins_to_uncache.push_back(input.prevout);
        }
    }
    // Using the MemPoolAccept m_view cache allows us to look up these same coins faster later.
    // This should be connecting directly to CoinsTip, not to m_viewmempool, because we specifically
    // require inputs to be confirmed if they aren't in the package.
    m_view.SetBackend(m_active_chainstate.CoinsTip());
    const auto package_or_confirmed = [this, &unconfirmed_parent_txids](const auto& input) {
         return unconfirmed_parent_txids.count(input.prevout.hash) > 0 || m_view.HaveCoin(input.prevout);
    };
    if (!std::all_of(child->vin.cbegin(), child->vin.cend(), package_or_confirmed)) {
        package_state_quit_early.Invalid(PackageValidationResult::PCKG_POLICY, "package-not-child-with-unconfirmed-parents");
        return PackageMempoolAcceptResult(package_state_quit_early, {});
    }
    // Protect against bugs where we pull more inputs from disk that miss being added to
    // coins_to_uncache. The backend will be connected again when needed in PreChecks.
    m_view.SetBackend(m_dummy);

    LOCK(m_pool.cs);
    // Stores results from which we will create the returned PackageMempoolAcceptResult.
    // A result may be changed if a mempool transaction is evicted later due to LimitMempoolSize().
    std::map<uint256, MempoolAcceptResult> results_final;
    // Results from individual validation which will be returned if no other result is available for
    // this transaction. "Nonfinal" because if a transaction fails by itself but succeeds later
    // (i.e. when evaluated with a fee-bumping child), the result in this map may be discarded.
    std::map<uint256, MempoolAcceptResult> individual_results_nonfinal;
    bool quit_early{false};
    std::vector<CTransactionRef> txns_package_eval;
    for (const auto& tx : package) {
        const auto& wtxid = tx->GetWitnessHash();
        const auto& txid = tx->GetHash();
        // There are 3 possibilities: already in mempool, same-txid-diff-wtxid already in mempool,
        // or not in mempool. An already confirmed tx is treated as one not in mempool, because all
        // we know is that the inputs aren't available.
        if (m_pool.exists(GenTxid::Wtxid(wtxid))) {
            // Exact transaction already exists in the mempool.
            // Node operators are free to set their mempool policies however they please, nodes may receive
            // transactions in different orders, and malicious counterparties may try to take advantage of
            // policy differences to pin or delay propagation of transactions. As such, it's possible for
            // some package transaction(s) to already be in the mempool, and we don't want to reject the
            // entire package in that case (as that could be a censorship vector). De-duplicate the
            // transactions that are already in the mempool, and only call AcceptMultipleTransactions() with
            // the new transactions. This ensures we don't double-count transaction counts and sizes when
            // checking ancestor/descendant limits, or double-count transaction fees for fee-related policy.
            auto iter = m_pool.GetIter(txid);
            assert(iter != std::nullopt);
            results_final.emplace(wtxid, MempoolAcceptResult::MempoolTx(iter.value()->GetTxSize(), iter.value()->GetFee()));
        } else if (m_pool.exists(GenTxid::Txid(txid))) {
            // Transaction with the same non-witness data but different witness (same txid,
            // different wtxid) already exists in the mempool.
            //
            // We don't allow replacement transactions right now, so just swap the package
            // transaction for the mempool one. Note that we are ignoring the validity of the
            // package transaction passed in.
            // TODO: allow witness replacement in packages.
            auto iter = m_pool.GetIter(txid);
            assert(iter != std::nullopt);
            // Provide the wtxid of the mempool tx so that the caller can look it up in the mempool.
            results_final.emplace(wtxid, MempoolAcceptResult::MempoolTxDifferentWitness(iter.value()->GetTx().GetWitnessHash()));
        } else {
            // Transaction does not already exist in the mempool.
            // Try submitting the transaction on its own.
            const auto single_package_res = AcceptSubPackage({tx}, args);
            const auto& single_res = single_package_res.m_tx_results.at(wtxid);
            if (single_res.m_result_type == MempoolAcceptResult::ResultType::VALID) {
                // The transaction succeeded on its own and is now in the mempool. Don't include it
                // in package validation, because its fees should only be "used" once.
                assert(m_pool.exists(GenTxid::Wtxid(wtxid)));
                results_final.emplace(wtxid, single_res);
            } else if (single_res.m_state.GetResult() != TxValidationResult::TX_MEMPOOL_POLICY &&
                       single_res.m_state.GetResult() != TxValidationResult::TX_MISSING_INPUTS) {
                // Package validation policy only differs from individual policy in its evaluation
                // of feerate. For example, if a transaction fails here due to violation of a
                // consensus rule, the result will not change when it is submitted as part of a
                // package. To minimize the amount of repeated work, unless the transaction fails
                // due to feerate or missing inputs (its parent is a previous transaction in the
                // package that failed due to feerate), don't run package validation. Note that this
                // decision might not make sense if different types of packages are allowed in the
                // future.  Continue individually validating the rest of the transactions, because
                // some of them may still be valid.
                quit_early = true;
                SetPackageTransactionError(package_state_quit_early, single_res.m_state);
                individual_results_nonfinal.emplace(wtxid, single_res);
            } else {
                individual_results_nonfinal.emplace(wtxid, single_res);
                txns_package_eval.push_back(tx);
            }
        }
    }

    auto multi_submission_result = quit_early || txns_package_eval.empty() ? PackageMempoolAcceptResult(package_state_quit_early, {}) :
        AcceptSubPackage(txns_package_eval, args);
    PackageValidationState& package_state_final = multi_submission_result.m_state;

    // Make sure we haven't exceeded max mempool size.
    // Package transactions that were submitted to mempool or already in mempool may be evicted.
    // SYSCOIN BEGIN: Reserve retained-evidence bytes before final package publication.
    LimitMempoolSize(m_pool, m_active_chainstate.CoinsTip(),
                     m_pool.ZDAGConflictMemoryUsage(PendingZDAGConflictOutpoints().size()));
    PublishPackageZDAGConflicts();
    // SYSCOIN END: Reserve retained-evidence bytes before final package publication.

    for (const auto& tx : package) {
        const auto& wtxid = tx->GetWitnessHash();
        if (multi_submission_result.m_tx_results.count(wtxid) > 0) {
            // We shouldn't have re-submitted if the tx result was already in results_final.
            Assume(results_final.count(wtxid) == 0);
            // If it was submitted, check to see if the tx is still in the mempool. It could have
            // been evicted due to LimitMempoolSize() above.
            const auto& txresult = multi_submission_result.m_tx_results.at(wtxid);
            if (txresult.m_result_type == MempoolAcceptResult::ResultType::VALID && !m_pool.exists(GenTxid::Wtxid(wtxid))) {
                TxValidationState mempool_full_state;
                mempool_full_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "mempool full");
                SetPackageTransactionError(package_state_final, mempool_full_state);
                results_final.emplace(wtxid, MempoolAcceptResult::Failure(mempool_full_state));
            } else {
                results_final.emplace(wtxid, txresult);
            }
        } else if (const auto it{results_final.find(wtxid)}; it != results_final.end()) {
            // Already-in-mempool transaction. Check to see if it's still there, as it could have
            // been evicted when LimitMempoolSize() was called.
            Assume(it->second.m_result_type != MempoolAcceptResult::ResultType::INVALID);
            Assume(individual_results_nonfinal.count(wtxid) == 0);
            // Query by txid to include the same-txid-different-witness ones.
            if (!m_pool.exists(GenTxid::Txid(tx->GetHash()))) {
                TxValidationState mempool_full_state;
                mempool_full_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "mempool full");
                SetPackageTransactionError(package_state_final, mempool_full_state);
                // Replace the previous result.
                results_final.erase(wtxid);
                results_final.emplace(wtxid, MempoolAcceptResult::Failure(mempool_full_state));
            }
        } else if (const auto it{individual_results_nonfinal.find(wtxid)}; it != individual_results_nonfinal.end()) {
            Assume(it->second.m_result_type == MempoolAcceptResult::ResultType::INVALID);
            // Interesting result from previous processing.
            results_final.emplace(wtxid, it->second);
        }
    }
    Assume(results_final.size() == package.size());
    return PackageMempoolAcceptResult(package_state_final, std::move(results_final));
}

} // anon namespace

MempoolAcceptResult AcceptToMemoryPool(Chainstate& active_chainstate, const CTransactionRef& tx,
                                       int64_t accept_time, bool bypass_limits, bool test_accept)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(::cs_main);
    const CChainParams& chainparams{active_chainstate.m_chainman.GetParams()};
    assert(active_chainstate.GetMempool() != nullptr);
    CTxMemPool& pool{*active_chainstate.GetMempool()};

    std::vector<COutPoint> coins_to_uncache;
    auto args = MemPoolAccept::ATMPArgs::SingleAccept(chainparams, accept_time, bypass_limits, coins_to_uncache, test_accept);
    MempoolAcceptResult result = MemPoolAccept(pool, active_chainstate).AcceptSingleTransaction(tx, args);
    if (result.m_result_type != MempoolAcceptResult::ResultType::VALID) {
        // Remove coins that were not present in the coins cache before calling
        // AcceptSingleTransaction(); this is to prevent memory DoS in case we receive a large
        // number of invalid transactions that attempt to overrun the in-memory coins cache
        // (`CCoinsViewCache::cacheCoins`).

        for (const COutPoint& hashTx : coins_to_uncache) {
            active_chainstate.CoinsTip().Uncache(hashTx);
            // SYSCOIN: Rejected admissions cannot erase evidence from accepted conflicts.
        }
        TRACE2(mempool, rejected,
                tx->GetHash().data(),
                result.m_state.GetRejectReason().c_str()
        );
    }
    // After we've (potentially) uncached entries, ensure our coins cache is still within its size limits
    BlockValidationState state_dummy;
    active_chainstate.FlushStateToDisk(state_dummy, FlushStateMode::PERIODIC);
    return result;
}

PackageMempoolAcceptResult ProcessNewPackage(Chainstate& active_chainstate, CTxMemPool& pool,
                                                   const Package& package, bool test_accept)
{
    AssertLockHeld(cs_main);
    assert(!package.empty());
    assert(std::all_of(package.cbegin(), package.cend(), [](const auto& tx){return tx != nullptr;}));

    std::vector<COutPoint> coins_to_uncache;
    const CChainParams& chainparams = active_chainstate.m_chainman.GetParams();
    auto result = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        AssertLockHeld(cs_main);
        if (test_accept) {
            auto args = MemPoolAccept::ATMPArgs::PackageTestAccept(chainparams, GetTime(), coins_to_uncache);
            return MemPoolAccept(pool, active_chainstate).AcceptMultipleTransactions(package, args);
        } else {
            auto args = MemPoolAccept::ATMPArgs::PackageChildWithParents(chainparams, GetTime(), coins_to_uncache);
            return MemPoolAccept(pool, active_chainstate).AcceptPackage(package, args);
        }
    }();

    // Uncache coins pertaining to transactions that were not submitted to the mempool.
    if (test_accept || result.m_state.IsInvalid()) {
        for (const COutPoint& hashTx : coins_to_uncache) {
            active_chainstate.CoinsTip().Uncache(hashTx);
        }
    }
    // Ensure the coins cache is still within limits.
    BlockValidationState state_dummy;
    active_chainstate.FlushStateToDisk(state_dummy, FlushStateMode::PERIODIC);
    return result;
}

//////////////////////////////////////////////////////////////////////////////
//
// CBlock and CBlockIndex
//
// SYSCOIN BEGIN: AuxPoW is mutable outside the pure child-header identity.
enum class BlockProofOfWorkResult {
    VALID,
    INVALID_CHILD_HEADER,
    INVALID_AUXPOW_WRAPPER,
};

BlockProofOfWorkResult CheckBlockProofOfWork(
    const CBlockHeader& block,
    const Consensus::Params& params)
{
    /* Except for legacy blocks with full version 1, ensure that
       the chain ID is correct.  Legacy blocks are not allowed since
       the merge-mining start, which is checked in AcceptBlockHeader
       where the height is known.  */
    const int32_t nChainID = block.GetChainId();
    if (!block.IsLegacy() && params.fStrictChainId) {
        if(nChainID > 0) {
            if(nChainID != params.nAuxpowChainId) {
                error("%s : block does not have our chain ID"
                      " (got %d, expected %d, full nVersion %d)",
                      __func__, nChainID,
                      params.nAuxpowChainId, block.nVersion);
                return BlockProofOfWorkResult::INVALID_CHILD_HEADER;
            }
        } else if(block.IsAuxpow()) {
            const int32_t nOldChainID = block.GetOldChainId();
            if(nOldChainID != params.nAuxpowOldChainId) {
                error("%s : block does not have our old chain ID"
                      " (got %d, expected %d, full nVersion %d)",
                      __func__, nOldChainID,
                      params.nAuxpowOldChainId, block.nVersion);
                return BlockProofOfWorkResult::INVALID_CHILD_HEADER;
            }
        }
    }

    /* A direct-PoW child commits both its target and proof hash. Validate
       those immutable fields before classifying an unexpected wrapper. */
    if (!block.IsAuxpow()) {
        if (!CheckProofOfWork(block.GetHash(), block.nBits, params)) {
            error("%s : non-AUX proof of work failed", __func__);
            return BlockProofOfWorkResult::INVALID_CHILD_HEADER;
        }
        if (block.auxpow) {
            error("%s : auxpow on block with non-auxpow version", __func__);
            return BlockProofOfWorkResult::INVALID_AUXPOW_WRAPPER;
        }
        return BlockProofOfWorkResult::VALID;
    }

    if (!block.auxpow) {
        error("%s : no auxpow on block with auxpow version", __func__);
        return BlockProofOfWorkResult::INVALID_AUXPOW_WRAPPER;
    }

    if (!CheckProofOfWork(
            block.auxpow->getParentBlockHash(), block.nBits, params)) {
        error("%s : AUX proof of work failed", __func__);
        // Zero satisfies every valid nonzero target. If it fails too, nBits
        // itself is malformed and therefore the immutable child is invalid.
        return CheckProofOfWork(uint256{}, block.nBits, params)
            ? BlockProofOfWorkResult::INVALID_AUXPOW_WRAPPER
            : BlockProofOfWorkResult::INVALID_CHILD_HEADER;
    }
    if (!block.auxpow->check(
            block.GetHash(), block.GetChainId(), params)) {
        error("%s : AUX POW is not valid", __func__);
        return BlockProofOfWorkResult::INVALID_AUXPOW_WRAPPER;
    }

    return BlockProofOfWorkResult::VALID;
}

bool CheckProofOfWork(const CBlockHeader& block, const Consensus::Params& params)
{
    return CheckBlockProofOfWork(block, params) ==
           BlockProofOfWorkResult::VALID;
}
// SYSCOIN END: Keep mutable wrapper failures out of child-index invalidity.

// SYSCOIN BEGIN: PQ receipt validation and branch-state transitions.
static bool CheckContextualAuxPow(const CBlockHeader& block,
                                     BlockValidationState& state,
                                     const Consensus::Params& consensus,
                                     const CBlockIndex* pindexPrev)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

static bool CheckDirectBlockNotAuxpowParent(const CBlock& block, BlockValidationState& state,
                                            int nHeight, const Consensus::Params& consensus)
{
    // Reuse the Bridge V2 cutover as the coordinated consensus activation.
    if (nHeight < consensus.nBridgeV2StartBlock || block.IsAuxpow()) {
        return true;
    }

    // Structural validation reports the primary error for malformed blocks.
    if (block.vtx.empty() || !block.vtx[0] || block.vtx[0]->vin.empty()) {
        return true;
    }

    const CScript& script = block.vtx[0]->vin[0].scriptSig;
    const unsigned char* const header_begin = pchMergedMiningHeader;
    const unsigned char* const header_end = header_begin + sizeof(pchMergedMiningHeader);
    if (std::search(script.begin(), script.end(), header_begin, header_end) != script.end()) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-direct-auxpow-parent",
                             "non-AuxPoW block coinbase contains merged-mining header");
    }

    return true;
}

static bool CheckBTCPREVCommitment(const CBlock& block,
                                   BlockValidationState& state,
                                   int32_t height,
                                   const Consensus::Params& consensus)
{
    if (!llmq::pq::IsBTCPREVCommitmentHeight(consensus, height)) {
        return true;
    }

    // SYSCOIN: The committed Bitcoin parent prevhash is authenticated by the
    // AuxPoW parent header. A direct Syscoin PoW block has no equivalent
    // carrier, so accepting one at a scheduled height would let its miner
    // choose an unauthenticated BTCC candidate.
    if (!block.auxpow) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-btcp-missing-auxpow");
    }

    uint256 committed;
    if (!ExtractBTCPREVCommitment(block, committed)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-btcp-missing");
    }
    if (committed.IsNull()) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-btcp-null");
    }
    if (committed != block.auxpow->getParentPrevBlockHash()) {
        // SYSCOIN: AuxPoW is not committed by the child block hash. Reject this
        // representation without poisoning another valid wrapper for it.
        return state.Invalid(BlockValidationResult::BLOCK_MUTATED,
                             "bad-btcp-mismatch");
    }
    return true;
}

static bool CheckBTCCReceiptCommitment(const CBlock& block,
                                       BlockValidationState& state,
                                       int32_t height,
                                       const Consensus::Params& consensus,
                                       llmq::pq::BTCCReceipt* decoded = nullptr)
{
    const auto config{llmq::pq::GetBTCCScheduleConfig(consensus)};
    if (!config.IsValid()) return true;

    const bool carrier{llmq::pq::IsBTCCReceiptCarrierHeight(config, height)};
    const bool tagged{HasBTCCReceiptCommitment(block)};
    llmq::pq::BTCCReceipt receipt;
    const bool extracted{tagged && ExtractBTCCReceipt(block, receipt)};
    if (!carrier) {
        if (tagged) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-btcc-receipt-unexpected");
        }
        return true;
    }
    if (!extracted) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-btcc-receipt-missing");
    }
    if (decoded != nullptr) *decoded = receipt;
    return true;
}

static bool CheckRecoveryRefreshWorkCommitment(
    const CBlock& block, BlockValidationState& state, const CBlockIndex& index,
    const Consensus::Params& consensus,
    std::optional<llmq::pq::ValidatedRecoveryRefreshWorkSample>* validated = nullptr)
{
    if (validated) validated->reset();
    const auto config{llmq::pq::GetRecoveryRefreshConfig(consensus)};
    if (config.IsDisabled() || index.nHeight < config.activation_height) return true;
    const auto chainlock{llmq::pq::MakeChainLockScheduleConfig(consensus.nPQChainLockEpochOrigin)};
    const auto btcc{llmq::pq::GetBTCCScheduleConfig(consensus)};
    if (!chainlock || !config.IsValid(*chainlock, btcc)) {
        return state.Error("pq-recovery-refresh-invalid-schedule");
    }
    std::optional<llmq::pq::RecoveryRefreshWorkCommitment> commitment;
    if (!llmq::pq::ExtractRecoveryRefreshWorkCommitment(block, commitment)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-pq-recovery-work-encoding");
    }
    // Omitting the sample disables this attempt, not ordinary PoW progress.
    if (!commitment) return true;
    const auto coordinates{llmq::pq::RecoveryRefreshCoordinatesForCarrierHeight(
        *chainlock, btcc, config, index.nHeight)};
    if (!coordinates) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-pq-recovery-work-height");
    }
    auto sample{llmq::pq::VerifyRecoveryRefreshWorkCommitment(
        *chainlock, btcc, config, *coordinates, index, *commitment, consensus)};
    if (!sample) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-pq-recovery-work-proof");
    }
    if (validated) *validated = std::move(sample);
    return true;
}

static bool SetIndexedRecoveryRefreshWork(
    CBlockIndex& index,
    const std::optional<llmq::pq::ValidatedRecoveryRefreshWorkSample>& sample)
{
    const uint32_t group{sample ? sample->Group() : 0};
    const uint256 entropy_hash{sample ? sample->EntropyBlockHash() : uint256{}};
    const uint256 parent_hash{sample ? sample->ParentWorkHash() : uint256{}};
    const uint256 commitment_hash{sample ? sample->CommitmentHash() : uint256{}};
    const bool changed{index.pqRecoveryRefreshGroup != group ||
        index.pqRecoveryRefreshEntropyBlockHash != entropy_hash ||
        index.pqRecoveryRefreshParentWorkHash != parent_hash ||
        index.pqRecoveryRefreshCommitmentHash != commitment_hash};
    index.pqRecoveryRefreshGroup = group;
    index.pqRecoveryRefreshEntropyBlockHash = entropy_hash;
    index.pqRecoveryRefreshParentWorkHash = parent_hash;
    index.pqRecoveryRefreshCommitmentHash = commitment_hash;
    return changed;
}

// SYSCOIN: Persisted BTCC cursor/state fields form the compact branch-local
// transition witness used only after full-validation provenance is checked.
static llmq::pq::BTCCReceiptState IndexedBTCCReceiptState(
    const CBlockIndex* index)
{
    if (index == nullptr) return {};
    return {
        llmq::pq::BTCCursor{index->pqBTCCReceiptCursorHeight,
                            index->pqBTCCReceiptCursorSysHash,
                            index->pqBTCCReceiptCursorBTCHash},
        index->pqBTCCReceiptStateHash,
        index->pqBTCCReceiptLatestTargetHeight,
        index->pqBTCCReceiptLatestCarrierHeight};
}

// SYSCOIN: A missing exact receipt certificate is a retryable dependency, not
// block invalidity, while its prospective replay obligation is durable.
static constexpr std::string_view BTCC_RECEIPT_CERTIFICATE_PENDING{
    "pq-btcc-receipt-certificate-pending"};
static constexpr std::string_view PAYMENT_AUDIT_RECEIPT_CERTIFICATE_PENDING{
    "pq-payment-audit-certificate-pending"};

// SYSCOIN: A release anchor may assume only the historical receipt-certificate
// checks. The exact block ancestry still comes from the fully validated base
// chain, and the cumulative state is checked at the pinned boundary.
static bool IsBTCCReceiptCoveredByAssumption(
    const ChainstateManager& chainman,
    const CBlockIndex& carrier,
    const llmq::pq::ChainLockFinalityStoreConfig& config)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    const auto& anchor{config.btcc_receipt_assumption_anchor};
    if (anchor.IsDisabled() || carrier.nHeight > anchor.height) return false;
    const CBlockIndex* anchor_index{
        chainman.m_blockman.LookupBlockIndex(anchor.block_hash)};
    return anchor_index != nullptr && anchor_index->nHeight == anchor.height &&
           anchor_index->GetAncestor(carrier.nHeight) == &carrier;
}

static auto CheckBTCCReceiptAuthorization(
    const ChainstateManager& chainman, const CBlockIndex& carrier,
    const llmq::pq::BTCCReceipt& receipt,
    const llmq::pq::ChainLockFinalityStoreConfig& config)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    using Status = llmq::CChainLocksHandler::BTCCReceiptCertificateStatus;
    const auto* handler{llmq::chainLocksHandler};
    const auto status{handler ? handler->CheckBTCCReceiptCertificate(receipt, carrier)
                              : Status::MISSING};
    // A covering winner can replace a missing certificate, never an invalid one.
    if (status != Status::MISSING) return status;
    if (IsBTCCReceiptCoveredByAssumption(chainman, carrier, config) ||
        (handler && handler->IsBTCCPrefixAuthenticated(carrier))) {
        return Status::VERIFIED;
    }
    return Status::MISSING;
}

// SYSCOIN: Connect every carrier through one deterministic accumulator path;
// historical preseal changes availability, never the committed transition.
static bool ConnectBTCCReceiptState(ChainstateManager& chainman,
                                    const CBlock& block,
                                    CBlockIndex& index,
                                    BlockValidationState& state,
                                    bool* receipt_state_changed,
                                    bool require_live_certificate,
                                    bool allow_historical_preseal)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    Assume(receipt_state_changed != nullptr);
    *receipt_state_changed = false;
    const auto& consensus{chainman.GetConsensus()};
    const auto btcc_schedule{llmq::pq::GetBTCCScheduleConfig(consensus)};
    if (!btcc_schedule.IsValid()) return true;
    const auto chainlock_schedule{
        llmq::pq::MakeChainLockScheduleConfig(consensus.nPQChainLockEpochOrigin)};
    const auto finality_config{
        llmq::MakePQChainLockFinalityStoreConfig(consensus)};
    if (!chainlock_schedule || !finality_config) {
        return state.Error("pq-btcc-receipt-invalid-schedule");
    }

    llmq::pq::BTCCReceipt receipt;
    if (!CheckBTCCReceiptCommitment(block, state, index.nHeight, consensus,
                                    &receipt)) {
        return false;
    }
    const auto previous{IndexedBTCCReceiptState(index.pprev)};
    if (!previous.IsStructurallyValid()) {
        return state.Error("pq-btcc-receipt-state-unavailable");
    }

    llmq::pq::BTCCReceiptState next{previous};
    index.m_pq_btcc_receipt_live_verified = false;
    if (llmq::pq::IsBTCCReceiptCarrierHeight(btcc_schedule,
                                              index.nHeight)) {
        if (!llmq::pq::ValidateBTCCReceiptOnBranch(
                *chainlock_schedule, btcc_schedule,
                finality_config->activation_predecessor_height,
                index, previous, receipt)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-btcc-receipt-branch");
        }
        const auto applied{llmq::pq::ApplyBTCCReceiptState(
            consensus.hashGenesisBlock, *chainlock_schedule, btcc_schedule,
            finality_config->activation_predecessor_height,
            index.nHeight, index.GetBlockHash(), previous, receipt)};
        if (!applied) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-btcc-receipt-transition");
        }
        next = *applied;

        if (!receipt.IsNull()) {
            const auto certificate_status{CheckBTCCReceiptAuthorization(
                chainman, index, receipt, *finality_config)};
            if (certificate_status ==
                llmq::CChainLocksHandler::BTCCReceiptCertificateStatus::INVALID) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                     "bad-btcc-receipt-certificate");
            }
            if (certificate_status ==
                llmq::CChainLocksHandler::BTCCReceiptCertificateStatus::MISSING) {
                if (require_live_certificate) {
                    if (llmq::chainLocksHandler == nullptr) {
                        return state.Error(
                            "pq-btcc-chainlock-handler-unavailable");
                    }
                    // SYSCOIN: IBD can validate base/registry history without
                    // every historical 1,000,364-byte CLSIG. Persist the branch-local
                    // defer boundary before continuing; NEVM and signing stay
                    // disabled until a current catch-up seal authenticates the
                    // recomputed receipt accumulator.
                    const bool preseal_allowed{
                        allow_historical_preseal &&
                        llmq::chainLocksHandler
                            ->CanBeginBTCCPreseal(index, receipt)};
                    if (!preseal_allowed ||
                        !llmq::chainLocksHandler->BeginBTCCPreseal(
                            index, receipt)) {
                        llmq::chainLocksHandler
                            ->NotePendingBTCCReceiptCertificate(
                                receipt.chainlock_logical_id, index);
                        return state.Error(
                            std::string{BTCC_RECEIPT_CERTIFICATE_PENDING});
                    }
                }
            } else {
                index.m_pq_btcc_receipt_live_verified = true;
            }
        }

    }

    // SYSCOIN: The release-pinned boundary is all-or-none. Its exact block and
    // accumulated receipt state must match before descendants can rely on the
    // historical crypto assumption.
    const auto& assumption{
        finality_config->btcc_receipt_assumption_anchor};
    if (!assumption.IsDisabled() && index.nHeight >= assumption.height) {
        const CBlockIndex* anchor_index{index.GetAncestor(assumption.height)};
        if (anchor_index == nullptr ||
            anchor_index->GetBlockHash() != assumption.block_hash ||
            (index.nHeight == assumption.height && next != assumption.receipt_state)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-pq-btcc-receipt-anchor");
        }
    }
    const uint256 receipt_logical_id{
        receipt.IsNull() ? uint256{} : receipt.chainlock_logical_id};
    const bool changed{
        index.pqBTCCReceiptCursorHeight != next.cursor.sys_height ||
        index.pqBTCCReceiptCursorSysHash != next.cursor.sys_hash ||
        index.pqBTCCReceiptCursorBTCHash != next.cursor.btc_hash ||
        index.pqBTCCReceiptStateHash != next.cumulative_hash ||
        index.pqBTCCReceiptLatestTargetHeight !=
            next.latest_chainlock_target_height ||
        index.pqBTCCReceiptLatestCarrierHeight !=
            next.latest_receipt_carrier_height ||
        index.pqBTCCReceiptLogicalId != receipt_logical_id};
    index.pqBTCCReceiptCursorHeight = next.cursor.sys_height;
    index.pqBTCCReceiptCursorSysHash = next.cursor.sys_hash;
    index.pqBTCCReceiptCursorBTCHash = next.cursor.btc_hash;
    index.pqBTCCReceiptStateHash = next.cumulative_hash;
    index.pqBTCCReceiptLatestTargetHeight =
        next.latest_chainlock_target_height;
    index.pqBTCCReceiptLatestCarrierHeight =
        next.latest_receipt_carrier_height;
    index.pqBTCCReceiptLogicalId = receipt_logical_id;
    *receipt_state_changed = changed;
    return true;
}

static llmq::pq::PaymentAuditReceiptState
IndexedPaymentAuditReceiptState(const CBlockIndex* index)
{
    if (index == nullptr) return {};
    return {
        llmq::pq::PaymentAuditReceiptCursor{
            index->pqPaymentAuditReceiptCursorHeight,
            index->pqPaymentAuditReceiptCursorEpoch,
            index->pqPaymentAuditReceiptCursorSealHash,
            index->pqPaymentAuditReceiptCursorLogicalId,
            index->pqPaymentAuditReceiptCursorWitnessId},
        index->pqPaymentAuditReceiptStateHash};
}

static bool CheckPaymentAuditReceiptCommitment(
    const CBlock& block,
    BlockValidationState& state,
    int32_t height,
    const llmq::pq::PaymentAuditScheduleConfig& schedule,
    llmq::pq::PaymentAuditReceipt* decoded = nullptr)
{
    const auto slot_epoch{
        llmq::pq::PaymentAuditReceiptSlotEpoch(schedule, height)};
    const bool tagged{HasPaymentAuditReceiptCommitment(block)};
    llmq::pq::PaymentAuditReceipt receipt;
    const bool extracted{tagged && ExtractPaymentAuditReceipt(block, receipt)};
    if (!slot_epoch) {
        if (tagged) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-pq-payment-audit-receipt-unexpected");
        }
        return true;
    }
    if (!extracted) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-pq-payment-audit-receipt-missing");
    }
    if (!receipt.IsNull() && receipt.epoch != *slot_epoch) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-pq-payment-audit-receipt-epoch");
    }
    if (decoded != nullptr) *decoded = receipt;
    return true;
}

struct AppliedPaymentAuditArchiveReference {
    uint32_t epoch{0};
    uint256 witness_id;
};

static bool ConnectPaymentAuditReceiptState(
    ChainstateManager& chainman,
    const CBlock& block,
    CBlockIndex& index,
    BlockValidationState& state,
    bool fJustCheck,
    bool allow_historical_preseal,
    bool* state_changed,
    std::optional<AppliedPaymentAuditArchiveReference>* archive_reference)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    Assume(state_changed != nullptr);
    Assume(archive_reference != nullptr);
    *state_changed = false;
    archive_reference->reset();
    const auto& consensus{chainman.GetConsensus()};
    const auto chainlock_schedule{
        llmq::pq::MakeChainLockScheduleConfig(
            consensus.nPQChainLockEpochOrigin)};
    const auto btcc_schedule{llmq::pq::GetBTCCScheduleConfig(consensus)};
    if (!chainlock_schedule || !btcc_schedule.IsValid()) {
        if (HasPaymentAuditReceiptCommitment(block)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-pq-payment-audit-disabled");
        }
        return true;
    }
    if (deterministicMNManager == nullptr) {
        return state.Error("pq-payment-audit-dmn-manager-unavailable");
    }
    const llmq::pq::PaymentAuditScheduleConfig schedule{
        *chainlock_schedule, btcc_schedule};
    if (!schedule.IsValid()) {
        return state.Error("pq-payment-audit-invalid-schedule");
    }

    llmq::pq::PaymentAuditReceipt receipt;
    if (!CheckPaymentAuditReceiptCommitment(
            block, state, index.nHeight, schedule, &receipt)) {
        return false;
    }
    const auto previous_receipt{
        IndexedPaymentAuditReceiptState(index.pprev)};
    if (!previous_receipt.IsStructurallyValid()) {
        return state.Error("pq-payment-audit-receipt-state-unavailable");
    }
    const uint256 previous_probation_hash{
        index.pprev == nullptr ||
                index.pprev->pqPaymentProbationStateHash.IsNull()
            ? deterministicMNManager->EmptyPaymentProbationStateHash()
            : index.pprev->pqPaymentProbationStateHash};
    if (previous_probation_hash.IsNull()) {
        return state.Error("pq-payment-audit-probation-root-unavailable");
    }

    auto next_receipt{previous_receipt};
    uint256 next_probation_hash{previous_probation_hash};
    const auto slot_epoch{llmq::pq::PaymentAuditReceiptSlotEpoch(
        schedule, index.nHeight)};
    if (slot_epoch) {
        const auto applied_receipt{llmq::pq::ApplyPaymentAuditReceipt(
            consensus.hashGenesisBlock, previous_receipt, receipt)};
        if (!applied_receipt) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-pq-payment-audit-receipt-transition");
        }
        next_receipt = *applied_receipt;

        if (!receipt.IsNull()) {
            if (llmq::chainLocksHandler == nullptr) {
                return state.Error(
                    "pq-payment-audit-handler-unavailable");
            }
            llmq::VerifiedPaymentAuditReceiptTransitionPtr
                verified_transition;
            std::optional<llmq::pq::PQPaymentProbationTransitionView>
                compact_transition;
            const llmq::pq::PQPaymentProbationTransitionView*
                transition{nullptr};
            bool compact_replay{false};
            bool start_preseal{false};
            const auto certificate_status{
                llmq::chainLocksHandler
                    ->CheckPaymentAuditReceiptCertificate(
                        receipt, index, verified_transition)};
            using CertificateStatus =
                llmq::CChainLocksHandler::
                    PaymentAuditReceiptCertificateStatus;
            if (certificate_status == CertificateStatus::MISSING) {
                const bool prefix_authenticated{
                    llmq::chainLocksHandler
                        ->IsPaymentAuditPrefixAuthenticated(index)};
                const bool preseal_allowed{
                    allow_historical_preseal &&
                    llmq::chainLocksHandler
                        ->CanBeginPaymentAuditPreseal(index, receipt)};
                if (!prefix_authenticated && !preseal_allowed) {
                    llmq::chainLocksHandler
                        ->NotePendingPaymentAuditReceiptCertificate(
                            receipt, index);
                    return state.Error(
                        std::string{
                            PAYMENT_AUDIT_RECEIPT_CERTIFICATE_PENDING});
                }
                llmq::pq::PQPaymentProbationTransitionContext context;
                const auto compact_status{
                    llmq::chainLocksHandler
                        ->BuildCompactPaymentAuditTransitionContext(
                            receipt, index, context)};
                if (compact_status ==
                    llmq::PaymentAuditContextStatus::INVALID) {
                    return state.Invalid(
                        BlockValidationResult::BLOCK_CONSENSUS,
                        "bad-pq-payment-audit-compact-context");
                }
                if (compact_status !=
                    llmq::PaymentAuditContextStatus::READY) {
                    return state.Error(
                        "pq-payment-audit-compact-context-unavailable");
                }
                compact_replay = true;
                start_preseal = !prefix_authenticated;
                if (index.pprev == nullptr) {
                    return state.Error(
                        "pq-payment-audit-probation-state-unavailable");
                }
                auto outcome{deterministicMNManager
                    ->ApplyPaymentProbationTransition(*index.pprev,
                                                       context)};
                using TransitionStatus =
                    llmq::pq::PQPaymentProbationTransitionStatus;
                if (outcome.status == TransitionStatus::INVALID) {
                    return state.Invalid(
                        BlockValidationResult::BLOCK_CONSENSUS,
                        "bad-pq-payment-audit-result");
                }
                if (outcome.status != TransitionStatus::READY ||
                    !outcome.transition) {
                    return state.Error(
                        "pq-payment-audit-compact-transition-unavailable");
                }
                const llmq::pq::PQPaymentAuditReceiptIdentity
                    expected_transition_receipt{
                        receipt.epoch, receipt.carrier_height,
                        receipt.result_hash};
                if (outcome.transition->PreviousStateHash() !=
                        previous_probation_hash ||
                    outcome.transition->AppliedReceipt() !=
                        expected_transition_receipt) {
                    return state.Error(
                        "pq-payment-audit-compact-transition-unavailable");
                }
                if (outcome.transition->Result().StateHash() !=
                        receipt.next_probation_state_hash) {
                    return state.Invalid(
                        BlockValidationResult::BLOCK_CONSENSUS,
                        "bad-pq-payment-audit-result");
                }
                compact_transition = std::move(outcome.transition);
                transition = &*compact_transition;
            }
            if (certificate_status == CertificateStatus::UNAVAILABLE) {
                return state.Error(
                    "pq-payment-audit-archive-unavailable");
            }
            if (certificate_status == CertificateStatus::LOCAL_ERROR) {
                return state.Error(
                    "pq-payment-audit-archive-local-error");
            }
            if (certificate_status != CertificateStatus::VERIFIED) {
                if (!compact_replay) {
                    return state.Invalid(
                        BlockValidationResult::BLOCK_CONSENSUS,
                        "bad-pq-payment-audit-certificate");
                }
            } else {
                const llmq::pq::PQPaymentAuditReceiptIdentity
                    expected_transition_receipt{
                        receipt.epoch, receipt.carrier_height,
                        receipt.result_hash};
                transition =
                    llmq::GetVerifiedPaymentAuditReceiptTransition(
                        verified_transition);
                if (transition == nullptr) {
                    return state.Error(
                        "pq-payment-audit-prepared-transition-missing");
                }
                if (transition->PreviousStateHash() !=
                        previous_probation_hash ||
                    transition->AppliedReceipt() !=
                        expected_transition_receipt ||
                    transition->Result().StateHash() !=
                        receipt.next_probation_state_hash) {
                    return state.Error(
                        "pq-payment-audit-prepared-transition-mismatch");
                }
            }

            if (transition == nullptr) {
                return state.Error(
                    "pq-payment-audit-transition-missing");
            }
            next_probation_hash = transition->Result().StateHash();
            if (start_preseal && !fJustCheck &&
                !llmq::chainLocksHandler->BeginPaymentAuditPreseal(
                    index, receipt, previous_receipt,
                    previous_probation_hash)) {
                return state.Error(
                    "failed-pq-payment-audit-preseal-persist");
            }
            if (!deterministicMNManager->CommitPaymentProbationTransition(
                    *transition, fJustCheck)) {
                return state.Error(
                    "failed-pq-payment-audit-state-persist");
            }
            if (!compact_replay) {
                *archive_reference = AppliedPaymentAuditArchiveReference{
                    receipt.epoch, receipt.audit_witness_id};
            }
        }
    }

    const bool changed{
        index.pqPaymentAuditReceiptCursorHeight !=
                next_receipt.cursor.carrier_height ||
        index.pqPaymentAuditReceiptCursorEpoch !=
                next_receipt.cursor.epoch ||
        index.pqPaymentAuditReceiptCursorSealHash !=
                next_receipt.cursor.seal_block_hash ||
        index.pqPaymentAuditReceiptCursorLogicalId !=
                next_receipt.cursor.audit_logical_id ||
        index.pqPaymentAuditReceiptCursorWitnessId !=
                next_receipt.cursor.audit_witness_id ||
        index.pqPaymentAuditReceiptStateHash !=
                next_receipt.cumulative_hash ||
        index.pqPaymentProbationStateHash != next_probation_hash};
    index.pqPaymentAuditReceiptCursorHeight =
        next_receipt.cursor.carrier_height;
    index.pqPaymentAuditReceiptCursorEpoch = next_receipt.cursor.epoch;
    index.pqPaymentAuditReceiptCursorSealHash =
        next_receipt.cursor.seal_block_hash;
    index.pqPaymentAuditReceiptCursorLogicalId =
        next_receipt.cursor.audit_logical_id;
    index.pqPaymentAuditReceiptCursorWitnessId =
        next_receipt.cursor.audit_witness_id;
    index.pqPaymentAuditReceiptStateHash = next_receipt.cumulative_hash;
    index.pqPaymentProbationStateHash = next_probation_hash;
    *state_changed = changed;
    return true;
}

static bool PinAppliedPaymentAuditArchiveReference(
    const std::optional<AppliedPaymentAuditArchiveReference>& reference,
    BlockValidationState& state)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    if (!reference) return true;
    if (llmq::chainLocksHandler == nullptr) {
        return state.Error("pq-payment-audit-handler-unavailable");
    }
    const auto status{
        llmq::chainLocksHandler->PinPaymentAuditReceiptCertificate(
            reference->epoch, reference->witness_id)};
    if (status == llmq::CChainLocksHandler::
                      PaymentAuditReceiptCertificateStatus::VERIFIED) {
        return true;
    }
    // The exact certificate was already read and verified above. Any failure
    // to retain it now is local archive state, never peer-controlled invalidity
    // and never a reason to quarantine it as a missing network object.
    return state.Error("pq-payment-audit-archive-pin-failed");
}
// SYSCOIN END: PQ receipt validation and branch-state transitions.

CAmount GetBlockSubsidyRegtest(int nHeight, const Consensus::Params& consensusParams)
{
    int halvings = nHeight / consensusParams.nSubsidyHalvingInterval;
    // Force block reward to zero when right shift is undefined.
    if (halvings >= 64)
        return 0;

    CAmount nSubsidy = 50 * COIN;
    // Subsidy is cut in half every 210,000 blocks which will occur approximately every 4 years.
    nSubsidy >>= halvings;
    return nSubsidy;
}
CAmount GetBlockSubsidy(unsigned int nHeight, const Consensus::Params& consensusParams, bool fSuperblockPartOnly)
{
    if(fRegTest) {
        return GetBlockSubsidyRegtest(nHeight, consensusParams);
    }
    if (nHeight == 0)
        return 50*COIN;
    if (nHeight == 1)
    {
        // SYSCOIN 4 snapshot
        return 554200000 * COIN;
    }

    CAmount nSubsidy = 38.5 * COIN;
    // account for NEVM adjustment to 2.5 blocks
    if(nHeight >= (unsigned int)consensusParams.nNEVMStartBlock)
        nSubsidy *= 2.5;
    const int reductions = consensusParams.SubsidyHalvingIntervals(nHeight);
    if (reductions >= 50) {
        return 0;
    }
    // Subsidy reduced every year by 5%
    for (int i = 0; i < reductions; i++) {
        nSubsidy -= nSubsidy / 20;
    }
    // Reduce the block reward of miners (allowing budget/superblocks)
    const CAmount nSuperblockPart = (nSubsidy*0.1);

    if (fSuperblockPartOnly)
        return nSuperblockPart;
    nSubsidy -= nSuperblockPart;
    return nSubsidy;

}
CoinsViews::CoinsViews(DBParams db_params, CoinsViewOptions options)
    : m_dbview{std::move(db_params), std::move(options)},
      m_catcherview(&m_dbview) {}

void CoinsViews::InitCache()
{
    m_cacheview = std::make_unique<CCoinsViewCache>(&m_catcherview);
}

Chainstate::Chainstate(
    CTxMemPool* mempool,
    BlockManager& blockman,
    ChainstateManager& chainman,
    std::optional<uint256> from_snapshot_blockhash)
    : m_mempool(mempool),
      m_blockman(blockman),
      m_chainman(chainman),
      m_from_snapshot_blockhash(from_snapshot_blockhash) {}

const CBlockIndex* Chainstate::SnapshotBase()
{
    if (!m_from_snapshot_blockhash) return nullptr;
    if (!m_cached_snapshot_base) m_cached_snapshot_base = Assert(m_chainman.m_blockman.LookupBlockIndex(*m_from_snapshot_blockhash));
    return m_cached_snapshot_base;
}

void Chainstate::InitCoinsDB(
    size_t cache_size_bytes,
    bool in_memory,
    bool should_wipe,
    fs::path leveldb_name)
{
    if (m_from_snapshot_blockhash) {
        leveldb_name += node::SNAPSHOT_CHAINSTATE_SUFFIX;
    }

    m_coins_views = std::make_unique<CoinsViews>(
        DBParams{
            .path = m_chainman.m_options.datadir / leveldb_name,
            .cache_bytes = cache_size_bytes,
            .memory_only = in_memory,
            .wipe_data = should_wipe,
            .obfuscate = true,
            .options = m_chainman.m_options.coins_db},
        m_chainman.m_options.coins_view);
}

void Chainstate::InitCoinsCache(size_t cache_size_bytes)
{
    assert(m_coins_views != nullptr);
    m_coinstip_cache_size_bytes = cache_size_bytes;
    m_coins_views->InitCache();
}

// SYSCOIN BEGIN: Local BLS-to-PQ activation handoff persistence.
namespace {

node::PQActivationHandoffTip BuildPQActivationHandoffTip(
    const ChainstateManager& chainman,
    const CBlockIndex* tip) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    const auto& consensus{chainman.GetConsensus()};
    node::PQActivationHandoffTip result;
    if (tip == nullptr ||
        Consensus::CheckPQActivationConfiguration(consensus) !=
            Consensus::PQActivationResult::VALID) {
        return result;
    }
    result.height = tip->nHeight;
    const CBlockIndex* predecessor{
        tip->nHeight >= consensus.nPQActivationHeight - 1
            ? tip->GetAncestor(consensus.nPQActivationHeight - 1)
            : nullptr};
    if (predecessor != nullptr) {
        result.predecessor_hash = predecessor->GetBlockHash();
        result.predecessor_fully_validated =
            predecessor->IsValid(BLOCK_VALID_SCRIPTS) &&
            !predecessor->IsAssumedValid();
    }
    const CBlockIndex* active_tip{chainman.ActiveTip()};
    // ConnectTip finalizes the handoff after the candidate has passed full
    // validation but before m_chain.SetTip(). Treat only that direct successor
    // as the active view; an unrelated branch must never authorize the pin.
    const CBlockIndex* active_view_tip{
        node::IsPQActivationHandoffActiveView(
            tip == active_tip,
            tip != nullptr && tip->pprev == active_tip)
            ? tip
            : active_tip};
    const CBlockIndex* active_predecessor{
        active_view_tip != nullptr &&
                active_view_tip->nHeight >= consensus.nPQActivationHeight - 1
            ? active_view_tip->GetAncestor(
                  consensus.nPQActivationHeight - 1)
            : nullptr};
    if (active_predecessor != nullptr) {
        result.active_predecessor_hash =
            active_predecessor->GetBlockHash();
    }
    const CBlockIndex* activation{
        tip->nHeight >= consensus.nPQActivationHeight
            ? tip->GetAncestor(consensus.nPQActivationHeight)
            : nullptr};
    result.activation_fully_validated =
        activation != nullptr && activation->IsValid(BLOCK_VALID_SCRIPTS) &&
        !activation->IsAssumedValid() &&
        (activation->nStatus & BLOCK_PQ_BTCC_INDEX_VALIDATED);
    // A release checkpoint authenticates the historical inputs, not an
    // arbitrary cached index or snapshot. Publish its handoff only after the
    // active chainstate has actually applied the boundary and its auxiliaries.
    result.bootstrap_replay_verified =
        !chainman.IsSnapshotActive() && tip == active_tip &&
        result.predecessor_fully_validated &&
        chainman.ActiveChainstate().CoinsTip().GetBestBlock() == tip->GetBlockHash();
    return result;
}

} // namespace

// SYSCOIN: Only an attested block can revoke a positive historical proof.
// Reconsideration also retires definitive failures cached before attestation.
void ChainstateManager::UpdateBlockFailureFlags(CBlockIndex& index, uint32_t set_flags, uint32_t clear_flags)
{
    AssertLockHeld(cs_main);
    assert(((set_flags | clear_flags) & ~BLOCK_FAILED_MASK) == 0);
    const bool was_failed{(index.nStatus & BLOCK_FAILED_MASK) != 0};
    index.nStatus = (index.nStatus & ~clear_flags) | set_flags;
    const bool is_failed{(index.nStatus & BLOCK_FAILED_MASK) != 0};
    if (was_failed != is_failed &&
        (!is_failed || (index.nStatus & (BLOCK_PQ_BTCC_INDEX_VALIDATED | BLOCK_PQ_RECEIPT_INDEX_VALIDATED)))) {
        NotePQProvenanceRevoked();
    }
}

// SYSCOIN: A legacy node may have stored an old-rule suffix past activation.
// Reindex-chainstate retains Bitcoin's block index, so retire its old validity
// decisions before replay. Keep block bodies and recheck them normally; a
// previously rejected PQ branch must also get a new consensus decision.
bool ChainstateManager::ResetPQLegacyUpgradeSuffix()
{
    AssertLockHeld(cs_main);
    if (!IsPQLegacyRebuild()) return true;
    const auto& upgrade{GetPQLegacyUpgrade()};
    assert(upgrade);
    auto indexes{m_blockman.GetAllBlockIndices()};
    std::sort(indexes.begin(), indexes.end(), CBlockIndexHeightOnlyComparator());
    m_best_invalid = nullptr;
    bool revoked_provenance{false};
    for (CBlockIndex* index : indexes) {
        if (index->nHeight < upgrade->activation_height) {
            if ((index->nStatus & BLOCK_FAILED_MASK) &&
                (m_best_invalid == nullptr || index->nChainWork > m_best_invalid->nChainWork)) {
                m_best_invalid = index;
            }
            continue;
        }
        const auto validity{std::min(index->nStatus & BLOCK_VALID_MASK,
                                     static_cast<unsigned int>(BLOCK_VALID_TRANSACTIONS))};
        revoked_provenance |= (index->nStatus &
            (BLOCK_FAILED_MASK | BLOCK_PQ_BTCC_INDEX_VALIDATED | BLOCK_PQ_RECEIPT_INDEX_VALIDATED)) != 0;
        index->nStatus &= ~(BLOCK_VALID_MASK | BLOCK_FAILED_MASK |
                            BLOCK_CONFLICT_CHAINLOCK | BLOCK_HAVE_UNDO |
                            BLOCK_GOVERNANCE_VALIDATED |
                            BLOCK_PQ_BTCC_INDEX_VALIDATED |
                            BLOCK_PQ_RECEIPT_INDEX_VALIDATED);
        index->nStatus |= validity;
        index->nUndoPos = 0;
        m_failed_blocks.erase(index);
        m_blockman.m_dirty_blockindex.insert(index);
        if (index->nTx != 0 && index->pprev && index->pprev->HaveNumChainTxs()) {
            index->nChainTx = index->pprev->nChainTx + index->nTx;
        }
        if (index->IsValid(BLOCK_VALID_TRANSACTIONS) && index->HaveNumChainTxs()) {
            for (Chainstate* chainstate : GetAll()) {
                chainstate->TryAddBlockIndexCandidate(index);
            }
        }
    }
    // The upgrade journal remains REBUILD_REQUIRED until Core and Geth have
    // both been reset. A crash before that repeats this idempotent operation.
    if (revoked_provenance) NotePQProvenanceRevoked();
    return m_blockman.WriteBlockIndexDB();
}

void ChainstateManager::SetPQLegacyUpgrade(
    const node::PQLegacyUpgradeRecord& record, bool rebuild_this_startup)
{
    AssertLockHeld(cs_main);
    assert(record.IsValid());
    m_pq_legacy_upgrade = record;
    m_pq_legacy_rebuild = rebuild_this_startup;
}

bool ChainstateManager::CheckPQLegacyUpgradeBranch(
    const CBlockIndex& candidate) const
{
    AssertLockHeld(cs_main);
    const auto& bootstrap{GetConsensus().hashPQLegacyBootstrapBlock};
    if (!m_pq_legacy_upgrade && bootstrap.IsNull()) return true;
    if (m_pq_legacy_upgrade && !bootstrap.IsNull() &&
        m_pq_legacy_upgrade->predecessor_hash != bootstrap) return false;
    const uint256& predecessor{bootstrap.IsNull()
        ? m_pq_legacy_upgrade->predecessor_hash : bootstrap};
    const int height{GetConsensus().nPQActivationHeight - 1};
    // Full block-file reindex publishes genesis before the captured anchor's
    // index has been reconstructed. It cannot authorize any other prefix yet.
    if (candidate.nHeight == 0) {
        return candidate.GetBlockHash() == GetConsensus().hashGenesisBlock;
    }
    if (candidate.nHeight >= height) {
        const CBlockIndex* ancestor{candidate.GetAncestor(height)};
        return ancestor != nullptr && ancestor->GetBlockHash() == predecessor;
    }
    const CBlockIndex* anchor{
        m_blockman.LookupBlockIndex(predecessor)};
    if (anchor == nullptr) {
        // Download the authenticated header ancestry before connecting any
        // prefix. Speculatively executing a higher-work wrong prefix would
        // prevent ordinary candidate selection from returning to this branch.
        return false;
    }
    if (anchor->nHeight != height) return false;
    // GetAncestor uses skip pointers. Neither block connection nor repeated
    // fork selection scans the historical prefix to prove this relationship.
    const CBlockIndex* expected{anchor->GetAncestor(candidate.nHeight)};
    return expected != nullptr && expected->GetBlockHash() == candidate.GetBlockHash();
}

bool ChainstateManager::MarkPQLegacyReplayReady(std::string& error)
{
    AssertLockHeld(cs_main);
    error.clear();
    if (!m_pq_legacy_upgrade || !m_pq_legacy_rebuild) return true;
    try {
        node::PQLegacyUpgradeJournal journal{{
            .path = m_options.datadir / "pq-upgrade",
            .cache_bytes = 1 << 20,
            .options = m_options.block_tree_db}};
        const auto persisted{journal.ReadUpgrade()};
        if (!persisted || *persisted != *m_pq_legacy_upgrade) {
            error = "PQ legacy upgrade journal changed before paired replay";
            return false;
        }
        if (!journal.MarkReplayReady()) {
            error = "Cannot persist readiness for paired PQ legacy replay";
            return false;
        }
        m_pq_legacy_upgrade->phase = node::PQLegacyUpgradePhase::REPLAY_READY;
        return true;
    } catch (const std::exception& exception) {
        error = "Cannot open PQ legacy upgrade journal: " +
                std::string{exception.what()};
        return false;
    }
}

bool ChainstateManager::PreparePQActivationHandoff(
    bool force_historical_replay,
    bool empty_chainstate,
    bilingual_str& error)
{
    AssertLockHeld(cs_main);
    error = {};
    const bool public_network{
        GetParams().GetChainType() != ChainType::REGTEST};
    std::optional<node::PQActivationHandoffRecord> persisted;
    auto* const block_tree{m_blockman.m_block_tree_db.get()};
    if (block_tree == nullptr) {
        error = Untranslated("PQ activation handoff database is unavailable");
        return false;
    }

    // Read conflicting provenance even during reconstruction. A release
    // checkpoint may authorize fresh replay, but cannot replace another pin.
    if (((!force_historical_replay && !empty_chainstate && public_network) ||
         m_pq_legacy_upgrade || !GetConsensus().hashPQLegacyBootstrapBlock.IsNull()) &&
        block_tree->HasPQActivationHandoff()) {
        node::PQActivationHandoffRecord record;
        if (!block_tree->ReadPQActivationHandoff(record)) {
            error = Untranslated("PQ activation handoff record is unreadable");
            return false;
        }
        persisted = std::move(record);
    }

    if (m_pq_legacy_upgrade) {
        const auto& upgrade{*m_pq_legacy_upgrade};
        if (!upgrade.IsValid() ||
            upgrade.genesis_hash != GetConsensus().hashGenesisBlock ||
            upgrade.activation_height != GetConsensus().nPQActivationHeight ||
            (!GetConsensus().hashPQLegacyBootstrapBlock.IsNull() &&
             upgrade.predecessor_hash != GetConsensus().hashPQLegacyBootstrapBlock) ||
            Consensus::CheckPQActivationConfiguration(GetConsensus()) !=
                Consensus::PQActivationResult::VALID) {
            error = Untranslated("PQ legacy upgrade journal does not match this network and activation");
            return false;
        }
        if (persisted &&
            (!persisted->IsValid(upgrade.activation_height) ||
             persisted->state != node::PQActivationHandoffState::PINNED ||
             persisted->predecessor_hash != upgrade.predecessor_hash)) {
            error = Untranslated("PQ activation handoff conflicts with the validated legacy datadir");
            return false;
        }
        if (!persisted) {
            persisted = node::PQActivationHandoffRecord{
                node::PQActivationHandoffRecord::VERSION,
                node::PQActivationHandoffState::PINNED,
                upgrade.activation_height, upgrade.predecessor_hash};
            if (!block_tree->WritePQActivationHandoff(*persisted)) {
                error = Untranslated("Cannot persist the validated legacy activation predecessor");
                return false;
            }
        }
    }

    const auto resolution{node::PreparePQActivationHandoff(
        GetConsensus(), public_network,
        force_historical_replay && !m_pq_legacy_upgrade,
        empty_chainstate && !m_pq_legacy_upgrade, persisted)};
    if (resolution.record_to_write &&
        !block_tree->WritePQActivationHandoff(
            *resolution.record_to_write)) {
        error = Untranslated("Failed to persist PQ activation replay quarantine");
        return false;
    }

    m_pq_activation_runtime_state = resolution.state;
    m_pq_activation_handoff_record = resolution.record_to_write
        ? resolution.record_to_write
        : persisted;
    m_pq_activation_participation_allowed.store(
        resolution.state == node::PQActivationRuntimeState::PINNED ||
            resolution.state == node::PQActivationRuntimeState::BYPASS,
        std::memory_order_release);
    if (resolution.state == node::PQActivationRuntimeState::FAILED) {
        error = Untranslated(
            "PQ activation handoff state is invalid; restore the validated "
            "legacy datadir and its captured upgrade journal");
        return false;
    }
    return true;
}

bool ChainstateManager::FinalizePQActivationHandoff(
    const CBlockIndex* tip,
    bilingual_str& error)
{
    AssertLockHeld(cs_main);
    error = {};
    if (!GetConsensus().hashPQLegacyBootstrapBlock.IsNull() &&
        tip != nullptr && tip == ActiveTip() && tip->nHeight > 0 &&
        !CheckPQLegacyUpgradeBranch(*tip)) {
        // A previous sync-only release may already have replayed an unknown
        // or conflicting prefix. Do not silently strand it behind a stronger
        // wrong branch, or relabel those coins as checkpoint-authenticated.
        error = Untranslated("The existing chainstate cannot be authenticated against the PQ "
                             "legacy bootstrap checkpoint. Restart with -reindex-chainstate "
                             "to rebuild Core and paired Geth on the checkpoint branch.");
        return false;
    }
    const auto handoff_tip{BuildPQActivationHandoffTip(*this, tip)};
    if (!GetConsensus().hashPQLegacyBootstrapBlock.IsNull() &&
        handoff_tip.bootstrap_replay_verified &&
        handoff_tip.height >= GetConsensus().nPQActivationHeight &&
        !handoff_tip.activation_fully_validated) {
        error = Untranslated("The existing chainstate lacks full PQ activation validation. "
                             "Restart with -reindex-chainstate -assumevalid=0 to rebuild "
                             "Core and paired Geth under the activation rules.");
        return false;
    }
    const auto resolution{node::FinalizePQActivationHandoff(
        GetConsensus(), m_pq_activation_runtime_state,
        m_pq_activation_handoff_record, handoff_tip)};
    if (resolution.record_to_write &&
        !m_blockman.m_block_tree_db->WritePQActivationHandoff(
            *resolution.record_to_write)) {
        m_pq_activation_runtime_state =
            node::PQActivationRuntimeState::FAILED;
        m_pq_activation_participation_allowed.store(
            false, std::memory_order_release);
        error = Untranslated("Failed to persist PQ activation handoff state");
        return false;
    }
    if (resolution.record_to_write) {
        m_pq_activation_handoff_record = resolution.record_to_write;
    }
    m_pq_activation_runtime_state = resolution.state;
    m_pq_activation_participation_allowed.store(
        resolution.state == node::PQActivationRuntimeState::PINNED ||
            resolution.state == node::PQActivationRuntimeState::BYPASS,
        std::memory_order_release);
    if (resolution.state == node::PQActivationRuntimeState::FAILED) {
        error = Untranslated(
            "The local PQ activation handoff is missing, unvalidated, or no "
            "longer matches the active A-1 predecessor; restore the "
            "validated legacy datadir and its captured upgrade journal");
        return false;
    }
    return true;
}

bool ChainstateManager::MaybeFinalizePQActivationHandoff(
    const CBlockIndex& tip,
    std::string& error)
{
    AssertLockHeld(cs_main);
    error.clear();
    if (m_pq_activation_runtime_state !=
            node::PQActivationRuntimeState::HISTORICAL_REPLAY &&
        m_pq_activation_runtime_state !=
            node::PQActivationRuntimeState::DEFERRED_HANDOFF) {
        return true;
    }
    bilingual_str translated_error;
    if (!FinalizePQActivationHandoff(&tip, translated_error)) {
        error = translated_error.original;
        return false;
    }
    return true;
}

bool ChainstateManager::CheckPQActivationHandoffDisconnect(
    const CBlockIndex& disconnecting,
    std::string& error)
{
    AssertLockHeld(cs_main);
    error.clear();
    // A durable ChainLock is a generic finality floor, including regtest and
    // activation-bypass configurations. Resolve it before the A-1-specific
    // handoff transition so no accepted block can be disconnected in the
    // fsync-to-conflict-publication interval.
    if (llmq::chainLocksHandler != nullptr) {
        const CBlockIndex* active_floor{nullptr};
        const CBlockIndex* durable_target{nullptr};
        if (!llmq::chainLocksHandler->GetDurableFinalityRecoveryFloor(
                active_floor, durable_target, error)) {
            return false;
        }
        if ((active_floor == nullptr) != (durable_target == nullptr)) {
            error = "incomplete durable PQ ChainLock recovery boundary";
            return false;
        }
        if (active_floor != nullptr) {
            const bool floor_descends_from_disconnect{
                active_floor->nHeight >= disconnecting.nHeight &&
                active_floor->GetAncestor(disconnecting.nHeight) ==
                    &disconnecting};
            if (llmq::DisconnectCrossesDurableChainLockFloor(
                    disconnecting.nHeight, active_floor->nHeight,
                    floor_descends_from_disconnect)) {
                error = "the durable PQ ChainLock winner finalizes the "
                        "active recovery floor";
                return false;
            }
        }
    }
    if ((!GetConsensus().hashPQLegacyBootstrapBlock.IsNull() &&
         disconnecting.nHeight == GetConsensus().nPQActivationHeight - 1 &&
         disconnecting.GetBlockHash() == GetConsensus().hashPQLegacyBootstrapBlock) ||
        (m_pq_legacy_upgrade &&
         disconnecting.nHeight == m_pq_legacy_upgrade->activation_height - 1 &&
         disconnecting.GetBlockHash() == m_pq_legacy_upgrade->predecessor_hash) ||
        node::DisconnectCrossesPQActivationHandoff(
            GetConsensus(), m_pq_activation_runtime_state,
            m_pq_activation_handoff_record, disconnecting.nHeight,
            disconnecting.GetBlockHash())) {
        error = "the authenticated PQ activation handoff fixes the A-1 "
                "predecessor";
        return false;
    }
    return true;
}

bool ChainstateManager::IsPQBlockProductionAllowed() const noexcept
{
    return node::IsPQActivationBlockProductionAllowed(
        IsPQParticipationAllowed());
}
// SYSCOIN END: Local BLS-to-PQ activation handoff persistence.

// SYSCOIN: Apply the new historical-data rule with the configured PQ upgrade.
// Do not treat the disabled PQ sentinel as an active schedule.
static int PoDAHistoryStart(const Consensus::Params& params)
{
    return std::max(params.nPODAStartBlock, params.nPQActivationHeight);
}

// A historical omission can advance cold replay, but must stay pending
// until checked locally or covered by finality on this branch.
static bool CheckMissingPoDA(const ChainstateManager& chainman, const CBlockIndex& index,
                             BlockValidationState& state, bool& unchecked) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    constexpr auto checked_mask{BLOCK_PODA_INDEXED | BLOCK_PODA_CARRIER | BLOCK_PODA_UNCHECKED};
    unchecked = (index.nStatus & checked_mask) != (BLOCK_PODA_INDEXED | BLOCK_PODA_CARRIER);
    if (unchecked && chainman.HasCompletedInitialBlockDownload() &&
        !(llmq::chainLocksHandler && llmq::chainLocksHandler->IsBTCCPrefixAuthenticated(index))) {
        return state.Invalid(BlockValidationResult::BLOCK_AUX_DATA_INVALID, "poda-uncovered-data-unavailable");
    }
    return true;
}

const CBlockIndex* ChainstateManager::GetPendingPoDARepair() const
{
    AssertLockHeld(cs_main);
    if (!m_poda_repair) return nullptr;
    const auto* carrier = m_blockman.LookupBlockIndex(m_poda_repair->carrier);
    if (m_poda_repair->winner.IsNull()) {
        const auto& candidates = ActiveChainstate().setBlockIndexCandidates;
        if (!carrier || carrier->pprev != ActiveTip() || candidates.empty() ||
            !(carrier->nStatus & BLOCK_HAVE_DATA) || !carrier->IsValid(BLOCK_VALID_TRANSACTIONS) ||
            (carrier->nStatus & BLOCK_CONFLICT_CHAINLOCK)) return nullptr;
        const auto* selected = *candidates.rbegin();
        return selected->GetAncestor(carrier->nHeight) == carrier ? carrier : nullptr;
    }
    const auto* winner = m_blockman.LookupBlockIndex(m_poda_repair->winner);
    const auto* current = llmq::chainLocksHandler ? llmq::chainLocksHandler->GetBestChainLockIndex() : nullptr;
    if (!winner || !carrier || (current && current != winner) || (winner->nStatus & BLOCK_FAILED_MASK) ||
        winner->GetAncestor(carrier->nHeight) != carrier || ActiveChain().Contains(carrier)) return nullptr;
    return carrier;
}

static int64_t PoDAReferenceMTP(const ChainstateManager& chainman, const CBlockIndex& index)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    const auto* best = chainman.m_best_header;
    if (!best || !best->IsValid(BLOCK_VALID_TREE) || (best->nStatus & BLOCK_CONFLICT_CHAINLOCK) ||
        best->nChainWork < chainman.MinimumChainWork() || best->GetAncestor(index.nHeight) != &index) {
        best = chainman.ActiveChain().Contains(&index) ? chainman.ActiveTip() : &index;
    }
    return best->GetMedianTimePast();
}

// Script validity attests a previous connection, not continued availability
// of the bytes. Only a descendant of the winner can advance its clock.
bool ChainstateManager::CheckWinnerPoDA(const CBlockIndex& winner)
{
    AssertLockHeld(cs_main);
    const auto* pending = GetPendingPoDARepair();
    m_poda_repair.reset();
    const int start = PoDAHistoryStart(GetConsensus());
    if (winner.nHeight < start || ActiveChain().Contains(&winner)) return true;
    if (m_blockman.m_have_pruned) {
        // Script-valid inactive ancestors can have lost their bodies.
        // No peer response can reconstruct a pruned active undo record.
        const auto* fork = ActiveChain().FindFork(&winner);
        if (!fork) return false;
        for (const auto* walk = ActiveTip(); walk != fork; walk = walk->pprev) {
            if (!(walk->nStatus & BLOCK_HAVE_UNDO)) return false;
        }
        for (const auto* walk = &winner; walk != fork; walk = walk->pprev) {
            if (!(walk->nStatus & BLOCK_HAVE_DATA)) {
                m_poda_repair = PoDARepair{winner.GetBlockHash(), walk->GetBlockHash()};
                return false;
            }
        }
    }
    const auto cutoff = PoDAReferenceMTP(*this, winner) - NEVM_DATA_ENFORCE_TIME_HAVE_DATA;
    const auto ready = [&](const CBlockIndex& carrier) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        CBlock block;
        if (!(carrier.nStatus & BLOCK_HAVE_DATA) || !m_blockman.ReadBlockFromDisk(block, carrier)) return false;
        PoDAMAPMemory blobs;
        bool missing{false};
        const auto result = ProcessNEVMData(*this, block, carrier, blobs, &missing);
        if (result == ProcessNEVMDataResult::VALID && !missing) return true;
        if (result == ProcessNEVMDataResult::AUX_DATA_INVALID || (result == ProcessNEVMDataResult::VALID && missing)) {
            m_poda_repair = PoDARepair{winner.GetBlockHash(), carrier.GetBlockHash()};
        }
        return false;
    };
    // Retry the known gap first. A new header or another publication of
    // the same digest can clear it without a direct peer response.
    if (pending && pending->GetMedianTimePast() >= cutoff &&
        winner.GetAncestor(pending->nHeight) == pending && !ready(*pending)) return false;
    for (const auto* carrier = winner.m_last_poda_carrier;
         carrier && carrier->nHeight >= start && !ActiveChain().Contains(carrier);
         carrier = carrier->pprev ? carrier->pprev->m_last_poda_carrier : nullptr) {
        if (carrier->GetMedianTimePast() < cutoff) break;
        if (carrier != pending && !ready(*carrier)) return false;
    }
    return true;
}

bool ChainstateManager::IsHistoricalPoDA(const CBlockIndex& index) const
{
    AssertLockHeld(cs_main);
    const auto* best = m_best_header;
    return best && best->nHeight >= PoDAHistoryStart(GetConsensus()) &&
        best->IsValid(BLOCK_VALID_TREE) && !(best->nStatus & BLOCK_CONFLICT_CHAINLOCK) &&
        best->nChainWork >= MinimumChainWork() &&
        best->GetMedianTimePast() - index.GetMedianTimePast() > NEVM_DATA_ENFORCE_TIME_NOT_HAVE_DATA &&
        best->GetAncestor(index.nHeight) == &index;
}

bool ChainstateManager::HasUnresolvedPoDAHistory() const
{
    AssertLockHeld(cs_main);
    const auto* tip = ActiveTip();
    if (!tip || !tip->m_last_unchecked_poda) return false;
    const auto* finalized = llmq::chainLocksHandler
        ? llmq::chainLocksHandler->GetBestChainLockIndex() : nullptr;
    if (!tip->HasUncoveredPoDA(finalized)) return false;
    // SYSCOIN: a cold node can verify the last receipted certificate
    // even when every live signer is offline. Keep the local unchecked
    // bits intact so a change of branch or provenance revokes coverage.
    return !llmq::chainLocksHandler ||
           tip->HasUncoveredPoDA(llmq::chainLocksHandler->GetHistoricalPoDACoverage());
}

// Note that though this is marked const, we may end up modifying `m_cached_finished_ibd`, which
// is a performance-related implementation detail. This function must be marked
// `const` so that `CValidationInterface` clients (which are given a `const Chainstate*`)
// can call it.
//
// SYSCOIN: Keep public IBD latched until base sync, PQ-history
// authentication, snapshot validation, and required Geth startup are ready.
bool ChainstateManager::IsInitialBlockDownload() const
{
    // SYSCOIN: Pair reconciliation precedes even an already latched IBD
    // result; a running child alone does not establish its Core branch.
    if (HasPendingNEVMStartupPair()) return true;
    // Optimization: pre-test latch before taking the lock.
    if (m_cached_finished_ibd.load(std::memory_order_relaxed))
        return false;

    bool notify_ibd_completed{false};
    {
        LOCK(cs_main);
        if (m_cached_finished_ibd.load(std::memory_order_relaxed))
            return false;
        if (!IsBaseBlockSyncComplete()) {
            return true;
        }
        // SYSCOIN BEGIN: A public BLS-free node is not ready to participate
        // until its exact local A-1 handoff has been established.
        if (!IsPQParticipationAllowed()) {
            return true;
        }
        // SYSCOIN END: Public PQ activation participation gate.
        // A provisional child can already be on disk before its parent
        // connects. Do not latch readiness while those downloads are possible.
        if (m_pq_history_auth_state != PQHistoryAuthState::READY ||
            IsHistoricalPoDA(*ActiveTip()) || HasUnresolvedPoDAHistory()) {
            return true;
        }
        if (llmq::MakePQChainLockFinalityStoreConfig(GetConsensus()) &&
            IsSnapshotActive() && !IsSnapshotValidated()) {
            return true;
        }
        if (fNEVMConnection && !fRegTest && !IsManagedGethStarted()) {
            return true;
        }
        LogPrintf("Leaving InitialBlockDownload (latching to false)\n");
        m_cached_finished_ibd.store(true, std::memory_order_relaxed);
        notify_ibd_completed = true;
    }

    if (notify_ibd_completed) {
        GetMainSignals().InitialBlockDownloadCompleted(
            const_cast<ChainstateManager&>(*this));
    }
    return false;
}

// SYSCOIN BEGIN: A mineable chain can be older than the normal IBD limit
// after a network-wide shutdown. Require an operator to identify that
// exact branch and keep the ordinary work, history and engine gates.
bool ChainstateManager::IsMiningRecoveryParent(const CBlockIndex& tip) const
{
    AssertLockHeld(cs_main);
    return !fMasternodeMode && m_best_header == &tip && tip.nHeight > 0 &&
           !tip.IsAssumedValid() && tip.IsValid(BLOCK_VALID_SCRIPTS) &&
           !(tip.nStatus & BLOCK_CONFLICT_CHAINLOCK) &&
           (!IsSnapshotActive() || IsSnapshotValidated()) &&
           IsPQBlockProductionAllowed();
}

bool ChainstateManager::StartMiningRecovery(const uint256& parent)
{
    AssertLockHeld(cs_main);
    const auto* tip{ActiveTip()};
    if (!tip || parent.IsNull() || parent != tip->GetBlockHash() ||
        !IsBaseBlockSyncComplete(/*require_recent_tip=*/false) ||
        tip->Time() >= Now<NodeSeconds>() - m_options.max_tip_age ||
        !IsMiningRecoveryParent(*tip)) return false;
    m_mining_recovery_parent = parent;
    LogPrintf("Mining recovery: allowing tip-age exception for parent %s at height %d\n",
              parent.ToString(), tip->nHeight);
    return true;
}

void ChainstateManager::ExpireMiningRecovery(const CBlockIndex* tip)
{
    AssertLockHeld(cs_main);
    if (m_mining_recovery_parent && (!tip || tip->GetBlockHash() != *m_mining_recovery_parent)) {
        m_mining_recovery_parent->SetNull();
    }
}
// SYSCOIN END: Stale-tip mining recovery.

bool ChainstateManager::IsBaseBlockSyncComplete(bool require_recent_tip) const
{
    AssertLockHeld(cs_main);
    if (m_blockman.LoadingBlocks()) return false;
    const CBlockIndex* tip{ActiveTip()};
    return tip != nullptr && tip->nChainWork >= MinimumChainWork() &&
           (!require_recent_tip || tip->Time() >= Now<NodeSeconds>() - m_options.max_tip_age ||
            (m_mining_recovery_parent && *m_mining_recovery_parent == tip->GetBlockHash() &&
             IsMiningRecoveryParent(*tip)));
}

bool ChainstateManager::CanBeginPQHistoryAuthentication() const
{
    AssertLockHeld(cs_main);
    // SYSCOIN BEGIN: Never begin live finality authentication from a
    // structurally replayed but locally unpinned legacy prefix. Once a
    // preseal is active it may extend while the node catches up.
    return IsPQParticipationAllowed() &&
           (m_pq_history_auth_state == PQHistoryAuthState::PENDING ||
            !m_cached_finished_ibd.load(std::memory_order_relaxed));
    // SYSCOIN END: Public PQ activation participation gate.
}

bool ChainstateManager::CanBeginPQHistoryAuthentication(
    const CBlockIndex& branch_point,
    int32_t certificate_serve_until_height) const
{
    AssertLockHeld(cs_main);
    if (CanBeginPQHistoryAuthentication()) return true;
    const CBlockIndex* best_header{m_best_header};
    return IsPQParticipationAllowed() &&
           certificate_serve_until_height >= 0 &&
           best_header != nullptr &&
           best_header->nHeight >= certificate_serve_until_height &&
           best_header->nHeight >= branch_point.nHeight &&
           best_header->GetAncestor(branch_point.nHeight) == &branch_point;
}

bool ChainstateManager::TryEnterPendingPQHistoryAuthentication(
    const CBlockIndex& branch_point,
    int32_t certificate_serve_until_height)
{
    AssertLockHeld(cs_main);
    if (!CanBeginPQHistoryAuthentication(
            branch_point, certificate_serve_until_height)) {
        return false;
    }
    m_pq_history_auth_state = PQHistoryAuthState::PENDING;
    return true;
}

bool ChainstateManager::TryReenterPendingPQHistoryAuthentication(
    const PQHistoryReauthentication& proof)
{
    AssertLockHeld(cs_main);
    if (proof.m_owner != this || !IsPQParticipationAllowed() ||
        (m_pq_history_auth_state != PQHistoryAuthState::READY &&
         m_pq_history_auth_state != PQHistoryAuthState::PENDING) ||
        proof.m_dependency_token.IsNull() ||
        proof.m_old_provenance_revision > GetPQProvenanceRevocationRevision()) {
        return false;
    }
    const auto resolve = [this](const PQHistoryReauthentication::BlockIdentity& identity)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) -> const CBlockIndex* {
        if (identity.height < 0 || identity.hash.IsNull()) return nullptr;
        const CBlockIndex* index{m_blockman.LookupBlockIndex(identity.hash)};
        return index && index->nHeight == identity.height ? index : nullptr;
    };
    const CBlockIndex* old_coverage{resolve(proof.m_old_coverage)};
    const CBlockIndex* selected_tip{resolve(proof.m_selected_tip)};
    const CBlockIndex* previous_floor{proof.m_previous_durable_floor
        ? resolve(*proof.m_previous_durable_floor) : nullptr};
    const CBlockIndex* current_floor{proof.m_current_durable_floor
        ? resolve(*proof.m_current_durable_floor) : nullptr};
    if (!old_coverage || !selected_tip || selected_tip != ActiveTip() ||
        (proof.m_previous_durable_floor && !previous_floor) ||
        (proof.m_current_durable_floor && !current_floor)) {
        return false;
    }
    // Rebinding coverage cannot erase or replace the previous durable floor.
    if (previous_floor &&
        (!current_floor ||
         current_floor->GetAncestor(previous_floor->nHeight) != previous_floor ||
         old_coverage->GetAncestor(previous_floor->nHeight) != previous_floor)) {
        return false;
    }
    if (current_floor &&
        (old_coverage->nHeight <= current_floor->nHeight ||
         old_coverage->GetAncestor(current_floor->nHeight) != current_floor ||
         selected_tip->GetAncestor(current_floor->nHeight) != current_floor)) {
        return false;
    }
    const bool floor_advanced{current_floor &&
        (!previous_floor || current_floor->nHeight > previous_floor->nHeight)};
    // The best header may lead the branch actually selected for replay.
    // A frozen endpoint, provenance revision, or its bound D must have changed.
    if (selected_tip->GetAncestor(old_coverage->nHeight) == old_coverage &&
        proof.m_old_provenance_revision == GetPQProvenanceRevocationRevision() &&
        !floor_advanced) {
        return false;
    }
    m_pq_history_auth_state = PQHistoryAuthState::PENDING;
    return true;
}

bool ChainstateManager::PublishPQHistoryAuthState(PQHistoryAuthState state)
{
    AssertLockHeld(cs_main);
    if (state != PQHistoryAuthState::READY &&
        m_cached_finished_ibd.load(std::memory_order_relaxed) &&
        !(state == PQHistoryAuthState::PENDING &&
          m_pq_history_auth_state == PQHistoryAuthState::PENDING)) {
        return false;
    }
    m_pq_history_auth_state = state;
    return true;
}

void ChainstateManager::MaybeCompleteInitialBlockDownload()
{
    AssertLockNotHeld(cs_main);
    (void)IsInitialBlockDownload();
}

bool ChainstateManager::MaybeStartNEVMNetwork()
{
    if (!fNEVMConnection || fRegTest || m_interrupt ||
        m_nevm_network_start_sent.load(std::memory_order_relaxed) ||
        HasPendingNEVMPayloadRepair() || IsInitialBlockDownload()) {
        return true;
    }
    // SYSCOIN: Bind the final IBD drain to a published Core tip. Serialize
    // the exchange with activation so a reorg cannot change the expected pair.
    LOCK(cs_main);
    if (m_nevm_network_start_sent.load(std::memory_order_relaxed) ||
        HasPendingNEVMStartupPair() || HasPendingNEVMPayloadRepair() ||
        m_nevm_prefix_recovery_needed || m_nevm_template_rejection ||
        (llmq::chainLocksHandler && llmq::chainLocksHandler->HasNEVMReplayObligation())) {
        return true;
    }
    const CBlockIndex* tip{ActiveTip()};
    if (!tip) return true;
    const int start{GetConsensus().nNEVMStartBlock};
    const uint64_t count{tip->nHeight < start ? 0 :
        static_cast<uint64_t>(int64_t{tip->nHeight} - start + 1)};
    const uint256 hash{count ? tip->GetBlockHash() : uint256{}};
    bool response{false};
    std::optional<NEVMBlockReject> rejection;
    GetMainSignals().NotifyNEVMComms(
        "startnetwork-v1:" + std::to_string(count) + ":" + hash.GetHex(), response, &rejection);
    if (response) {
        m_nevm_network_start_sent.store(true, std::memory_order_relaxed);
    } else {
        RequestNEVMBlockProductionRecovery(rejection);
        LogPrint(BCLog::SYS, "NEVM networking awaits recovery of the final IBD batch at %s\n", hash.GetHex());
    }
    return response;
}

bool ChainstateManager::NEVMBlockProductionPrerequisitesMet()
{
    AssertLockHeld(cs_main);
    if (HasPendingNEVMStartupPair()) return false;
    const CBlockIndex* tip{ActiveTip()};
    if (!fNEVMConnection || tip == nullptr ||
        int64_t{tip->nHeight} + 1 < GetConsensus().nNEVMStartBlock) {
        return true;
    }
    // Replacing damaged payload bytes is not enough: the repaired active
    // prefix must also finish replay before the engine can supply a template.
    if (m_nevm_payload_repair) {
        const CBlockIndex* repaired{
            m_blockman.LookupBlockIndex(m_nevm_payload_repair->syscoin_hash)};
        if (repaired && tip->GetAncestor(repaired->nHeight) == repaired) {
            return false;
        }
    }
    // IBD is a one-way latch. A later historical-proof gap can defer Geth
    // again, and authenticating that gap does not itself complete replay.
    // Follow the active branch so an unrelated prospective marker cannot
    // stop its miner, and do not require a new finality certificate.
    if (llmq::chainLocksHandler != nullptr &&
        llmq::chainLocksHandler->ShouldDeferBTCCNEVM(*tip)) return false;
    return true;
}

bool ChainstateManager::PrepareNEVMBlockProduction()
{
    AssertLockHeld(cs_main);
    // SYSCOIN: After the one-way IBD latch, a different stale branch or
    // an outstanding higher-work header must not inherit this exception.
    if (m_mining_recovery_parent && (!IsBaseBlockSyncComplete() || !HasCompletedInitialBlockDownload())) return false;
    // SYSCOIN: IBD is latched, but historical PoDA coverage is revocable.
    if (!NEVMBlockProductionPrerequisitesMet() || HasUnresolvedPoDAHistory() ||
        (llmq::chainLocksHandler && llmq::chainLocksHandler->IsMiningBlockedByChainLock())) return false;
    const CBlockIndex* tip{ActiveTip()};
    return !fNEVMConnection || tip == nullptr ||
        int64_t{tip->nHeight} + 1 < GetConsensus().nNEVMStartBlock ||
        (!m_nevm_prefix_recovery_needed && !m_nevm_template_rejection);
}

void ChainstateManager::RequestNEVMBlockProductionRecovery(
    const std::optional<NEVMBlockReject>& rejection)
{
    AssertLockHeld(cs_main);
    m_nevm_prefix_recovery_needed = true;
    if (rejection && !m_nevm_template_rejection) m_nevm_template_rejection = rejection;
}

// SYSCOIN: Peer sync and pruning can need execution recovery before PQ
// participation is enabled. Template issuance has its own handoff gate.
bool ChainstateManager::NEVMPrefixRecoveryAllowed()
{
    AssertLockHeld(cs_main);
    return fNEVMConnection && !m_interrupt && !m_blockman.LoadingBlocks() &&
        NEVMBlockProductionPrerequisitesMet();
}

bool ChainstateManager::MaybeRecoverNEVMBlockProduction(std::string& error)
{
    AssertLockNotHeld(cs_main);
    error.clear();
    const auto recovery_pending = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        return (m_nevm_prefix_recovery_needed || m_nevm_template_rejection) &&
            NEVMPrefixRecoveryAllowed();
    };
    Chainstate* chainstate;
    {
        LOCK(cs_main);
        if (!recovery_pending()) return true;
        chainstate = &ActiveChainstate();
    }
    // SYSCOIN: A lost acknowledgement may leave this exact child applied in
    // Geth but unpublished in Core. Never infer that authority from height.
    const CBlockIndex* pending_connect{nullptr};
    // SYSCOIN: Resuming fork selection grants no authority to a pending branch.
    bool continue_activation{false};
    {
        // Invalidation retains its applied-prefix snapshot across cs_main
        // releases. Exclude the entire operation before replay can move Geth.
        LOCK(chainstate->m_chainstate_mutex);
        std::optional<NEVMBlockReject> rejection;
        {
            LOCK(cs_main);
            if (chainstate != &ActiveChainstate() || !recovery_pending()) return true;
            const CBlockIndex* tip{ActiveTip()};
            if (tip == nullptr) return true;
            rejection = m_nevm_template_rejection;
            if (rejection) {
                const auto* rejected{m_blockman.LookupBlockIndex(rejection->syscoin_hash)};
                // A concurrent reorg may already have retired the failed branch.
                // Verify the newly selected endpoint through ordinary recovery.
                if (!rejected || !chainstate->m_chain.Contains(rejected)) {
                    m_nevm_template_rejection.reset();
                    rejection.reset();
                } else if (!rejection->IsPayload()) {
                    // Geth may have reopened at an older durable checkpoint
                    // after returning this verdict. Authenticate its bound
                    // commitment before restoring only the rejected parent.
                    if (!rejected->pprev || rejected->nHeight < GetConsensus().nNEVMStartBlock) {
                        error = "nevm-rejected-block-before-activation";
                        return false;
                    }
                    CBlock block;
                    CNEVMHeader header;
                    BlockValidationState state;
                    if (!m_blockman.ReadBlockFromDisk(block, *rejected)) {
                        error = "nevm-rejected-block-read-failed";
                        return false;
                    }
                    if (!GetNEVMData(state, block, header) ||
                        header.nBlockHash != rejection->nevm_hash) {
                        error = "nevm-rejected-block-pair-mismatch";
                        return false;
                    }
                    std::optional<NEVMBlockReject> predecessor_rejection;
                    if (!chainstate->RecoverNEVMPrefixThrough(
                            *rejected->pprev, nullptr, error, predecessor_rejection)) {
                        if (!predecessor_rejection) return false;
                        // An earlier rejection takes precedence. Keep the
                        // original queued until its branch retires or retries.
                        rejection = predecessor_rejection;
                    }
                }
            }
            if (!rejection) {
                // SYSCOIN BEGIN: Preserve the known attempted child across ticks.
                CBlockIndex* pending{chainstate->NEVMPendingConnectAttempt()};
                // SYSCOIN: A retired or unselected child may only be compensated,
                // never published on the strength of its recorded external effect.
                const bool cancel_pending{pending && chainstate->NEVMPendingConnectCandidate() != pending};
                if (cancel_pending) chainstate->m_nevm_activation_continuation = true;
                if (chainstate->RecoverNEVMPrefixThrough(*tip, pending, error, rejection)) {
                    if (cancel_pending && m_nevm_prefix_recovery_needed &&
                        !chainstate->CancelUnselectedNEVMPendingConnect(*pending, error)) {
                        return false;
                    }
                    if (!m_nevm_prefix_recovery_needed) {
                        // SYSCOIN: This worker owns the completed endpoint proof;
                        // unlike a live-prefix retry, it has no send in flight.
                        const int64_t start{GetConsensus().nNEVMStartBlock};
                        const uint64_t count{tip->nHeight < start ? 0 :
                            static_cast<uint64_t>(int64_t{tip->nHeight} - start + 1)};
                        if (!ClearNEVMPendingConnect(count, count ? tip->GetBlockHash() : uint256{}, error)) {
                            m_nevm_prefix_recovery_needed = true;
                            return false;
                        }
                        // SYSCOIN BEGIN: Finish selection after resolving engine recovery.
                        const CBlockIndex* attempted{chainstate->m_nevm_pending_connect
                            ? m_blockman.LookupBlockIndex(*chainstate->m_nevm_pending_connect) : nullptr};
                        // SYSCOIN: Parent alignment resolves the recorded attempt
                        // even if it never applied or its child lost eligibility.
                        // Ordinary selection still owns the next candidate.
                        const bool owns_continuation{chainstate->m_nevm_activation_continuation ||
                            (attempted && (attempted->pprev == tip || chainstate->m_chain.Contains(attempted)))};
                        const CBlockIndex* next{owns_continuation ? chainstate->FindMostWorkChain() : nullptr};
                        if (next == nullptr || next == tip) {
                            chainstate->m_nevm_pending_connect.reset();
                            chainstate->m_nevm_activation_continuation = false;
                            return true;
                        }
                        chainstate->m_nevm_activation_continuation = true;
                        m_nevm_prefix_recovery_needed = true;
                        continue_activation = true;
                        // SYSCOIN END: Consume this reason only under activation's own locks.
                    } else {
                        // Only the exact already-applied child leaves the flag armed
                        // after successful recovery. Revalidate it again in activation.
                        assert(pending != nullptr);
                        pending_connect = pending;
                    }
                } else if (!rejection) {
                    return false;
                }
                // SYSCOIN END: Preserve the known attempted child across ticks.
            }
        }
        // Use the same endpoint, payload and finality checks as activation.
        // Reconciliation may release cs_main, so retain activation exclusion.
        if (rejection) {
            BlockValidationState state;
            const bool reconciled{chainstate->ReconcileRejectedNEVMBlock(state, *rejection)};
            {
                LOCK(cs_main);
                const auto* rejected{m_blockman.LookupBlockIndex(rejection->syscoin_hash)};
                // Payload repair owns its own retry state. Keep an unresolved
                // active verdict across operational failures of reconciliation.
                if (m_nevm_template_rejection == rejection &&
                    (reconciled || m_nevm_payload_repair == rejection ||
                     !rejected || !chainstate->m_chain.Contains(rejected))) {
                    m_nevm_template_rejection.reset();
                }
            }
            if (!reconciled) {
                error = state.ToString();
                return false;
            }
        }
    }
    BlockValidationState state;
    // SYSCOIN: Activation takes its own locks and rechecks the pending ticket.
    // Its publication leaves mining gated until the next tick's fresh pair check.
    if (!chainstate->ActivateBestChainInternal(state, nullptr, pending_connect, continue_activation)) {
        error = state.ToString();
        return false;
    }
    error.clear();
    return true;
}

// SYSCOIN BEGIN: Durable provenance for an unresolved external connection.
static bool FlushAndGetNEVMBlockInfo(
    uint64_t& count, uint256& syscoin_hash, std::string& error,
    std::optional<NEVMBlockReject>* rejection = nullptr, bool* transport_unavailable = nullptr);

namespace {
const auto NEVM_PENDING_CONNECT_KEY{std::make_pair(uint8_t{'F'}, std::string{"nevm_pending_connect_v1"})};
const std::string NEVM_PENDING_CONNECT_PRUNE_LOCK{"nevm-pending-connect"};

bool MatchesNEVMActivePrefix(int64_t start, uint64_t count,
                            const uint256& hash, const CBlockIndex* tip)
{
    if (tip == nullptr || start < 0) return false;
    if (count == 0) return hash.IsNull();
    if (tip->nHeight < start ||
        count > static_cast<uint64_t>(int64_t{tip->nHeight} - start + 1)) return false;
    const auto* ancestor{tip->GetAncestor(
        static_cast<int32_t>(start + static_cast<int64_t>(count) - 1))};
    return ancestor && ancestor->GetBlockHash() == hash;
}
}

bool ChainstateManager::InitializeNEVMPendingConnect(std::string& error)
{
    AssertLockHeld(cs_main);
    error.clear();
    if (m_nevm_pending_connect_record) return true;
    std::pair<uint256, uint256> record;
    try {
        auto& db{*m_blockman.m_block_tree_db};
        if (!db.Exists(NEVM_PENDING_CONNECT_KEY)) return true;
        std::unique_ptr<CDBIterator> it{db.NewIterator()};
        it->Seek(NEVM_PENDING_CONNECT_KEY);
        it->CheckStatus();
        std::pair<uint8_t, std::string> key;
        if (!it->Valid() || !it->GetKeyExact(key) || key != NEVM_PENDING_CONNECT_KEY ||
            it->GetValueSize() != 64 || !it->GetValueExact(record) ||
            record.first.IsNull() || record.second.IsNull() || record.first == record.second) {
            error = "nevm-pending-connect-record-invalid";
            return false;
        }
    } catch (const std::exception& e) {
        error = strprintf("nevm-pending-connect-record-read:%s", e.what());
        return false;
    }
    m_nevm_pending_connect_record = record;
    m_nevm_pending_connect_durable = true;
    // DoGethStartupProcedure consumes this rebuild flag before engine attach.
    m_nevm_pending_connect_rebuild = fReindexGeth.load();
    ActiveChainstate().m_nevm_pending_connect = record.second;
    m_nevm_prefix_recovery_needed = true;
    m_blockman.UpdatePruneLock(NEVM_PENDING_CONNECT_PRUNE_LOCK,
        {std::max(0, GetConsensus().nNEVMStartBlock)});
    return true;
}

// SYSCOIN: A live endpoint acknowledgment does not make its state durable.
// Share the exact engine barrier across rollback and recovery completion.
static bool MakeNEVMPairDurable(const ChainstateManager& chainman,
                                uint64_t count, const uint256& hash)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    bool durable{false};
    if (fNEVMConnection && !chainman.m_interrupt) {
        GetMainSignals().NotifyNEVMComms(
            "durable-pair-v1:" + std::to_string(count) + ":" + hash.GetHex(), durable);
    }
    return durable;
}

bool ChainstateManager::ClearNEVMPendingConnect(
    uint64_t count, const uint256& hash, std::string& error)
{
    AssertLockHeld(cs_main);
    if (!m_nevm_pending_connect_record) return true;
    // An applied endpoint is not a durability barrier. Every cleanup route,
    // including already-aligned and lost-reply recovery, must fence that exact
    // engine pair before Core can durably forget the original obligation.
    if (!MakeNEVMPairDurable(*this, count, hash)) {
        m_nevm_prefix_recovery_needed = true;
        error = "nevm-pending-connect-durability-unavailable";
        return false;
    }
    try {
        if (!m_blockman.m_block_tree_db->Erase(NEVM_PENDING_CONNECT_KEY, /*fSync=*/true)) {
            m_nevm_prefix_recovery_needed = true;
            error = "nevm-pending-connect-record-erase-failed";
            return false;
        }
    } catch (const std::exception& e) {
        m_nevm_prefix_recovery_needed = true;
        error = strprintf("nevm-pending-connect-record-erase:%s", e.what());
        return false;
    }
    m_nevm_pending_connect_record.reset();
    m_nevm_pending_connect_durable = false;
    m_nevm_pending_connect_rebuild = false;
    m_blockman.RemovePruneLock(NEVM_PENDING_CONNECT_PRUNE_LOCK);
    return true;
}

bool ChainstateManager::RecoverNEVMPendingConnect(
    uint64_t& count, uint256& hash, std::string& error)
{
    AssertLockNotHeld(cs_main);
    Chainstate& chainstate{ActiveChainstate()};
    LOCK(chainstate.m_chainstate_mutex);
    LOCK(cs_main);
    error.clear();
    if (!m_nevm_pending_connect_record) return true;
    if (!fNEVMConnection || m_interrupt) {
        error = "nevm-pending-connect-engine-unavailable";
        return false;
    }
    const auto& record{*m_nevm_pending_connect_record};
    chainstate.m_nevm_pending_connect = record.second;
    const CBlockIndex* tip{ActiveTip()};
    CBlockIndex* pending{m_blockman.LookupBlockIndex(record.second)};
    const int64_t start{GetConsensus().nNEVMStartBlock};
    if (!FlushAndGetNEVMBlockInfo(count, hash, error)) return false;
    // An explicit paired rebuild may have removed both the saved parent and
    // all external effects. An ordinary unexplained pair gets no such escape.
    const bool rebuilt_empty{m_nevm_pending_connect_rebuild && count == 0 && hash.IsNull()};
    if (!rebuilt_empty && (pending == nullptr || pending->pprev == nullptr ||
        pending->pprev->GetBlockHash() != record.first ||
        (pending->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_TRANSACTIONS ||
        !pending->HaveNumChainTxs())) {
        error = "nevm-pending-connect-record-branch-mismatch";
        return false;
    }
    const bool aligned{tip && (tip->nHeight < start ? (count == 0 && hash.IsNull()) :
        DoesNEVMBlockInfoMatchSyscoinBlock(start, count, tip->nHeight, hash, tip->GetBlockHash()))};
    // A freshly proved earlier active endpoint also proves C is absent.
    // Preserve ordinary startup's existing prefix rollback/replay policy.
    if (rebuilt_empty || MatchesNEVMActivePrefix(start, count, hash, tip)) {
        if (!ClearNEVMPendingConnect(count, hash, error)) return false;
        chainstate.m_nevm_pending_connect.reset();
        chainstate.m_nevm_activation_continuation = false;
        m_nevm_prefix_recovery_needed = !aligned && tip && tip->nHeight >= start;
        return true;
    }
    if (tip == nullptr || pending->pprev != tip ||
        chainstate.NEVMPendingConnectAttempt() != pending ||
        !DoesNEVMBlockInfoMatchSyscoinBlock(start, count, pending->nHeight, hash, pending->GetBlockHash())) {
        error = "nevm-pending-connect-applied-pair-mismatch";
        return false;
    }
    // A record alone never retires C. Ordinary startup may still publish an
    // eligible selected child; retirement/unselection permits only its inverse.
    if (chainstate.NEVMPendingConnectCandidate() == pending) return true;
    if (!chainstate.CancelUnselectedNEVMPendingConnect(*pending, error)) return false;
    m_nevm_prefix_recovery_needed = true;
    // Refresh the caller's startup tuple after compensation. Later startup
    // payload, bootstrap and rollback decisions must see P, not the old C.
    if (!FlushAndGetNEVMBlockInfo(count, hash, error)) return false;
    if (tip->nHeight < start ? (count != 0 || !hash.IsNull()) :
        !DoesNEVMBlockInfoMatchSyscoinBlock(start, count, tip->nHeight, hash, tip->GetBlockHash())) {
        error = "nevm-pending-connect-compensation-pair-mismatch";
        return false;
    }
    if (!ClearNEVMPendingConnect(count, hash, error)) return false;
    chainstate.m_nevm_pending_connect.reset();
    chainstate.m_nevm_activation_continuation = false;
    m_nevm_prefix_recovery_needed = false;
    return true;
}
// SYSCOIN END: Startup never infers an attempted operation from an ahead hash.

// SYSCOIN BEGIN: An optional engine at genesis can replay only retained execution inputs.
std::optional<std::string> ChainstateManager::OptionalNEVMStartupHistoryGap(
    uint64_t geth_count, const uint256& syscoin_hash)
{
    AssertLockHeld(cs_main);
    if (!fNEVMConnection || fMasternodeMode || geth_count != 0 || !syscoin_hash.IsNull() ||
        !m_nevm_prefix_recovery_needed || m_nevm_startup_pair || m_nevm_pending_connect_record ||
        m_nevm_payload_repair || m_nevm_template_rejection || IsPQLegacyRebuild() ||
        (llmq::chainLocksHandler && llmq::chainLocksHandler->HasNEVMReplayObligation())) {
        return std::nullopt;
    }
    const auto& chain{ActiveChain()};
    const auto* tip{chain.Tip()};
    const int start{GetConsensus().nNEVMStartBlock};
    if (start <= 0 || !tip || start > tip->nHeight || !deterministicMNManager) return std::nullopt;

    // Replay reads each block body and both masternode lists used by its address diff.
    // Only a positively pruned body or an absent snapshot outside normal retention
    // proves a history gap. A read or decode failure must not switch validation off.
    const int first_list{std::max(start - 1, GetConsensus().DIP0003Height)};
    const int last_old_list{tip->nHeight - CDeterministicMNManager::LIST_CACHE_SIZE};
    const int first{m_blockman.m_have_pruned ? std::min(start, first_list) : first_list};
    const int last{m_blockman.m_have_pruned ? tip->nHeight : last_old_list};
    std::optional<std::string> missing;
    for (int64_t height{first}; height <= last && !m_interrupt; ++height) {
        const auto* index{chain[static_cast<int>(height)]};
        if (height >= start && m_blockman.IsBlockPruned(index)) {
            missing = strprintf("pruned NEVM block at height=%d block=%s", index->nHeight, index->GetBlockHash().ToString());
            break;
        }
        if (height >= first_list && height <= last_old_list &&
            deterministicMNManager->IsHistoricalSnapshotAbsent(*index, *tip)) {
            missing = strprintf("missing deterministic masternode snapshot at height=%d block=%s",
                                index->nHeight, index->GetBlockHash().ToString());
            break;
        }
    }
    return missing;
}

bool ChainstateManager::ConfirmOptionalNEVMStartupHistoryGap(
    uint64_t geth_count, const uint256& syscoin_hash, std::optional<std::string>& missing, std::string& error)
{
    AssertLockNotHeld(cs_main);
    missing.reset();
    error.clear();
    constexpr int max_attempts{3};
    for (int attempt{1}; attempt <= max_attempts && !m_interrupt; ++attempt) {
        {
            LOCK(cs_main);
            error.clear();
            auto gap{OptionalNEVMStartupHistoryGap(geth_count, syscoin_hash)};
            if (!gap) return true;
            if (MakeNEVMPairDurable(*this, geth_count, syscoin_hash)) {
                missing = std::move(gap);
                return true;
            }
        }
        if (m_interrupt) break;

        // A failed genesis confirmation may mean Geth has buffered work. Drain
        // it and classify its new tip before retrying the empty-pair check.
        uint64_t count{0};
        uint256 hash;
        std::optional<NEVMBlockReject> rejection;
        if (FlushAndGetNEVMBlockInfo(count, hash, error, &rejection)) {
            if (count != 0 || !hash.IsNull()) {
                {
                    LOCK(cs_main);
                    if (!InitializeNEVMStartupPair(count, hash, error)) return false;
                }
                return DiscoverNEVMPayloadRepair(count, hash, error);
            }
            error = "Geth did not confirm its durable genesis tip";
        } else if (rejection) {
            LOCK(cs_main);
            RequestNEVMBlockProductionRecovery(rejection);
            error.clear();
            return true;
        }
        if (attempt < max_attempts && !m_interrupt) {
            LogPrintf("Retrying NEVM startup confirmation after %s\n", error);
            for (int i{0}; i < 10 && !m_interrupt; ++i) {
                UninterruptibleSleep(std::chrono::milliseconds{200});
            }
        }
    }
    if (m_interrupt) error = "shutdown";
    return false;
}
// SYSCOIN END: Confirm local history loss before an optional startup fallback.

bool ChainstateManager::InitializeNEVMStartupPair(
    uint64_t geth_count, const uint256& syscoin_hash, std::string& error)
{
    AssertLockHeld(cs_main);
    error.clear();
    if (m_pq_legacy_upgrade && m_pq_legacy_rebuild && geth_count != 0) {
        const int64_t start{GetConsensus().nNEVMStartBlock};
        const int64_t anchor_height{m_pq_legacy_upgrade->activation_height - 1};
        const CBlockIndex* applied{m_blockman.LookupBlockIndex(syscoin_hash)};
        const bool awaiting_anchor_index{
            m_blockman.LoadingBlocks() &&
            m_blockman.LookupBlockIndex(m_pq_legacy_upgrade->predecessor_hash) == nullptr};
        if (start < 0 || anchor_height < start ||
            geth_count > static_cast<uint64_t>(anchor_height - start + 1) ||
            syscoin_hash.IsNull() ||
            (applied != nullptr &&
             applied->nHeight != start + static_cast<int64_t>(geth_count) - 1) ||
            (!awaiting_anchor_index &&
             (applied == nullptr || !CheckPQLegacyUpgradeBranch(*applied)))) {
            error = "Geth bootstrap must match the validated legacy branch at or below A-1";
            return false;
        }
    }
    if (m_nevm_startup_pair) {
        error = "NEVM startup pair is already awaiting Core recovery";
        return false;
    }
    if (geth_count == 0) {
        if (syscoin_hash.IsNull()) {
            if (ActiveTip() && ActiveTip()->nHeight >= GetConsensus().nNEVMStartBlock) {
                m_nevm_prefix_recovery_needed = true;
            }
            return true;
        }
        error = "Geth reports a Syscoin hash with a zero applied count";
        return false;
    }
    const int64_t start{GetConsensus().nNEVMStartBlock};
    if (start < 0 || syscoin_hash.IsNull() ||
        geth_count > static_cast<uint64_t>(
                         std::numeric_limits<int64_t>::max() - start)) {
        error = "Geth reports an invalid applied Syscoin pair";
        return false;
    }
    const int64_t height{start + static_cast<int64_t>(geth_count) - 1};
    if (height > std::numeric_limits<int32_t>::max()) {
        error = "Geth's applied Syscoin height is out of range";
        return false;
    }
    const CBlockIndex* tip{ActiveTip()};
    const CBlockIndex* applied{m_blockman.LookupBlockIndex(syscoin_hash)};
    if (tip != nullptr && height <= tip->nHeight) {
        const CBlockIndex* ancestor{tip->GetAncestor(static_cast<int32_t>(height))};
        if (ancestor != nullptr && DoesNEVMBlockInfoMatchSyscoinBlock(
                start, geth_count, ancestor->nHeight, syscoin_hash,
                ancestor->GetBlockHash())) {
            // Reclassify after reopen; raw status cannot clear an existing
            // obligation because buffered work has not yet been flushed.
            if (height < tip->nHeight) m_nevm_prefix_recovery_needed = true;
            return true;
        }
        error = "Geth's applied Syscoin pair is on a different Core branch";
        return false;
    }
    if (applied != nullptr &&
        (applied->nHeight != height ||
         (applied->nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) ||
         (tip != nullptr && applied->GetAncestor(tip->nHeight) != tip))) {
        error = "Geth's ahead Syscoin pair conflicts with Core's recovered branch";
        return false;
    }
    // The header may also have been lost before the last block-index flush.
    // Keep ordinary header/block acquisition open until its ancestry is known.
    m_nevm_startup_pair = NEVMStartupPair{
        static_cast<int32_t>(height), syscoin_hash};
    m_nevm_startup_pair_pending.store(true, std::memory_order_release);
    return true;
}

bool ChainstateManager::CheckNEVMStartupConnect(
    const CBlockIndex& index, std::string& error) const
{
    AssertLockHeld(cs_main);
    error.clear();
    if (!m_nevm_startup_pair) return true;
    const auto& pair{*m_nevm_startup_pair};
    const CBlockIndex* applied{m_blockman.LookupBlockIndex(pair.block_hash)};
    if (m_pq_legacy_upgrade && applied != nullptr &&
        m_blockman.LookupBlockIndex(m_pq_legacy_upgrade->predecessor_hash) != nullptr &&
        !CheckPQLegacyUpgradeBranch(*applied)) {
        error = "Geth's startup pair conflicts with the validated legacy activation predecessor";
        return false;
    }
    if (applied == nullptr) {
        // Every valid branch shares the configured genesis. A fresh Core
        // must activate it before startup can open header acquisition.
        if (pair.height > 0 && index.nHeight == 0 &&
            index.pprev == nullptr &&
            index.GetBlockHash() == GetConsensus().hashGenesisBlock) {
            return true;
        }
        error = "NEVM startup recovery is awaiting the applied pair's headers";
        return false;
    }
    const CBlockIndex* ancestor{index.nHeight <= applied->nHeight
        ? applied->GetAncestor(index.nHeight) : nullptr};
    if (applied->nHeight != pair.height ||
        (applied->nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) ||
        ancestor == nullptr || ancestor->GetBlockHash() != index.GetBlockHash()) {
        error = "NEVM startup recovery would leave Geth's applied Syscoin branch";
        return false;
    }
    return true;
}

bool ChainstateManager::MaybeCompleteNEVMStartupPair(std::string& error)
{
    AssertLockHeld(cs_main);
    error.clear();
    if (!m_nevm_startup_pair) return true;
    auto& pair{*m_nevm_startup_pair};
    if (m_pq_legacy_upgrade) {
        const CBlockIndex* anchor{
            m_blockman.LookupBlockIndex(m_pq_legacy_upgrade->predecessor_hash)};
        if (anchor != nullptr && pair.height <= anchor->nHeight) {
            const CBlockIndex* expected{anchor->GetAncestor(pair.height)};
            if (expected == nullptr || expected->GetBlockHash() != pair.block_hash) {
                // Full reindex can initially lack both headers. Once the
                // captured anchor exists, waiting for a different hash at a
                // known prefix height can never resolve by honest download.
                error = "Geth's startup pair conflicts with the validated legacy activation predecessor";
                return false;
            }
        }
    }
    const CBlockIndex* tip{ActiveTip()};
    if (tip == nullptr || tip->nHeight < pair.height) {
        pair.status_wait_started.reset();
        return true;
    }
    const CBlockIndex* applied{tip->GetAncestor(pair.height)};
    if (applied == nullptr || applied->GetBlockHash() != pair.block_hash) {
        error = "Recovered Core tip does not contain Geth's startup pair";
        return false;
    }
    uint64_t count{0};
    uint256 syscoin_hash;
    std::string status_error;
    // cs_main excludes branch changes across this synchronous status snapshot.
    // Callers have already published the real connected tip, not fJustCheck.
    if (!pair.status_wait_started) pair.status_wait_started = SteadyClock::now();
    GetMainSignals().NotifyGetNEVMBlockInfo(count, syscoin_hash, status_error);
    if (!status_error.empty()) {
        if (m_options.geth_startup_timeout > std::chrono::seconds::zero() &&
            std::chrono::duration_cast<std::chrono::seconds>(
                SteadyClock::now() - *pair.status_wait_started) >= m_options.geth_startup_timeout) {
            // Preserve the known pair and its readiness gates. Dropping to
            // offline mode would abandon an unresolved recovery obligation.
            error = strprintf("Timed out waiting for Geth status after Core recovered "
                              "startup pair %s at height %d (-gethstartuptimeout=%d): %s",
                              pair.block_hash.ToString(), pair.height,
                              m_options.geth_startup_timeout.count(), status_error);
            return false;
        }
        LogPrintf("Geth's applied pair is unavailable after Core recovery; "
                  "startup remains pending: %s\n", status_error);
        return true;
    }
    if (!DoesNEVMBlockInfoMatchSyscoinBlock(
            GetConsensus().nNEVMStartBlock, count, pair.height,
            syscoin_hash, pair.block_hash)) {
        error = "Geth's applied pair changed during Core startup recovery";
        return false;
    }
    // SYSCOIN: A stop may arrive while Geth answers. Keep the verified
    // prefix gated so activation cannot start the next block during shutdown.
    if (m_interrupt) return true;
    LogPrintf("Core recovered Geth's exact startup pair %s at height %d\n",
              pair.block_hash.ToString(), pair.height);
    m_nevm_startup_pair.reset();
    m_nevm_startup_pair_pending.store(false, std::memory_order_release);
    return true;
}

bool ChainstateManager::RetryNEVMStartupPair(BlockValidationState& state)
{
    AssertLockNotHeld(cs_main);
    if (m_interrupt) return true;
    if (!ActiveChainstate().ActivateBestChain(state)) return false;
    if (!HasPendingNEVMStartupPair() && !m_interrupt) {
        (void)IsInitialBlockDownload();
        (void)MaybeStartNEVMNetwork();
    }
    return true;
}

void Chainstate::CheckForkWarningConditions()
{
    AssertLockHeld(cs_main);

    // Before we get past initial download, we cannot reliably alert about forks
    // (we assume we don't get stuck on a fork before finishing our initial sync)
    if (m_chainman.IsInitialBlockDownload()) {
        return;
    }

    if (m_chainman.m_best_invalid && m_chainman.m_best_invalid->nChainWork > m_chain.Tip()->nChainWork + (GetBlockProof(*m_chain.Tip()) * 6)) {
        LogPrintf("%s: Warning: Found invalid chain at least ~6 blocks longer than our best chain.\nChain state database corruption likely.\n", __func__);
        SetfLargeWorkInvalidChainFound(true);
    } else {
        SetfLargeWorkInvalidChainFound(false);
    }
}

// Called both upon regular invalid block discovery *and* InvalidateBlock
void Chainstate::InvalidChainFound(CBlockIndex* pindexNew)
{
    if (!m_chainman.m_best_invalid || pindexNew->nChainWork > m_chainman.m_best_invalid->nChainWork) {
        m_chainman.m_best_invalid = pindexNew;
    }
    if (m_chainman.m_best_header != nullptr && m_chainman.m_best_header->GetAncestor(pindexNew->nHeight) == pindexNew) {
        m_chainman.m_best_header = m_chain.Tip();
    }

    LogPrintf("%s: invalid block=%s  height=%d  log2_work=%f  date=%s\n", __func__,
      pindexNew->GetBlockHash().ToString(), pindexNew->nHeight,
      log(pindexNew->nChainWork.getdouble())/log(2.0), FormatISO8601DateTime(pindexNew->GetBlockTime()));
    CBlockIndex *tip = m_chain.Tip();
    assert (tip);
    LogPrintf("%s:  current best=%s  height=%d  log2_work=%f  date=%s\n", __func__,
      tip->GetBlockHash().ToString(), m_chain.Height(), log(tip->nChainWork.getdouble())/log(2.0),
      FormatISO8601DateTime(tip->GetBlockTime()));
    CheckForkWarningConditions();
}
// SYSCOIN
void Chainstate::ConflictingChainFound(CBlockIndex* pindexNew)
{
    LogPrintf("%s: conflicting block=%s  height=%d  log2_work=%.8f  date=%s\n", __func__,
      pindexNew->GetBlockHash().ToString(), pindexNew->nHeight,
      log(pindexNew->nChainWork.getdouble())/log(2.0), FormatISO8601DateTime(pindexNew->GetBlockTime()));
    CBlockIndex *tip = m_chain.Tip();
    assert (tip);
    LogPrintf("%s:  current best=%s  height=%d  log2_work=%.8f  date=%s\n", __func__,
      tip->GetBlockHash().ToString(), m_chain.Height(), log(tip->nChainWork.getdouble())/log(2.0),
      FormatISO8601DateTime(tip->GetBlockTime()));
    CheckForkWarningConditions();
}
// Same as InvalidChainFound, above, except not called directly from InvalidateBlock,
// which does its own setBlockIndexCandidates management.
void Chainstate::InvalidBlockFound(CBlockIndex* pindex, const BlockValidationState& state)
{
    // SYSCOIN: A failed journal write has already requested fatal shutdown.
    // Do not make an unrecorded retirement durable while shutdown unwinds.
    if (m_chainman.m_nevm_pending_connect_record &&
        !m_chainman.m_nevm_pending_connect_durable) return;
    if (IsBlockRejectionCacheable(state.GetResult())) {
        m_chainman.UpdateBlockFailureFlags(*pindex, BLOCK_FAILED_VALID);
        m_chainman.m_failed_blocks.insert(pindex);
        m_blockman.m_dirty_blockindex.insert(pindex);
        setBlockIndexCandidates.erase(pindex);
        InvalidChainFound(pindex);
    }
}

void UpdateCoins(const CTransaction& tx, CCoinsViewCache& inputs, CTxUndo &txundo, int nHeight)
{
    // mark inputs spent
    if (!tx.IsCoinBase()) {
        txundo.vprevout.reserve(tx.vin.size());
        for (const CTxIn &txin : tx.vin) {
            txundo.vprevout.emplace_back();
            bool is_spent = inputs.SpendCoin(txin.prevout, &txundo.vprevout.back());
            assert(is_spent);
        }
    }
    // add outputs
    AddCoins(inputs, tx, nHeight);
}

bool CScriptCheck::operator()() {
    const CScript &scriptSig = ptxTo->vin[nIn].scriptSig;
    const CScriptWitness *witness = &ptxTo->vin[nIn].scriptWitness;
    return VerifyScript(scriptSig, m_tx_out.scriptPubKey, witness, nFlags, CachingTransactionSignatureChecker(ptxTo, nIn, m_tx_out.nValue, cacheStore, *txdata), &error, &Params().GetConsensus().hashGenesisBlock);
}

static CuckooCache::cache<uint256, SignatureCacheHasher> g_scriptExecutionCache;
static CSHA256 g_scriptExecutionCacheHasher;

bool InitScriptExecutionCache(size_t max_size_bytes)
{
    // Setup the salted hasher
    uint256 nonce = GetRandHash();
    // We want the nonce to be 64 bytes long to force the hasher to process
    // this chunk, which makes later hash computations more efficient. We
    // just write our 32-byte entropy twice to fill the 64 bytes.
    g_scriptExecutionCacheHasher.Write(nonce.begin(), 32);
    g_scriptExecutionCacheHasher.Write(nonce.begin(), 32);

    auto setup_results = g_scriptExecutionCache.setup_bytes(max_size_bytes);
    if (!setup_results) return false;

    const auto [num_elems, approx_size_bytes] = *setup_results;
    LogPrintf("Using %zu MiB out of %zu MiB requested for script execution cache, able to store %zu elements\n",
              approx_size_bytes >> 20, max_size_bytes >> 20, num_elems);
    return true;
}

/**
 * Check whether all of this transaction's input scripts succeed.
 *
 * This involves ECDSA signature checks so can be computationally intensive. This function should
 * only be called after the cheap sanity checks in CheckTxInputs passed.
 *
 * If pvChecks is not nullptr, script checks are pushed onto it instead of being performed inline. Any
 * script checks which are not necessary (eg due to script execution cache hits) are, obviously,
 * not pushed onto pvChecks/run.
 *
 * Setting cacheSigStore/cacheFullScriptStore to false will remove elements from the corresponding cache
 * which are matched. This is useful for checking blocks where we will likely never need the cache
 * entry again.
 *
 * Note that we may set state.reason to NOT_STANDARD for extra soft-fork flags in flags, block-checking
 * callers should probably reset it to CONSENSUS in such cases.
 *
 * Non-static (and re-declared) in src/test/txvalidationcache_tests.cpp
 */
bool CheckInputScripts(const CTransaction& tx, TxValidationState& state,
                       const CCoinsViewCache& inputs, unsigned int flags, bool cacheSigStore,
                       bool cacheFullScriptStore, PrecomputedTransactionData& txdata,
                       std::vector<CScriptCheck>* pvChecks)
{
    if (tx.IsCoinBase()) return true;

    if (pvChecks) {
        pvChecks->reserve(tx.vin.size());
    }

    // First check if script executions have been cached with the same
    // flags. Note that this assumes that the inputs provided are
    // correct (ie that the transaction hash which is in tx's prevouts
    // properly commits to the scriptPubKey in the inputs view of that
    // transaction).
    uint256 hashCacheEntry;
    CSHA256 hasher = g_scriptExecutionCacheHasher;
    hasher.Write(tx.GetWitnessHash().begin(), 32).Write((unsigned char*)&flags, sizeof(flags)).Finalize(hashCacheEntry.begin());
    AssertLockHeld(cs_main); //TODO: Remove this requirement by making CuckooCache not require external locks
    if (g_scriptExecutionCache.contains(hashCacheEntry, !cacheFullScriptStore)) {
        return true;
    }

    if (!txdata.m_spent_outputs_ready) {
        std::vector<CTxOut> spent_outputs;
        spent_outputs.reserve(tx.vin.size());

        for (const auto& txin : tx.vin) {
            const COutPoint& prevout = txin.prevout;
            const Coin& coin = inputs.AccessCoin(prevout);
            assert(!coin.IsSpent());
            spent_outputs.emplace_back(coin.out);
        }
        txdata.Init(tx, std::move(spent_outputs));
    }
    assert(txdata.m_spent_outputs.size() == tx.vin.size());

    for (unsigned int i = 0; i < tx.vin.size(); i++) {

        // We very carefully only pass in things to CScriptCheck which
        // are clearly committed to by tx' witness hash. This provides
        // a sanity check that our caching is not introducing consensus
        // failures through additional data in, eg, the coins being
        // spent being checked as a part of CScriptCheck.

        // Verify signature
        CScriptCheck check(txdata.m_spent_outputs[i], tx, i, flags, cacheSigStore, &txdata);
        if (pvChecks) {
            pvChecks->emplace_back(std::move(check));
        } else if (!check()) {
            // Policy failures need no second consensus-only script execution.
            // Transaction rejection does not discourage the relaying peer.
            if (flags & STANDARD_NOT_MANDATORY_VERIFY_FLAGS) {
                return state.Invalid(TxValidationResult::TX_NOT_STANDARD,
                    strprintf("mempool-script-verify-flag-failed (%s)", ScriptErrorString(check.GetScriptError())));
            }
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                strprintf("mandatory-script-verify-flag-failed (%s)", ScriptErrorString(check.GetScriptError())));
        }
    }

    if (cacheFullScriptStore && !pvChecks) {
        // We executed all of the provided scripts, and were told to
        // cache the result. Do so now.
        g_scriptExecutionCache.insert(hashCacheEntry);
    }

    return true;
}

bool FatalError(Notifications& notifications, BlockValidationState& state, const std::string& strMessage, const bilingual_str& userMessage)
{
    notifications.fatalError(strMessage, userMessage);
    return state.Error(strMessage);
}

/**
 * Restore the UTXO in a Coin at a given COutPoint
 * @param undo The Coin to be restored.
 * @param view The coins view to which to apply the changes.
 * @param out The out point that corresponds to the tx input.
 * @return A DisconnectResult as an int
 */
int ApplyTxInUndo(Coin&& undo, CCoinsViewCache& view, const COutPoint& out)
{
    bool fClean = true;

    if (view.HaveCoin(out)) fClean = false; // overwriting transaction output

    if (undo.nHeight == 0) {
        // Missing undo metadata (height and coinbase). Older versions included this
        // information only in undo records for the last spend of a transactions'
        // outputs. This implies that it must be present for some other output of the same tx.
        const Coin& alternate = AccessByTxid(view, out.hash);
        if (!alternate.IsSpent()) {
            undo.nHeight = alternate.nHeight;
            undo.fCoinBase = alternate.fCoinBase;
        } else {
            return DISCONNECT_FAILED; // adding output for transaction without known metadata
        }
    }
    // If the coin already exists as an unspent coin in the cache, then the
    // possible_overwrite parameter to AddCoin must be set to true. We have
    // already checked whether an unspent coin exists above using HaveCoin, so
    // we don't need to guess. When fClean is false, an unspent coin already
    // existed and it is an overwrite.
    view.AddCoin(out, std::move(undo), !fClean);

    return fClean ? DISCONNECT_OK : DISCONNECT_UNCLEAN;
}
bool GetNEVMData(BlockValidationState& state, const CBlock& block, CNEVMHeader &evmBlockHeader, std::vector<unsigned char>* coinbase_payload) {
    std::vector<unsigned char> vchData;
	int nOut;
	if (!GetSyscoinData(*block.vtx[0], vchData, nOut))
		return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "nevm-block-data-output");
    if (coinbase_payload != nullptr) {
        *coinbase_payload = vchData;
    }
    auto pos = std::search(vchData.begin(), vchData.end(), std::begin(NEVM_MAGIC_BYTES), std::end(NEVM_MAGIC_BYTES));
    if(pos == vchData.end() )
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "nevm-block-tag");
    pos = std::next(pos, sizeof(NEVM_MAGIC_BYTES));
 
    static constexpr size_t NEVM_HEADER_SERIALIZED_SIZE = 32 + 32 + 32;
    assert(GetSerializeSize(CNEVMHeader{}, PROTOCOL_VERSION) == NEVM_HEADER_SERIALIZED_SIZE);
    if (static_cast<size_t>(std::distance(pos, vchData.end())) < NEVM_HEADER_SERIALIZED_SIZE) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "nevm-block-data-short");
    }
    const std::vector<unsigned char> headerBytes(pos, pos + NEVM_HEADER_SERIALIZED_SIZE);
    CDataStream ds(headerBytes, SER_NETWORK, PROTOCOL_VERSION);
    try {
        ds >> evmBlockHeader;
    } catch (const std::exception&) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "nevm-block-unserialize");
    }
    return true;
}

static bool ShouldBypassExternalNEVMNotifyCalls(const ChainstateManager& chainman, uint32_t nHeight)
{
    if (!fNEVMConnection || fRegTest) {
        return false;
    }
    const uint32_t bypass_height = chainman.GetSkipExternalNEVMNotifiesUntilHeight();
    return bypass_height > 0 && nHeight <= bypass_height;
}

static bool ReadNEVMRootUndo(const CBlockIndex& index, NEVMRootUndo& undo)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    try {
        return pnevmtxrootsdb && index.pprev &&
               pnevmtxrootsdb->ReadRootUndo(index.GetBlockHash(), undo) &&
               undo.parent == index.pprev->GetBlockHash();
    } catch (const dbwrapper_error& e) {
        return error("Cannot read NEVM root undo for %s: %s",
                     index.GetBlockHash().ToString(), e.what());
    }
}

// SYSCOIN BEGIN: Classify failed execution against a verified predecessor.
static bool HasCommittedNEVMContinuityMismatch(
    const BlockManager& blockman, const CBlock& block,
    const CBlockIndex& index, const CNEVMHeader& commitment,
    int64_t start) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    if (start < 0 || index.nHeight < start) return false;
    try {
        const dev::RLP encoded{block.vchNEVMBlockData};
        const auto block_fields{encoded.itemCount()};
        if ((block_fields != 3 && block_fields != 4) ||
            !encoded[1].isList() || !encoded[2].isList() ||
            (block_fields == 4 && !encoded[3].isList())) return false;
        const auto header{encoded[0]};
        const auto fields{header.itemCount()};
        // Match Geth's canonical Header encoding, including optional suffixes.
        // Unknown formats and malformed representations provide no proof.
        if (fields < 15 || fields > 21) return false;
        for (size_t i{0}; i < fields; ++i) {
            const auto field{header[i]};
            if (!field.isData()) return false;
            const auto size{field.size()};
            switch (i) {
            case 0: case 1: case 3: case 4: case 5: case 13:
            case 16: case 19: case 20:
                if (size != 32) return false;
                break;
            case 2:
                if (size != 20) return false;
                break;
            case 6:
                if (size != 256) return false;
                break;
            case 14:
                if (size != 8) return false;
                break;
            case 7: case 8: case 15:
                if (!field.isInt()) return false;
                break;
            case 9: case 10: case 11: case 17: case 18:
                if (!field.isInt() || size > sizeof(uint64_t)) return false;
                break;
            default: // Extra data is an arbitrary byte string.
                break;
            }
        }
        const auto hash{dev::sha3(header.data())};
        if (!std::equal(hash.begin(), hash.end(), commitment.nBlockHash.begin())) return false;
        const uint64_t expected_number{static_cast<uint64_t>(int64_t{index.nHeight} - start + 1)};
        const auto number{header[8]};
        // Geth stores Number as big.Int. Do not truncate a committed overflow.
        if (number.size() > sizeof(uint64_t) || number.toInt<uint64_t>() != expected_number) return true;
        // The first NEVM parent is engine genesis, not a Core commitment.
        if (index.nHeight == start || index.pprev == nullptr) return false;
        CNEVMHeader parent_commitment;
        if (index.pprev->nStatus & BLOCK_HAVE_DATA) {
            CBlock parent;
            bool mutated{false};
            BlockValidationState state;
            if (!blockman.ReadBlockFromDisk(parent, *index.pprev, /*load_auxiliary_data=*/false) ||
                parent.vtx.empty() ||
                BlockMerkleRoot(parent, &mutated) != index.pprev->hashMerkleRoot || mutated ||
                !GetNEVMData(state, parent, parent_commitment)) return false;
        } else {
            NEVMRootUndo undo;
            if (!ReadNEVMRootUndo(*index.pprev, undo)) return false;
            parent_commitment.nBlockHash = undo.block_hash;
            parent_commitment.nTxRoot = undo.roots.nTxRoot;
            parent_commitment.nReceiptRoot = undo.roots.nReceiptRoot;
        }
        const auto parent_hash{header[0].payload()};
        return !std::equal(parent_hash.begin(), parent_hash.end(), parent_commitment.nBlockHash.begin());
    } catch (const std::exception&) {
        return false;
    }
}
// SYSCOIN END: Classify failed execution against a verified predecessor.

// SYSCOIN: Authenticated BTCC catch-up may replay NEVM without treating an
// equal-height but different Syscoin branch as already applied.
bool Chainstate::ConnectNEVMCommitment(BlockValidationState& state, NEVMTxRootMap &mapNEVMTxRoots, const CBlock& block, const CBlockIndex* pindex, const uint256& nBlockHash, const uint32_t& nHeight, const bool fJustCheck, PoDAMAPMemory &mapPoDA, const CDeterministicMNListNEVMAddressDiff &diff, bool btcc_prefix_authenticated, NEVMNotificationContext notification_context, std::optional<NEVMBlockReject>* rejection, bool* live_nevm_acknowledged) {
    if (rejection) rejection->reset();
    const bool local_coins_recovery{
        notification_context ==
            NEVMNotificationContext::ALREADY_VALIDATED_COINS_RECOVERY};
    if (!local_coins_recovery && pindex != nullptr &&
        m_chainman.HasPendingNEVMPayloadRepair()) {
        LOCK(cs_main);
        if (m_chainman.IsWaitingForNEVMPayload(*pindex)) {
            return state.Error("nevm-payload-repair-pending");
        }
    }
    // SYSCOIN: Deferred external replay must not bypass a failed local root
    // disconnect. Only startup coins recovery may resolve that obligation.
    if (!local_coins_recovery && pnevmtxrootsdb &&
        pnevmtxrootsdb->GetPendingDisconnect()) {
        return state.Error("NEVM root disconnect recovery is pending");
    }
    CNEVMHeader nevmBlockHeader;
    if(!GetNEVMData(state, block, nevmBlockHeader)) {
        return false; //state filled by GetNEVMData
    }
    if(block.vchNEVMBlockData.empty()) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "nevm-block-empty");
    }
    // convert into vector of VH's because it directly gets serialized to buffer for NEVM processing
    NEVMDataVec NEVMDataVecOut;
    for (auto const& [key, val] : mapPoDA) {
        NEVMDataVecOut.emplace_back(key);
    }
    // SYSCOIN: Geth exposes BTCPrevHash immediately and has no provisional
    // distinction. Only an authenticated cursor ADVANCE is forwarded; a
    // non-null KEEP receipt authenticates finality state without replaying an
    // already-applied external checkpoint.
    uint256 btcPrevHashForNEVM{};
    llmq::pq::BTCCReceipt receipt;
    const auto btcc_schedule{
        llmq::pq::GetBTCCScheduleConfig(m_chainman.GetConsensus())};
    const bool has_receipt{
        pindex != nullptr && btcc_schedule.IsValid() &&
        llmq::pq::IsBTCCReceiptCarrierHeight(
            btcc_schedule, static_cast<int32_t>(nHeight)) &&
        ExtractBTCCReceipt(block, receipt)};
    const bool nonnull_receipt{has_receipt && !receipt.IsNull()};
    const bool receipt_advances_cursor{
        nonnull_receipt && pindex->pprev != nullptr &&
        llmq::pq::BTCCReceiptAdvancesCursor(
            IndexedBTCCReceiptState(pindex->pprev), receipt)};
    bool receipt_live_verified{false};
    bool defer_btcc_nevm{false};
    {
        // SYSCOIN: Snapshot receipt authorization under cs_main, then release
        // this local acquisition before a catch-up replay waits on Geth.
        // Ordinary ConnectBlock callers already hold the recursive lock.
        LOCK(cs_main);
        receipt_live_verified =
            pindex != nullptr && pindex->m_pq_btcc_receipt_live_verified;
        defer_btcc_nevm =
            !btcc_prefix_authenticated && pindex != nullptr &&
            llmq::chainLocksHandler != nullptr &&
            llmq::chainLocksHandler->ShouldDeferBTCCNEVM(*pindex);
        // A restarted engine may need already-connected blocks after Core
        // lost its in-memory receipt checks. Re-establish authorization only
        // for the accepted prefix, without marking the block live-verified.
        if (notification_context == NEVMNotificationContext::EXTERNAL_REPLAY &&
            nonnull_receipt && !receipt_live_verified && !defer_btcc_nevm &&
            !btcc_prefix_authenticated) {
            const auto config{llmq::MakePQChainLockFinalityStoreConfig(m_chainman.GetConsensus())};
            receipt_live_verified = config && CheckBTCCReceiptAuthorization(
                m_chainman, *pindex, receipt, *config) ==
                llmq::CChainLocksHandler::BTCCReceiptCertificateStatus::VERIFIED;
        }
    }
    // Rollforward has already reconstructed the local receipt accumulator.
    // Its live forwarding authorization is required only for external delivery.
    if (nonnull_receipt && !local_coins_recovery) {
        if (btcc_prefix_authenticated ||
            receipt_live_verified) {
            if (receipt_advances_cursor) {
                btcPrevHashForNEVM = receipt.accepted_cursor.btc_hash;
            }
        } else if (!defer_btcc_nevm) {
            return state.Error("pq-btcc-nevm-receipt-unauthenticated");
        }
    }
    std::string stateStr;
    const bool bypass_external_notify = ShouldBypassExternalNEVMNotifyCalls(m_chainman, nHeight);
    bool startup_already_applied{false};
    if (!local_coins_recovery) {
        LOCK(cs_main);
        startup_already_applied = m_chainman.HasPendingNEVMStartupPair();
        if (startup_already_applied &&
            (pindex == nullptr ||
             !m_chainman.CheckNEVMStartupConnect(*pindex, stateStr))) {
            return state.Error(stateStr.empty()
                ? "NEVM startup recovery requires a branch-bound block"
                : stateStr);
        }
    }
    // Geth accepts an exact current-tip retry, not older canonical blocks.
    // Live startup replay skips delivery only for already-paired ancestry.
    // Coins recovery defers delivery until subsequent NEVM reconciliation;
    // receipt, transaction and local state validation still execute.
    if(fNEVMConnection && !local_coins_recovery &&
       !bypass_external_notify && !defer_btcc_nevm &&
       !startup_already_applied) {
        if (m_chainman.m_interrupt) {
            return state.Error("shutdown");
        }
        // SYSCOIN BEGIN: Resolve the previous live attempt before sending a sibling.
        // Otherwise its continuity failure would replace the only known identity
        // of an applied-but-unpublished child. Healthy delivery does no extra I/O.
        if (!fJustCheck && !btcc_prefix_authenticated && pindex != nullptr &&
            notification_context == NEVMNotificationContext::LIVE) {
            LOCK(cs_main);
            if (m_chainman.m_nevm_prefix_recovery_needed && m_nevm_pending_connect &&
                this == &m_chainman.ActiveChainstate()) {
                const CBlockIndex* attempted{m_blockman.LookupBlockIndex(*m_nevm_pending_connect)};
                if (attempted && attempted != pindex &&
                    attempted->pprev == m_chainman.ActiveTip()) {
                    return state.Error("nevm-live-recovery-pending-other-block");
                }
            }
            // SYSCOIN: A published child or a completed ordinary rollback may
            // leave its durable attempt behind. Prove an active prefix before
            // a different send can replace that record. An earlier endpoint
            // remains subject to the existing live-prefix recovery path.
            if (m_chainman.m_nevm_pending_connect_record &&
                this == &m_chainman.ActiveChainstate() &&
                m_chainman.m_nevm_pending_connect_record->second != pindex->GetBlockHash()) {
                uint64_t count{0};
                uint256 hash;
                std::string error;
                const CBlockIndex* tip{m_chainman.ActiveTip()};
                const int64_t start{m_chainman.GetConsensus().nNEVMStartBlock};
                if (!FlushAndGetNEVMBlockInfo(count, hash, error)) return state.Error(error);
                if (!MatchesNEVMActivePrefix(start, count, hash, tip)) {
                    return state.Error("nevm-pending-connect-unresolved");
                }
                if (tip->nHeight >= start &&
                    !DoesNEVMBlockInfoMatchSyscoinBlock(start, count, tip->nHeight,
                                                       hash, tip->GetBlockHash())) {
                    m_chainman.m_nevm_prefix_recovery_needed = true;
                }
                if (!m_chainman.ClearNEVMPendingConnect(count, hash, error)) return state.Error(error);
            }
        }
        // SYSCOIN END: Only a reconciled attempt may yield its identity.
        std::optional<NEVMBlockReject> rejected_pair;
        GetMainSignals().NotifyNEVMBlockConnect(nevmBlockHeader, block, stateStr, fJustCheck? uint256(): nBlockHash, NEVMDataVecOut, nHeight, /*bSkipValidation=*/false, btcPrevHashForNEVM, diff, &rejected_pair);
        // SYSCOIN: Managed shutdown and prefix recovery must follow Sysgeth's effective flag.
        const bool exit_when_synced{node::ManagedGethBoolFlag(
            m_chainman.m_options.geth_commandline, "exitwhensynced")};
        // A completed managed engine is expected to disappear. Honor every
        // existing shutdown result before restarting or replaying anything.
        const auto should_exit = [&] {
            return exit_when_synced &&
                (stateStr == "nevm-connect-response-invalid-data" ||
                 stateStr == "nevm-connect-consensus-invalid" ||
                 stateStr == "nevm-connect-protocol-unsupported" ||
                 stateStr == "nevm-connect-not-sent" ||
                 stateStr == "nevm-response-not-found");
        };
        if (should_exit()) {
            m_chainman.GetNotifications().exitWhenSynced();
            return state.Error(stateStr);
        }
        // Resolve the retry before classifying the result. An earlier transport
        // failure must not leave a successful retry in an invalid/error state.
        bool restarted{false};
        if (stateStr == "nevm-connect-not-sent" &&
            notification_context != NEVMNotificationContext::EXTERNAL_REPLAY) {
            bool bResponse = false;
            GetMainSignals().NotifyNEVMComms("status", bResponse);
            if(!bResponse) {
                // SYSCOIN BEGIN: Restarting may discard acknowledged execution.
                // Check-only retries cannot verify the applied Core prefix;
                // keep mining gated even if the restart itself fails.
                {
                    LOCK(cs_main);
                    m_chainman.m_nevm_prefix_recovery_needed = true;
                }
                // SYSCOIN END: Leave prefix reconciliation to its existing caller.
                restarted = m_restart_geth_for_testing
                    ? m_restart_geth_for_testing() : RestartGethNode();
            }
        }
        bool retry_current{restarted};
        bool recovered_prefix{false};
        if (!rejected_pair && !stateStr.empty() &&
            stateStr != "nevm-connect-consensus-invalid" &&
            stateStr != "nevm-connect-protocol-unsupported" &&
            !fJustCheck && !btcc_prefix_authenticated && pindex != nullptr &&
            notification_context == NEVMNotificationContext::LIVE) {
            LOCK(cs_main);
            // Only the pending active-chain extension can recover a live
            // engine. Historical replay and template checks cannot authorize
            // a second replay or select another Core branch.
            if (this == &m_chainman.ActiveChainstate() &&
                pindex->pprev == m_chainman.ActiveTip()) {
                std::string recovery_error;
                if (!RecoverNEVMPrefixForConnect(*pindex, recovery_error,
                                                 rejected_pair)) {
                    if (rejected_pair &&
                        rejected_pair->nevm_hash == nevmBlockHeader.nBlockHash &&
                        rejected_pair->syscoin_hash == nBlockHash) {
                        // A recovery flush can reject the current request after
                        // its reply was lost. Use the ordinary current verdict
                        // classifier below, including managed-exit handling.
                        stateStr = rejected_pair->IsPayload()
                            ? "nevm-connect-payload-invalid"
                            : "nevm-connect-consensus-invalid";
                        retry_current = false;
                    } else {
                        if (rejection) *rejection = rejected_pair;
                        return state.Error(recovery_error);
                    }
                } else {
                    recovered_prefix = true;
                    retry_current = true;
                }
            }
        }
        if (retry_current) {
            // Recovery verifies the applied predecessor (or this exact pair
            // after a lost reply). Retry the current request only once.
            stateStr.clear();
            GetMainSignals().NotifyNEVMBlockConnect(nevmBlockHeader, block, stateStr, fJustCheck? uint256(): nBlockHash, NEVMDataVecOut, nHeight, /*bSkipValidation=*/false, btcPrevHashForNEVM, diff, &rejected_pair);
        }
        if(!stateStr.empty()) {
            if (should_exit()) {
                m_chainman.GetNotifications().exitWhenSynced();
                return state.Error(stateStr);
            }
            // A generic continuity error is ambiguous until the selected
            // prefix has been recovered. After its failed retry, authenticate
            // the candidate header itself before retiring an immutable fault.
            if (recovered_prefix && !rejected_pair &&
                stateStr == "nevm-connect-response-invalid-data") {
                LOCK(cs_main);
                if (HasCommittedNEVMContinuityMismatch(
                        m_blockman, block, *pindex, nevmBlockHeader,
                        m_chainman.GetConsensus().nNEVMStartBlock)) {
                    stateStr = "nevm-connect-consensus-invalid";
                }
            }
            // Both the notifier and local continuity proof bind the verdict
            // to this pair. Unclassified engine errors must remain retryable.
            if(stateStr == "nevm-connect-consensus-invalid") {
                if (rejection) {
                    *rejection = NEVMBlockReject{
                        nevmBlockHeader.nBlockHash,
                        fJustCheck ? uint256{} : nBlockHash};
                }
                return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, stateStr);
            }
            if (rejection) *rejection = rejected_pair;
            if (recovered_prefix && !rejected_pair) {
                LOCK(cs_main);
                // Another operational failure during the one retry may have
                // discarded the prefix that recovery just verified.
                m_chainman.m_nevm_prefix_recovery_needed = true;
            }
            return state.Error(stateStr);
        }
        // SYSCOIN: An accepted request can already be applied or buffered in
        // Geth even when a later local step fails. Report that external effect
        // to the enclosing connection without journaling healthy publication.
        if (live_nevm_acknowledged && !fJustCheck &&
            !btcc_prefix_authenticated && pindex != nullptr &&
            notification_context == NEVMNotificationContext::LIVE) {
            LOCK(cs_main);
            if (this == &m_chainman.ActiveChainstate() &&
                pindex->pprev == m_chainman.ActiveTip()) {
                *live_nevm_acknowledged = true;
            }
        }
        // SYSCOIN: The readiness scheduler starts a restarted engine's peer
        // network after Core publishes the candidate as its active tip.
    }
    const bool res = state.IsValid();
    if(res && !fJustCheck) {
        NEVMTxRoot txRootDB;
        txRootDB.nTxRoot = nevmBlockHeader.nTxRoot;
        txRootDB.nReceiptRoot = nevmBlockHeader.nReceiptRoot;
        mapNEVMTxRoots.try_emplace(nevmBlockHeader.nBlockHash, txRootDB);
    }


    return res;
}

// SYSCOIN: A connect acknowledgement may only queue a block in Geth's IBD
// buffer. Deferred replay and disconnect must classify progress from an
// applied pair after flushing that buffer, including an interrupted pass.
static bool FlushAndGetNEVMBlockInfo(
    uint64_t& count, uint256& syscoin_hash, std::string& error,
    std::optional<NEVMBlockReject>* rejection, bool* transport_unavailable)
{
    error.clear();
    if (rejection) rejection->reset();
    bool flushed{false};
    bool invalid_reply{false};
    if (transport_unavailable) *transport_unavailable = false;
    GetMainSignals().NotifyNEVMComms("flush", flushed, rejection, &invalid_reply);
    if (!flushed) {
        if (transport_unavailable) *transport_unavailable = !invalid_reply && !(rejection && *rejection);
        error = "nevm-flush-unavailable";
        return false;
    }
    count = 0;
    syscoin_hash.SetNull();
    // SYSCOIN: a missing responder cannot authenticate an empty Geth chain.
    error = "nevm-blockinfo-unavailable";
    GetMainSignals().NotifyGetNEVMBlockInfo(count, syscoin_hash, error);
    if (transport_unavailable) {
        *transport_unavailable = error == "nevm-blockinfo-unavailable" || error == "nevm-not-connected" ||
                                 error == "ZMQ_RCVTIMEO" || error == "nevm-header-not-sent" ||
                                 error == "nevm-response-not-found";
    }
    return error.empty();
}

// Reconstruct external inputs from an already-connected Core block. This
// does not reapply transactions or publish local coins, roots or PoDA caches.
static bool ReadNEVMReplayInputs(
    node::BlockManager& blockman, const CBlockIndex& index, CBlock& block,
    PoDAMAPMemory& poda, CDeterministicMNListNEVMAddressDiff& nevm_diff,
    const char* error_prefix, std::string& error)
{
    int64_t median_time_past;
    {
        LOCK(cs_main);
        // The header alone cannot authenticate the coinbase cursor or the PoDA IDs
        // that will be sent to the engine, even on an already-finalized branch.
        bool mutated{false};
        if (index.pprev == nullptr ||
            !blockman.ReadBlockFromDisk(block, index) || block.vtx.empty() ||
            BlockMerkleRoot(block, &mutated) != index.hashMerkleRoot || mutated) {
            error = strprintf("%s-block-unavailable:%d", error_prefix, index.nHeight);
            return false;
        }
        try {
            if (deterministicMNManager == nullptr) {
                error = strprintf("%s-dmn-unavailable", error_prefix);
                return false;
            }
            const CDeterministicMNList previous{
                deterministicMNManager->GetListForBlock(index.pprev)};
            const CDeterministicMNList current{
                deterministicMNManager->GetListForBlock(&index)};
            previous.BuildNEVMAddressDiff(current, nevm_diff);
        } catch (const std::exception& exception) {
            error = strprintf("%s-dmn-diff:%s", error_prefix, exception.what());
            return false;
        }
        median_time_past = index.GetMedianTimePast();
    }
    // The base block already passed PoDA validation. Rebuild its version-hash
    // vector without applying today's expiry policy to historical data.
    for (const CTransactionRef& tx : block.vtx) {
        if (!tx->IsNEVMData()) continue;
        const CNEVMData payload{*tx};
        if (payload.IsNull()) {
            error = strprintf("%s-poda-unavailable:%d", error_prefix, index.nHeight);
            return false;
        }
        poda.try_emplace(payload.vchVersionHash,
                        MapPoDAPayloadMeta{payload, median_time_past});
    }
    return true;
}

namespace {
const auto NEVM_PAYLOAD_REPAIR_KEY{std::make_pair(uint8_t{'F'}, std::string{"nevm_payload_repair_v1"})};
constexpr const char* NEVM_PAYLOAD_PRUNE_LOCK{"nevm-payload-repair"};

bool ObsoleteNEVMPayloadRepair(const CBlockIndex* index, const CBlockIndex* tip)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    if (!index) return false;
    if (index->nStatus & BLOCK_FAILED_MASK) return true;
    if (!tip) return false;
    const int height{std::min(index->nHeight, tip->nHeight)};
    return index->GetAncestor(height) != tip->GetAncestor(height);
}

bool ReadNEVMPayloadRepairBlock(BlockManager& blockman,
                                const NEVMBlockReject& rejection,
                                CBlockIndex*& index, CBlock& block,
                                CNEVMHeader& header, std::string& error)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    index = blockman.LookupBlockIndex(rejection.syscoin_hash);
    if (!rejection.IsPayload() || rejection.nevm_hash.IsNull() ||
        rejection.syscoin_hash.IsNull() || index == nullptr ||
        !(index->nStatus & BLOCK_HAVE_DATA) ||
        (index->nStatus & BLOCK_FAILED_MASK)) {
        error = "nevm-payload-repair-index-unavailable";
        return false;
    }
    BlockValidationState state;
    if (!blockman.ReadBlockFromDisk(block, *index, /*load_auxiliary_data=*/false) ||
        !block.IsNEVM() || !GetNEVMData(state, block, header) ||
        header.nBlockHash != rejection.nevm_hash) {
        error = "nevm-payload-repair-commitment-mismatch";
        return false;
    }
    return true;
}

bool MatchesNEVMPayloadRejection(const NEVMBlockReject& rejection,
                                  const CNEVMHeader& header,
                                  Span<const uint8_t> payload)
{
    return rejection.payload_hash == NEVMPayloadFingerprint(
        header.nBlockHash, header.nTxRoot, header.nReceiptRoot,
        rejection.syscoin_hash, payload);
}

// SYSCOIN: A pure check can prove an immutable contradiction in this tuple.
bool MatchesNEVMCommitmentRejection(const std::optional<NEVMBlockReject>& rejection,
                                    const CNEVMHeader& header, const uint256& syscoin_hash)
{
    return rejection && !rejection->IsPayload() &&
           rejection->nevm_hash == header.nBlockHash &&
           rejection->syscoin_hash == syscoin_hash;
}
} // namespace

bool ChainstateManager::HasPendingNEVMPayloadRepair() const
{
    return m_nevm_payload_pending.load(std::memory_order_acquire);
}

bool ChainstateManager::IsWaitingForNEVMPayload(const CBlockIndex& candidate) const
{
    AssertLockHeld(cs_main);
    if (!m_nevm_payload_repair || m_nevm_payload_stage == NEVMPayloadRepairStage::REPLAY) return false;
    const CBlockIndex* rejected{m_blockman.LookupBlockIndex(m_nevm_payload_repair->syscoin_hash)};
    return rejected && candidate.nHeight >= rejected->nHeight &&
           candidate.GetAncestor(rejected->nHeight) == rejected;
}

std::optional<NEVMPayloadRepairRequest> ChainstateManager::GetNEVMPayloadRepairRequest() const
{
    AssertLockHeld(cs_main);
    if (!m_nevm_payload_repair || !m_nevm_payload_durable ||
        m_nevm_payload_stage != NEVMPayloadRepairStage::DOWNLOAD) return std::nullopt;
    return NEVMPayloadRepairRequest{m_nevm_payload_generation, *m_nevm_payload_repair};
}

bool ChainstateManager::PersistNEVMPayloadRepair(BlockValidationState& state)
{
    AssertLockHeld(cs_main);
    assert(m_nevm_payload_repair);
    if (m_nevm_payload_durable) return true;
    const auto now{std::chrono::steady_clock::now()};
    if (now < m_nevm_payload_persist_retry_after) {
        return state.Error("nevm-payload-repair-persistence-retry-pending");
    }
    m_nevm_payload_persist_retry_after = now + std::chrono::seconds{5};
    // Retain every potentially unapplied predecessor until the engine's
    // exact applied pair has caught up. This is installed only on recovery.
    m_blockman.UpdatePruneLock(NEVM_PAYLOAD_PRUNE_LOCK,
        {std::max(0, GetConsensus().nNEVMStartBlock)});
    if (!ActiveChainstate().FlushStateToDisk(state, FlushStateMode::ALWAYS)) return false;
    try {
        if (!m_blockman.m_block_tree_db->Write(NEVM_PAYLOAD_REPAIR_KEY,
                                              *m_nevm_payload_repair, /*fSync=*/true)) {
            return state.Error("nevm-payload-repair-marker-write-failed");
        }
    } catch (const std::exception& e) {
        return state.Error(strprintf("nevm-payload-repair-marker-write:%s", e.what()));
    }
    m_nevm_payload_durable = true;
    return true;
}

// SYSCOIN: A selected competing candidate may need repair before becoming active.
bool ChainstateManager::QueueNEVMPayloadRepair(const NEVMBlockReject& rejection,
                                               BlockValidationState& state,
                                               const NEVMPayloadRepairSelection* selection)
{
    AssertLockHeld(cs_main);
    // Repeated reports of this already authenticated identity cannot make
    // ordinary block delivery re-read/hash its bytes or repeatedly fsync.
    if (m_nevm_payload_repair == rejection) {
        // Payload recovery already owns this authenticated verdict, even if
        // persistence must retry. Do not requeue its old bytes after repair.
        if (m_nevm_template_rejection == rejection) m_nevm_template_rejection.reset();
        return PersistNEVMPayloadRepair(state);
    }
    CBlockIndex* requested{m_blockman.LookupBlockIndex(rejection.syscoin_hash)};
    if (m_nevm_payload_repair && m_nevm_payload_stage != NEVMPayloadRepairStage::REPLAY) {
        const CBlockIndex* previous{m_blockman.LookupBlockIndex(m_nevm_payload_repair->syscoin_hash)};
        // SYSCOIN BEGIN: Distinguish an active predecessor from a selected fork.
        // Keep the existing earlier-active-predecessor rule. An unconnected
        // candidate can replace it only with authority from its own failed
        // ConnectTip attempt, while that activation still excludes transitions.
        const bool earlier_active_predecessor{
            requested && ActiveChain().Contains(requested) &&
            (!previous || !ActiveChain().Contains(previous) ||
             previous->nHeight > requested->nHeight)};
        bool selected_competing_candidate{false};
        if (selection) {
            if (requested && previous && selection->candidate == requested &&
                selection->parent == ActiveTip() &&
                requested->pprev == selection->parent &&
                !(requested->nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) &&
                !(selection->selected_tip->nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) &&
                selection->selected_tip->nHeight >= requested->nHeight &&
                selection->selected_tip->GetAncestor(requested->nHeight) == requested &&
                !ActiveChain().Contains(previous)) {
                const int common_height{
                    std::min(previous->nHeight, selection->selected_tip->nHeight)};
                // Do not displace a dependency on the selected ancestry,
                // including one beyond the selected candidate's current tip.
                selected_competing_candidate =
                    previous->GetAncestor(common_height) !=
                    selection->selected_tip->GetAncestor(common_height);
            }
        }
        if (!earlier_active_predecessor && !selected_competing_candidate) {
            return state.Error("nevm-payload-repair-predecessor-pending");
        }
        // SYSCOIN END: Authorize only the activation-selected competing repair.
    }
    CBlockIndex* index{nullptr};
    CBlock block;
    CNEVMHeader header;
    std::string error;
    if (!ReadNEVMPayloadRepairBlock(m_blockman, rejection, index, block, header, error)) {
        return state.Error(error);
    }
    if (!MatchesNEVMPayloadRejection(rejection, header, block.vchNEVMBlockData)) {
        return state.Error("nevm-payload-repair-fingerprint-mismatch");
    }
    // SYSCOIN: Preserve the old durable row until the new authenticated marker
    // overwrites it atomically. Nondurable state exposes no download request;
    // a failed flush/write leaves the old row available for restart recovery.
    m_nevm_payload_repair = rejection;
    m_nevm_payload_stage = NEVMPayloadRepairStage::DOWNLOAD;
    m_nevm_payload_durable = false;
    ++m_nevm_payload_generation;
    m_nevm_payload_retry_after = {};
    m_nevm_payload_persist_retry_after = {};
    m_nevm_payload_pending.store(true, std::memory_order_release);
    // Another activation path may take ownership before the mining worker.
    // Hand off only the matching, now authenticated template rejection.
    if (m_nevm_template_rejection == rejection) m_nevm_template_rejection.reset();
    return PersistNEVMPayloadRepair(state);
}

bool ChainstateManager::InitializeNEVMPayloadRepair(std::string& error)
{
    AssertLockHeld(cs_main);
    error.clear();
    if (m_nevm_payload_repair) return true;
    NEVMBlockReject rejection;
    try {
        if (!m_blockman.m_block_tree_db->Exists(NEVM_PAYLOAD_REPAIR_KEY)) return true;
        if (!m_blockman.m_block_tree_db->Read(NEVM_PAYLOAD_REPAIR_KEY, rejection)) {
            error = "nevm-payload-repair-marker-unreadable";
            return false;
        }
    } catch (const std::exception& e) {
        error = strprintf("nevm-payload-repair-marker-read:%s", e.what());
        return false;
    }
    if (ObsoleteNEVMPayloadRepair(m_blockman.LookupBlockIndex(rejection.syscoin_hash),
                                   m_active_chainstate ? ActiveTip() : nullptr)) {
        return ClearNEVMPayloadRepair(error);
    }
    CBlockIndex* index{nullptr};
    CBlock block;
    CNEVMHeader header;
    if (!ReadNEVMPayloadRepairBlock(m_blockman, rejection, index, block, header, error)) {
        if (error.empty()) error = "nevm-payload-repair-marker-unreadable";
        return false;
    }
    m_nevm_payload_repair = rejection;
    m_nevm_payload_stage = NEVMPayloadRepairStage::VERIFY_STORED;
    m_nevm_payload_durable = true;
    ++m_nevm_payload_generation;
    m_nevm_payload_retry_after = {};
    m_blockman.UpdatePruneLock(NEVM_PAYLOAD_PRUNE_LOCK,
        {std::max(0, GetConsensus().nNEVMStartBlock)});
    m_nevm_payload_pending.store(true, std::memory_order_release);
    return true;
}

bool ChainstateManager::ClearNEVMPayloadRepair(std::string& error)
{
    AssertLockHeld(cs_main);
    try {
        if (!m_blockman.m_block_tree_db->Erase(NEVM_PAYLOAD_REPAIR_KEY, /*fSync=*/true)) {
            error = "nevm-payload-repair-marker-erase-failed";
            return false;
        }
    } catch (const std::exception& e) {
        error = strprintf("nevm-payload-repair-marker-erase:%s", e.what());
        return false;
    }
    m_nevm_payload_repair.reset();
    m_nevm_payload_durable = false;
    ++m_nevm_payload_generation;
    m_blockman.RemovePruneLock(NEVM_PAYLOAD_PRUNE_LOCK);
    m_nevm_payload_pending.store(false, std::memory_order_release);
    error.clear();
    return true;
}

bool ChainstateManager::DiscoverNEVMPayloadRepair(
    uint64_t geth_count, const uint256& syscoin_hash, std::string& error)
{
    AssertLockNotHeld(cs_main);
    Chainstate& chainstate{ActiveChainstate()};
    LOCK(chainstate.m_chainstate_mutex);
    LOCK(cs_main);
    error.clear();
    if (m_nevm_payload_repair || !fNEVMConnection) return true;
    const int64_t start{GetConsensus().nNEVMStartBlock};
    if (start < 0 || geth_count > static_cast<uint64_t>(std::numeric_limits<int32_t>::max() - start)) return true;
    const int32_t next_height{static_cast<int32_t>(start + geth_count)};
    const CBlockIndex* tip{ActiveTip()};
    if (!tip || next_height > tip->nHeight) return true;
    if ((geth_count == 0 && !syscoin_hash.IsNull()) ||
        (geth_count > 0 && (next_height == 0 ||
         ActiveChain()[next_height - 1]->GetBlockHash() != syscoin_hash))) {
        error = "nevm-payload-startup-applied-pair-mismatch";
        return false;
    }
    // A crash may precede Core's marker write. Probe only the first unapplied
    // stored block on a lagging startup; healthy startup does no payload I/O.
    const CBlockIndex* index{ActiveChain()[next_height]};
    if (!(index->nStatus & BLOCK_HAVE_DATA)) return true;
    CBlock block;
    CNEVMHeader header;
    BlockValidationState state;
    if (!m_blockman.ReadBlockFromDisk(block, *index, /*load_auxiliary_data=*/false) ||
        !block.IsNEVM() || !GetNEVMData(state, block, header)) return true;
    bool valid{false};
    std::optional<NEVMBlockReject> rejection;
    GetMainSignals().NotifyNEVMPayloadCheck(header, block, index->GetBlockHash(), valid, error, &rejection);
    if (!valid) {
        const bool commitment_rejected{
            MatchesNEVMCommitmentRejection(rejection, header, index->GetBlockHash())};
        if (!rejection || (!rejection->IsPayload() && !commitment_rejected)) {
            error = "nevm-payload-startup-check-unavailable:" + error;
            return false;
        }
        // SYSCOIN: Preserve startup recovery until ordinary replay resolves
        // the contradiction with its applied-prefix and finality checks.
        if (commitment_rejected) {
            rejection->payload_hash = NEVMPayloadFingerprint(
                header.nBlockHash, header.nTxRoot, header.nReceiptRoot,
                index->GetBlockHash(), block.vchNEVMBlockData);
        }
        state = BlockValidationState{};
        if (!QueueNEVMPayloadRepair(*rejection, state)) {
            error = state.ToString();
            return false;
        }
        if (commitment_rejected) m_nevm_payload_stage = NEVMPayloadRepairStage::REPLAY;
    }
    error.clear();
    return true;
}

bool ChainstateManager::ProcessNEVMPayloadRepair(
    const NEVMPayloadRepairRequest& request, Span<const uint8_t> payload,
    BlockValidationState& state)
{
    AssertLockNotHeld(cs_main);
    if (payload.empty() || payload.size() > MAX_NEVM_BLOCK_SIZE) {
        return state.Error("nevm-payload-repair-size");
    }
    Chainstate& chainstate{ActiveChainstate()};
    LOCK(chainstate.m_chainstate_mutex);
    LOCK(cs_main);
    if (m_interrupt || !fNEVMConnection || GetNEVMPayloadRepairRequest() != request) {
        return state.Error("nevm-payload-repair-request-stale");
    }
    CBlockIndex* index{nullptr};
    CBlock block;
    CNEVMHeader header;
    std::string error;
    if (!ReadNEVMPayloadRepairBlock(m_blockman, request.rejection, index, block, header, error)) {
        return state.Error(error);
    }
    if (!MatchesNEVMPayloadRejection(request.rejection, header, block.vchNEVMBlockData)) {
        return state.Error("nevm-payload-repair-stored-bytes-changed");
    }
    // Only the payload comes from the peer. The entire Syscoin wrapper and
    // committed NEVM header remain those already accepted and stored locally.
    block.vchNEVMBlockData.assign(payload.begin(), payload.end());
    bool valid{false};
    std::optional<NEVMBlockReject> rejection;
    GetMainSignals().NotifyNEVMPayloadCheck(header, block,
        request.rejection.syscoin_hash, valid, error, &rejection);
    if (!valid && !MatchesNEVMCommitmentRejection(rejection, header, request.rejection.syscoin_hash)) {
        return state.Error(error.empty() ? "nevm-payload-repair-not-validated" : error);
    }
    // SYSCOIN: Retain a source-proven contradiction too. Normal replay must
    // inspect these exact bytes before it can reject the immutable block.
    if (!m_blockman.ReplaceNEVMBlockData(state, *index, payload)) return false;
    m_nevm_payload_stage = NEVMPayloadRepairStage::REPLAY;
    ++m_nevm_payload_generation;
    m_nevm_payload_retry_after = {};
    return true;
}

bool ChainstateManager::MaybeRecoverNEVMPayload(std::string& error)
{
    AssertLockNotHeld(cs_main);
    error.clear();
    if (!HasPendingNEVMPayloadRepair()) return true;
    Chainstate& chainstate{ActiveChainstate()};
    {
        LOCK(chainstate.m_chainstate_mutex);
        std::optional<NEVMBlockReject> rejection;
        {
            LOCK(cs_main);
            if (!m_nevm_payload_repair) return true;
            if (ObsoleteNEVMPayloadRepair(
                    m_blockman.LookupBlockIndex(m_nevm_payload_repair->syscoin_hash), ActiveTip())) {
                if (!ClearNEVMPayloadRepair(error)) return false;
            } else {
                const auto now{std::chrono::steady_clock::now()};
                if (now < m_nevm_payload_retry_after) return true;
                m_nevm_payload_retry_after = now + std::chrono::seconds{5};
                if (m_interrupt || !fNEVMConnection) {
                    error = "nevm-payload-repair-engine-unavailable";
                    return false;
                }
                BlockValidationState state;
                if (!PersistNEVMPayloadRepair(state)) {
                    error = state.ToString();
                    return false;
                }
                if (m_nevm_payload_stage == NEVMPayloadRepairStage::VERIFY_STORED) {
                    CBlockIndex* index{nullptr};
                    CBlock block;
                    CNEVMHeader header;
                    if (!ReadNEVMPayloadRepairBlock(m_blockman, *m_nevm_payload_repair,
                                                    index, block, header, error)) return false;
                    bool valid{false};
                    GetMainSignals().NotifyNEVMPayloadCheck(header, block,
                        index->GetBlockHash(), valid, error, &rejection);
                    if (valid || MatchesNEVMCommitmentRejection(rejection, header, index->GetBlockHash())) {
                        // Covers a crash after the new disk positions committed
                        // but before the in-memory transition to replay. An
                        // immutable contradiction also needs ordinary replay's
                        // applied-prefix and finality checks before rejection.
                        m_nevm_payload_stage = NEVMPayloadRepairStage::REPLAY;
                    } else if (rejection && rejection->IsPayload()) {
                        if (!QueueNEVMPayloadRepair(*rejection, state)) {
                            error = state.ToString();
                            return false;
                        }
                        m_nevm_payload_stage = NEVMPayloadRepairStage::DOWNLOAD;
                        error.clear();
                        return true;
                    } else {
                        return false;
                    }
                    rejection.reset();
                }
                if (m_nevm_payload_stage == NEVMPayloadRepairStage::DOWNLOAD) return true;
                const CBlockIndex* tip{ActiveTip()};
                if (tip && !chainstate.RecoverNEVMPrefixThrough(*tip, nullptr, error, rejection)) {
                    if (!rejection) return false;
                } else {
                    if (!ClearNEVMPayloadRepair(error)) return false;
                }
            }
        }
        if (rejection) {
            BlockValidationState state;
            if (!chainstate.ReconcileRejectedNEVMBlock(state, *rejection)) {
                error = state.ToString();
                return false;
            }
        }
    }
    // SYSCOIN: Resume activation after clearing or reconciling the repair.
    BlockValidationState state;
    if (!chainstate.ActivateBestChain(state)) {
        error = state.ToString();
        return false;
    }
    if (!MaybeStartNEVMNetwork()) {
        error = "nevm-payload-repair-network-unavailable";
        return false;
    }
    return true;
}

bool Chainstate::PersistNEVMPendingConnect(BlockValidationState& state)
{
    AssertLockHeld(cs_main);
    if (this != &m_chainman.ActiveChainstate() || !m_nevm_pending_connect) return true;
    CBlockIndex* pending{NEVMPendingConnectAttempt()};
    if (pending == nullptr) return true;
    const auto record{std::make_pair(pending->pprev->GetBlockHash(), pending->GetBlockHash())};
    if (m_chainman.m_nevm_pending_connect_record) {
        if (*m_chainman.m_nevm_pending_connect_record != record) {
            return FatalError(m_chainman.GetNotifications(), state,
                              "Cannot replace an unresolved durable NEVM connection");
        }
        if (m_chainman.m_nevm_pending_connect_durable) return true;
    }
    // Stage the retention head before maintenance can discard C's inverse.
    m_chainman.m_nevm_pending_connect_record = record;
    m_blockman.UpdatePruneLock(NEVM_PENDING_CONNECT_PRUNE_LOCK,
        {std::max(0, m_chainman.GetConsensus().nNEVMStartBlock)});
    BlockValidationState persistence_state;
    try {
        // C may occupy a different block-file cursor than its active parent.
        if (!m_blockman.FlushBlockFile(pending->nFile, /*fFinalize=*/false, /*finalize_undo=*/false) ||
            !FlushStateToDisk(persistence_state, FlushStateMode::ALWAYS)) {
            return FatalError(m_chainman.GetNotifications(), state,
                              "Failed to persist NEVM pending-connection evidence: " + persistence_state.ToString());
        }
        // The full flush can leave P's coins in an asynchronous WAL. The
        // separate block-tree record must not become durable before P does.
        if (!CoinsDB().FlushWithSync(CoinsTip())) {
            return FatalError(m_chainman.GetNotifications(), state,
                              "Failed to sync NEVM pending-connection parent coins");
        }
        if (!m_blockman.m_block_tree_db->Write(NEVM_PENDING_CONNECT_KEY, record, /*fSync=*/true)) {
            return FatalError(m_chainman.GetNotifications(), state,
                              "Failed to persist NEVM pending-connection record");
        }
    } catch (const std::exception& e) {
        return FatalError(m_chainman.GetNotifications(), state,
                          strprintf("Failed to persist NEVM pending connection: %s", e.what()));
    }
    m_chainman.m_nevm_pending_connect_durable = true;
    return true;
}

bool Chainstate::RecoverNEVMPrefixForConnect(
    const CBlockIndex& pending, std::string& error,
    std::optional<NEVMBlockReject>& rejection)
{
    AssertLockHeld(cs_main);
    error.clear();
    rejection.reset();
    if (this != &m_chainman.ActiveChainstate() || pending.pprev == nullptr ||
        pending.pprev != m_chainman.ActiveTip()) {
        error = "nevm-live-recovery-not-active-extension";
        return false;
    }
    // SYSCOIN: Retain the real attempted identity before any fallible query.
    // Even a verified predecessor can be followed by a lost current-pair reply.
    m_nevm_pending_connect = pending.GetBlockHash();
    return RecoverNEVMPrefixThrough(*pending.pprev, &pending, error, rejection);
}

// SYSCOIN BEGIN: Known external effects and publication selection are distinct.
CBlockIndex* Chainstate::NEVMPendingConnectAttempt()
{
    AssertLockHeld(cs_main);
    if (!m_nevm_pending_connect || this != &m_chainman.ActiveChainstate()) return nullptr;
    CBlockIndex* pending{m_blockman.LookupBlockIndex(*m_nevm_pending_connect)};
    if (pending == nullptr || pending->pprev != m_chain.Tip() ||
        !(pending->nStatus & BLOCK_HAVE_DATA) ||
        (pending->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_TRANSACTIONS ||
        !pending->HaveNumChainTxs()) return nullptr;
    return pending;
}

CBlockIndex* Chainstate::NEVMPendingConnectCandidate()
{
    AssertLockHeld(cs_main);
    CBlockIndex* pending{NEVMPendingConnectAttempt()};
    if (pending == nullptr || !pending->IsValid(BLOCK_VALID_TRANSACTIONS) ||
        (pending->nStatus & BLOCK_CONFLICT_CHAINLOCK) ||
        !IsCurrentMostWorkBranch(*pending)) return nullptr;
    return pending;
}

bool Chainstate::CancelUnselectedNEVMPendingConnect(
    const CBlockIndex& pending, std::string& error)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_chainstate_mutex);
    const CBlockIndex* parent{m_chain.Tip()};
    const CBlockIndex* selected{FindMostWorkChain()};
    // SYSCOIN: Cancellation resolves only the known external child of this tip.
    // The preferred fork can diverge below it or win with fewer blocks; ordinary
    // activation independently authorizes and performs every active-chain undo.
    // A retired child can also be cancelled when the active parent remains
    // selected and there is no replacement branch to activate.
    const bool retired{(pending.nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) != 0};
    if (parent == nullptr || NEVMPendingConnectAttempt() != &pending ||
        selected == nullptr || (m_chain.Contains(selected) && !(retired && selected == parent)) ||
        selected->GetAncestor(pending.nHeight) == &pending) {
        error = "nevm-live-recovery-cancel-selection-changed";
        return false;
    }
    // The active recovery floor alone cannot protect an unpublished durable target.
    if (llmq::chainLocksHandler != nullptr) {
        const CBlockIndex* floor{nullptr};
        const CBlockIndex* target{nullptr};
        if (!llmq::chainLocksHandler->GetDurableFinalityRecoveryFloor(floor, target, error)) return false;
        if ((floor == nullptr) != (target == nullptr) ||
            (target && ((target->nHeight >= pending.nHeight &&
                         target->GetAncestor(pending.nHeight) == &pending) ||
                !llmq::IsDurableChainLockCandidateCompatible(
                    selected->nHeight, target->nHeight,
                    selected->nHeight >= target->nHeight && selected->GetAncestor(target->nHeight) == target,
                    target->nHeight >= selected->nHeight && target->GetAncestor(selected->nHeight) == selected)))) {
            error = "nevm-live-recovery-cancel-finality-conflict";
            return false;
        }
    }
    if (!m_chainman.CheckPQActivationHandoffDisconnect(pending, error)) return false;

    // ConnectBlock has not written Bitcoin undo or published local state yet.
    // Authenticate the stored commitment and reverse only its external MN diff.
    CBlock block;
    CNEVMHeader header;
    BlockValidationState state;
    bool mutated{false};
    if (!m_blockman.ReadBlockFromDisk(block, pending, /*load_auxiliary_data=*/false) ||
        block.GetHash() != pending.GetBlockHash() ||
        block.hashPrevBlock != parent->GetBlockHash() ||
        BlockMerkleRoot(block, &mutated) != pending.hashMerkleRoot || mutated ||
        !block.IsNEVM() || !GetNEVMData(state, block, header)) {
        error = "nevm-live-recovery-cancel-block-unavailable";
        return false;
    }
    CDeterministicMNListNEVMAddressDiff inverse_diff;
    if (pending.nHeight >= m_chainman.GetConsensus().DIP0003Height) {
        try {
            if (deterministicMNManager == nullptr) {
                error = "nevm-live-recovery-cancel-dmn-unavailable";
                return false;
            }
            const auto current{deterministicMNManager->GetListForBlock(&pending)};
            const auto previous{deterministicMNManager->GetListForBlock(parent)};
            if (current.IsNull() || current.GetHeight() != pending.nHeight ||
                current.GetBlockHash() != pending.GetBlockHash() ||
                (parent->nHeight >= m_chainman.GetConsensus().DIP0003Height &&
                 (previous.IsNull() || previous.GetHeight() != parent->nHeight ||
                  previous.GetBlockHash() != parent->GetBlockHash()))) {
                error = "nevm-live-recovery-cancel-dmn-mismatch";
                return false;
            }
            current.BuildNEVMAddressDiff(previous, inverse_diff);
        } catch (const std::exception& exception) {
            error = strprintf("nevm-live-recovery-cancel-dmn:%s", exception.what());
            return false;
        }
    }
    // The caller just flushed and proved this exact C endpoint under both locks.
    // Retain continuation on an unusable reply: the next tick may already see P.
    m_nevm_activation_continuation = true;
    if (m_chainman.m_interrupt) {
        error = "shutdown";
        return false;
    }
    GetMainSignals().NotifyNEVMBlockDisconnect(error, pending.GetBlockHash(), inverse_diff);
    if (!error.empty()) return false;
    uint64_t count{0};
    uint256 syscoin_hash;
    if (!FlushAndGetNEVMBlockInfo(count, syscoin_hash, error)) return false;
    const int64_t start{m_chainman.GetConsensus().nNEVMStartBlock};
    if (parent->nHeight < start ? (count != 0 || !syscoin_hash.IsNull()) :
        !DoesNEVMBlockInfoMatchSyscoinBlock(start, count, parent->nHeight,
                                           syscoin_hash, parent->GetBlockHash())) {
        error = "nevm-live-recovery-cancel-parent-mismatch";
        return false;
    }
    m_chainman.m_nevm_prefix_recovery_needed = false;
    return true;
}
// SYSCOIN END: The engine's reported identity alone cannot select a candidate.

bool Chainstate::RecoverNEVMPrefixThrough(
    const CBlockIndex& through, const CBlockIndex* pending, std::string& error,
    std::optional<NEVMBlockReject>& rejection)
{
    AssertLockHeld(cs_main);
    error.clear();
    rejection.reset();
    if (this != &m_chainman.ActiveChainstate() || !m_chain.Contains(&through)) {
        error = "nevm-live-recovery-prefix-mismatch";
        return false;
    }
    const int64_t start{m_chainman.GetConsensus().nNEVMStartBlock};
    if (!pending && through.nHeight < start &&
        !m_chainman.m_nevm_prefix_recovery_needed) return true;
    m_chainman.m_nevm_prefix_recovery_needed = true;
    if (m_chainman.m_interrupt) {
        error = "shutdown";
        return false;
    }
    uint64_t count{0};
    uint256 syscoin_hash;
    if (!FlushAndGetNEVMBlockInfo(count, syscoin_hash, error, &rejection)) return false;

    // A rollback can remove the whole NEVM suffix while recovery is pending.
    // Require a fresh empty applied pair before allowing the first template.
    if (!pending && through.nHeight < start) {
        if (count != 0 || !syscoin_hash.IsNull()) {
            error = "nevm-live-recovery-applied-pair-mismatch";
            return false;
        }
        if (&through == m_chainman.ActiveTip()) {
            m_chainman.m_nevm_prefix_recovery_needed = false;
        }
        return true;
    }

    if (start < 0 || start > (pending ? pending->nHeight : through.nHeight) ||
        count > static_cast<uint64_t>(std::numeric_limits<int64_t>::max() - start)) {
        error = "nevm-live-recovery-height-overflow";
        return false;
    }
    // A lost reply may have left the pending pair already committed. Let the
    // normal exact-pair retry verify it; no predecessor should be resent.
    if (pending && DoesNEVMBlockInfoMatchSyscoinBlock(
            start, count, pending->nHeight, syscoin_hash, pending->GetBlockHash())) {
        return true;
    }
    int64_t next_height{start + static_cast<int64_t>(count)};
    if (next_height > int64_t{through.nHeight} + 1 ||
        (count == 0 && !syscoin_hash.IsNull())) {
        error = "nevm-live-recovery-applied-pair-mismatch";
        return false;
    }
    if (count > 0) {
        const CBlockIndex* applied{
            through.GetAncestor(static_cast<int32_t>(next_height - 1))};
        if (applied == nullptr || !DoesNEVMBlockInfoMatchSyscoinBlock(
                start, count, applied->nHeight, syscoin_hash, applied->GetBlockHash())) {
            error = "nevm-live-recovery-applied-pair-mismatch";
            return false;
        }
    }

    // cs_main holds this accepted ancestry stable. Callers that mutate the
    // engine also retain activation exclusion. Bound each buffered batch and
    // check interruption per block. Resume from a verified applied pair, not ACKs.
    static constexpr int64_t REPLAY_BATCH_SIZE{64};
    while (next_height <= through.nHeight) {
        const int32_t last_height{static_cast<int32_t>(std::min<int64_t>(
            through.nHeight, next_height + REPLAY_BATCH_SIZE - 1))};
        for (; next_height <= last_height; ++next_height) {
            if (m_chainman.m_interrupt) {
                error = "shutdown";
                return false;
            }
            const CBlockIndex* index{
                through.GetAncestor(static_cast<int32_t>(next_height))};
            if (index == nullptr || m_chain[index->nHeight] != index) {
                error = "nevm-live-recovery-prefix-mismatch";
                return false;
            }
            CBlock block;
            PoDAMAPMemory poda;
            CDeterministicMNListNEVMAddressDiff nevm_diff;
            try {
                if (!ReadNEVMReplayInputs(m_blockman, *index, block, poda,
                                         nevm_diff, "nevm-live-recovery", error)) {
                    return false;
                }
                BlockValidationState replay_state;
                NEVMTxRootMap roots;
                if (!ConnectNEVMCommitment(
                        replay_state, roots, block, index, index->GetBlockHash(),
                        index->nHeight, /*fJustCheck=*/false, poda, nevm_diff,
                        /*btcc_prefix_authenticated=*/false,
                        NEVMNotificationContext::EXTERNAL_REPLAY, &rejection) ||
                    !replay_state.IsValid()) {
                    // Preserve the predecessor's identity for activation to
                    // reconcile after the pending child view is discarded.
                    error = strprintf("nevm-live-recovery-connect:%d:%s",
                                      index->nHeight, replay_state.ToString());
                    return false;
                }
            } catch (const std::exception& exception) {
                error = strprintf("nevm-live-recovery-input:%s", exception.what());
                return false;
            }
        }
        if (!FlushAndGetNEVMBlockInfo(count, syscoin_hash, error, &rejection)) return false;
        const CBlockIndex* applied{through.GetAncestor(last_height)};
        if (applied == nullptr || !DoesNEVMBlockInfoMatchSyscoinBlock(
                start, count, last_height, syscoin_hash, applied->GetBlockHash())) {
            error = "nevm-live-recovery-commit-pair-mismatch";
            return false;
        }
    }
    if (&through == m_chainman.ActiveTip()) {
        m_chainman.m_nevm_prefix_recovery_needed = false;
    }
    return true;
}

bool Chainstate::ReplayDeferredBTCCNEVM(
    int32_t through_height,
    const uint256& through_hash,
    const std::function<bool()>& finalize,
    bool& complete,
    std::string& error,
    const std::function<bool()>& revalidate,
    bool* more)
{
    AssertLockNotHeld(cs_main);
    AssertLockNotHeld(m_chainstate_mutex);
    {
        LOCK(m_chainstate_mutex);
        std::optional<NEVMBlockReject> rejection;
        if (ReplayDeferredBTCCNEVMLocked(through_height, through_hash, finalize,
                                        complete, error, rejection, revalidate, more)) {
            return true;
        }
        if (!rejection) return false;
        BlockValidationState state;
        if (!ReconcileRejectedNEVMBlock(state, *rejection)) {
            complete = false;
            error = "deferred-nevm-reconciliation:" + state.ToString();
            return false;
        }
    }
    // Invalidation has finished and released activation exclusion. Select a
    // known replacement, but retain the original replay marker: its exact
    // through_hash was not applied, and its finalizer must never run here.
    BlockValidationState state;
    complete = false;
    if (!ActivateBestChain(state)) {
        error = "deferred-nevm-replacement:" + state.ToString();
        return false;
    }
    error = "deferred-nevm-rejected-prefix-reconciled";
    return false;
}

bool Chainstate::ReplayDeferredBTCCNEVMLocked(
    int32_t through_height, const uint256& through_hash,
    const std::function<bool()>& finalize, bool& complete, std::string& error,
    std::optional<NEVMBlockReject>& rejection,
    const std::function<bool()>& revalidate,
    bool* more)
{
    AssertLockNotHeld(cs_main);
    AssertLockHeld(m_chainstate_mutex);
    rejection.reset();
    complete = false;
    if (more) *more = false; // SYSCOIN: No fast retry on errors or an already applied prefix.
    error.clear();
    if (!fNEVMConnection || through_height < 0 || through_hash.IsNull() ||
        !finalize) {
        error = "deferred-nevm-replay-invalid-request";
        return false;
    }

    // SYSCOIN: Process-local receipt verification may be revoked without
    // changing the endpoint hash. Recheck it after activation exclusion is
    // held and again at every external-send and durable-finalization boundary.
    const auto authorization_current =
        [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_chainstate_mutex) {
        if (!revalidate || revalidate()) return true;
        complete = false;
        rejection.reset();
        error = "deferred-nevm-replay-authorization-changed";
        return false;
    };
    {
        LOCK(cs_main);
        if (!authorization_current()) return false;
    }

    // SYSCOIN: Marker deletion is the commit point for deferred replay. Keep
    // the ActivateBestChain exclusion held through the exact-tip recheck and
    // engine durability and marker deletion so no newly connected block can
    // be skipped between those operations. The finalizer may take the marker
    // mutex, preserving m_chainstate_mutex -> cs_main -> marker lock order.
    const auto finalize_at_exact_tip =
        [&](uint64_t count, const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(m_chainstate_mutex) {
        if (!complete) return true;
        LOCK(cs_main);
        const CBlockIndex* active_tip{m_chainman.ActiveTip()};
        if (active_tip == nullptr || active_tip->nHeight != through_height ||
            active_tip->GetBlockHash() != through_hash) {
            complete = false;
            return true;
        }
        if (!authorization_current()) return false;
        // Ordinary flush/status proves only the live pair. Fence that exact
        // authenticated endpoint before either marker callback can release
        // replay inputs, including when an earlier attempt already applied it.
        if (!MakeNEVMPairDurable(m_chainman, count, hash)) {
            complete = false;
            error = "deferred-nevm-durability-unavailable";
            return false;
        }
        if (!authorization_current()) return false;
        if (!finalize()) {
            error = "deferred-nevm-replay-finalization-failed";
            return false;
        }
        return true;
    };

    uint64_t geth_count{0};
    uint256 geth_last_syscoin_hash;
    std::string state_string;
    if (!FlushAndGetNEVMBlockInfo(
            geth_count, geth_last_syscoin_hash, state_string, &rejection)) {
        error = "deferred-nevm-height-unavailable:" + state_string;
        return false;
    }

    const int64_t nevm_start{m_chainman.GetConsensus().nNEVMStartBlock};
    if (nevm_start < 0 ||
        geth_count > static_cast<uint64_t>(
            std::numeric_limits<int64_t>::max() - nevm_start)) {
        error = "deferred-nevm-height-overflow";
        return false;
    }
    const int64_t next_height{
        nevm_start + static_cast<int64_t>(geth_count)};
    if (next_height > static_cast<int64_t>(through_height) + 1) {
        error = "deferred-nevm-ahead-of-authenticated-prefix";
        return false;
    }
    if (geth_count == 0) {
        if (!geth_last_syscoin_hash.IsNull()) {
            error = "deferred-nevm-unexpected-genesis-syscoin-hash";
            return false;
        }
    } else {
        const int64_t last_applied_height{next_height - 1};
        if (last_applied_height < 0 ||
            last_applied_height > std::numeric_limits<uint32_t>::max()) {
            error = "deferred-nevm-last-syscoin-height-overflow";
            return false;
        }
        LOCK(cs_main);
        const CBlockIndex* applied_index{
            m_chainman.ActiveChain()[static_cast<int32_t>(last_applied_height)]};
        if (applied_index == nullptr ||
            !DoesNEVMBlockInfoMatchSyscoinBlock(
                nevm_start, geth_count,
                static_cast<uint32_t>(last_applied_height),
                geth_last_syscoin_hash, applied_index->GetBlockHash())) {
            error = "deferred-nevm-applied-syscoin-branch-mismatch";
            return false;
        }
    }
    if (next_height == static_cast<int64_t>(through_height) + 1) {
        {
            LOCK(cs_main);
            const CBlockIndex* index{m_chainman.ActiveChain()[through_height]};
            complete = index != nullptr && index->GetBlockHash() == through_hash;
        }
        if (!complete) {
            error = "deferred-nevm-prefix-reorged";
            return false;
        }
        return finalize_at_exact_tip(geth_count, geth_last_syscoin_hash);
    }

    // SYSCOIN: Bound scheduler work. Flush before reading the applied pair
    // and after sending each batch so progress is independent of Geth's IBD
    // buffer size, without trusting a local replay counter.
    static constexpr int32_t MAX_DEFERRED_NEVM_REPLAY_BATCH{64};
    const int32_t first_height{static_cast<int32_t>(std::max<int64_t>(
        next_height, nevm_start))};
    const int32_t last_height{static_cast<int32_t>(std::min<int64_t>(
        through_height,
        static_cast<int64_t>(first_height) +
            MAX_DEFERRED_NEVM_REPLAY_BATCH - 1))};

    for (int32_t height{first_height}; height <= last_height; ++height) {
        // SYSCOIN: Leave the durable marker for a fresh pair check on restart.
        if (m_chainman.m_interrupt) {
            error = "shutdown";
            return false;
        }
        CBlockIndex* index{nullptr};
        uint256 block_hash;
        CBlock block;
        CDeterministicMNListNEVMAddressDiff nevm_diff;
        {
            LOCK(cs_main);
            const CBlockIndex* through_index{
                m_chainman.ActiveChain()[through_height]};
            index = m_chainman.ActiveChain()[height];
            if (through_index == nullptr ||
                through_index->GetBlockHash() != through_hash ||
                index == nullptr || index->pprev == nullptr) {
                error = "deferred-nevm-prefix-reorged";
                return false;
            }

            block_hash = index->GetBlockHash();
        }

        PoDAMAPMemory poda;
        if (!ReadNEVMReplayInputs(m_blockman, *index, block, poda, nevm_diff,
                                 "deferred-nevm", error)) {
            return false;
        }

        // SYSCOIN: Revalidate the exact replay slot after disk/PoDA work. The
        // chainstate mutex prevents activation from changing it between this
        // check and the external notification.
        {
            LOCK(cs_main);
            const CBlockIndex* through_index{
                m_chainman.ActiveChain()[through_height]};
            const CBlockIndex* active_index{m_chainman.ActiveChain()[height]};
            if (through_index == nullptr ||
                through_index->GetBlockHash() != through_hash ||
                active_index != index || active_index->GetBlockHash() != block_hash) {
                error = "deferred-nevm-prefix-reorged";
                return false;
            }
            if (!authorization_current()) return false;
        }

        BlockValidationState state;
        NEVMTxRootMap roots;
        if (!ConnectNEVMCommitment(
                state, roots, block, index, block_hash,
                static_cast<uint32_t>(height), /*fJustCheck=*/false, poda,
                nevm_diff, /*btcc_prefix_authenticated=*/true,
                NEVMNotificationContext::LIVE, &rejection) ||
            !state.IsValid()) {
            error = strprintf("deferred-nevm-connect:%d:%s", height,
                              state.ToString());
            if (!rejection && !m_chainman.m_interrupt && state.IsError() &&
                state.GetRejectReason() == "nevm-connect-response-invalid-data") {
                // Earlier acknowledgements can still be buffered. Drain them
                // before proving this slot's continuity, preserving any earlier
                // typed rejection for the outer reconciliation wrapper.
                if (!FlushAndGetNEVMBlockInfo(
                        geth_count, geth_last_syscoin_hash, state_string,
                        &rejection)) {
                    error = "deferred-nevm-failed-prefix-unavailable:" + state_string;
                    return false;
                }
                LOCK(cs_main);
                if (!authorization_current()) return false;
                const CBlockIndex* through_index{
                    m_chainman.ActiveChain()[through_height]};
                if (this != &m_chainman.ActiveChainstate() ||
                    through_index == nullptr ||
                    through_index->GetBlockHash() != through_hash ||
                    m_chainman.ActiveChain()[height] != index) {
                    error = "deferred-nevm-prefix-reorged";
                    return false;
                }
                if (m_chainman.m_interrupt) return false;
                if (geth_count != static_cast<uint64_t>(int64_t{height} - nevm_start) ||
                    (geth_count == 0 ? !geth_last_syscoin_hash.IsNull()
                        : geth_last_syscoin_hash != index->pprev->GetBlockHash())) {
                    error = "deferred-nevm-failed-prefix-pair-mismatch";
                    return false;
                }
                BlockValidationState commitment_state;
                CNEVMHeader commitment;
                if (GetNEVMData(commitment_state, block, commitment) &&
                    HasCommittedNEVMContinuityMismatch(
                        m_blockman, block, *index, commitment, nevm_start)) {
                    rejection = NEVMBlockReject{commitment.nBlockHash, block_hash};
                }
            }
            return false;
        }
        if (pnevmdatadb) {
            LOCK(cs_main);
            pnevmdatadb->FlushDataToCache(poda, PoDAFlushSource::ConnectedBlock, m_chainman.ActiveTip());
        }
        // External replay must not replace a later canonical alias's roots.
    }

    // A successful send is not proof that Geth applied this prefix. Keep the
    // replay marker and its retained inputs until the exact pair is reported.
    if (!FlushAndGetNEVMBlockInfo(
            geth_count, geth_last_syscoin_hash, state_string, &rejection)) {
        error = "deferred-nevm-commit-unavailable:" + state_string;
        return false;
    }
    {
        LOCK(cs_main);
        const CBlockIndex* applied_index{
            m_chainman.ActiveChain()[last_height]};
        if (applied_index == nullptr ||
            !DoesNEVMBlockInfoMatchSyscoinBlock(
                nevm_start, geth_count,
                static_cast<uint32_t>(last_height),
                geth_last_syscoin_hash, applied_index->GetBlockHash())) {
            error = "deferred-nevm-commit-pair-mismatch";
            return false;
        }
    }
    complete = last_height == through_height;
    // SYSCOIN: Finalization can clear complete when a newer tip is selected.
    if (more) *more = !complete;
    return finalize_at_exact_tip(geth_count, geth_last_syscoin_hash);
}

bool Chainstate::RunWithStableActiveChain(
    const std::function<bool()>& callback)
{
    AssertLockNotHeld(cs_main);
    AssertLockNotHeld(m_chainstate_mutex);
    // SYSCOIN: ActivateBestChain uses this same outer lock. Holding it through
    // the final context recheck, block-index fsync, certificate fsync, and store
    // publication closes the best-work catch-up reorg race.
    LOCK(m_chainstate_mutex);
    return callback && callback();
}

std::optional<bool> IsNEVMBlockAppliedForDisconnect(
    int64_t nevm_start_height, uint64_t geth_count,
    uint32_t disconnect_height) noexcept
{
    if (nevm_start_height < 0 ||
        geth_count > static_cast<uint64_t>(
                         std::numeric_limits<int64_t>::max() -
                         nevm_start_height)) {
        return std::nullopt;
    }
    if (static_cast<int64_t>(disconnect_height) < nevm_start_height) {
        return false;
    }
    return static_cast<int64_t>(disconnect_height) <
           nevm_start_height + static_cast<int64_t>(geth_count);
}

bool DoesNEVMBlockInfoMatchSyscoinBlock(
    int64_t nevm_start_height, uint64_t geth_count,
    uint32_t expected_syscoin_height,
    const uint256& reported_syscoin_hash,
    const uint256& expected_syscoin_hash) noexcept
{
    if (nevm_start_height < 0 || geth_count == 0 ||
        reported_syscoin_hash.IsNull() || expected_syscoin_hash.IsNull() ||
        geth_count > static_cast<uint64_t>(
                         std::numeric_limits<int64_t>::max() -
                         nevm_start_height)) {
        return false;
    }
    const int64_t last_applied_height{
        nevm_start_height + static_cast<int64_t>(geth_count) - 1};
    return last_applied_height ==
               static_cast<int64_t>(expected_syscoin_height) &&
           reported_syscoin_hash == expected_syscoin_hash;
}

bool DisconnectNEVMCommitment(ChainstateManager& chainman, BlockValidationState& state, std::vector<uint256> &vecNEVMBlocks, const CBlock& block, const CBlockIndex& index, const uint32_t& nHeight, const uint256& nBlockHash, const CDeterministicMNListNEVMAddressDiff &diff, NEVMNotificationContext notification_context, const NEVMDisconnectPrefix* nevm_prefix) {
    CNEVMHeader evmBlock;
    if(!GetNEVMData(state, block, evmBlock)) {
        return false; // state filled by GetNEVMData
    }
    bool notify_external{
        fNEVMConnection &&
        notification_context !=
            NEVMNotificationContext::ALREADY_VALIDATED_COINS_RECOVERY &&
        !ShouldBypassExternalNEVMNotifyCalls(chainman, nHeight)};
    if (nevm_prefix != nullptr) {
        if (!nevm_prefix->ContainsUnapplied(index)) {
            return state.Error("nevm-disconnect-unapplied-prefix-mismatch");
        }
        notify_external = false;
    }
    // SYSCOIN: A durable BTCC pre-seal defers connect notifications from its
    // carrier onward. Flush any prefix queued by an interrupted replay before
    // deciding which blocks Geth actually applied. Asking it to remove a
    // never-sent block can wedge both chains. Pre-marker blocks retain the
    // normal unconditional path.
    if (notify_external && llmq::chainLocksHandler != nullptr &&
        llmq::chainLocksHandler->ShouldDeferBTCCNEVM(index)) {
        uint64_t geth_count{0};
        uint256 geth_last_syscoin_hash;
        std::string height_error;
        if (!FlushAndGetNEVMBlockInfo(
                geth_count, geth_last_syscoin_hash, height_error)) {
            return state.Error(
                "pq-btcc-nevm-disconnect-height-unavailable:" + height_error);
        }
        const int64_t nevm_start{chainman.GetConsensus().nNEVMStartBlock};
        const auto applied{IsNEVMBlockAppliedForDisconnect(
            nevm_start, geth_count, nHeight)};
        if (!applied) {
            return state.Error("pq-btcc-nevm-disconnect-height-overflow");
        }
        // SYSCOIN: Count alone cannot distinguish equal-height Syscoin forks.
        // Bind Geth's last applied pair to the exact ancestry being unwound
        // before deciding whether any external disconnect is safe.
        if (geth_count == 0) {
            if (!geth_last_syscoin_hash.IsNull()) {
                return state.Error(
                    "pq-btcc-nevm-disconnect-unexpected-zero-count-hash");
            }
        } else {
            const int64_t last_applied_height{
                nevm_start + static_cast<int64_t>(geth_count) - 1};
            if (last_applied_height < 0 ||
                last_applied_height > index.nHeight ||
                last_applied_height >
                    std::numeric_limits<uint32_t>::max()) {
                return state.Error(
                    "pq-btcc-nevm-disconnect-branch-height-mismatch");
            }
            const CBlockIndex* applied_index{
                index.GetAncestor(static_cast<int32_t>(last_applied_height))};
            if (applied_index == nullptr ||
                !DoesNEVMBlockInfoMatchSyscoinBlock(
                    nevm_start, geth_count,
                    static_cast<uint32_t>(last_applied_height),
                    geth_last_syscoin_hash,
                    applied_index->GetBlockHash())) {
                return state.Error(
                    "pq-btcc-nevm-disconnect-syscoin-branch-mismatch");
            }
        }
        notify_external = *applied;
    }
    if(notify_external) {
        if (chainman.m_interrupt) {
            return state.Error("shutdown");
        }
        std::string stateStr;
        GetMainSignals().NotifyNEVMBlockDisconnect(stateStr, nBlockHash, diff);
        if(!stateStr.empty()) {
            state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, stateStr);
        }
    }
    bool res = state.IsValid() || !fNEVMConnection;
    if(res) {
        vecNEVMBlocks.emplace_back(evmBlock.nBlockHash);
    }
    return res;
}
// SYSCOIN: Historical sidecars may already be pruned. Clone only when reattaching retained bytes.
bool FillNEVMData(CBlock& block)
{
    for (auto& tx : block.vtx) {
        if (!tx->IsNEVMData()) continue;
        const auto nOut = GetSyscoinDataOutput(*tx);
        if (nOut == -1) return false;
        if (!tx->vout[nOut].vchNEVMData.empty()) continue;

        const CNEVMData data{tx->vout[nOut].scriptPubKey};
        if (data.IsNull()) return false;
        std::vector<uint8_t> payload;
        if (pnevmdatablobdb->Read(data.vchVersionHash, payload) && !payload.empty()) {
            CMutableTransaction updated{*tx};
            updated.vout[nOut].vchNEVMData = std::move(payload);
            tx = MakeTransactionRef(std::move(updated));
        }
    }
    return true;
}
bool EraseMempoolNEVMData(const std::vector<uint8_t>& vchVersionHash, const uint256& txid) {
    if (pnevmdatadb && !vchVersionHash.empty()) {
        return pnevmdatadb->FlushMempoolErase(vchVersionHash, txid);
    }
    return true;
}
void ReleaseMempoolNEVMDataOwner(const std::vector<uint8_t>& vchVersionHash, const uint256& txid)
{
    if (pnevmdatadb && !vchVersionHash.empty()) pnevmdatadb->ReleaseMempoolOwner(vchVersionHash, txid);
}
class CBlobCheck
{
private:
    const CNEVMData* nevmData;
    std::atomic_bool* m_verifier_unavailable;
public:
    CBlobCheck(const CNEVMData& data, std::atomic_bool& unavailable) :
        nevmData(&data), m_verifier_unavailable(&unavailable) {}

    bool operator()() noexcept {
        if (!nevmData->vchNEVMData) {
            return false;
        }
        if (nevmData->nVersionHashType == NEVM_DATA_NATIVE_PROOF_VERSION_BYTE) {
            const auto result = CheckNativeReceipt(*nevmData->vchNEVMData, nevmData->vchVersionHash);
            if (result == NativeProofResult::UNAVAILABLE) m_verifier_unavailable->store(true);
            return result == NativeProofResult::VALID;
        }
        if (nevmData->vchVersionHash.size() != NEVM_DATA_LEGACY_VERSIONHASH_SIZE) {
            return false;
        }
        if (nevmData->nVersionHashType == NEVM_DATA_LEGACY_VERSION_BYTE) {
            return nevmData->vchVersionHash == dev::sha3(*nevmData->vchNEVMData).asBytes();
        }
        if (nevmData->nVersionHashType != NEVM_DATA_BLAKE2S_VERSION_BYTE) {
            return false;
        }
        const auto digest = dev::blake2s(dev::bytesConstRef(nevmData->vchNEVMData.get())).asBytes();
        return nevmData->vchVersionHash == digest;
    }
};
static CCheckQueue<CBlobCheck> blobcheckqueue(MAX_DATA_BLOBS);
static ProcessNEVMDataResult ProcessNEVMDataHelper(const std::vector<CNEVMData>& vecNevmDataPayload,
    int64_t nMedianTime, std::optional<int64_t> reference, PoDAMAPMemory& mapPoDA, bool legacy = true)
{
    const bool enforceHaveData = reference && nMedianTime >= *reference - NEVM_DATA_ENFORCE_TIME_HAVE_DATA;
    bool enforceNotHaveData{false};
    // A later publication can keep the same digest available on an old
    // carrier. After activation verify optional bytes at any age.
    if (legacy && reference && nMedianTime < *reference - NEVM_DATA_ENFORCE_TIME_NOT_HAVE_DATA && llmq::chainLocksHandler) {
        const auto* lock = llmq::chainLocksHandler->GetBestChainLockIndex();
        enforceNotHaveData = lock && lock->GetMedianTimePast() >= *reference - NEVM_DATA_ENFORCE_TIME_HAVE_DATA;
    }
    // SYSCOIN: Queue workers share only a boolean verdict. Keep the local error
    // separate for this batch and alive until the queue controller has joined.
    std::atomic_bool verifier_unavailable{false};
    CCheckQueueControl<CBlobCheck> control(&blobcheckqueue);
    std::vector<CBlobCheck> vChecks;
    for (const auto &nevmDataPayload : vecNevmDataPayload) {
        if (legacy && nevmDataPayload.nVersionHashType == NEVM_DATA_NATIVE_PROOF_VERSION_BYTE) {
            return ProcessNEVMDataResult::CONSENSUS_INVALID;
        }
        if (nevmDataPayload.vchNEVMData && nevmDataPayload.vchNEVMData->size() > MAX_NEVM_DATA_BLOB) {
            return ProcessNEVMDataResult::AUX_DATA_INVALID;
        }
        const bool have_data = nevmDataPayload.vchNEVMData && !nevmDataPayload.vchNEVMData->empty();
        if ((enforceHaveData && !have_data) || (enforceNotHaveData && have_data)) {
            LogPrint(BCLog::SYS, "PoDA presence mismatch: carrier MTP %d, reference %d, present %d\n",
                     nMedianTime, *reference, have_data);
            return ProcessNEVMDataResult::AUX_DATA_INVALID;
        }
        if (have_data) {
            vChecks.emplace_back(nevmDataPayload, verifier_unavailable);
        }
    }
    if(!vChecks.empty()) {
        // process new vector in batch checking the blobs
        BlockValidationState state;
        const auto time_1{SteadyClock::now()};
        const auto nSizeChecks = vChecks.size();
        control.Add(std::move(vChecks));
        if (!control.Wait()) {
            if (verifier_unavailable.load()) {
                LogPrintf("ProcessNEVMDataHelper: native proof verifier unavailable\n");
                return ProcessNEVMDataResult::VERIFIER_UNAVAILABLE;
            }
            LogPrint(BCLog::SYS, "ProcessNEVMDataHelper: Invalid blob(s)\n");
            return ProcessNEVMDataResult::AUX_DATA_INVALID;
        }
        const auto time_2{SteadyClock::now()};
        LogPrint(BCLog::BENCHMARK, "ProcessNEVMDataHelper: verified %d blobs in %.2fms (%.2fms/blob)\n", nSizeChecks, Ticks<MillisecondsDouble>(time_2 - time_1), Ticks<MillisecondsDouble>(time_2 - time_1) / nSizeChecks);
    }
    for (const auto &nevmDataPayload : vecNevmDataPayload) {
        mapPoDA.try_emplace(nevmDataPayload.vchVersionHash, MapPoDAPayloadMeta(nevmDataPayload, nMedianTime));
    }
    return ProcessNEVMDataResult::VALID;
}
static ProcessNEVMDataResult ExtractNEVMData(const CTransaction& tx, CNEVMData& payload)
{
    payload = CNEVMData(tx);
    if (payload.IsNull()) return ProcessNEVMDataResult::CONSENSUS_INVALID;

    const int data_output = GetSyscoinDataOutput(tx);
    for (size_t i = 0; i < tx.vout.size(); ++i) {
        // Only the selected commitment has a corresponding retained sidecar.
        if (i != static_cast<size_t>(data_output) && !tx.vout[i].vchNEVMData.empty()) {
            return ProcessNEVMDataResult::AUX_DATA_INVALID;
        }
    }
    return ProcessNEVMDataResult::VALID;
}

ProcessNEVMDataResult ProcessNEVMData(const ChainstateManager& chainman, const CBlock& block, const CBlockIndex& index,
                                      PoDAMAPMemory& mapPoDA, bool* missing_data, bool disk_replay)
{
    AssertLockHeld(cs_main);
    if (missing_data) *missing_data = false;
    std::vector<CNEVMData> vecNevmDataPayload;
    int nCountBlobs = 0;
    for (auto &tx : block.vtx) {
        if(tx->IsNEVMData()) {
            nCountBlobs++;
            if(nCountBlobs > MAX_DATA_BLOBS) {
                LogPrintf("ProcessNEVMData nCountBlobs > MAX_DATA_BLOBS, nCountBlobs: %d\n", nCountBlobs);
                return ProcessNEVMDataResult::CONSENSUS_INVALID;
            }
            CNEVMData nevmDataPayload;
            const auto result = ExtractNEVMData(*tx, nevmDataPayload);
            if (result != ProcessNEVMDataResult::VALID) return result;
            // Count the actual claims, not the digest-deduplicated cache.
            if (missing_data && (!nevmDataPayload.vchNEVMData || nevmDataPayload.vchNEVMData->empty())) {
                *missing_data = true;
            }
            vecNevmDataPayload.emplace_back(nevmDataPayload);
        }
    }
    if (vecNevmDataPayload.empty()) return ProcessNEVMDataResult::VALID;
    const auto mtp = index.GetMedianTimePast();
    if (index.nHeight < PoDAHistoryStart(chainman.GetConsensus())) {
        return ProcessNEVMDataHelper(vecNevmDataPayload, mtp,
            TicksSinceEpoch<std::chrono::seconds>(chainman.m_options.adjusted_time_callback()), mapPoDA);
    }

    // Sequential disk replay can lack the later headers. Check supplied
    // bytes here. Missing claims stay pending at connection, while crash
    // rollforward preserves the previously validated block's verdict.
    std::optional<int64_t> reference;
    if (!disk_replay) {
        // A stalled tip or a header on a competing fork cannot age out data.
        reference = PoDAReferenceMTP(chainman, index);
    }
    return ProcessNEVMDataHelper(vecNevmDataPayload, mtp, reference, mapPoDA, /*legacy=*/false);
}
ProcessNEVMDataResult ProcessNEVMData(const BlockManager& blockman, const CTransaction& tx, const int64_t &nMedianTime, const int64_t& nTimeNow, PoDAMAPMemory &mapPoDA, bool legacy) {
    if(!tx.IsNEVMData()) {
        return ProcessNEVMDataResult::VALID;
    }
    CNEVMData nevmDataPayload;
    const auto result = ExtractNEVMData(tx, nevmDataPayload);
    if (result != ProcessNEVMDataResult::VALID) return result;
    std::vector<CNEVMData> vecPayload{nevmDataPayload};
    return ProcessNEVMDataHelper(vecPayload, nMedianTime, nTimeNow, mapPoDA, legacy);
}
/** Undo the effects of this block (with given index) on the UTXO set represented by coins.
 *  When FAILED is returned, view is left in an indeterminate state. */
// SYSCOIN
DisconnectResult Chainstate::DisconnectBlock(const CBlock& block, const CBlockIndex* pindex, CCoinsViewCache& view, NEVMMintTxSet &setMintTxs, std::vector<uint256> &vecNEVMBlocks, std::vector<std::pair<uint256, uint32_t> > &vecTXIDPairs, bool bReverify, bool bReplay, bool bUpdateSpecialTxState, const NEVMDisconnectPrefix* nevm_prefix)
{
    AssertLockHeld(::cs_main);
    // SYSCOIN
    const auto& params = Params().GetConsensus();
    bool fClean = true;
    CDeterministicMNListNEVMAddressDiff diffNEVM;
    CBlockUndo blockUndo;
    if (!m_blockman.UndoReadFromDisk(blockUndo, *pindex)) {
        error("DisconnectBlock(): failure reading undo data");
        return DISCONNECT_FAILED;
    }

    if (blockUndo.vtxundo.size() + 1 != block.vtx.size()) {
        error("DisconnectBlock(): block and undo data inconsistent");
        return DISCONNECT_FAILED;
    }
    if (nevm_prefix != nullptr && !nevm_prefix->ContainsUnapplied(*pindex)) {
        return DISCONNECT_FAILED;
    }
    // SYSCOIN
    if (!UndoSpecialTxsInBlock(block, pindex, diffNEVM, bUpdateSpecialTxState)) {
        error("DisconnectBlock(): UndoSpecialTxsInBlock failed!\n");
        return DISCONNECT_FAILED;
    }

    // Ignore blocks that contain transactions which are 'overwritten' by later transactions,
    // unless those are already completely spent.
    // See https://github.com/bitcoin/bitcoin/issues/22596 for additional information.
    // Note: the blocks specified here are different than the ones used in ConnectBlock because DisconnectBlock
    // unwinds the blocks in reverse. As a result, the inconsistency is not discovered until the earlier
    // blocks with the duplicate coinbase transactions are disconnected.
    // SYSCOIN BEGIN: Do not apply Bitcoin's historical duplicate-coinbase
    // disconnect exceptions to the Syscoin chain; retain the original below.
    /*bool fEnforceBIP30 = !((pindex->nHeight==91722 && pindex->GetBlockHash() == uint256S("0x00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e")) ||
                           (pindex->nHeight==91812 && pindex->GetBlockHash() == uint256S("0x00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f")));*/
    // SYSCOIN END: Omit Bitcoin's historical disconnect exceptions.

    // undo transactions in reverse order
    for (int i = block.vtx.size() - 1; i >= 0; i--) {
        const CTransaction &tx = *(block.vtx[i]);
        // SYSCOIN
        const uint256 &hash = tx.GetHash();
        const bool is_coinbase = tx.IsCoinBase();
        // SYSCOIN BEGIN: Remove the Bitcoin-only exception predicate.
        // bool is_bip30_exception = (is_coinbase && !fEnforceBIP30);
        // SYSCOIN END: Remove the Bitcoin-only exception predicate.

        // Check that all outputs are available and match the outputs in the block itself
        // exactly.
        for (size_t o = 0; o < tx.vout.size(); o++) {
            if (!tx.vout[o].scriptPubKey.IsUnspendable()) {
                COutPoint out(hash, o);
                Coin coin;
                bool is_spent = view.SpendCoin(out, &coin);
                if (!is_spent || tx.vout[o] != coin.out || pindex->nHeight != coin.nHeight || is_coinbase != coin.fCoinBase) {
                    // SYSCOIN BEGIN: Record every mismatch without Bitcoin's
                    // historical exception guard, retained here as comments.
                    // if (!is_bip30_exception) {
                    fClean = false; // transaction output mismatch
                    // }
                    // SYSCOIN END: Record mismatches without the Bitcoin exception.
                }
            }
        }
        // SYSCOIN
		vecTXIDPairs.emplace_back(std::make_pair(hash, pindex->nHeight));
        // restore inputs
        if (i > 0) { // not coinbases
            CTxUndo &txundo = blockUndo.vtxundo[i-1];
            if (txundo.vprevout.size() != tx.vin.size()) {
                error("DisconnectBlock(): transaction and undo data inconsistent");
                return DISCONNECT_FAILED;
            }
            // SYSCOIN
            if(!DisconnectSyscoinTransaction(tx, setMintTxs)) {
                error("DisconnectBlock(): DisconnectSyscoinTransaction failed!\n");
                fClean = false;
            }

            for (unsigned int j = tx.vin.size(); j > 0;) {
                --j;
                const COutPoint& out = tx.vin[j].prevout;
                int res = ApplyTxInUndo(std::move(txundo.vprevout[j]), view, out);
                if (res == DISCONNECT_FAILED) return DISCONNECT_FAILED;
                fClean = fClean && res != DISCONNECT_UNCLEAN;
            }
            // At this point, all of txundo.vprevout should have been moved out.
        }
    }
    BlockValidationState state;
    bool bRegTestContext = !fRegTest || (fRegTest && fNEVMConnection);
    // SYSCOIN: pass the exact branch index so pre-seal disconnect symmetry can
    // distinguish deferred blocks from the Geth-applied prefix.
    const auto nevm_notification_context{bReplay
        ? NEVMNotificationContext::ALREADY_VALIDATED_COINS_RECOVERY
        : NEVMNotificationContext::LIVE};
    if(bRegTestContext && bReverify && pindex->nHeight >= params.nNEVMStartBlock && !DisconnectNEVMCommitment(m_chainman, state, vecNEVMBlocks, block, *pindex, pindex->nHeight, block.GetHash(), diffNEVM, nevm_notification_context, nevm_prefix)) {
        const std::string errStr = strprintf("DisconnectBlock(): NEVM block failed to disconnect: %s\n", state.ToString().c_str());
        error(errStr.c_str());
        return DISCONNECT_FAILED;
    }
    // move best block pointer to prevout block
    view.SetBestBlock(pindex->pprev->GetBlockHash());
    return fClean ? DISCONNECT_OK : DISCONNECT_UNCLEAN;
}

static CCheckQueue<CScriptCheck> scriptcheckqueue(128);

void StartScriptCheckWorkerThreads(int threads_num)
{
    scriptcheckqueue.StartWorkerThreads(threads_num);
    blobcheckqueue.StartWorkerThreads(threads_num);
}

void StopScriptCheckWorkerThreads()
{
    scriptcheckqueue.StopWorkerThreads();
    blobcheckqueue.StopWorkerThreads();
}

// SYSCOIN
bool GetBlockHash(ChainstateManager& chainman, uint256& hashRet, int nBlockHeight)
{
    LOCK(cs_main);
    if(chainman.ActiveTip() == nullptr) return false;
    if(nBlockHeight < -1 || nBlockHeight > chainman.ActiveHeight()) return false;
    if(nBlockHeight == -1) nBlockHeight = chainman.ActiveHeight();
    hashRet = chainman.ActiveChain()[nBlockHeight]->GetBlockHash();
    return true;
}
/**
 * Threshold condition checker that triggers when unknown versionbits are seen on the network.
 */
class WarningBitsConditionChecker : public AbstractThresholdConditionChecker
{
private:
    const ChainstateManager& m_chainman;
    int m_bit;

public:
    explicit WarningBitsConditionChecker(const ChainstateManager& chainman, int bit) : m_chainman{chainman}, m_bit(bit) {}

    int64_t BeginTime(const Consensus::Params& params) const override { return 0; }
    int64_t EndTime(const Consensus::Params& params) const override { return std::numeric_limits<int64_t>::max(); }
    int Period(const Consensus::Params& params) const override { return params.nMinerConfirmationWindow; }
    int Threshold(const Consensus::Params& params) const override { return params.nRuleChangeActivationThreshold; }

    bool Condition(const CBlockIndex* pindex, const Consensus::Params& params) const override
    {
        // SYSCOIN
        return m_bit != 19 && m_bit != 28 && m_bit != 7 && pindex->nHeight >= params.MinBIP9WarningHeight &&
               ((pindex->nVersion & VERSIONBITS_TOP_MASK) == VERSIONBITS_TOP_BITS) &&
               ((pindex->GetBaseVersion() >> m_bit) & 1) != 0 &&
               ((m_chainman.m_versionbitscache.ComputeBlockVersion(pindex->pprev, params) >> m_bit) & 1) == 0;
    }
};

static unsigned int GetBlockScriptFlags(const CBlockIndex& block_index, const ChainstateManager& chainman)
{
    const Consensus::Params& consensusparams = chainman.GetConsensus();

    // BIP16 didn't become active until Apr 1 2012 (on mainnet, and
    // retroactively applied to testnet)
    // However, only one historical block violated the P2SH rules (on both
    // mainnet and testnet).
    // Similarly, only one historical block violated the TAPROOT rules on
    // mainnet.
    // For simplicity, always leave P2SH+WITNESS+TAPROOT on except for the two
    // violating blocks.
    uint32_t flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};
    const auto it{consensusparams.script_flag_exceptions.find(*Assert(block_index.phashBlock))};
    if (it != consensusparams.script_flag_exceptions.end()) {
        flags = it->second;
    }

    // SYSCOIN: Native P2MR rules must protect every migrated collateral output from its first block.
    if (p2mr::IsActive(consensusparams.nPQPreparationHeight, block_index.nHeight)) {
        flags |= SCRIPT_VERIFY_P2MR;
        flags |= p2mr::PaymentVerificationFlagsAtHeight(consensusparams, block_index.nHeight);
    }

    // Enforce the DERSIG (BIP66) rule
    if (DeploymentActiveAt(block_index, chainman, Consensus::DEPLOYMENT_DERSIG)) {
        flags |= SCRIPT_VERIFY_DERSIG;
    }

    // Enforce CHECKLOCKTIMEVERIFY (BIP65)
    if (DeploymentActiveAt(block_index, chainman, Consensus::DEPLOYMENT_CLTV)) {
        flags |= SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
    }

    // Enforce CHECKSEQUENCEVERIFY (BIP112)
    if (DeploymentActiveAt(block_index, chainman, Consensus::DEPLOYMENT_CSV)) {
        flags |= SCRIPT_VERIFY_CHECKSEQUENCEVERIFY;
    }

    // Enforce BIP147 NULLDUMMY (activated simultaneously with segwit)
    if (DeploymentActiveAt(block_index, chainman, Consensus::DEPLOYMENT_SEGWIT)) {
        flags |= SCRIPT_VERIFY_NULLDUMMY;
    }

    return flags;
}


static SteadyClock::duration time_check{};
static SteadyClock::duration time_forks{};
static SteadyClock::duration time_connect{};
static SteadyClock::duration time_verify{};
static SteadyClock::duration time_undo{};
static SteadyClock::duration time_index{};
static SteadyClock::duration time_total{};
static int64_t num_blocks_total = 0;
// SYSCOIN: A captured legacy suffix was accepted under earlier contextual
// rules. Local chainstate replay must check the new rules at activation too.
static bool ContextualCheckBlock(const CBlock& block, BlockValidationState& state,
                                const ChainstateManager& chainman,
                                const CBlockIndex* pindexPrev)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);
// SYSCOIN
bool Chainstate::ConnectBlock(const CBlock& block, BlockValidationState& state, CBlockIndex* pindex,
                  CCoinsViewCache& view, bool fJustCheck, bool bReverify) {
    NEVMMintTxSet setMintTxs;
    NEVMTxRootMap mapNEVMTxRoots;
    PoDAMAPMemory mapPoDA;
    std::vector<std::pair<uint256, uint32_t> > vecTXIDPairs;
    return ConnectBlock(block, state, pindex, view, fJustCheck, setMintTxs, mapNEVMTxRoots, mapPoDA, vecTXIDPairs, bReverify);       
}
/** Apply the effects of this block (with given index) on the UTXO set represented by coins.
 *  Validity checks that depend on the UTXO set are also done; ConnectBlock()
 *  can fail if those validity checks fail (among other reasons). */
bool Chainstate::ConnectBlock(const CBlock& block, BlockValidationState& state, CBlockIndex* pindex,
                  CCoinsViewCache& view, bool fJustCheck, 
                  NEVMMintTxSet &setMintTxs, NEVMTxRootMap &mapNEVMTxRoots, PoDAMAPMemory &mapPoDA, std::vector<std::pair<uint256, uint32_t> > &vecTXIDPairs, bool bReverify, std::optional<NEVMBlockReject>* rejection, bool* live_nevm_acknowledged)
{
    if (rejection) rejection->reset();
    AssertLockHeld(cs_main);
    assert(pindex);

    if (!m_chainman.CheckPQLegacyUpgradeBranch(*pindex)) {
        return state.Error("Block is outside the validated legacy activation branch");
    }

    // NEVM roots belong to the active parent. A private verification view
    // at another parent cannot authenticate its PQ bridge payouts from this database.
    if (pindex->pprev != m_chainman.ActiveTip() &&
        p2mr::IsActive(m_chainman.GetConsensus().nPQActivationHeight, pindex->nHeight) &&
        std::any_of(block.vtx.begin(), block.vtx.end(),
                    [](const CTransactionRef& tx) { return IsSyscoinMintTx(tx->nVersion); })) {
        return state.Error("PQ bridge mint requires the active parent root view");
    }

    // SYSCOIN: Reject a local recovery alignment error before special-tx or
    // coins state can change. It does not make a competing block invalid.
    std::string startup_pair_error;
    if (!m_chainman.CheckNEVMStartupConnect(*pindex, startup_pair_error)) {
        return state.Error(startup_pair_error);
    }

    uint256 block_hash{block.GetHash()};
    assert(*pindex->phashBlock == block_hash);
    const bool parallel_script_checks{scriptcheckqueue.HasThreads()};

    const auto time_start{SteadyClock::now()};
    const CChainParams& params{m_chainman.GetParams()};

    // Revalidation may fail before scripts. Revoke the exact G attestation
    // before any such exit and restore it only after full connection succeeds.
    if (!fJustCheck && pindex->pqRecoveryRefreshWorkValidated) {
        pindex->pqRecoveryRefreshWorkValidated = false;
        m_chainman.NotePQProvenanceRevoked();
        m_blockman.m_dirty_blockindex.insert(pindex);
    }

    // Check it again in case a previous version let a bad block in
    // NOTE: We don't currently (re-)invoke ContextualCheckBlock() or
    // ContextualCheckBlockHeader() here. This means that if we add a new
    // consensus rule that is enforced in one of those two functions, then we
    // may have let in a block that violates the rule prior to updating the
    // software, and we would NOT be enforcing the rule here. Fully solving
    // upgrade from one software version to the next after a consensus rule
    // change is potentially tricky and issue-specific (see NeedsRedownload()
    // for one approach that was used for BIP 141 deployment).
    // Also, currently the rule against blocks more than 2 hours in the future
    // is enforced in ContextualCheckBlockHeader(); we wouldn't want to
    // re-enforce that rule here (at least until we make it impossible for
    // m_adjusted_time_callback() to go backward).
    if (!CheckBlock(block, state, params.GetConsensus(), !fJustCheck, !fJustCheck)) {
        if (state.GetResult() == BlockValidationResult::BLOCK_MUTATED) {
            // We don't write down blocks to disk if they may have been
            // corrupted, so this should be impossible unless we're having hardware
            // problems.
            return FatalError(m_chainman.GetNotifications(), state, "Corrupt block found indicating potential hardware failure; shutting down");
        }
        return error("%s: Consensus::CheckBlock: %s", __func__, state.ToString());
    }
    if (m_chainman.GetPQLegacyUpgrade() &&
        pindex->nHeight >= params.GetConsensus().nPQActivationHeight &&
        !ContextualCheckBlock(block, state, m_chainman, pindex->pprev)) {
        return error("%s: Legacy upgrade contextual checks: %s", __func__, state.ToString());
    }
    // SYSCOIN: Apply fork-specific AuxPoW and BTCPREV context at the Bitcoin
    // ConnectBlock boundary, including replay of previously indexed blocks.
    if (pindex->pprev && pindex->nHeight >= params.GetConsensus().nPQActivationHeight &&
        !CheckContextualAuxPow(block, state, params.GetConsensus(), pindex->pprev)) {
        return error("%s: Contextual AuxPoW check failed: %s", __func__, state.ToString());
    }
    if (!CheckDirectBlockNotAuxpowParent(block, state, pindex->nHeight, params.GetConsensus())) {
        return error("%s: CheckDirectBlockNotAuxpowParent: %s", __func__, state.ToString());
    }
    if (!CheckBTCPREVCommitment(block, state, pindex->nHeight,
                                params.GetConsensus())) {
        return error("%s: CheckBTCPREVCommitment: %s", __func__,
                     state.ToString());
    }
    std::optional<llmq::pq::ValidatedRecoveryRefreshWorkSample> recovery_work;
    if (!CheckRecoveryRefreshWorkCommitment(
            block, state, *pindex, params.GetConsensus(), &recovery_work)) {
        return error("%s: CheckRecoveryRefreshWorkCommitment: %s", __func__,
                     state.ToString());
    }

    // verify that the view's current state corresponds to the previous block
    uint256 hashPrevBlock = pindex->pprev == nullptr ? uint256() : pindex->pprev->GetBlockHash();
    assert(hashPrevBlock == view.GetBestBlock());
    num_blocks_total++;

    // Special case for the genesis block, skipping connection of its transactions
    // (its coinbase is unspendable)
    if (block_hash == params.GetConsensus().hashGenesisBlock) {
        if (!fJustCheck) {
            view.SetBestBlock(pindex->GetBlockHash());
        }
        return true;
    }

    const int poda_history_start{PoDAHistoryStart(params.GetConsensus())};
    const bool track_poda{pindex->nHeight >= poda_history_start};
    bool poda_unchecked{false};
    // Special-transaction processing mutates quorum and masternode caches.
    // Reject replaceable data before those effects so retry starts cleanly.
    if (pindex->nHeight >= params.GetConsensus().nPODAStartBlock) {
        bool missing_data{false};
        const bool importing = !fJustCheck && m_chainman.m_blockman.LoadingBlocks() &&
                               !m_chainman.HasCompletedInitialBlockDownload();
        const auto poda_result = ProcessNEVMData(m_chainman, block, *pindex, mapPoDA, &missing_data, importing);
        if (poda_result == ProcessNEVMDataResult::VERIFIER_UNAVAILABLE) return state.Error("native-verifier-unavailable");
        if (poda_result == ProcessNEVMDataResult::CONSENSUS_INVALID) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "poda-validation-failed");
        }
        if (poda_result == ProcessNEVMDataResult::AUX_DATA_INVALID) {
            return state.Invalid(BlockValidationResult::BLOCK_AUX_DATA_INVALID, "poda-aux-data-invalid");
        }
        if (track_poda && missing_data && !CheckMissingPoDA(m_chainman, *pindex, state, poda_unchecked)) {
            return false;
        }
    }

    // SYSCOIN: Both provenance bits attest the exact persisted accumulators.
    // Revalidation revokes them before touching branch-derived metadata and
    // restores them only at the fully successful tail of ConnectBlock.
    const auto revoke_btcc_index_provenance = [&]()
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        constexpr uint32_t provenance_mask{
            BLOCK_PQ_BTCC_INDEX_VALIDATED |
            BLOCK_PQ_RECEIPT_INDEX_VALIDATED};
        if (pindex->nStatus & provenance_mask) {
            m_chainman.NotePQProvenanceRevoked();
            pindex->nStatus = static_cast<BlockStatus>(
                pindex->nStatus & ~provenance_mask);
            m_blockman.m_dirty_blockindex.insert(pindex);
        }
    };
    if (!fJustCheck) revoke_btcc_index_provenance();

    // SYSCOIN: Persist K only for consensus-relevant candidates. A non-null
    // mismatch means the block-index record and retained block body disagree,
    // so never repair it by overwrite.
    if (!fJustCheck) {
        const auto& consensus = params.GetConsensus();
        const bool btcp_required = llmq::pq::IsBTCPREVCommitmentHeight(consensus, pindex->nHeight) &&
                                   block.auxpow;
        if (btcp_required) {
            const uint256& btcp_expected = block.auxpow->getParentPrevBlockHash();
            uint256 btcp{btcp_expected};
            if (!(pindex->m_btcp_prev_contextually_validated &&
                  pindex->m_btcp_prev_contextual_commitment ==
                      btcp_expected)) {
                if (!ExtractBTCPREVCommitment(block, btcp) ||
                    btcp != btcp_expected) {
                    return state.Error(
                        "btcp-prev-contextual-cache-inconsistent");
                }
            }
            if (!pindex->btcpPrevCommitment.IsNull() &&
                pindex->btcpPrevCommitment != btcp) {
                return state.Error(
                    "btcp-block-index-metadata-mismatch");
            }
            if (pindex->btcpPrevCommitment.IsNull()) {
                revoke_btcc_index_provenance();
                pindex->btcpPrevCommitment = btcp;
                m_blockman.m_dirty_blockindex.insert(pindex);
            }
        }
    }

    // SYSCOIN: A live non-null carrier needs its exact receipt certificate.
    // Historical sync may instead fsync a branch-local authentication marker
    // before compact replay: Core keeps validating the committed accumulator,
    // while NEVM delivery and public readiness wait for a covering certificate.
    // Canonical null carriers never introduce an off-chain dependency.
    bool btcc_receipt_state_changed{false};
    if (!ConnectBTCCReceiptState(
            m_chainman, block, *pindex, state,
            &btcc_receipt_state_changed,
            /*require_live_certificate=*/true,
            /*allow_historical_preseal=*/!fJustCheck)) {
        return error("%s: ConnectBTCCReceiptState: %s", __func__,
                     state.ToString());
    }
    if (!fJustCheck && btcc_receipt_state_changed) {
        revoke_btcc_index_provenance();
        m_blockman.m_dirty_blockindex.insert(pindex);
    }

    bool payment_audit_state_changed{false};
    std::optional<AppliedPaymentAuditArchiveReference>
        payment_audit_archive_reference;
    if (!ConnectPaymentAuditReceiptState(
            m_chainman, block, *pindex, state, fJustCheck,
            /*allow_historical_preseal=*/!fJustCheck,
            &payment_audit_state_changed,
            &payment_audit_archive_reference)) {
        return error("%s: ConnectPaymentAuditReceiptState: %s", __func__,
                     state.ToString());
    }
    if (!fJustCheck && payment_audit_state_changed) {
        revoke_btcc_index_provenance();
        m_blockman.m_dirty_blockindex.insert(pindex);
    }

    bool fScriptChecks = true;
    if (!m_chainman.AssumedValidBlock().IsNull()) {
        // We've been configured with the hash of a block which has been externally verified to have a valid history.
        // A suitable default value is included with the software and updated from time to time.  Because validity
        //  relative to a piece of software is an objective fact these defaults can be easily reviewed.
        // This setting doesn't force the selection of any particular chain but makes validating some faster by
        //  effectively caching the result of part of the verification.
        BlockMap::const_iterator it{m_blockman.m_block_index.find(m_chainman.AssumedValidBlock())};
        if (it != m_blockman.m_block_index.end()) {
            if (it->second.GetAncestor(pindex->nHeight) == pindex &&
                m_chainman.m_best_header->GetAncestor(pindex->nHeight) == pindex &&
                m_chainman.m_best_header->nChainWork >= m_chainman.MinimumChainWork()) {
                // This block is a member of the assumed verified chain and an ancestor of the best header.
                // Script verification is skipped when connecting blocks under the
                // assumevalid block. Assuming the assumevalid block is valid this
                // is safe because block merkle hashes are still computed and checked,
                // Of course, if an assumed valid block is invalid due to false scriptSigs
                // this optimization would allow an invalid chain to be accepted.
                // The equivalent time check discourages hash power from extorting the network via DOS attack
                //  into accepting an invalid block through telling users they must manually set assumevalid.
                //  Requiring a software change or burying the invalid block, regardless of the setting, makes
                //  it hard to hide the implication of the demand.  This also avoids having release candidates
                //  that are hardly doing any signature verification at all in testing without having to
                //  artificially set the default assumed verified block further back.
                // The test against the minimum chain work prevents the skipping when denied access to any chain at
                //  least as good as the expected chain.
                // SYSCOIN
                int64_t timeForWork = 1209600;
                if(fRegTest)
                    timeForWork /= 10;
                fScriptChecks = (GetBlockProofEquivalentTime(*m_chainman.m_best_header, *pindex, *m_chainman.m_best_header, params.GetConsensus()) <= timeForWork);
            }
        }
    }

    const auto time_1{SteadyClock::now()};
    time_check += time_1 - time_start;
    LogPrint(BCLog::BENCHMARK, "    - Sanity checks: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_1 - time_start),
             Ticks<SecondsDouble>(time_check),
             Ticks<MillisecondsDouble>(time_check) / num_blocks_total);

    // Do not allow blocks that contain transactions which 'overwrite' older transactions,
    // unless those are already completely spent.
    // If such overwrites are allowed, coinbases and transactions depending upon those
    // can be duplicated to remove the ability to spend the first instance -- even after
    // being sent to another address.
    // See BIP30, CVE-2012-1909, and http://r6.ca/blog/20120206T005236Z.html for more information.
    // This rule was originally applied to all blocks with a timestamp after March 15, 2012, 0:00 UTC.
    // Now that the whole chain is irreversibly beyond that time it is applied to all blocks except the
    // two in the chain that violate it. This prevents exploiting the issue against nodes during their
    // initial block download.
    // SYSCOIN BEGIN: Omit Bitcoin's historical BIP30 repeat exceptions.
    // Bitcoin 26.0rc3 original: bool fEnforceBIP30 = !IsBIP30Repeat(*pindex);
    // The older inlined Bitcoin form is retained below for merge context.
    // bool fEnforceBIP30 = !((pindex->nHeight==91842 && pindex->GetBlockHash() == uint256S("0x00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec")) ||
                           // (pindex->nHeight==91880 && pindex->GetBlockHash() == uint256S("0x00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721")));
    // SYSCOIN END: Omit Bitcoin's historical BIP30 repeat exceptions.

    // Once BIP34 activated it was not possible to create new duplicate coinbases and thus other than starting
    // with the 2 existing duplicate coinbase pairs, not possible to create overwriting txs.  But by the
    // time BIP34 activated, in each of the existing pairs the duplicate coinbase had overwritten the first
    // before the first had been spent.  Since those coinbases are sufficiently buried it's no longer possible to create further
    // duplicate transactions descending from the known pairs either.
    // If we're on the known chain at height greater than where BIP34 activated, we can save the db accesses needed for the BIP30 check.

    // BIP34 requires that a block at height X (block X) has its coinbase
    // scriptSig start with a CScriptNum of X (indicated height X).  The above
    // logic of no longer requiring BIP30 once BIP34 activates is flawed in the
    // case that there is a block X before the BIP34 height of 227,931 which has
    // an indicated height Y where Y is greater than X.  The coinbase for block
    // X would also be a valid coinbase for block Y, which could be a BIP30
    // violation.  An exhaustive search of all mainnet coinbases before the
    // BIP34 height which have an indicated height greater than the block height
    // reveals many occurrences. The 3 lowest indicated heights found are
    // 209,921, 490,897, and 1,983,702 and thus coinbases for blocks at these 3
    // heights would be the first opportunity for BIP30 to be violated.

    // The search reveals a great many blocks which have an indicated height
    // greater than 1,983,702, so we simply remove the optimization to skip
    // BIP30 checking for blocks at height 1,983,702 or higher.  Before we reach
    // that block in another 25 years or so, we should take advantage of a
    // future consensus change to do a new and improved version of BIP34 that
    // will actually prevent ever creating any duplicate coinbases in the
    // future.
    // SYSCOIN BEGIN: Omit Bitcoin's chain-specific BIP30 optimization limit.
    // static constexpr int BIP34_IMPLIES_BIP30_LIMIT = 1983702;
    // SYSCOIN END: Omit the Bitcoin BIP30 optimization limit.

    // There is no potential to create a duplicate coinbase at block 209,921
    // because this is still before the BIP34 height and so explicit BIP30
    // checking is still active.

    // The final case is block 176,684 which has an indicated height of
    // 490,897. Unfortunately, this issue was not discovered until about 2 weeks
    // before block 490,897 so there was not much opportunity to address this
    // case other than to carefully analyze it and determine it would not be a
    // problem. Block 490,897 was, in fact, mined with a different coinbase than
    // block 176,684, but it is important to note that even if it hadn't been or
    // is remined on an alternate fork with a duplicate coinbase, we would still
    // not run into a BIP30 violation.  This is because the coinbase for 176,684
    // is spent in block 185,956 in transaction
    // d4f7fbbf92f4a3014a230b2dc70b8058d02eb36ac06b4a0736d9d60eaa9e8781.  This
    // spending transaction can't be duplicated because it also spends coinbase
    // 0328dd85c331237f18e781d692c92de57649529bd5edf1d01036daea32ffde29.  This
    // coinbase has an indicated height of over 4.2 billion, and wouldn't be
    // duplicatable until that height, and it's currently impossible to create a
    // chain that long. Nevertheless we may wish to consider a future soft fork
    // which retroactively prevents block 490,897 from creating a duplicate
    // coinbase. The two historical BIP30 violations often provide a confusing
    // edge case when manipulating the UTXO and it would be simpler not to have
    // another edge case to deal with.

    // testnet3 has no blocks before the BIP34 height with indicated heights
    // post BIP34 before approximately height 486,000,000. After block
    // 1,983,702 testnet3 starts doing unnecessary BIP30 checking again.
    assert(pindex->pprev);
    // SYSCOIN BEGIN: Omit Bitcoin's BIP34-based shortcut; retain its original
    // code here because Syscoin runs the collision loop below unconditionally.
    // CBlockIndex* pindexBIP34height = pindex->pprev->GetAncestor(params.GetConsensus().BIP34Height);
    //Only continue to enforce if we're below BIP34 activation height or the block hash at that height doesn't correspond.
    // fEnforceBIP30 = fEnforceBIP30 && (!pindexBIP34height || !(pindexBIP34height->GetBlockHash() == params.GetConsensus().BIP34Hash));
    // SYSCOIN END: Omit Bitcoin's BIP34-based shortcut.

    // TODO: Remove BIP30 checking from block height 1,983,702 on, once we have a
    // consensus change that ensures coinbases at those heights cannot
    // duplicate earlier coinbases.
    // SYSCOIN BEGIN: Modify Bitcoin's guarded BIP30 collision loop to run
    // unconditionally; preserve the removed guard and closing brace as comments.
    // if (fEnforceBIP30 || pindex->nHeight >= BIP34_IMPLIES_BIP30_LIMIT) {
        for (const auto& tx : block.vtx) {
            for (size_t o = 0; o < tx->vout.size(); o++) {
                if (view.HaveCoin(COutPoint(tx->GetHash(), o))) {
                    LogPrintf("ERROR: ConnectBlock(): tried to overwrite transaction\n");
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-BIP30");
                }
            }
        }
    //}
    // SYSCOIN END: Run the inherited BIP30 collision loop unconditionally.

    // Enforce BIP68 (sequence locks)
    int nLockTimeFlags = 0;
    if (DeploymentActiveAt(*pindex, m_chainman, Consensus::DEPLOYMENT_CSV)) {
        nLockTimeFlags |= LOCKTIME_VERIFY_SEQUENCE;
    }

    // Get the script flags for this block
    unsigned int flags{GetBlockScriptFlags(*pindex, m_chainman)};

    const auto time_2{SteadyClock::now()};
    time_forks += time_2 - time_1;
    LogPrint(BCLog::BENCHMARK, "    - Fork checks: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_2 - time_1),
             Ticks<SecondsDouble>(time_forks),
             Ticks<MillisecondsDouble>(time_forks) / num_blocks_total);

    CBlockUndo blockundo;

    // SYSCOIN: Preserve queue ownership, but allocate sighash data only where scripts can run.
    const bool use_script_queue{fScriptChecks && parallel_script_checks};
    const bool fNexusContext = pindex->nHeight >= params.GetConsensus().nNexusStartBlock || fRegTest;
    fScriptChecks = fScriptChecks && fNexusContext;

    // Precomputed transaction data pointers must not be invalidated
    // until after `control` has run the script checks (potentially
    // in multiple threads). Preallocate the vector size so a new allocation
    // doesn't invalidate pointers into the vector, and keep txsdata in scope
    // for as long as `control`.
    std::vector<PrecomputedTransactionData> txsdata(fScriptChecks ? block.vtx.size() : 0);
    CCheckQueueControl<CScriptCheck> control(use_script_queue ? &scriptcheckqueue : nullptr);

    std::vector<int> prevheights;
    CAmount nFees = 0;
    int nInputs = 0;
    int64_t nSigOpsCost = 0;
    blockundo.vtxundo.reserve(block.vtx.size() - 1);
    std::string connect_error;
    CDeterministicMNListNEVMAddressDiff diff;
    // MUST process special txes before updating UTXO to ensure consistency between mempool and block processing
    if (!ProcessSpecialTxsInBlock(m_chainman, block, pindex, state, diff, view,
                                  fJustCheck, fScriptChecks,
                                  m_chainman.IsInitialBlockDownload(),
                                  SpecialTxValidationContext::NORMAL)) {
        LogPrintf("ERROR: %s: ProcessSpecialTxsInBlock for block %s failed with %s\n", __func__,
                     pindex->GetBlockHash().ToString().c_str(), state.ToString().c_str());
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, state.ToString());
    }
    if (fNexusContext && (!(block.vtx[0]->nVersion <= CTransaction::CURRENT_VERSION || 
        block.vtx[0]->nVersion == SYSCOIN_TX_VERSION_MN_QUORUM_COMMITMENT))) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-version", 
                            strprintf("Coinbase transaction must be standard or explicitly allowed MN versions: %d", block.vtx[0]->nVersion));
    }

    for (unsigned int i = 0; i < block.vtx.size(); i++)
    {
        if (!state.IsValid()) break;
        const CTransaction &tx = *(block.vtx[i]);

        nInputs += tx.vin.size();
        // SYSCOIN
        const uint256& txHash = tx.GetHash();
        vecTXIDPairs.emplace_back(txHash, pindex->nHeight);
        if (!tx.IsCoinBase())
        {
            TxValidationState tx_state;
            CAmount txfee = 0;
            // SYSCOIN
            CAssetsMap mapAssetIn;
            CAssetsMap mapAssetOut;
            if (!Consensus::CheckTxInputs(tx, tx_state, view, pindex->nHeight, txfee, mapAssetIn, mapAssetOut, params.GetConsensus())) {
                // Any transaction validation failure in ConnectBlock is a block consensus failure
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                            tx_state.GetRejectReason(), tx_state.GetDebugMessage());
                connect_error = strprintf("%s: Consensus::CheckTxInputs: %s, %s", __func__, tx.GetHash().ToString(), state.ToString());
                break;
            }
            // SYSCOIN
            TxValidationState tx_statesys;
            // Keep block-local reservations even in TestBlockValidity's check-only mode.
            if (!CheckSyscoinInputs(params.GetConsensus(), tx, txHash, tx_statesys, (uint32_t)pindex->nHeight, fJustCheck, setMintTxs, mapAssetIn, mapAssetOut)){
                // SYSCOIN: Storage errors must not retire a valid block candidate.
                if (tx_statesys.IsError()) {
                    FatalError(m_chainman.GetNotifications(), state,
                               strprintf("System error while checking Syscoin inputs: %s", tx_statesys.ToString()));
                } else {
                    state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                  tx_statesys.GetRejectReason(), tx_statesys.GetDebugMessage());
                }
                connect_error = strprintf("%s: Consensus::CheckSyscoinInputs: %s, %s", __func__, tx.GetHash().ToString(), state.ToString());
                break;
            }
            
            nFees += txfee;
            if (!MoneyRange(nFees)) {
                LogPrintf("ERROR: %s: accumulated fee in the block out of range.\n", __func__);
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-accumulated-fee-outofrange");
                break;
            }

            // Check that transaction is BIP68 final
            // BIP68 lock checks (as opposed to nLockTime checks) must
            // be in ConnectBlock because they require the UTXO set
            prevheights.resize(tx.vin.size());
            for (size_t j = 0; j < tx.vin.size(); j++) {
                // SYSCOIN: BIP68 ignores the coin height for a disabled relative lock.
                const auto& in{tx.vin[j]};
                prevheights[j] = (in.nSequence & CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG) ? 0 : view.AccessCoin(in.prevout).nHeight;
            }

            if (!SequenceLocks(tx, nLockTimeFlags, prevheights, *pindex)) {
                LogPrintf("ERROR: %s: contains a non-BIP68-final transaction\n", __func__);
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-nonfinal");
                break;
            }
        }

        // GetTransactionSigOpCost counts 3 types of sigops:
        // * legacy (always)
        // * p2sh (when P2SH enabled in flags and excludes coinbase)
        // * witness (when witness enabled in flags and excludes coinbase)
        nSigOpsCost += GetTransactionSigOpCost(tx, view, flags);
        if (nSigOpsCost > MAX_BLOCK_SIGOPS_COST) {
            LogPrintf("ERROR: ConnectBlock(): too many sigops\n");
            state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-sigops");
            break;
        }

        if (!tx.IsCoinBase())
        {
            std::vector<CScriptCheck> vChecks;
            bool fCacheResults = fJustCheck; /* Don't cache results if we're actually connecting blocks (still consult the cache, though) */
            TxValidationState tx_state;
            if (fScriptChecks && !CheckInputScripts(tx, tx_state, view, flags, fCacheResults, fCacheResults, txsdata[i], parallel_script_checks ? &vChecks : nullptr)) {
                // Any transaction validation failure in ConnectBlock is a block consensus failure
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                              tx_state.GetRejectReason(), tx_state.GetDebugMessage());
                connect_error = strprintf("ConnectBlock(): CheckInputScripts on %s failed with %s",
                    tx.GetHash().ToString(), state.ToString());
                break;
            }
            control.Add(std::move(vChecks));
        }
        CTxUndo undoDummy;
        if (i > 0) {
            blockundo.vtxundo.emplace_back();
        }
        UpdateCoins(tx, view, i == 0 ? undoDummy : blockundo.vtxundo.back(), pindex->nHeight);
    }
    const auto time_3{SteadyClock::now()};
    time_connect += time_3 - time_2;
    LogPrint(BCLog::BENCHMARK, "      - Connect %u transactions: %.2fms (%.3fms/tx, %.3fms/txin) [%.2fs (%.2fms/blk)]\n", (unsigned)block.vtx.size(),
             Ticks<MillisecondsDouble>(time_3 - time_2), Ticks<MillisecondsDouble>(time_3 - time_2) / block.vtx.size(),
             nInputs <= 1 ? 0 : Ticks<MillisecondsDouble>(time_3 - time_2) / (nInputs - 1),
             Ticks<SecondsDouble>(time_connect),
             Ticks<MillisecondsDouble>(time_connect) / num_blocks_total);


    if (!control.Wait()){
        LogPrintf("ERROR: %s: CheckQueue failed\n", __func__);
        if (state.IsValid()) {
            state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "block-validation-failed");
        }
    }
    if (!state.IsValid()) {
        if (!connect_error.empty()) {
            return error("%s", connect_error);
        }
        return false;
    }
    // SYSCOIN BEGIN: Validate masternode/superblock payments and connect the NEVM commitment.
    bool exact_superblock_validation{false};
    if(fNexusContext) {
        const CAmount blockReward = GetBlockSubsidy(pindex->nHeight, params.GetConsensus());
        CAmount nMNSeniorityRet = 0;
        CAmount nMNFloorDiffRet = 0;
        MasternodePaymentStatus payment_status;
        std::vector<bool> matched_payment_outputs;
        // A ChainLock may provide the historical fallback only for strict
        // ancestors. The ChainLocked block itself must pass exact governance
        // validation.
        const auto best_chainlock = llmq::chainLocksHandler
            ? llmq::chainLocksHandler->GetBestChainLock()
            : nullptr;
        const bool check_superblock = !best_chainlock ||
                                      best_chainlock->statement.height <= pindex->nHeight;
        if (check_superblock && masternodeSync.IsSynced() &&
            AreSuperblocksEnabled() &&
            CSuperblock::IsValidBlockHeight(pindex->nHeight)) {
            if (governance == nullptr || pindex->pprev == nullptr) {
                return state.Error("governance-state-unavailable");
            }
            if (!HasValidatedSuperblockPayments(block, *pindex) &&
                !governance->IsReadyForTip(pindex->pprev) &&
                !governance->RevalidatePQGovernance(*pindex->pprev)) {
                return state.Error("governance-state-unavailable");
            }
        }
        // detect MN was paid properly, accounting for seniority which is added to subsidy
        if (!IsBlockPayeeValid(m_chain, *block.vtx[0], pindex->nHeight, blockReward, nFees, nMNSeniorityRet, nMNFloorDiffRet, &matched_payment_outputs, &payment_status)) {
            if (payment_status == MasternodePaymentStatus::UNAVAILABLE) {
                return state.Error("failed-pq-payment-eligibility-state");
            }
            LogPrintf("ERROR: ConnectBlock(): couldn't find masternode or superblock payments\n");
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-payee");
        }

        std::string strError;
        bool governance_state_available{true};
        // add seniority to reward when checking for limit
        const bool block_value_valid{IsBlockValueValid(
            block, pindex,
            GetBlockPaymentValueLimit(payment_status, blockReward, nFees,
                                      nMNSeniorityRet, nMNFloorDiffRet),
            strError, fJustCheck, check_superblock,
            &exact_superblock_validation, &matched_payment_outputs,
            &governance_state_available)};
        // Legacy enforcement exceptions must not attest a failed payment
        // check as an exact decision that a later reconnect may reuse.
        exact_superblock_validation &= block_value_valid;
        if (!block_value_valid && !governance_state_available) {
            LogPrintf("ERROR: ConnectBlock(): %s\n", strError);
            return state.Error("governance-state-unavailable");
        }
        if (!block_value_valid && (fRegTest || pindex->nHeight >= params.GetConsensus().DIP0003EnforcementHeight)) {
            LogPrintf("ERROR: ConnectBlock(): %s\n", strError);
            // hack for feature_signet.py to pass which uses bitcoin blocks signed by the signet witness
            if(!fSigNet || pindex->nHeight > 100) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-amount");
            }
        }
        if (pindex->pprev && pindex->phashBlock && llmq::chainLocksHandler->HasConflictingChainLock(pindex->nHeight, pindex->GetBlockHash())) {
            return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK, "bad-chainlock");
        }
    }

    const bool bRegTestContext = !fRegTest || (fRegTest && fNEVMConnection);
    if (bRegTestContext && bReverify && pindex->nHeight >= params.GetConsensus().nNEVMStartBlock) {
        if (!ConnectNEVMCommitment(state, mapNEVMTxRoots, block, pindex, block_hash, (uint32_t)pindex->nHeight, fJustCheck, mapPoDA, diff, false, NEVMNotificationContext::LIVE, rejection, live_nevm_acknowledged)) {
            return error("%s: ConnectNEVMCommitment failed with %s", __func__, state.ToString());
        }
        // Helper may return true while leaving state invalid (managed geth shutdown path).
        if (!state.IsValid()) {
            return false;
        }
    }
    // SYSCOIN END: Validate fork payments and connect the NEVM commitment.
    const auto time_4{SteadyClock::now()};
    time_verify += time_4 - time_2;
    LogPrint(BCLog::BENCHMARK, "    - Verify %u txins: %.2fms (%.3fms/txin) [%.2fs (%.2fms/blk)]\n", nInputs - 1,
             Ticks<MillisecondsDouble>(time_4 - time_2),
             nInputs <= 1 ? 0 : Ticks<MillisecondsDouble>(time_4 - time_2) / (nInputs - 1),
             Ticks<SecondsDouble>(time_verify),
             Ticks<MillisecondsDouble>(time_verify) / num_blocks_total);
    if (fJustCheck)
        return true;

    // SYSCOIN: Pin the exact verified payment witness before block durability
    // can make its receipt state authoritative.
    if (!PinAppliedPaymentAuditArchiveReference(
            payment_audit_archive_reference, state)) {
        return false;
    }

    if (!m_blockman.WriteUndoDataForBlock(blockundo, state, *pindex)) {
        return false;
    }

    if (exact_superblock_validation) {
        pindex->nStatus |= BLOCK_GOVERNANCE_VALIDATED;
        m_blockman.m_dirty_blockindex.insert(pindex);
    }

    const auto time_5{SteadyClock::now()};
    time_undo += time_5 - time_4;
    LogPrint(BCLog::BENCHMARK, "    - Write undo data: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_5 - time_4),
             Ticks<SecondsDouble>(time_undo),
             Ticks<MillisecondsDouble>(time_undo) / num_blocks_total);

    if (!pindex->IsValid(BLOCK_VALID_SCRIPTS)) {
        pindex->RaiseValidity(BLOCK_VALID_SCRIPTS);
        m_blockman.m_dirty_blockindex.insert(pindex);
    }

    if (SetIndexedRecoveryRefreshWork(*pindex, recovery_work)) {
        m_blockman.m_dirty_blockindex.insert(pindex);
    }
    if (recovery_work && fScriptChecks && pindex->IsValid(BLOCK_VALID_SCRIPTS) &&
        !pindex->IsAssumedValid()) {
        pindex->pqRecoveryRefreshWorkValidated = true;
        m_blockman.m_dirty_blockindex.insert(pindex);
    }

    // SYSCOIN: BLOCK_VALID_SCRIPTS alone can come from assumevalid or an
    // assumeutxo snapshot. Record the independently reconstructible receipt
    // provenance only after this invocation actually checked scripts and
    // completed the special-transaction and receipt-state paths above.
    const bool receipt_index_validated{
        fScriptChecks && !pindex->IsAssumedValid() &&
        IndexedBTCCReceiptState(pindex).IsStructurallyValid() &&
        IndexedPaymentAuditReceiptState(pindex).IsStructurallyValid() &&
        !pindex->pqPaymentProbationStateHash.IsNull()};
    if (receipt_index_validated &&
        !(pindex->nStatus & BLOCK_PQ_RECEIPT_INDEX_VALIDATED)) {
        pindex->nStatus |= BLOCK_PQ_RECEIPT_INDEX_VALIDATED;
        m_blockman.m_dirty_blockindex.insert(pindex);
    }

    // The stronger bit remains exact-governance provenance for live finality.
    const bool exact_governance_validated{
        !CSuperblock::IsValidBlockHeight(pindex->nHeight) ||
        (pindex->nStatus & BLOCK_GOVERNANCE_VALIDATED)};
    if (receipt_index_validated && exact_governance_validated &&
        !(pindex->nStatus & BLOCK_PQ_BTCC_INDEX_VALIDATED)) {
        pindex->nStatus |= BLOCK_PQ_BTCC_INDEX_VALIDATED;
        m_blockman.m_dirty_blockindex.insert(pindex);
    }

    // Persist the local PoDA verdict only at the successful ConnectBlock
    // tail, never for an admitted side branch or a template check.
    if (track_poda) {
        constexpr uint32_t transient_poda_flags{BLOCK_PODA_CARRIER | BLOCK_PODA_UNCHECKED};
        pindex->nStatus &= ~transient_poda_flags;
        pindex->nStatus |= BLOCK_PODA_INDEXED;
        if (!mapPoDA.empty()) pindex->nStatus |= BLOCK_PODA_CARRIER;
        if (poda_unchecked) {
            pindex->nStatus |= BLOCK_PODA_UNCHECKED;
            LogPrint(BCLog::SYS, "PoDA pending at height %d, block %s\n", pindex->nHeight, pindex->GetBlockHash().ToString());
        }
        pindex->UpdatePoDAHistory(poda_history_start);
        m_blockman.m_dirty_blockindex.insert(pindex);
    }

    // add this block to the view's block chain
    view.SetBestBlock(pindex->GetBlockHash());
    const auto time_6{SteadyClock::now()};
    time_index += time_6 - time_5;
    LogPrint(BCLog::BENCHMARK, "    - Index writing: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_6 - time_5),
             Ticks<SecondsDouble>(time_index),
             Ticks<MillisecondsDouble>(time_index) / num_blocks_total);
    TRACE6(validation, block_connected,
        block_hash.data(),
        pindex->nHeight,
        block.vtx.size(),
        nInputs,
        nSigOpsCost,
        time_5 - time_start // in microseconds (µs)
    );

    return true;
}

CoinsCacheSizeState Chainstate::GetCoinsCacheSizeState()
{
    return this->GetCoinsCacheSizeState(
        m_coinstip_cache_size_bytes,
        m_mempool ? m_mempool->m_max_size_bytes : 0);
}

CoinsCacheSizeState Chainstate::GetCoinsCacheSizeState(
    size_t max_coins_cache_size_bytes,
    size_t max_mempool_size_bytes)
{
    const int64_t nMempoolUsage = m_mempool ? m_mempool->DynamicMemoryUsage() : 0;
    int64_t cacheSize = CoinsTip().DynamicMemoryUsage();
    if (pnevmtxrootsdb) cacheSize += pnevmtxrootsdb->GetRootUndoMemoryUsage();
    int64_t nTotalSpace =
        max_coins_cache_size_bytes + std::max<int64_t>(int64_t(max_mempool_size_bytes) - nMempoolUsage, 0);

    //! No need to periodic flush if at least this much space still available.
    static constexpr int64_t MAX_BLOCK_COINSDB_USAGE_BYTES = 10 * 1024 * 1024;  // 10MB
    int64_t large_threshold =
        std::max((9 * nTotalSpace) / 10, nTotalSpace - MAX_BLOCK_COINSDB_USAGE_BYTES);

    if (cacheSize > nTotalSpace) {
        LogPrintf("Cache size (%s) exceeds total space (%s)\n", cacheSize, nTotalSpace);
        return CoinsCacheSizeState::CRITICAL;
    } else if (cacheSize > large_threshold) {
        return CoinsCacheSizeState::LARGE;
    }
    return CoinsCacheSizeState::OK;
}

// SYSCOIN BEGIN: Fence selected NEVM replay inputs before pruning.
// A normal Geth connect acknowledgement can leave only an in-memory applied
// prefix. Before removing its replay inputs, authenticate and durably fence an
// active endpoint that includes every selected active-chain NEVM block.
static std::optional<int> GetNEVMPruneHeight(
    ChainstateManager& chainman, const std::set<int>& files)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    const auto* tip{chainman.ActiveTip()};
    const int64_t start{chainman.GetConsensus().nNEVMStartBlock};
    if (tip == nullptr || tip->nHeight < start) return std::nullopt;

    // File heights include side branches. Use them only to bound this scan;
    // require actual active-chain bodies before contacting the engine.
    unsigned int highest_file_height{0};
    unsigned int lowest_file_height{std::numeric_limits<unsigned int>::max()};
    for (const int file : files) {
        const auto* info{chainman.m_blockman.GetBlockFileInfo(file)};
        lowest_file_height = std::min(lowest_file_height,
            info->nHeightFirst);
        highest_file_height = std::max(highest_file_height,
            info->nHeightLast);
    }
    const int64_t first_height{std::max<int64_t>(start, lowest_file_height)};
    const auto* required{tip->GetAncestor(
        static_cast<int>(std::min<int64_t>(tip->nHeight, highest_file_height)))};
    while (required && required->nHeight >= first_height &&
           (!(required->nStatus & BLOCK_HAVE_DATA) || !files.count(required->nFile))) {
        required = required->pprev;
    }
    if (required == nullptr || required->nHeight < first_height) return std::nullopt;
    return required->nHeight;
}

static bool MakeNEVMPruneInputsDurable(
    ChainstateManager& chainman, int required_height, std::string& error)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    const int64_t start{chainman.GetConsensus().nNEVMStartBlock};

    // Offline Core operation remains available, but cannot discard the inputs
    // needed to recover a subsequently reattached execution engine.
    if (!fNEVMConnection || chainman.m_interrupt) {
        error = "nevm-prune-engine-unavailable";
        return false;
    }
    uint64_t count{0};
    uint256 hash;
    std::optional<NEVMBlockReject> rejection;
    if (!FlushAndGetNEVMBlockInfo(count, hash, error, &rejection)) {
        chainman.RequestNEVMBlockProductionRecovery(rejection);
        return false;
    }
    if (!MatchesNEVMActivePrefix(start, count, hash, chainman.ActiveTip())) {
        chainman.RequestNEVMBlockProductionRecovery(std::nullopt);
        error = "nevm-prune-applied-branch-mismatch";
        return false;
    }
    if (count < static_cast<uint64_t>(int64_t{chainman.ActiveHeight()} - start + 1)) {
        chainman.RequestNEVMBlockProductionRecovery(std::nullopt);
    }
    if (count < static_cast<uint64_t>(int64_t{required_height} - start + 1)) {
        error = "nevm-prune-applied-prefix-behind";
        return false;
    }
    if (!MakeNEVMPairDurable(chainman, count, hash)) {
        error = "nevm-prune-durability-unavailable";
        return false;
    }
    return true;
}
// SYSCOIN END: Fence selected NEVM replay inputs before pruning.

bool Chainstate::FlushStateToDisk(
    BlockValidationState &state,
    FlushStateMode mode,
    int nManualPruneHeight)
{
    LOCK(cs_main);
    assert(this->CanFlushToDisk());
    std::set<int> setFilesToPrune;
    bool full_flush_completed = false;
    // SYSCOIN: Report manual prune failures after independently required flushing.
    std::optional<std::string> deferred_prune_error;

    const size_t coins_count = CoinsTip().GetCacheSize();
    const size_t coins_mem_usage = CoinsTip().DynamicMemoryUsage();
    try {
    {
        bool fFlushForPrune = false;
        bool fDoFullFlush = false;

        CoinsCacheSizeState cache_state = GetCoinsCacheSizeState();
        // SYSCOIN: Release only the block-file lock around the engine barrier.
        WAIT_LOCK(m_blockman.cs_LastBlockFile, blockfile_lock);
        // SYSCOIN: Track selected NEVM inputs and preserve automatic retry intent.
        std::optional<int> nevm_prune_height;
        const bool previous_prune_request{m_blockman.m_check_for_pruning};
        // SYSCOIN: A recent engine failure delays only automatic file selection; it
        // must not rescan an archive on each tick or suppress required flushing.
        if (m_blockman.IsPruneMode() && (m_blockman.m_check_for_pruning || nManualPruneHeight > 0) && !fReindex &&
            (nManualPruneHeight > 0 || m_chainman.m_nevm_prune_retry_after == SteadyClock::time_point{} ||
             SteadyClock::now() >= m_chainman.m_nevm_prune_retry_after)) {
            // make sure we don't prune above any of the prune locks bestblocks
            // pruning is height-based
            int last_prune{m_chain.Height()}; // last height we can prune
            std::optional<std::string> limiting_lock; // prune lock that actually was the limiting factor, only used for logging

            for (const auto& prune_lock : m_blockman.m_prune_locks) {
                if (prune_lock.second.height_first == std::numeric_limits<int>::max()) continue;
                // Remove the buffer and one additional block here to get actual height that is outside of the buffer
                const int lock_height{prune_lock.second.height_first - PRUNE_LOCK_BUFFER - 1};
                last_prune = std::max(1, std::min(last_prune, lock_height));
                if (last_prune == lock_height) {
                    limiting_lock = prune_lock.first;
                }
            }

            // Block relay reads the carrier before it can fetch the sidecar
            // from the separate DB. Keep this fence independent of Geth's.
            if (const auto* tip = m_chain.Tip(); tip && tip->m_last_poda_carrier) {
                const auto* boundary = llmq::chainLocksHandler
                    ? llmq::chainLocksHandler->GetPoDARetentionBoundary() : nullptr;
                const int poda_limit{tip->LimitPoDACarrierPruning(
                    boundary, PoDAHistoryStart(m_chainman.GetConsensus()), last_prune)};
                if (poda_limit < last_prune) {
                    last_prune = poda_limit;
                    limiting_lock = "poda-carrier-retention";
                }
            }
            if (limiting_lock) {
                LogPrint(BCLog::PRUNE, "%s limited pruning to height %d\n", limiting_lock.value(), last_prune);
            }

            if (nManualPruneHeight > 0) {
                LOG_TIME_MILLIS_WITH_CATEGORY("find files to prune (manual)", BCLog::BENCHMARK);

                m_blockman.FindFilesToPruneManual(
                    setFilesToPrune,
                    std::min(last_prune, nManualPruneHeight),
                    *this, m_chainman);
            } else {
                LOG_TIME_MILLIS_WITH_CATEGORY("find files to prune", BCLog::BENCHMARK);

                m_blockman.FindFilesToPrune(setFilesToPrune, last_prune, *this, m_chainman);
            }
            // SYSCOIN BEGIN: Defer unsafe pruning without suppressing ordinary flushes.
            // ConnectTip flushes its coins view before publishing m_chain's
            // new tip. Wait for that publication before binding a pruning
            // fence to the active branch; the normal post-activation flush
            // will retry with the same retained files.
            bool defer_pruning{!setFilesToPrune.empty() && m_chain.Tip() &&
                CoinsTip().GetBestBlock() != m_chain.Tip()->GetBlockHash()};
            if (!defer_pruning && !setFilesToPrune.empty()) {
                nevm_prune_height = GetNEVMPruneHeight(m_chainman, setFilesToPrune);
                if (nevm_prune_height) {
                    // Known unavailability and a recent failed attempt do not
                    // justify forcing another full coins flush. Ordinary cache
                    // pressure, periodic work and explicit ALWAYS still apply.
                    const bool unavailable{!fNEVMConnection || m_chainman.m_interrupt};
                    defer_pruning = unavailable;
                    if (unavailable) {
                        // Bound selector work too while an offline engine
                        // leaves the same files eligible on every mempool tick.
                        m_chainman.m_nevm_prune_retry_after =
                            SteadyClock::now() + std::chrono::seconds{5};
                        if (nManualPruneHeight > 0) {
                            deferred_prune_error = "nevm-prune-engine-unavailable";
                        }
                    }
                }
            }
            if (defer_pruning) {
                setFilesToPrune.clear();
                m_blockman.m_check_for_pruning = true;
            }
            if (!setFilesToPrune.empty()) {
                fFlushForPrune = true;
                m_blockman.m_check_for_pruning = true;
                // SYSCOIN BEGIN: Publish Bitcoin's pruned flag after the coins barrier below.
                // if (!m_blockman.m_have_pruned) {
                //     m_blockman.m_block_tree_db->WriteFlag("prunedblockfiles", true);
                //     m_blockman.m_have_pruned = true;
                // }
                // SYSCOIN END: Publish Bitcoin's pruned flag after the coins barrier below.
            }
            else if (!defer_pruning && nManualPruneHeight <= 0) m_blockman.m_check_for_pruning = false;
            // SYSCOIN END: Defer unsafe pruning without suppressing ordinary flushes.
        }
        const auto nNow{SteadyClock::now()};
        // Avoid writing/flushing immediately after startup.
        if (m_last_write == decltype(m_last_write){}) {
            m_last_write = nNow;
        }
        if (m_last_flush == decltype(m_last_flush){}) {
            m_last_flush = nNow;
        }
        // The cache is large and we're within 10% and 10 MiB of the limit, but we have time now (not in the middle of a block processing).
        bool fCacheLarge = mode == FlushStateMode::PERIODIC && cache_state >= CoinsCacheSizeState::LARGE;
        // The cache is over the limit, we have to write now.
        bool fCacheCritical = mode == FlushStateMode::IF_NEEDED && cache_state >= CoinsCacheSizeState::CRITICAL;
        // It's been a while since we wrote the block index to disk. Do this frequently, so we don't need to redownload after a crash.
        bool fPeriodicWrite = mode == FlushStateMode::PERIODIC && nNow > m_last_write + DATABASE_WRITE_INTERVAL;
        // It's been very long since we flushed the cache. Do this infrequently, to optimize cache usage.
        bool fPeriodicFlush = mode == FlushStateMode::PERIODIC && nNow > m_last_flush + DATABASE_FLUSH_INTERVAL;
        const bool in_ibd = m_chainman.IsInitialBlockDownload();
        const bool dip3_active = m_chain.Height() >= Params().GetConsensus().DIP0003Height;
        const bool dmn_window_init_needed =
            mode == FlushStateMode::PERIODIC &&
            !in_ibd &&
            dip3_active &&
            deterministicMNManager &&
            !deterministicMNManager->HasPersistentWindow();
        // SYSCOIN BEGIN: Retryable bounded DMN maintenance scheduling.
        const bool dmn_maintenance_retry_requested =
            deterministicMNManager &&
            deterministicMNManager->
                AuxiliaryHistoryMaintenanceRetryRequested();
        const uint64_t dmn_maintenance_request_generation{
            deterministicMNManager
                ? deterministicMNManager->
                      AuxiliaryHistoryMaintenanceRequestGeneration()
                : 0};
        const uint256 dmn_maintenance_retry_tip{
            m_chain.Tip() ? m_chain.Tip()->GetBlockHash() : uint256{}};
        const bool dmn_maintenance_retry_needed =
            mode == FlushStateMode::PERIODIC &&
            !in_ibd &&
            dip3_active &&
            dmn_maintenance_retry_requested &&
            (m_last_dmn_maintenance_retry_tip !=
                 dmn_maintenance_retry_tip ||
             m_last_dmn_maintenance_retry_generation !=
                 dmn_maintenance_request_generation);
        // SYSCOIN END: Retryable bounded DMN maintenance scheduling.
        // Combine all conditions that result in a full cache flush.
        fDoFullFlush = (mode == FlushStateMode::ALWAYS) || fCacheLarge || fCacheCritical || fPeriodicFlush || fFlushForPrune;
        // Write blocks and block index to disk.
        // SYSCOIN: A pending bounded DMN pass also requires this metadata write path.
        if (fDoFullFlush || fPeriodicWrite || dmn_window_init_needed ||
            dmn_maintenance_retry_needed) {
            // Ensure we can write block index
            if (!CheckDiskSpace(m_blockman.m_opts.blocks_dir)) {
                return FatalError(m_chainman.GetNotifications(), state, "Disk space is too low!", _("Disk space is too low!"));
            }
            {
                LOG_TIME_MILLIS_WITH_CATEGORY("write block and undo data to disk", BCLog::BENCHMARK);

                // SYSCOIN: Never publish block-index metadata after its
                // backing block or undo flat-file flush failed.
                if (!m_blockman.FlushChainstateBlockFile(m_chain.Height())) {
                    return FatalError(
                        m_chainman.GetNotifications(), state,
                        "Failed to flush block and undo files");
                }
            }

            // Then update all block file information (which may refer to block and undo files).
            {
                LOG_TIME_MILLIS_WITH_CATEGORY("write block index to disk", BCLog::BENCHMARK);

                if (!m_blockman.WriteBlockIndexDB()) {
                    return FatalError(m_chainman.GetNotifications(), state, "Failed to write to block index database");
                }
            }
            // SYSCOIN BEGIN: Move Bitcoin's unlink step after durable coins and pruning indexes.
            // Finally remove any pruned files
            // if (fFlushForPrune) {
            //     LOG_TIME_MILLIS_WITH_CATEGORY("unlink pruned files", BCLog::BENCHMARK);
            //     m_blockman.UnlinkPrunedFiles(setFilesToPrune);
            // }
            // SYSCOIN END: Move Bitcoin's unlink step after durable coins and pruning indexes.
            // SYSCOIN
            const bool sys_sync_flush = mode == FlushStateMode::ALWAYS;
            // SYSCOIN: Initialization can fail before a tip exists. Its height
            // and expiry clock must not be inferred from an empty chain.
            const CBlockIndex* auxiliary_tip{m_chain.Tip()};
            if (pnevmdatadb && auxiliary_tip &&
                !pnevmdatadb->FlushCacheToDisk(
                    auxiliary_tip->GetMedianTimePast(), sys_sync_flush,
                    /*allow_legacy_testnet_expiry=*/m_chain.Height() <
                        PoDAHistoryStart(m_chainman.GetConsensus()))) {
                return FatalError(m_chainman.GetNotifications(), state, "Failed to commit PoDA");
            }
            if (pblockindexdb && auxiliary_tip &&
                !pblockindexdb->FlushCacheToDisk(static_cast<uint32_t>(auxiliary_tip->nHeight), /*CHUNK_ITEMS=*/100000, sys_sync_flush)) {
                return FatalError(m_chainman.GetNotifications(), state, "Failed to commit to block index db");
            }
            // SYSCOIN: The root cache can reach disk on a metadata-only
            // flush while coins still name an older block. Persist its source
            // branch first so startup can reconcile the whole surplus suffix.
            // This store is shared with background AssumeUTXO validation;
            // its roots belong to the active branch, not the background tip.
            if (pnevmtxrootsdb) {
                auto& active{m_chainman.ActiveChainstate()};
                const auto root_tip{active.CoinsTip().GetBestBlock()};
                if ((!fRegTest || fNEVMConnection) && !root_tip.IsNull()) {
                    const auto* root_index{m_blockman.LookupBlockIndex(root_tip)};
                    NEVMRootUndo undo;
                    // SYSCOIN: The initial barrier covers this cursor unless
                    // the active coins endpoint selects another blockfile type.
                    if (!root_index ||
                        (root_index->nHeight >= m_chainman.GetConsensus().nNEVMStartBlock &&
                         !ReadNEVMRootUndo(*root_index, undo)) ||
                        (m_blockman.BlockfileTypeForHeight(root_index->nHeight) !=
                             m_blockman.BlockfileTypeForHeight(m_chain.Height()) &&
                         !m_blockman.FlushChainstateBlockFile(root_index->nHeight)) ||
                        !pnevmtxrootsdb->RecordPublishedTip(root_tip)) {
                        return FatalError(m_chainman.GetNotifications(), state,
                                          "Failed to persist NEVM root publication branch");
                    }
                }
                // A full coins flush may survive independently of older
                // asynchronous root writes. Its canonical roots must already
                // be durable even when T and the recovered coins tip match.
                if (!pnevmtxrootsdb->FlushCacheToDisk(/*CHUNK_ITEMS=*/100000,
                                                    /*fSync=*/fDoFullFlush || sys_sync_flush) ||
                    (fDoFullFlush && !pnevmtxrootsdb->Sync())) {
                    return FatalError(m_chainman.GetNotifications(), state, "Failed to commit to nevm tx roots db");
                }
            }
            // SYSCOIN: nevmminttx is flushed with the full UTXO flush below (write-ahead
            // of CoinsTip), not on ordinary periodic metadata writes.
            // SYSCOIN BEGIN: Recovery-aware deterministic-MN maintenance.
            const bool force_dmn_maintenance =
                deterministicMNManager &&
                (mode == FlushStateMode::ALWAYS ||
                 (mode == FlushStateMode::PERIODIC && !in_ibd));
            if (force_dmn_maintenance) {
                if (mode == FlushStateMode::PERIODIC) {
                    LogPrint(BCLog::SYS, "%s: requesting periodic DMN EvoDB maintenance at height %d\n", __func__, m_chain.Height());
                }
                // SYSCOIN: A visible BEST/HEADS marker can still be in an
                // asynchronous WAL. Make prior publications durable before
                // shared DMN/PQ maintenance can discard their predecessors.
                // Sync only the DB: publishing the current coins cache here
                // would precede its auxiliary-state barriers below.
                for (Chainstate* chainstate : m_chainman.GetAllForPersistence()) {
                    if (!chainstate->CoinsDB().Sync()) {
                        return FatalError(
                            m_chainman.GetNotifications(), state,
                            "Failed to sync coins before deterministic masternode maintenance");
                    }
                }
                std::string recovery_error;
                const auto all_recovery_indexes{
                    m_chainman.GetAllRecoveryBlockIndexes(recovery_error)};
                if (!all_recovery_indexes) {
                    return FatalError(
                        m_chainman.GetNotifications(), state,
                        strprintf("Invalid chainstate recovery markers during "
                                  "DMN maintenance: %s",
                                  recovery_error));
                }
                // Maintenance precedes this chainstate's CoinsTip flush, but
                // the shared DB must remain recoverable across both markers
                // of every active or cleanup-pending AssumeUTXO chainstate.
                // A pre-DIP3 marker has no DMN snapshot to retain, but still
                // vetoes destructive auxiliary GC until replay reaches DIP3.
                if (!deterministicMNManager->FlushCacheToDisk(
                        force_dmn_maintenance, sys_sync_flush,
                        *all_recovery_indexes)) {
                    return FatalError(m_chainman.GetNotifications(), state, "Failed to commit DMN DB");
                }
                if (dmn_maintenance_retry_requested) {
                    m_last_dmn_maintenance_retry_tip =
                        dmn_maintenance_retry_tip;
                    m_last_dmn_maintenance_retry_generation =
                        dmn_maintenance_request_generation;
                }
            }
            // SYSCOIN END: Recovery-aware deterministic-MN maintenance.
            // SYSCOIN: Cached budgets and earlier asynchronous budget writes
            // must precede every full coins flush, including cache pressure.
            if (governance && !governance->FlushCacheToDisk(fDoFullFlush || sys_sync_flush)) {
                return FatalError(m_chainman.GetNotifications(), state, "Failed to commit governance DB");
            }
            m_last_write = nNow;
        }
        // Flush best chain related state. This can only be done if the blocks / block index write was also done.
        if (fDoFullFlush && !CoinsTip().GetBestBlock().IsNull()) {
            LOG_TIME_MILLIS_WITH_CATEGORY(strprintf("write coins cache to disk (%d coins, %.2fkB)",
                coins_count, coins_mem_usage / 1000), BCLog::BENCHMARK);

            // Typical Coin structures on disk are around 48 bytes in size.
            // Pushing a new one to the database can cause it to be written
            // twice (once in the log, and once in the tables). This is already
            // an overestimation, as most will delete an existing entry or
            // overwrite one. Still, use a conservative safety factor of 2.
            if (!CheckDiskSpace(m_chainman.m_options.datadir, 48 * 2 * 2 * CoinsTip().GetCacheSize())) {
                return FatalError(m_chainman.GetNotifications(), state, "Disk space is too low!", _("Disk space is too low!"));
            }
            // SYSCOIN: Persist mint-replay additions before making minted UTXO durable.
            // Extra markers after a crash are fail-closed;
            if (pnevmtxmintdb &&
                !pnevmtxmintdb->FlushCacheToDisk(/*CHUNK_ITEMS=*/256, /*fSync=*/true)) {
                return FatalError(m_chainman.GetNotifications(), state, "Failed to commit NEVM mint replay database");
            }
            // SYSCOIN: The DMN list and PQ registry are consensus state keyed
            // by the UTXO best-block marker. Flush dirty DMN records and place
            // a durability barrier after asynchronous per-block PQ writes
            // immediately before publishing that marker, including during IBD.
            if (deterministicMNManager &&
                !deterministicMNManager->FlushPendingSnapshotsToDisk(
                    /*fSync=*/true)) {
                return FatalError(m_chainman.GetNotifications(), state,
                                  "Failed to commit deterministic masternode state");
            }
            // Flush the chainstate (which may refer to block index entries).
            // SYSCOIN BEGIN: Synchronize coins before applying Bitcoin's pruning mutations.
            // if (!CoinsTip().Flush())
            //     return FatalError(m_chainman.GetNotifications(), state, "Failed to write to coin database");
            // Root T can already be ahead of on-disk coins before
            // this flush. Preserve every selected block's index and body until
            // the coins endpoint and its write-ahead dependencies are durable;
            // an asynchronous coins write cannot authorize pruning.
            if (!(fFlushForPrune ? CoinsDB().FlushWithSync(CoinsTip()) : CoinsTip().Flush()))
                return FatalError(m_chainman.GetNotifications(), state, "Failed to write to coin database");

            if (fFlushForPrune && nevm_prune_height) {
                // Core's recovery dependencies are now durable. Hold its active
                // branch fixed, but do not keep the block-file mutex across IPC.
                std::string error;
                bool durable;
                {
                    REVERSE_LOCK(blockfile_lock);
                    durable = MakeNEVMPruneInputsDurable(m_chainman, *nevm_prune_height, error);
                }
                if (!durable) {
                    // Start the delay after the synchronous engine request:
                    // its timeout may itself be longer than the retry delay.
                    m_chainman.m_nevm_prune_retry_after =
                        SteadyClock::now() + std::chrono::seconds{5};
                    // Pruning is optional: a temporary engine fault must not
                    // turn an otherwise successful block connection into an
                    // error. Keep all files, indexes and the retry request.
                    LogPrint(BCLog::PRUNE, "Deferring block pruning: %s\n", error);
                    if (nManualPruneHeight > 0) deferred_prune_error = error;
                    fFlushForPrune = false;
                } else {
                    m_chainman.m_nevm_prune_retry_after = {};
                }
            }
            if (fFlushForPrune) {
                // Selection above is read-only. Publish pruning tombstones
                // only after the recovery suffix has retired, then unlink.
                if (!m_blockman.m_have_pruned) {
                    if (!m_blockman.m_block_tree_db->WriteFlag("prunedblockfiles", true)) {
                        return FatalError(m_chainman.GetNotifications(), state,
                                          "Failed to write pruned block files flag");
                    }
                    m_blockman.m_have_pruned = true;
                }
                for (const int file : setFilesToPrune) {
                    m_blockman.PruneOneBlockFile(file);
                }
                if (!m_blockman.WriteBlockIndexDB()) {
                    return FatalError(m_chainman.GetNotifications(), state,
                                      "Failed to write pruned block index database");
                }
                LOG_TIME_MILLIS_WITH_CATEGORY("unlink pruned files", BCLog::BENCHMARK);
                m_blockman.UnlinkPrunedFiles(setFilesToPrune);
                m_blockman.m_check_for_pruning = nManualPruneHeight > 0 && previous_prune_request;
            }
            // SYSCOIN END: Synchronize coins before applying Bitcoin's pruning mutations.

            m_last_flush = nNow;
            full_flush_completed = true;
            TRACE5(utxocache, flush,
                   int64_t{Ticks<std::chrono::microseconds>(SteadyClock::now() - nNow)},
                   (uint32_t)mode,
                   (uint64_t)coins_count,
                   (uint64_t)coins_mem_usage,
                   (bool)fFlushForPrune);
        }
    }
    if (full_flush_completed) {
        // Update best block in wallet (so we can detect restored wallets).
        GetMainSignals().ChainStateFlushed(this->GetRole(), m_chain.GetLocator());
    }
    } catch (const std::runtime_error& e) {
        return FatalError(m_chainman.GetNotifications(), state, std::string("System error while flushing: ") + e.what());
    }
    // SYSCOIN: Preserve a deferred manual-pruning error after the normal flush path.
    return deferred_prune_error ? state.Error(*deferred_prune_error) : true;
}

void Chainstate::ForceFlushStateToDisk()
{
    BlockValidationState state;
    if (!this->FlushStateToDisk(state, FlushStateMode::ALWAYS)) {
        LogPrintf("%s: failed to flush state (%s)\n", __func__, state.ToString());
    }
}

void Chainstate::PruneAndFlush()
{
    BlockValidationState state;
    m_blockman.m_check_for_pruning = true;
    if (!this->FlushStateToDisk(state, FlushStateMode::NONE)) {
        LogPrintf("%s: failed to flush state (%s)\n", __func__, state.ToString());
    }
}

/** Private helper function that concatenates warning messages. */
static void AppendWarning(bilingual_str& res, const bilingual_str& warn)
{
    if (!res.empty()) res += Untranslated(", ");
    res += warn;
}

static void UpdateTipLog(
    const ChainstateManager& chainman,
    const CCoinsViewCache& coins_tip,
    const CBlockIndex* tip,
    const CChainParams& params,
    const std::string& func_name,
    const std::string& prefix,
    const std::string& warning_messages) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{

    AssertLockHeld(::cs_main);
    constexpr int BACKGROUND_LOG_INTERVAL = 2000;
    
    const auto& msg = strprintf("%s%s: new best=%s height=%d version=0x%08x log2_work=%f tx=%lu date='%s' progress=%f cache=%.1fMiB(%utxo)%s\n",
        prefix, func_name,
        tip->GetBlockHash().ToString(), tip->nHeight, tip->nVersion,
        log(tip->nChainWork.getdouble()) / log(2.0), (unsigned long)tip->nChainTx,
        FormatISO8601DateTime(tip->GetBlockTime()),
        GuessVerificationProgress(params.TxData(), tip),
        coins_tip.DynamicMemoryUsage() * (1.0 / (1 << 20)),
        coins_tip.GetCacheSize(),
        !warning_messages.empty() ? strprintf(" warning='%s'", warning_messages) : "");
    // SYSCOIN only log some blocks if IBD unless in debug mode to avoid log growing too fast
    if(chainman.IsInitialBlockDownload()) {
        if (tip->nHeight % BACKGROUND_LOG_INTERVAL != 0) {
            LogPrintLevel(BCLog::VALIDATION, BCLog::Level::Debug, "%s\n", msg);
        } else {
            // Preserve block-tip diagnostics independently of the disk-log quota.
            LogPrintLevel_(BCLog::NONE, BCLog::Level::None, false, "%s", msg);
        }
    } else {
        LogPrintLevel_(BCLog::NONE, BCLog::Level::None, false, "%s", msg);
    }
}

void Chainstate::UpdateTip(const CBlockIndex* pindexNew)
{
    const auto& coins_tip = this->CoinsTip();

    const CChainParams& params{m_chainman.GetParams()};

    // The remainder of the function isn't relevant if we are not acting on
    // the active chainstate, so return if need be.
    if (this != &m_chainman.ActiveChainstate()) {
        // Only log every so often so that we don't bury log messages at the tip.
        constexpr int BACKGROUND_LOG_INTERVAL = 2000;
        if (pindexNew->nHeight % BACKGROUND_LOG_INTERVAL == 0) {
            UpdateTipLog(m_chainman, coins_tip, pindexNew, params, __func__, "[background validation] ", "");
        }
        return;
    }

    m_chainman.ExpireMiningRecovery(pindexNew);
    // SYSCOIN: PQ finality depends on governance provenance at this exact tip.
    if (governance) {
        governance->ObserveChainTip(pindexNew);
        if (governance->IsValid() &&
            !governance->RevalidatePQGovernance(*pindexNew)) {
            LogPrint(BCLog::GOBJECT,
                     "%s: governance unavailable for active tip %s\n",
                     __func__, pindexNew->GetBlockHash().ToString());
        }
    }

    // New best block
    if (m_mempool) {
        m_mempool->AddTransactionsUpdated(1);
    }

    {
        LOCK(g_best_block_mutex);
        g_best_block = pindexNew->GetBlockHash();
        g_best_block_cv.notify_all();
    }

    bilingual_str warning_messages;
    if (!m_chainman.IsInitialBlockDownload()) {
        const CBlockIndex* pindex = pindexNew;
        for (int bit = 0; bit < VERSIONBITS_NUM_BITS; bit++) {
            WarningBitsConditionChecker checker(m_chainman, bit);
            ThresholdState state = checker.GetStateFor(pindex, params.GetConsensus(), m_chainman.m_warningcache.at(bit));
            if (state == ThresholdState::ACTIVE || state == ThresholdState::LOCKED_IN) {
                const bilingual_str warning = strprintf(_("Unknown new rules activated (versionbit %i)"), bit);
                if (state == ThresholdState::ACTIVE) {
                    m_chainman.GetNotifications().warning(warning);
                } else {
                    AppendWarning(warning_messages, warning);
                }
            }
        }
    }
    UpdateTipLog(m_chainman, coins_tip, pindexNew, params, __func__, "", warning_messages.original);
}

// Recovery reads only the changed suffix, whose transactions supply mint cleanup.
static bool ReadNEVMRecoveryMints(
    node::BlockManager& blockman, const CBlockIndex& index,
    const NEVMRootUndo& undo, NEVMMintTxSet& mints)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    CBlock block;
    bool mutated{false};
    BlockValidationState state;
    CNEVMHeader header;
    if (!blockman.ReadBlockFromDisk(block, index, /*load_auxiliary_data=*/false) ||
        BlockMerkleRoot(block, &mutated) != index.hashMerkleRoot || mutated ||
        !GetNEVMData(state, block, header) ||
        header.nBlockHash != undo.block_hash ||
        header.nTxRoot != undo.roots.nTxRoot ||
        header.nReceiptRoot != undo.roots.nReceiptRoot) return false;
    for (const auto& tx : block.vtx) {
        if (IsSyscoinMintTx(tx->nVersion) &&
            !DisconnectMintAsset(*tx, mints)) return false;
    }
    return true;
}

bool Chainstate::PrepareNEVMDisconnectPrefix(
    BlockValidationState& state,
    std::optional<NEVMDisconnectPrefix>& prefix, bool* transport_unavailable)
{
    AssertLockHeld(cs_main);
    prefix.reset();
    if (transport_unavailable) *transport_unavailable = false;
    const CBlockIndex* tip{m_chain.Tip()};
    const int64_t start{m_chainman.GetConsensus().nNEVMStartBlock};
    if (this != &m_chainman.ActiveChainstate() || !fNEVMConnection ||
        tip == nullptr || tip->nHeight < start ||
        ShouldBypassExternalNEVMNotifyCalls(m_chainman, tip->nHeight)) return true;

    // A buffered acknowledgement can be lost after an operational failure.
    // Before paired rollback, authenticate Geth's applied endpoint; only this
    // fresh proof authorizes locally undoing an unapplied Core suffix.
    // The flush itself can discard that suffix even when preflight fails.
    // Retain uncertainty across the transition until recovery verifies the
    // resulting active tip, including a behind pair followed by interruption.
    m_chainman.m_nevm_prefix_recovery_needed = true;
    uint64_t count{0};
    uint256 applied_hash;
    std::string error;
    std::optional<NEVMBlockReject> rejection;
    if (!FlushAndGetNEVMBlockInfo(count, applied_hash, error, &rejection, transport_unavailable)) {
        return state.Error("nevm-reorg-status:" + error);
    }
    // Bound the count before conversion/addition, rejecting both overflow
    // and an engine endpoint above Core's active tip.
    if (start < 0 ||
        count > static_cast<uint64_t>(tip->nHeight - start + 1) ||
        (count == 0 && !applied_hash.IsNull())) {
        return state.Error("nevm-reorg-applied-prefix-mismatch");
    }
    const int32_t height{static_cast<int32_t>(start + static_cast<int64_t>(count) - 1)};
    const CBlockIndex* applied{height < 0 ? nullptr : m_chain[height]};
    if ((height >= 0 && applied == nullptr) ||
        (count != 0 && (applied == nullptr || applied_hash.IsNull() ||
                       applied->GetBlockHash() != applied_hash))) {
        return state.Error("nevm-reorg-applied-branch-mismatch");
    }
    prefix.emplace(NEVMDisconnectPrefix{
        height, applied == nullptr ? uint256{} : applied->GetBlockHash()});
    return true;
}

/** Disconnect m_chain's tip.
  * After calling, the mempool will be in an inconsistent state, with
  * transactions from disconnected blocks being added to disconnectpool.  You
  * should make the mempool consistent again by calling MaybeUpdateMempoolForReorg.
  * with cs_main held.
  *
  * If disconnectpool is nullptr, then no disconnected transactions are added to
  * disconnectpool (note that the caller is responsible for mempool consistency
  * in any case).
  */
 // SYSCOIN
bool Chainstate::DisconnectTip(BlockValidationState& state, DisconnectedBlockTransactions* disconnectpool, bool bReverify, bool bUpdateSpecialTxState, const NEVMDisconnectPrefix* nevm_prefix)
{
    AssertLockHeld(cs_main);
    if (m_mempool) AssertLockHeld(m_mempool->cs);

    // SYSCOIN: Geth is still above this tip. Undoing a Core ancestor would
    // neither disconnect Geth's actual tip nor preserve the pending branch.
    if (m_chainman.HasPendingNEVMStartupPair()) {
        return state.Error("Cannot disconnect Core while its Geth startup pair is pending");
    }
    // SYSCOIN: A failed root revocation must be recovered before another
    // transition can reuse the same NEVM hash or overwrite its recovery record.
    if (pnevmtxrootsdb && pnevmtxrootsdb->GetPendingDisconnect()) {
        return state.Error("Cannot disconnect Core while NEVM root recovery is pending");
    }

    CBlockIndex *pindexDelete = m_chain.Tip();
    assert(pindexDelete);
    assert(pindexDelete->pprev);
    // SYSCOIN: Keep the child's adaptive budget until this rollback commits.
    const bool undo_superblock_budget{bUpdateSpecialTxState && governance &&
        CSuperblock::IsValidBlockHeight(pindexDelete->nHeight)};
    if (nevm_prefix != nullptr &&
        !nevm_prefix->ContainsUnapplied(*pindexDelete)) {
        return state.Error("nevm-disconnect-unapplied-prefix-mismatch");
    }
    // SYSCOIN BEGIN: Never cross the imported A-1 handoff in this BLS-free
    // process. A legacy-validating datadir must authenticate any replacement.
    std::string pq_handoff_disconnect_error;
    if (!m_chainman.CheckPQActivationHandoffDisconnect(
            *pindexDelete, pq_handoff_disconnect_error)) {
        return FatalError(
            m_chainman.GetNotifications(), state,
            pq_handoff_disconnect_error.empty()
                ? "PQ activation handoff disconnect rejected"
                : pq_handoff_disconnect_error);
    }
    // SYSCOIN END: Protect the exact local PQ activation handoff.
    // Read block from disk.
    std::shared_ptr<CBlock> pblock = std::make_shared<CBlock>();
    CBlock& block = *pblock;
    if (!m_blockman.ReadBlockFromDisk(block, *pindexDelete)) {
        return error("DisconnectTip(): Failed to read block");
    }
    // SYSCOIN: Local source-root authority follows every real rollback,
    // including startup alignment that deliberately skips Geth notifications.
    std::optional<NEVMRootDisconnect> root_disconnect;
    std::optional<NEVMTxRoot> retained_root;
    if (this == &m_chainman.ActiveChainstate() && pnevmtxrootsdb && (!fRegTest || fNEVMConnection) &&
        pindexDelete->nHeight >= m_chainman.GetConsensus().nNEVMStartBlock) {
        CNEVMHeader header;
        if (!GetNEVMData(state, block, header)) return false;
        root_disconnect = NEVMRootDisconnect{
            pindexDelete->GetBlockHash(), header.nBlockHash,
            header.nTxRoot, header.nReceiptRoot};
        NEVMRootUndo undo;
        if (!ReadNEVMRootUndo(*pindexDelete, undo) ||
            undo.block_hash != header.nBlockHash ||
            undo.roots.nTxRoot != header.nTxRoot ||
            undo.roots.nReceiptRoot != header.nReceiptRoot) {
            return state.Error("DisconnectTip(): Missing or inconsistent NEVM root undo");
        }
        retained_root = undo.previous;
    }
    // Apply the block atomically to the chain state.
    // SYSCOIN
    NEVMMintTxSet setMintTxs;
    std::vector<uint256> vecNEVMBlocks;
    std::vector<std::pair<uint256,uint32_t> > vecTXIDPairs;
    const auto time_start{SteadyClock::now()};
    {
        CCoinsViewCache view(&CoinsTip());
        assert(view.GetBestBlock() == pindexDelete->GetBlockHash());
        if (DisconnectBlock(block, pindexDelete, view, setMintTxs, vecNEVMBlocks, vecTXIDPairs, bReverify, false /*bReplay*/, bUpdateSpecialTxState, nevm_prefix) != DISCONNECT_OK)
            return error("DisconnectTip(): DisconnectBlock %s failed", pindexDelete->GetBlockHash().ToString());
        // SYSCOIN: Ordinary rollback has no failed-connect record to retain
        // its external effect. Fence the authenticated engine prefix before
        // local root/coins completion can let retirement flags survive alone.
        // An earlier failed acknowledgment or deferred/startup alignment can
        // already leave Geth behind this parent, without another undo send.
        const int64_t nevm_start{m_chainman.GetConsensus().nNEVMStartBlock};
        if (this == &m_chainman.ActiveChainstate() && fNEVMConnection &&
            pindexDelete->nHeight >= nevm_start &&
            !ShouldBypassExternalNEVMNotifyCalls(m_chainman, pindexDelete->nHeight)) {
            m_chainman.m_nevm_prefix_recovery_needed = true;
            uint64_t count{0};
            uint256 hash;
            std::string error;
            if (!FlushAndGetNEVMBlockInfo(count, hash, error)) {
                return state.Error("nevm-disconnect-status:" + error);
            }
            if (!MatchesNEVMActivePrefix(nevm_start, count, hash, pindexDelete->pprev)) {
                return state.Error("nevm-disconnect-applied-prefix-mismatch");
            }
            if (!MakeNEVMPairDurable(m_chainman, count, hash)) {
                return state.Error("nevm-disconnect-durability-unavailable");
            }
        }
        // SYSCOIN: Revoke mint authority and retain its exact carrier in one
        // durable batch before even publishing parent coins to the cache.
        // If older coins survive a crash, startup can restore this root only
        // after authenticating that carrier on the recovered branch.
        if (root_disconnect) {
            try {
                if (!m_blockman.FlushChainstateBlockFile(pindexDelete->nHeight) ||
                    !m_blockman.WriteBlockIndexDB() ||
                    !pnevmtxrootsdb->BeginDisconnect(*root_disconnect)) {
                    return FatalError(m_chainman.GetNotifications(), state,
                                      "DisconnectTip(): Failed to persist NEVM root revocation");
                }
            } catch (const std::runtime_error& e) {
                return FatalError(m_chainman.GetNotifications(), state,
                                  std::string{"System error while revoking NEVM root: "} + e.what());
            }
        }
        bool flushed = view.Flush();
        assert(flushed);
    }
    // Branch state has rolled back. Release pending mints and their proof
    // reservations before any disconnected transactions can be re-admitted,
    // including when a later step exits with a local error.
    if (m_mempool) m_mempool->RemoveMintTransactionsForReorg();
    // A backward tip shift introduces one older block into the bounded
    // random-access DMN window. Restore it before an alternate branch can
    // immediately request a historical PQ roster; the inverse journal owns
    // sequential rollback, while these full snapshots own random access.
    if (this == &m_chainman.ActiveChainstate() &&
        deterministicMNManager != nullptr &&
        !deterministicMNManager->EnsureRetainedSnapshotWindow(
            pindexDelete->pprev)) {
        return FatalError(
            m_chainman.GetNotifications(), state,
            strprintf("DisconnectTip(): Failed to restore deterministic "
                      "masternode snapshot window for parent of %s",
                      pindexDelete->GetBlockHash().ToString()));
    }
    bool parent_coins_synced{false};
    // SYSCOIN: Root authority is already revoked. Persist replay protection
    // and branch-bound DMN/PQ state before synchronizing parent coins; only
    // then remove consumed-proof markers before retiring the recovery record.
    if (pnevmtxmintdb != nullptr || root_disconnect) {
        try {
            if (!setMintTxs.empty() || root_disconnect) {
                if (pnevmtxmintdb && !pnevmtxmintdb->FlushCacheToDisk(
                        /*CHUNK_ITEMS=*/256, /*fSync=*/true)) {
                    return FatalError(
                        m_chainman.GetNotifications(), state,
                        strprintf("DisconnectTip(): Failed to persist mint replay additions %s",
                                  pindexDelete->GetBlockHash().ToString()));
                }
                if (deterministicMNManager &&
                    !deterministicMNManager->FlushPendingSnapshotsToDisk(
                        /*fSync=*/true)) {
                    return FatalError(
                        m_chainman.GetNotifications(), state,
                        strprintf("DisconnectTip(): Failed to persist deterministic state for parent of %s",
                                  pindexDelete->GetBlockHash().ToString()));
                }
                // SYSCOIN: Publishing parent coins must also preserve its
                // usable source roots, which may still exist only in cache.
                if (root_disconnect &&
                    (!pnevmtxrootsdb->FlushCacheToDisk(
                        /*CHUNK_ITEMS=*/100000, /*fSync=*/true) ||
                     !pnevmtxrootsdb->Sync())) {
                    return FatalError(m_chainman.GetNotifications(), state,
                                      "DisconnectTip(): Failed to persist retained NEVM roots");
                }
                // SYSCOIN: The surviving branch can need cached budgets
                // even when the removed child is ordinary. Persist additions
                // and earlier asynchronous writes before its durable coins.
                if (governance && !governance->FlushCacheToDisk(/*fSync=*/true)) {
                    return FatalError(m_chainman.GetNotifications(), state,
                                      "DisconnectTip(): Failed to persist superblock budgets");
                }
                // SYSCOIN: All prior coins writes must be durable before
                // retiring root recovery or hiding any mint replay marker.
                if (!CoinsDB().FlushWithSync(CoinsTip())) {
                    return FatalError(
                        m_chainman.GetNotifications(), state,
                        strprintf("DisconnectTip(): Failed to flush disconnected UTXO state %s",
                                  pindexDelete->GetBlockHash().ToString()));
                }
                parent_coins_synced = true;
            }
            // SYSCOIN: Retain all deletion intents if an earlier DB write fails.
            if (pnevmtxmintdb) pnevmtxmintdb->EraseCache(setMintTxs);
            pblockindexdb->EraseCache(vecTXIDPairs);
            if ((pnevmtxmintdb && !pnevmtxmintdb->FlushErase(setMintTxs)) ||
                !pblockindexdb->FlushErase(vecTXIDPairs)) {
                return FatalError(m_chainman.GetNotifications(), state,
                                  strprintf("DisconnectTip(): Error flushing to asset dbs on disconnect %s",
                                            pindexDelete->GetBlockHash().ToString()));
            }
            // SYSCOIN: Startup also needs this carrier if mint cleanup is
            // interrupted after the parent coins have become durable.
            if (root_disconnect &&
                !pnevmtxrootsdb->CompleteRootRecovery(
                    pindexDelete->pprev->GetBlockHash(), retained_root)) {
                return FatalError(m_chainman.GetNotifications(), state,
                                  "DisconnectTip(): Failed to complete NEVM root revocation");
            }
        } catch (const std::runtime_error& e) {
            return FatalError(m_chainman.GetNotifications(), state,
                              std::string{"System error while disconnecting: "} + e.what());
        }
    }
    LogPrint(BCLog::BENCHMARK, "- Disconnect block: %.2fms\n",
             Ticks<MillisecondsDouble>(SteadyClock::now() - time_start));

    {
        // Prune locks that began at or after the tip should be moved backward so they get a chance to reorg
        const int max_height_first{pindexDelete->nHeight - 1};
        for (auto& prune_lock : m_blockman.m_prune_locks) {
            if (prune_lock.second.height_first <= max_height_first) continue;

            prune_lock.second.height_first = max_height_first;
            LogPrint(BCLog::PRUNE, "%s prune lock moved back to %d\n", prune_lock.first, max_height_first);
        }
    }

    // SYSCOIN: Offline and pre-NEVM superblock rollback may not cross the
    // root/mint coins barrier above. Persist its parent and auxiliary state
    // before a budget tombstone can outlive the child's on-disk coins.
    const bool sync_budget_parent{undo_superblock_budget && !parent_coins_synced};
    if (!FlushStateToDisk(state, sync_budget_parent
            ? FlushStateMode::ALWAYS : FlushStateMode::IF_NEEDED)) {
        return false;
    }
    if (sync_budget_parent) {
        try {
            if (!CoinsDB().FlushWithSync(CoinsTip())) {
                return FatalError(m_chainman.GetNotifications(), state,
                                  "DisconnectTip(): Failed to persist superblock parent coins");
            }
        } catch (const std::runtime_error& e) {
            return FatalError(m_chainman.GetNotifications(), state,
                              std::string{"System error while persisting superblock parent: "} + e.what());
        }
    }

    if (disconnectpool && m_mempool) {
        // Save transactions to re-add to mempool at end of reorg. If any entries are evicted for
        // exceeding memory limits, remove them and their descendants from the mempool.
        for (auto&& evicted_tx : disconnectpool->AddTransactionsFromBlock(block.vtx)) {
            m_mempool->removeRecursive(*evicted_tx, MemPoolRemovalReason::REORG);
        }
    }

    m_chain.SetTip(*pindexDelete->pprev);

    // SYSCOIN: Every fallible persistence step has succeeded and this
    // chainstate names its durable parent. Reads may now flush budget deletion.
    if (undo_superblock_budget && !governance->UndoBlock(pindexDelete)) {
        return FatalError(m_chainman.GetNotifications(), state,
                          "DisconnectTip(): Failed to retire superblock budget");
    }

    // SYSCOIN: Ordinary undo has fully resolved this once-published attempt.
    // Its retained identity must not block delivery of the replacement branch.
    if (m_nevm_pending_connect == pindexDelete->GetBlockHash()) {
        m_nevm_pending_connect.reset();
    }

    // InvalidateBlock releases cs_main between successive disconnects. Keep
    // maintenance on the just-published chain tip before that can happen, so
    // a periodic flush cannot prune a newly reconstructed deep-reorg parent
    // against the stale pre-disconnect window.
    if (this == &m_chainman.ActiveChainstate() && deterministicMNManager) {
        deterministicMNManager->UpdatedBlockTip(pindexDelete->pprev);
    }

    UpdateTip(pindexDelete->pprev);
    // Let wallets know transactions went from 1-confirmed to
    // 0-confirmed or conflicted:
    GetMainSignals().BlockDisconnected(pblock, pindexDelete);
    return true;
}

static SteadyClock::duration time_connect_total{};
static SteadyClock::duration time_flush{};
static SteadyClock::duration time_chainstate{};
static SteadyClock::duration time_post_connect{};

struct PerBlockConnectTrace {
    CBlockIndex* pindex = nullptr;
    std::shared_ptr<const CBlock> pblock;
    PerBlockConnectTrace() = default;
};
/**
 * Used to track blocks whose transactions were applied to the UTXO state as a
 * part of a single ActivateBestChainStep call.
 *
 * This class is single-use, once you call GetBlocksConnected() you have to throw
 * it away and make a new one.
 */
class ConnectTrace {
private:
    std::vector<PerBlockConnectTrace> blocksConnected;

public:
    explicit ConnectTrace() : blocksConnected(1) {}

    void BlockConnected(CBlockIndex* pindex, std::shared_ptr<const CBlock> pblock) {
        assert(!blocksConnected.back().pindex);
        assert(pindex);
        assert(pblock);
        blocksConnected.back().pindex = pindex;
        blocksConnected.back().pblock = std::move(pblock);
        blocksConnected.emplace_back();
    }

    std::vector<PerBlockConnectTrace>& GetBlocksConnected() {
        // We always keep one extra block at the end of our list because
        // blocks are added after all the conflicted transactions have
        // been filled in. Thus, the last entry should always be an empty
        // one waiting for the transactions from the next block. We pop
        // the last entry here to make sure the list we return is sane.
        assert(!blocksConnected.back().pindex);
        blocksConnected.pop_back();
        return blocksConnected;
    }
};

/**
 * Connect a new block to m_chain. pblock is either nullptr or a pointer to a CBlock
 * corresponding to pindexNew, to bypass loading it again from disk.
 *
 * The block is added to connectTrace if connection succeeds.
 */
// SYSCOIN
bool Chainstate::ConnectTip(BlockValidationState& state, CBlockIndex* pindexNew, const std::shared_ptr<const CBlock>& pblock, ConnectTrace& connectTrace, DisconnectedBlockTransactions &disconnectpool, std::optional<NEVMBlockReject>& rejection)
{
    rejection.reset();
    AssertLockHeld(cs_main);
    if (m_mempool) AssertLockHeld(m_mempool->cs);

    // SYSCOIN: Do not replace an interrupted root revocation with new state.
    if (pnevmtxrootsdb && pnevmtxrootsdb->GetPendingDisconnect()) {
        return state.Error("Cannot connect Core while NEVM root recovery is pending");
    }
    assert(pindexNew->pprev == m_chain.Tip());
    // Read block from disk.
    const auto time_1{SteadyClock::now()};
    std::shared_ptr<const CBlock> pthisBlock;

    if (!pblock) {
        std::shared_ptr<CBlock> pblockNew = std::make_shared<CBlock>();
        if (!m_blockman.ReadBlockFromDisk(*pblockNew, *pindexNew)) {
            return FatalError(m_chainman.GetNotifications(), state, "Failed to read block");
        }
        pthisBlock = pblockNew;
    } else {
        LogPrint(BCLog::BENCHMARK, "  - Using cached block\n");
        pthisBlock = pblock;
    }
    // Apply the block atomically to the chain state.
    const auto time_2{SteadyClock::now()};
    SteadyClock::time_point time_3;
    // When adding aggregate statistics in the future, keep in mind that
    // num_blocks_total may be zero until the ConnectBlock() call below.
    LogPrint(BCLog::BENCHMARK, "  - Load block from disk: %.2fms\n",
             Ticks<MillisecondsDouble>(time_2 - time_1));
    // SYSCOIN
    // SYSCOIN BEGIN: A deferred BLS-free process must possess the imported
    // A-1 pin before mutating chainstate with block A. Unauthenticated
    // historical replay remains sync-only unless a release checkpoint can
    // authenticate its fully applied legacy prefix.
    if (pindexNew->nHeight >=
            m_chainman.GetConsensus().nPQActivationHeight) {
        std::string pq_handoff_error;
        if (!m_chainman.MaybeFinalizePQActivationHandoff(
                *pindexNew, pq_handoff_error)) {
            return FatalError(
                m_chainman.GetNotifications(), state,
                pq_handoff_error.empty()
                    ? "Missing imported PQ activation handoff"
                    : pq_handoff_error);
        }
    }
    // SYSCOIN END: Enforce the imported activation handoff before ConnectBlock.
    node::BlockConnectionState connection{CoinsTip()};
    // SYSCOIN: Keep the actual external acknowledgment across auxiliary
    // retries; discarding private outputs cannot undo an engine acceptance.
    bool live_nevm_acknowledged{false};
    const auto persist_failed_connection = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        assert(connection.view);
        if (live_nevm_acknowledged) {
            assert(this == &m_chainman.ActiveChainstate());
            assert(pindexNew->pprev == m_chainman.ActiveTip());
            m_nevm_pending_connect = pindexNew->GetBlockHash();
            m_chainman.m_nevm_prefix_recovery_needed = true;
        }
        return PersistNEVMPendingConnect(state);
    };
    {
        const auto result = node::ConnectBlockWithAuxiliaryRetry(
            m_blockman, *pindexNew, /*loaded_from_disk=*/!pblock, pthisBlock, state, CoinsTip(), connection,
            [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
                return ConnectBlock(*pthisBlock, state, pindexNew, *connection.view, false /*bJustCheck*/,
                                    connection.mint_txs, connection.nevm_tx_roots, connection.poda, connection.txid_pairs, true, &rejection, &live_nevm_acknowledged);
            });
        // SYSCOIN: Candidate outputs are still private. Make the accepted
        // parent and the failed attempt durable before notifications or
        // invalidation can persist its retirement independently.
        if (result != node::BlockConnectionResult::SUCCESS &&
            !persist_failed_connection()) return false;
        if (result == node::BlockConnectionResult::DISK_READ_FAILED) {
            rejection.reset();
            return FatalError(m_chainman.GetNotifications(), state, "Failed to reread committed block");
        }
        GetMainSignals().BlockChecked(*pthisBlock, state);
        if (result == node::BlockConnectionResult::FAILED) {
            if (state.GetResult() == BlockValidationResult::BLOCK_AUX_DATA_INVALID) {
                // Stored blocks acquire sidecars again when read. Stop this
                // activation attempt without retiring its candidate or looping
                // over the same replaceable representation as an invalid chain.
                // BLOCK_HAVE_DATA suppresses ordinary downloads before this block
                // has ever connected. Request only its sidecars, preserving any
                // outstanding ChainLock winner repair.
                if (this == &m_chainman.ActiveChainstate() && pindexNew->pprev == m_chain.Tip() &&
                    (state.GetRejectReason() == "poda-aux-data-invalid" ||
                     state.GetRejectReason() == "poda-uncovered-data-unavailable") &&
                    !m_chainman.GetPendingPoDARepair()) {
                    m_chainman.m_poda_repair = ChainstateManager::PoDARepair{{}, pindexNew->GetBlockHash()};
                }
                state.Error("Auxiliary block data requires refresh");
            }
            if (state.IsInvalid())
                InvalidBlockFound(pindexNew, state);
            return error("%s: ConnectBlock %s failed, %s", __func__, pindexNew->GetBlockHash().ToString(), state.ToString());
        }
        time_3 = SteadyClock::now();
        time_connect_total += time_3 - time_2;
        assert(num_blocks_total > 0);
        LogPrint(BCLog::BENCHMARK, "  - Connect total: %.2fms [%.2fs (%.2fms/blk)]\n",
                 Ticks<MillisecondsDouble>(time_3 - time_2),
                 Ticks<SecondsDouble>(time_connect_total),
                 Ticks<MillisecondsDouble>(time_connect_total) / num_blocks_total);
        // SYSCOIN BEGIN: A node replaying from below A-1 may consume an existing
        // legacy-datadir pin only after validating that exact predecessor.
        // Keep coins and bridge outputs local until this fallible check passes.
        if (pindexNew->nHeight ==
                m_chainman.GetConsensus().nPQActivationHeight - 1) {
            std::string pq_handoff_error;
            if (!m_chainman.MaybeFinalizePQActivationHandoff(
                    *pindexNew, pq_handoff_error)) {
                if (!persist_failed_connection()) return false;
                return FatalError(
                    m_chainman.GetNotifications(), state,
                    pq_handoff_error.empty()
                        ? "Invalid imported PQ activation handoff"
                        : pq_handoff_error);
            }
        }
        // SYSCOIN END: Consume only an already-imported A-1 handoff.
        // Auxiliary staging performs fallible database I/O. Keep coins
        // and mint/root reservations local until it succeeds, so shutdown
        // cannot flush candidate coins without their consumed-proof markers.
        try {
            if (pnevmdatadb) {
                const bool active = this == &m_chainman.ActiveChainstate();
                pnevmdatadb->FlushDataToCache(connection.poda,
                    active ? PoDAFlushSource::ConnectedBlock : PoDAFlushSource::Block, m_chainman.ActiveTip());
            }
            if (this == &m_chainman.ActiveChainstate() && pnevmtxrootsdb) {
                NEVMRootUndo parent_undo;
                if (!connection.nevm_tx_roots.empty() &&
                    pindexNew->pprev->nHeight >= m_chainman.GetConsensus().nNEVMStartBlock &&
                    !ReadNEVMRootUndo(*pindexNew->pprev, parent_undo)) {
                    throw dbwrapper_error("Missing NEVM parent root undo; restart with -reindex");
                }
                for (const auto& [hash, roots] : connection.nevm_tx_roots) {
                    pnevmtxrootsdb->StageConnect(pindexNew->GetBlockHash(),
                                               pindexNew->pprev->GetBlockHash(), hash, roots);
                }
            }
        } catch (const dbwrapper_error& e) {
            if (!persist_failed_connection()) return false;
            return FatalError(m_chainman.GetNotifications(), state,
                              std::string{"ConnectTip(): Failed to stage auxiliary state: "} + e.what());
        }
        bool flushed = connection.view->Flush();
        assert(flushed);
        connection.view.reset();
    }
    const CBlock& blockConnecting = *pthisBlock;
    // SYSCOIN: Stage mint markers in cache; they become durable on the next full
    // UTXO flush (write-ahead of CoinsTip) or on mint-containing disconnect/replay.
    if(pnevmtxmintdb)
        pnevmtxmintdb->FlushDataToCache(connection.mint_txs);
    if(pblockindexdb)
        pblockindexdb->FlushDataToCache(connection.txid_pairs);
    const auto time_4{SteadyClock::now()};
    time_flush += time_4 - time_3;
    LogPrint(BCLog::BENCHMARK, "  - Flush: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_4 - time_3),
             Ticks<SecondsDouble>(time_flush),
             Ticks<MillisecondsDouble>(time_flush) / num_blocks_total);
    // Write the chain state to disk, if necessary.
    if (!FlushStateToDisk(state, FlushStateMode::IF_NEEDED)) {
        return false;
    }
    const auto time_5{SteadyClock::now()};
    time_chainstate += time_5 - time_4;
    LogPrint(BCLog::BENCHMARK, "  - Writing chainstate: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_5 - time_4),
             Ticks<SecondsDouble>(time_chainstate),
             Ticks<MillisecondsDouble>(time_chainstate) / num_blocks_total);
    // Remove conflicting transactions from the mempool.;
    if (m_mempool) {
        m_mempool->removeForBlock(blockConnecting.vtx, pindexNew->nHeight, pindexNew->pprev);
        disconnectpool.removeForBlock(blockConnecting.vtx);
    }
    // Update m_chain & related variables.
    m_chain.SetTip(*pindexNew);
    UpdateTip(pindexNew);
    // SYSCOIN BEGIN: Fresh bootstrap authority requires the successful active
    // publication above, including coins and auxiliary state. The earlier
    // pre-publication handoff check cannot release this quarantine.
    if (this == &m_chainman.ActiveChainstate() &&
        !m_chainman.GetConsensus().hashPQLegacyBootstrapBlock.IsNull() &&
        pindexNew->nHeight == m_chainman.GetConsensus().nPQActivationHeight - 1) {
        std::string bootstrap_error;
        if (!m_chainman.MaybeFinalizePQActivationHandoff(*pindexNew, bootstrap_error)) {
            return FatalError(m_chainman.GetNotifications(), state, bootstrap_error);
        }
    }
    // SYSCOIN END: Release fresh bootstrap only after active publication.
    // SYSCOIN: The active branch determines outstanding PQ registry capacity.
    if (m_mempool) {
        // SYSCOIN BEGIN: Purge legacy provider payloads at PQ activation.
        // Entries admitted while A - 1 was the next block use legacy provider
        // payloads. They cannot be mined at A and must not poison every block
        // template after the forward transition.
        if (Consensus::IsPQProviderMempoolTransitionTip(
                m_chainman.GetParams().GetConsensus(), pindexNew->nHeight)) {
            m_mempool->RemoveLegacyProviderTransactionsForPQActivation();
        }
        // SYSCOIN END: Purge legacy provider payloads at PQ activation.
        m_mempool->RebuildPQRegistryReservations(pindexNew);
    }

    const auto time_6{SteadyClock::now()};
    time_post_connect += time_6 - time_5;
    time_total += time_6 - time_1;
    LogPrint(BCLog::BENCHMARK, "  - Connect postprocess: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_6 - time_5),
             Ticks<SecondsDouble>(time_post_connect),
             Ticks<MillisecondsDouble>(time_post_connect) / num_blocks_total);
    LogPrint(BCLog::BENCHMARK, "- Connect block: %.2fms [%.2fs (%.2fms/blk)]\n",
             Ticks<MillisecondsDouble>(time_6 - time_1),
             Ticks<SecondsDouble>(time_total),
             Ticks<MillisecondsDouble>(time_total) / num_blocks_total);

    // If we are the background validation chainstate, check to see if we are done
    // validating the snapshot (i.e. our tip has reached the snapshot's base block).
    if (this != &m_chainman.ActiveChainstate()) {
        // This call may set `m_disabled`, which is referenced immediately afterwards in
        // ActivateBestChain, so that we stop connecting blocks past the snapshot base.
        m_chainman.MaybeCompleteSnapshotValidation();
    }

    connectTrace.BlockConnected(pindexNew, std::move(pthisBlock));
    return true;
}

/**
 * Return the tip of the chain with the most work in it, that isn't
 * known to be invalid (it's however far from certain to be valid).
 */
CBlockIndex* Chainstate::FindMostWorkChain()
{
    AssertLockHeld(::cs_main);
    // SYSCOIN BEGIN: Resolve the Geth-applied startup endpoint before fork selection.
    const CBlockIndex* startup_applied{nullptr};
    if (this == &m_chainman.ActiveChainstate() &&
        m_chainman.HasPendingNEVMStartupPair()) {
        const auto& pair{*m_chainman.m_nevm_startup_pair};
        startup_applied = m_blockman.LookupBlockIndex(pair.block_hash);
        if (startup_applied == nullptr || startup_applied->nHeight != pair.height ||
            (startup_applied->nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK))) {
            return nullptr;
        }
    }
    // SYSCOIN END: Resolve the Geth-applied startup endpoint.
    do {
        CBlockIndex *pindexNew = nullptr;

        // Find the best candidate header.
        {
            std::set<CBlockIndex*, CBlockIndexWorkComparator>::reverse_iterator it = setBlockIndexCandidates.rbegin();
            // SYSCOIN BEGIN: Restrict Bitcoin's candidate iteration temporarily
            // to the branch already applied by Geth during startup recovery.
            // Reconcile Geth's already-applied prefix before ordinary fork
            // choice. Keep competing tips eligible for when the pair clears;
            // preseal admission must observe the same temporary selection.
            while (it != setBlockIndexCandidates.rend() &&
                   ((!m_chainman.CheckPQLegacyUpgradeBranch(**it)) ||
                    (startup_applied != nullptr &&
                     ((*it)->nHeight > startup_applied->nHeight ||
                      startup_applied->GetAncestor((*it)->nHeight) != *it)))) {
                ++it;
            }
            // SYSCOIN END: Restrict startup candidates to the Geth-applied branch.
            if (it == setBlockIndexCandidates.rend())
                return nullptr;
            pindexNew = *it;
        }

        // SYSCOIN: Generic candidate-repopulation paths need not understand
        // the transient BTCC dependency index. Enforce the exclusion again at
        // the only work-selection boundary so a missing certificate cannot
        // regain priority until its exact logical object is accepted.
        if (const auto dependency{
                FindDeferredBTCCReceiptDependency(*pindexNew)}) {
            AddDeferredBTCCReceiptCandidate(
                dependency->first, *dependency->second, *pindexNew);
            setBlockIndexCandidates.erase(pindexNew);
            continue;
        }

        // Check whether all blocks on the path between the currently active chain and the candidate are valid.
        // Just going until the active chain is an optimization, as we know all blocks in it are valid already.
        CBlockIndex *pindexTest = pindexNew;
        bool fInvalidAncestor = false;
        while (pindexTest && !m_chain.Contains(pindexTest)) {
            assert(pindexTest->HaveNumChainTxs() || pindexTest->nHeight == 0);

            // Pruned nodes may have entries in setBlockIndexCandidates for
            // which block files have been deleted.  Remove those as candidates
            // for the most work chain if we come across them; we can't switch
            // to a chain unless we have all the non-active-chain parent blocks.
            bool fFailedChain = pindexTest->nStatus & BLOCK_FAILED_MASK;
            // SYSCOIN
            bool fConflictingChain = pindexTest->nStatus & BLOCK_CONFLICT_CHAINLOCK;
            bool fMissingData = !(pindexTest->nStatus & BLOCK_HAVE_DATA);
            // SYSCOIN
            if (fFailedChain || fMissingData || fConflictingChain) {
                // Candidate chain is not usable (either invalid or conflicting or missing data)
                if (fFailedChain && (m_chainman.m_best_invalid == nullptr || pindexNew->nChainWork > m_chainman.m_best_invalid->nChainWork)) {
                    m_chainman.m_best_invalid = pindexNew;
                }
                CBlockIndex *pindexFailed = pindexNew;
                // Remove the entire chain from the set.
                while (pindexTest != pindexFailed) {
                    if (fFailedChain) {
                        m_chainman.UpdateBlockFailureFlags(*pindexFailed, BLOCK_FAILED_CHILD);
                        m_blockman.m_dirty_blockindex.insert(pindexFailed);
                    // SYSCOIN
                    }   else if (fConflictingChain) {
                        // We don't need data for conflicting blocks
                        pindexFailed->nStatus |= BLOCK_CONFLICT_CHAINLOCK;
                        m_blockman.m_dirty_blockindex.insert(pindexFailed);
                    } else if (fMissingData) {
                        // If we're missing data, then add back to m_blocks_unlinked,
                        // so that if the block arrives in the future we can try adding
                        // to setBlockIndexCandidates again.
                        m_blockman.m_blocks_unlinked.insert(
                            std::make_pair(pindexFailed->pprev, pindexFailed));
                    }
                    setBlockIndexCandidates.erase(pindexFailed);
                    pindexFailed = pindexFailed->pprev;
                }
                setBlockIndexCandidates.erase(pindexTest);
                fInvalidAncestor = true;
                break;
            }
            pindexTest = pindexTest->pprev;
        }
        if (!fInvalidAncestor)
            return pindexNew;
    } while(true);
}

// SYSCOIN: A bounded prospective preseal slot follows only the branch that
// ActivateBestChain is actually prepared to connect.
bool Chainstate::IsCurrentMostWorkBranch(const CBlockIndex& ancestor)
{
    AssertLockHeld(cs_main);
    if (m_chain.Contains(&ancestor)) return false;
    const CBlockIndex* candidate{FindMostWorkChain()};
    return candidate != nullptr && candidate->nHeight >= ancestor.nHeight &&
           candidate->GetAncestor(ancestor.nHeight) == &ancestor;
}

// SYSCOIN: Quarantine and reconsider exact-certificate-dependent branches
// without declaring their blocks invalid.
bool Chainstate::DeferBTCCReceiptCandidates(
    const uint256& logical_id,
    const CBlockIndex& carrier)
{
    return DeferReceiptCandidates(
        DeferredReceiptCertificateKind::BTCC_CHAINLOCK,
        logical_id, carrier);
}

bool Chainstate::DeferPaymentAuditReceiptCandidates(
    const uint256& logical_id,
    const CBlockIndex& carrier)
{
    return DeferReceiptCandidates(
        DeferredReceiptCertificateKind::PAYMENT_AUDIT,
        logical_id, carrier);
}

bool Chainstate::DeferReceiptCandidates(
    DeferredReceiptCertificateKind kind,
    const uint256& logical_id,
    const CBlockIndex& carrier)
{
    AssertLockHeld(cs_main);
    if (logical_id.IsNull()) return false;

    auto [dependency_it, dependency_inserted]{
        m_deferred_btcc_receipt_candidates.try_emplace(logical_id)};
    auto& dependency{dependency_it->second};
    if (dependency_inserted) {
        dependency.kind = kind;
    } else if (dependency.kind != kind) {
        return false;
    }
    const CBlockIndex* branch_carrier{&carrier};
    for (const auto& [existing, _] : dependency.branches) {
        if (carrier.nHeight >= existing->nHeight &&
            carrier.GetAncestor(existing->nHeight) == existing) {
            branch_carrier = existing;
            break;
        }
    }
    auto [branch, inserted]{dependency.branches.try_emplace(branch_carrier)};
    if (branch_carrier == &carrier) {
        for (auto existing{dependency.branches.begin()};
             existing != dependency.branches.end();) {
            const CBlockIndex* const existing_carrier{existing->first};
            if (existing_carrier == &carrier ||
                existing_carrier->nHeight < carrier.nHeight ||
                existing_carrier->GetAncestor(carrier.nHeight) != &carrier) {
                ++existing;
                continue;
            }
            auto candidates{std::move(existing->second)};
            existing = dependency.branches.erase(existing);
            for (CBlockIndex* candidate : candidates) {
                AddDeferredBTCCReceiptCandidate(
                    logical_id, carrier, *candidate);
            }
        }
        branch = dependency.branches.find(&carrier);
    }

    size_t moved{0};
    for (auto it{setBlockIndexCandidates.begin()};
         it != setBlockIndexCandidates.end();) {
        CBlockIndex* const candidate{*it};
        if (candidate->nHeight >= carrier.nHeight &&
            candidate->GetAncestor(carrier.nHeight) == &carrier) {
            AddDeferredBTCCReceiptCandidate(
                logical_id, *branch_carrier, *candidate);
            it = setBlockIndexCandidates.erase(it);
            ++moved;
        } else {
            ++it;
        }
    }
    const bool carrier_has_candidate{std::any_of(
        branch->second.begin(), branch->second.end(),
        [&](const CBlockIndex* candidate) {
            return candidate->nHeight >= carrier.nHeight &&
                   candidate->GetAncestor(carrier.nHeight) == &carrier;
        })};
    if (!carrier_has_candidate && inserted) {
        dependency.branches.erase(branch_carrier);
    }
    if (dependency.branches.empty()) {
        m_deferred_btcc_receipt_candidates.erase(logical_id);
        return false;
    }
    LogPrint(BCLog::CHAINLOCKS,
             "Chainstate::%s -- deferred %u candidate(s) through carrier %s "
             "for ADVANCE %s\n",
             __func__, moved, carrier.GetBlockHash().ToString(),
             logical_id.ToString());
    return carrier_has_candidate;
}

bool Chainstate::ReconsiderBTCCReceiptCandidates(const uint256& logical_id)
{
    return ReconsiderReceiptCandidates(
        DeferredReceiptCertificateKind::BTCC_CHAINLOCK, logical_id);
}

bool Chainstate::ReconsiderPaymentAuditReceiptCandidates(
    const uint256& logical_id)
{
    return ReconsiderReceiptCandidates(
        DeferredReceiptCertificateKind::PAYMENT_AUDIT, logical_id);
}

bool Chainstate::ReconsiderReceiptCandidates(
    DeferredReceiptCertificateKind kind,
    const uint256& logical_id)
{
    AssertLockHeld(cs_main);
    const auto found{m_deferred_btcc_receipt_candidates.find(logical_id)};
    if (found == m_deferred_btcc_receipt_candidates.end() ||
        found->second.kind != kind) {
        return false;
    }

    std::set<CBlockIndex*, CBlockIndexWorkComparator> candidates;
    for (auto& [_, branch_candidates] : found->second.branches) {
        candidates.insert(branch_candidates.begin(), branch_candidates.end());
    }
    m_deferred_btcc_receipt_candidates.erase(found);
    CBlockIndexWorkComparator compare;
    for (CBlockIndex* candidate : candidates) {
        for (CBlockIndex* restore{candidate};
             restore != nullptr && !m_chain.Contains(restore);
             restore = restore->pprev) {
            if (m_chain.Tip() != nullptr && compare(restore, m_chain.Tip())) {
                break;
            }
            if ((restore->nStatus &
                 (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) != 0 ||
                !restore->IsValid(BLOCK_VALID_TRANSACTIONS) ||
                !restore->HaveNumChainTxs()) {
                continue;
            }
            TryAddBlockIndexCandidate(restore);
        }
    }
    LogPrint(BCLog::CHAINLOCKS,
             "Chainstate::%s -- reconsidering %u candidate(s) for accepted "
             "ADVANCE %s\n",
             __func__, candidates.size(), logical_id.ToString());
    return !candidates.empty();
}

bool Chainstate::HasDeferredBTCCReceiptCandidates(
    const uint256& logical_id) const
{
    return HasDeferredReceiptCandidates(
        DeferredReceiptCertificateKind::BTCC_CHAINLOCK, logical_id);
}

bool Chainstate::HasDeferredPaymentAuditReceiptCandidates(
    const uint256& logical_id) const
{
    return HasDeferredReceiptCandidates(
        DeferredReceiptCertificateKind::PAYMENT_AUDIT, logical_id);
}

bool Chainstate::HasDeferredReceiptCandidates(
    DeferredReceiptCertificateKind kind,
    const uint256& logical_id) const
{
    AssertLockHeld(cs_main);
    const auto found{m_deferred_btcc_receipt_candidates.find(logical_id)};
    return found != m_deferred_btcc_receipt_candidates.end() &&
           found->second.kind == kind &&
           std::any_of(found->second.branches.begin(),
                       found->second.branches.end(),
                       [](const auto& branch) {
                           return !branch.second.empty();
                       });
}

std::optional<DeferredBTCCReceiptCandidate>
Chainstate::GetBestDeferredBTCCReceiptCandidate() const
{
    return GetBestDeferredReceiptCandidate(
        DeferredReceiptCertificateKind::BTCC_CHAINLOCK);
}

std::optional<DeferredBTCCReceiptCandidate>
Chainstate::GetBestDeferredPaymentAuditReceiptCandidate() const
{
    return GetBestDeferredReceiptCandidate(
        DeferredReceiptCertificateKind::PAYMENT_AUDIT);
}

std::optional<DeferredBTCCReceiptCandidate>
Chainstate::GetBestDeferredReceiptCandidate(
    DeferredReceiptCertificateKind kind) const
{
    AssertLockHeld(cs_main);
    std::optional<DeferredBTCCReceiptCandidate> best;
    CBlockIndexWorkComparator compare;
    for (const auto& [logical_id, dependency] :
         m_deferred_btcc_receipt_candidates) {
        if (dependency.kind != kind) continue;
        for (const auto& [carrier, candidates] : dependency.branches) {
            if ((carrier->nStatus &
                 (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) != 0 ||
                (carrier->nStatus & BLOCK_HAVE_DATA) == 0 ||
                carrier->IsAssumedValid() ||
                !carrier->IsValid(BLOCK_VALID_TRANSACTIONS) ||
                !carrier->HaveNumChainTxs()) {
                continue;
            }
            for (auto it{candidates.rbegin()}; it != candidates.rend(); ++it) {
                CBlockIndex* const candidate{*it};
                if ((candidate->nStatus &
                     (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) != 0 ||
                    (candidate->nStatus & BLOCK_HAVE_DATA) == 0 ||
                    candidate->IsAssumedValid() ||
                    !candidate->IsValid(BLOCK_VALID_TRANSACTIONS) ||
                    !candidate->HaveNumChainTxs() ||
                    (m_chain.Tip() != nullptr &&
                     candidate->nChainWork <= m_chain.Tip()->nChainWork)) {
                    continue;
                }
                if (!best || compare(best->best_candidate, candidate)) {
                    best = DeferredBTCCReceiptCandidate{
                        logical_id, carrier, candidate};
                }
                break;
            }
        }
    }
    return best;
}

bool Chainstate::IsBTCCReceiptCandidateDeferred(
    const CBlockIndex& candidate) const
{
    AssertLockHeld(cs_main);
    return FindDeferredBTCCReceiptDependency(candidate).has_value();
}

std::optional<std::pair<uint256, const CBlockIndex*>>
Chainstate::FindDeferredBTCCReceiptDependency(
    const CBlockIndex& candidate) const
{
    AssertLockHeld(cs_main);
    std::optional<std::pair<uint256, const CBlockIndex*>> earliest;
    for (const auto& [logical_id, dependency] :
        m_deferred_btcc_receipt_candidates) {
        for (const auto& [carrier, _] : dependency.branches) {
            if ((carrier->nStatus &
                 (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) != 0 ||
                (carrier->nStatus & BLOCK_HAVE_DATA) == 0 ||
                !carrier->HaveNumChainTxs() ||
                candidate.nHeight < carrier->nHeight ||
                candidate.GetAncestor(carrier->nHeight) != carrier) {
                continue;
            }
            if (!earliest ||
                carrier->nHeight < earliest->second->nHeight ||
                (carrier->nHeight == earliest->second->nHeight &&
                 logical_id < earliest->first)) {
                earliest = std::pair{logical_id, carrier};
            }
        }
    }
    return earliest;
}

void Chainstate::AddDeferredBTCCReceiptCandidate(
    const uint256& logical_id,
    const CBlockIndex& carrier,
    CBlockIndex& candidate)
{
    AssertLockHeld(cs_main);
    const auto dependency{m_deferred_btcc_receipt_candidates.find(logical_id)};
    Assume(dependency != m_deferred_btcc_receipt_candidates.end());
    const auto branch{dependency->second.branches.find(&carrier)};
    Assume(branch != dependency->second.branches.end());
    auto& candidates{branch->second};
    for (auto it{candidates.begin()}; it != candidates.end();) {
        CBlockIndex* const existing{*it};
        if (existing->nHeight >= candidate.nHeight &&
            existing->GetAncestor(candidate.nHeight) == &candidate) {
            return;
        }
        if (candidate.nHeight >= existing->nHeight &&
            candidate.GetAncestor(existing->nHeight) == existing) {
            it = candidates.erase(it);
        } else {
            ++it;
        }
    }
    candidates.insert(&candidate);
}

void Chainstate::RemoveDeferredBTCCReceiptCandidatesThrough(
    const CBlockIndex& unusable)
{
    AssertLockHeld(cs_main);
    const auto descends_from = [&](const CBlockIndex& candidate) {
        return candidate.nHeight >= unusable.nHeight &&
               candidate.GetAncestor(unusable.nHeight) == &unusable;
    };

    for (auto dependency{m_deferred_btcc_receipt_candidates.begin()};
         dependency != m_deferred_btcc_receipt_candidates.end();) {
        auto& branches{dependency->second.branches};
        for (auto branch{branches.begin()}; branch != branches.end();) {
            if (descends_from(*branch->first)) {
                branch = branches.erase(branch);
                continue;
            }
            auto& candidates{branch->second};
            for (auto candidate{candidates.begin()};
                 candidate != candidates.end();) {
                candidate = descends_from(**candidate)
                                ? candidates.erase(candidate)
                                : std::next(candidate);
            }
            branch = candidates.empty() ? branches.erase(branch)
                                        : std::next(branch);
        }
        if (branches.empty()) {
            dependency = m_deferred_btcc_receipt_candidates.erase(dependency);
        } else {
            ++dependency;
        }
    }
}

// SYSCOIN BEGIN: Batched deferred-receipt conflict cleanup.
void Chainstate::RemoveDeferredBTCCReceiptCandidatesIn(
    const std::unordered_set<const CBlockIndex*>& unusable)
{
    AssertLockHeld(cs_main);
    if (unusable.empty()) return;

    const auto is_unusable = [&](const CBlockIndex* candidate)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (unusable.contains(candidate)) return true;
        // Production deferred entries live in BlockManager and were covered
        // by the child-bucket walk. Preserve the public single-root helper's
        // behavior for synthetic/unindexed callers without adding ancestry
        // work to that indexed hot path.
        if (m_blockman.LookupBlockIndex(candidate->GetBlockHash()) ==
            candidate) {
            return false;
        }
        for (const CBlockIndex* ancestor{candidate->pprev};
             ancestor != nullptr; ancestor = ancestor->pprev) {
            if (unusable.contains(ancestor)) return true;
        }
        return false;
    };

    for (auto dependency{m_deferred_btcc_receipt_candidates.begin()};
         dependency != m_deferred_btcc_receipt_candidates.end();) {
        auto& branches{dependency->second.branches};
        for (auto branch{branches.begin()}; branch != branches.end();) {
            if (is_unusable(branch->first)) {
                branch = branches.erase(branch);
                continue;
            }
            auto& candidates{branch->second};
            for (auto candidate{candidates.begin()};
                 candidate != candidates.end();) {
                candidate = is_unusable(*candidate)
                                ? candidates.erase(candidate)
                                : std::next(candidate);
            }
            branch = candidates.empty() ? branches.erase(branch)
                                        : std::next(branch);
        }
        dependency = branches.empty()
                         ? m_deferred_btcc_receipt_candidates.erase(dependency)
                         : std::next(dependency);
    }
}
// SYSCOIN END: Batched deferred-receipt conflict cleanup.

// SYSCOIN: Retire only the exact deferred branch whose witness proved invalid.
bool ChainstateManager::RetireDeferredPaymentAuditReceiptCarrier(
    const uint256& witness_id,
    CBlockIndex& carrier)
{
    AssertLockHeld(cs_main);
    if (witness_id.IsNull()) return false;

    bool exact_branch_found{false};
    for (Chainstate* chainstate : GetAll()) {
        if (chainstate->m_chain.Contains(&carrier)) return false;
        const auto dependency{
            chainstate->m_deferred_btcc_receipt_candidates.find(witness_id)};
        if (dependency !=
                chainstate->m_deferred_btcc_receipt_candidates.end() &&
            dependency->second.kind ==
                DeferredReceiptCertificateKind::PAYMENT_AUDIT &&
            dependency->second.branches.contains(&carrier)) {
            exact_branch_found = true;
        }
    }
    if (!exact_branch_found) return false;

    BlockValidationState state;
    state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                  "bad-pq-payment-audit-certificate");
    ActiveChainstate().InvalidBlockFound(&carrier, state);
    for (Chainstate* chainstate : GetAll()) {
        chainstate->RemoveDeferredBTCCReceiptCandidatesThrough(carrier);
    }
    return true;
}

/** Delete all entries in setBlockIndexCandidates that are worse than the current tip. */
void Chainstate::PruneBlockIndexCandidates() {
    // SYSCOIN: A deferred branch stops mattering once it cannot improve the active
    // chain. Dropping equal-work entries also preserves the ordinary rule that
    // an already-active sibling is not reorganized merely because delayed
    // auxiliary validation became available.
    for (auto dependency{m_deferred_btcc_receipt_candidates.begin()};
         dependency != m_deferred_btcc_receipt_candidates.end();) {
        auto& branches{dependency->second.branches};
        for (auto branch{branches.begin()}; branch != branches.end();) {
            const CBlockIndex* const carrier{branch->first};
            if ((carrier->nStatus &
                 (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) != 0 ||
                (carrier->nStatus & BLOCK_HAVE_DATA) == 0 ||
                !carrier->HaveNumChainTxs()) {
                branch = branches.erase(branch);
                continue;
            }
            auto& candidates{branch->second};
            for (auto candidate{candidates.begin()};
                 candidate != candidates.end();) {
                CBlockIndex* const index{*candidate};
                const bool unusable{
                    (index->nStatus &
                     (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) != 0 ||
                    !(index->nStatus & BLOCK_HAVE_DATA) ||
                    !index->HaveNumChainTxs() ||
                    (m_chain.Tip() != nullptr &&
                     index->nChainWork <= m_chain.Tip()->nChainWork)};
                candidate = unusable ? candidates.erase(candidate)
                                     : std::next(candidate);
            }
            branch = candidates.empty() ? branches.erase(branch)
                                        : std::next(branch);
        }
        if (branches.empty()) {
            dependency = m_deferred_btcc_receipt_candidates.erase(dependency);
        } else {
            ++dependency;
        }
    }

    // Note that we can't delete the current block itself, as we may need to return to it later in case a
    // reorganization to a better block fails.
    std::set<CBlockIndex*, CBlockIndexWorkComparator>::iterator it = setBlockIndexCandidates.begin();
    while (it != setBlockIndexCandidates.end() && setBlockIndexCandidates.value_comp()(*it, m_chain.Tip())) {
        setBlockIndexCandidates.erase(it++);
    }
    // Either the current tip or a successor of it we're working towards is left in setBlockIndexCandidates.
    assert(!setBlockIndexCandidates.empty());
}

/**
 * Try to make some progress towards making pindexMostWork the active block.
 * pblock is either nullptr or a pointer to a CBlock corresponding to pindexMostWork.
 *
 * @returns true unless a system error occurred
 */
// SYSCOIN: Bind payload repair to the selected candidate, separately from invalidity.
bool Chainstate::ActivateBestChainStep(BlockValidationState& state, CBlockIndex* pindexMostWork, const std::shared_ptr<const CBlock>& pblock, bool& fInvalidFound, bool& fReceiptCandidateDeferred, ConnectTrace& connectTrace, std::optional<NEVMBlockReject>& rejection, std::optional<NEVMPayloadRepairSelection>& repair_selection)
{
    AssertLockHeld(cs_main);
    if (m_mempool) AssertLockHeld(m_mempool->cs);
    // SYSCOIN: Repair-selection authority must not outlive or cross activation steps.
    AssertLockHeld(m_chainstate_mutex);
    repair_selection.reset();
    const CBlockIndex* pindexOldTip = m_chain.Tip();
    const CBlockIndex* pindexFork = m_chain.FindFork(pindexMostWork);

    // SYSCOIN BEGIN: Close the durable-accept/enforcement scheduling gap.
    // Certificate acceptance fsyncs while holding m_chainstate_mutex, but
    // conflict publication follows in a separate acquisition. If ordinary
    // best-work activation wins that acquisition, reject its incompatible
    // inactive branch before disconnecting any block from the finalized view.
    if (llmq::chainLocksHandler != nullptr) {
        const CBlockIndex* durable_active_floor{nullptr};
        const CBlockIndex* durable_target{nullptr};
        bool replay_target_pending{false};
        std::string durable_error;
        if (!llmq::chainLocksHandler->GetDurableFinalityRecoveryFloor(
                durable_active_floor, durable_target, durable_error,
                llmq::CChainLocksHandler::DurableFinalityRecoveryMode::
                    ACTIVATION_REPLAY,
                &replay_target_pending)) {
            return state.Error(strprintf(
                "cannot establish durable finality before best-chain "
                "activation: %s",
                durable_error));
        }
        if (replay_target_pending) {
            if (pindexOldTip != nullptr || !CoinsTip().GetBestBlock().IsNull() ||
                pindexMostWork->nHeight != 0 ||
                pindexMostWork->GetBlockHash() !=
                    m_chainman.GetConsensus().hashGenesisBlock) {
                return state.Error(
                    "durable finality bootstrap requires empty-chainstate "
                    "genesis activation");
            }
        }
        if ((durable_active_floor == nullptr) !=
            (durable_target == nullptr)) {
            return state.Error(
                "incomplete durable finality boundary before best-chain "
                "activation");
        }
        if (durable_target != nullptr) {
            const bool candidate_descends_target{
                pindexMostWork->nHeight >= durable_target->nHeight &&
                pindexMostWork->GetAncestor(durable_target->nHeight) ==
                    durable_target};
            const bool target_descends_candidate{
                durable_target->nHeight >= pindexMostWork->nHeight &&
                durable_target->GetAncestor(pindexMostWork->nHeight) ==
                    pindexMostWork};
            if (!llmq::IsDurableChainLockCandidateCompatible(
                    pindexMostWork->nHeight, durable_target->nHeight,
                    candidate_descends_target, target_descends_candidate)) {
                const CBlockIndex* durable_fork{
                    LastCommonAncestor(pindexMostWork, durable_target)};
                if (pindexFork == nullptr || durable_fork == nullptr) {
                    return state.Error(
                        "cannot isolate incompatible durable-finality "
                        "candidate branch");
                }
                // The winner may share an inactive prefix with this candidate.
                // Mark only beyond both forks: preserve that winner prefix and
                // leave active conflicts for ordinary ChainLock enforcement.
                const int32_t conflict_fork_height{
                    std::max(pindexFork->nHeight, durable_fork->nHeight)};
                if (conflict_fork_height ==
                        std::numeric_limits<int32_t>::max() ||
                    pindexMostWork->nHeight <= conflict_fork_height) {
                    return state.Error(
                        "cannot isolate incompatible durable-finality "
                        "candidate branch");
                }
                CBlockIndex* conflict_root{pindexMostWork->GetAncestor(
                    conflict_fork_height + 1)};
                if (conflict_root == nullptr ||
                    m_chain.Contains(conflict_root)) {
                    return state.Error(
                        "invalid inactive durable-finality conflict root");
                }
                std::array<CBlockIndex*, 1> roots{conflict_root};
                if (!MarkConflictingBlocksInactive(state, roots)) {
                    return false;
                }
                LogPrintf(
                    "Chainstate::%s -- rejected best-work candidate %s "
                    "incompatible with durable PQ ChainLock %s\n",
                    __func__, pindexMostWork->GetBlockHash().ToString(),
                    durable_target->GetBlockHash().ToString());
                fInvalidFound = true;
                return true;
            }
            // Provisional ancestry permits validation, never a disconnect of
            // this chainstate's existing prefix, including background replay.
            if (!durable_target->IsValid(BLOCK_VALID_SCRIPTS) &&
                pindexOldTip != pindexFork) {
                return state.Error(
                    "provisional durable finality permits only forward activation");
            }
            // Leave the tip intact until the normal ChainLock retry can
            // resolve the gap. Import must finish to allow peer downloads.
            const auto* carrier = durable_target->m_last_poda_carrier;
            if (this == &m_chainman.ActiveChainstate() && pindexOldTip != pindexFork &&
                carrier && carrier->nHeight >= PoDAHistoryStart(m_chainman.GetConsensus()) && !m_chain.Contains(carrier)) {
                if (!m_chainman.CheckWinnerPoDA(*durable_target)) return true;
                // A competing header can give ConnectBlock a different
                // clock until explicit enforcement retires the losing fork.
                const auto* best = m_chainman.m_best_header;
                if (!best || best->GetAncestor(durable_target->nHeight) != durable_target) return true;
            }
        }
    }
    // SYSCOIN END: Preflight durable finality before best-chain disconnect.

    // Honor finality's branch selection before waiting for payload data.
    // Repeated delivery must not redo block reads or transaction/engine checks.
    if (this == &m_chainman.ActiveChainstate() &&
        m_chainman.IsWaitingForNEVMPayload(*pindexMostWork)) {
        return state.Error("nevm-payload-repair-pending");
    }

    std::optional<NEVMDisconnectPrefix> nevm_prefix;
    if (pindexOldTip != pindexFork &&
        !PrepareNEVMDisconnectPrefix(state, nevm_prefix)) {
        // SYSCOIN: Retry ordinary selection after recoverable preflight,
        // including repeated failures during a scheduled continuation.
        // No replacement child has been sent or gains activation authority.
        m_nevm_activation_continuation = true;
        return false;
    }

    // Disconnect active blocks which are no longer in the best chain.
    bool fBlocksDisconnected = false;
    DisconnectedBlockTransactions disconnectpool{MAX_DISCONNECTED_TX_POOL_SIZE * 1000};
    while (m_chain.Tip() && m_chain.Tip() != pindexFork) {
        // At or below the checked endpoint, Geth did apply the block and must
        // receive its ordinary exact-pair disconnect.
        const auto* prefix{nevm_prefix && nevm_prefix->ContainsUnapplied(*m_chain.Tip())
            ? &*nevm_prefix : nullptr};
        if (!DisconnectTip(state, &disconnectpool, true, true, prefix)) {
            // This is likely a fatal error, but keep the mempool consistent,
            // just in case. Only remove from the mempool in this case.
            MaybeUpdateMempoolForReorg(disconnectpool, false);
            // If we're unable to disconnect a block during normal operation,
            // then that is a failure of our local system -- we should abort
            // rather than stay on a less work chain.
            FatalError(m_chainman.GetNotifications(), state, "Failed to disconnect block; see debug.log for details");
            return false;
        }
        fBlocksDisconnected = true;
    }

    // Build list of new blocks to connect (in descending height order).
    std::vector<CBlockIndex*> vpindexToConnect;
    bool fContinue = true;
    int nHeight = pindexFork ? pindexFork->nHeight : -1;
    while (fContinue && nHeight != pindexMostWork->nHeight) {
        // Don't iterate the entire list of potential improvements toward the best tip, as we likely only need
        // a few blocks along the way.
        int nTargetHeight = std::min(nHeight + 32, pindexMostWork->nHeight);
        vpindexToConnect.clear();
        vpindexToConnect.reserve(nTargetHeight - nHeight);
        CBlockIndex* pindexIter = pindexMostWork->GetAncestor(nTargetHeight);
        while (pindexIter && pindexIter->nHeight != nHeight) {
            vpindexToConnect.push_back(pindexIter);
            pindexIter = pindexIter->pprev;
        }
        nHeight = nTargetHeight;

        // Connect new blocks.
        for (CBlockIndex* pindexConnect : reverse_iterate(vpindexToConnect)) {
            if (!ConnectTip(state, pindexConnect, pindexConnect == pindexMostWork ? pblock : std::shared_ptr<const CBlock>(), connectTrace, disconnectpool, rejection)) {
                if (state.IsInvalid()) {
                    rejection.reset();
                    // The block violates a consensus rule.
                    if (IsBlockRejectionCacheable(state.GetResult())) {
                        InvalidChainFound(vpindexToConnect.front());
                    }
                    state = BlockValidationState();
                    fInvalidFound = true;
                    fContinue = false;
                    break;
                } else if (rejection) {
                    // SYSCOIN BEGIN: Authorize only this rejected selected candidate.
                    // A flush may instead reject an earlier replayed block;
                    // such a verdict retains the ordinary predecessor rules.
                    if (rejection->IsPayload() &&
                        rejection->syscoin_hash == pindexConnect->GetBlockHash() &&
                        this == &m_chainman.ActiveChainstate() &&
                        m_chain.Tip() != nullptr &&
                        pindexConnect->pprev == m_chain.Tip()) {
                        repair_selection.emplace(NEVMPayloadRepairSelection{
                            *pindexMostWork, *pindexConnect, *m_chain.Tip()});
                    }
                    // SYSCOIN END: Preserve the selected ancestry across trace publication.
                    // Keep BlockChecked's operational result for this child.
                    // The rejected ancestor is handled after trace publication.
                    state = BlockValidationState{};
                    fContinue = false;
                    break;
                } else if (state.GetRejectReason() ==
                               BTCC_RECEIPT_CERTIFICATE_PENDING ||
                           state.GetRejectReason() ==
                               PAYMENT_AUDIT_RECEIPT_CERTIFICATE_PENDING) {
                    // SYSCOIN: The block is neither valid nor invalid until its
                    // exact receipt certificate arrives. Quarantine every
                    // currently eligible tip through this carrier so an
                    // attacker-selected nonexistent ID cannot monopolize the
                    // work selector. Acceptance of that exact logical object
                    // restores the branch below.
                    const CBlock* carrier_block{
                        pindexConnect == pindexMostWork && pblock
                            ? pblock.get()
                            : nullptr};
                    CBlock disk_block;
                    if (carrier_block == nullptr) {
                        if (!m_blockman.ReadBlockFromDisk(disk_block,
                                                          *pindexConnect)) {
                            state = BlockValidationState{};
                            return state.Error(
                                "pq-btcc-pending-carrier-read-failed");
                        }
                        carrier_block = &disk_block;
                    }
                    const bool payment_audit_dependency{
                        state.GetRejectReason() ==
                        PAYMENT_AUDIT_RECEIPT_CERTIFICATE_PENDING};
                    bool deferred{false};
                    if (payment_audit_dependency) {
                        llmq::pq::PaymentAuditReceipt receipt;
                        deferred =
                            ExtractPaymentAuditReceipt(*carrier_block,
                                                       receipt) &&
                            !receipt.IsNull() &&
                            DeferPaymentAuditReceiptCandidates(
                                receipt.audit_witness_id, *pindexConnect);
                    } else {
                        llmq::pq::BTCCReceipt receipt;
                        deferred = ExtractBTCCReceipt(*carrier_block,
                                                      receipt) &&
                                   !receipt.IsNull() &&
                                   DeferBTCCReceiptCandidates(
                                       receipt.chainlock_logical_id,
                                       *pindexConnect);
                    }
                    if (!deferred) {
                        state = BlockValidationState{};
                        return state.Error(
                            "pq-receipt-pending-candidate-defer-failed");
                    }
                    state = BlockValidationState{};
                    fReceiptCandidateDeferred = true;
                    fContinue = false;
                    break;
                } else {
                    // A system error occurred (disk space, database error, ...).
                    // Make the mempool consistent with the current tip, just in case
                    // any observers try to use it before shutdown.
                    MaybeUpdateMempoolForReorg(disconnectpool, false);
                    return false;
                }
            } else {
                PruneBlockIndexCandidates();
                if (!pindexOldTip || m_chain.Tip()->nChainWork > pindexOldTip->nChainWork) {
                    // We're in a better position than we were. Return temporarily to release the lock.
                    fContinue = false;
                    break;
                }
            }
        }
    }

    if (fBlocksDisconnected) {
        // If any blocks were disconnected, disconnectpool may be non empty.  Add
        // any disconnected transactions back to the mempool.
        MaybeUpdateMempoolForReorg(disconnectpool, true);
    }
    if (m_mempool) {
        const auto& params{m_chainman.GetConsensus()};
        const int next_height{m_chain.Height() + 1};
        if (p2mr::IsActive(params.nPQActivationHeight, next_height) &&
            (!pindexOldTip || pindexOldTip->nHeight + 1 < params.nPQActivationHeight)) {
            // Reorg resurrection has restored any disconnected funding parents
            // and their descendant links. Finish before releasing the mempool lock.
            if (!fBlocksDisconnected) {
                // DisconnectTip already drops mints before reaccepting disconnected transactions.
                m_mempool->RemoveMintTransactionsForReorg();
            }
            m_mempool->RemoveInvalidNEVMBurnsForPQActivation(CoinsTip(), params.hashGenesisBlock);
        }
        m_mempool->check(CoinsTip(), next_height);
    }

    CheckForkWarningConditions();

    return true;
}

static SynchronizationState GetSynchronizationState(bool init)
{
    if (!init) return SynchronizationState::POST_INIT;
    if (::fReindex) return SynchronizationState::INIT_REINDEX;
    return SynchronizationState::INIT_DOWNLOAD;
}

static bool NotifyHeaderTip(ChainstateManager& chainman) LOCKS_EXCLUDED(cs_main)
{
    bool fNotify = false;
    bool fInitialBlockDownload = false;
    static CBlockIndex* pindexHeaderOld = nullptr;
    CBlockIndex* pindexHeader = nullptr;
    {
        LOCK(cs_main);
        pindexHeader = chainman.m_best_header;

        if (pindexHeader != pindexHeaderOld) {
            fNotify = true;
            fInitialBlockDownload = chainman.IsInitialBlockDownload();
            pindexHeaderOld = pindexHeader;
        }
    }
    // Send block tip changed notifications without cs_main
    if (fNotify) {
        chainman.GetNotifications().headerTip(GetSynchronizationState(fInitialBlockDownload), pindexHeader->nHeight, pindexHeader->nTime, false);
        // SYSCOIN
        GetMainSignals().NotifyHeaderTip(pindexHeader);
    }
    return fNotify;
}

static void LimitValidationInterfaceQueue() LOCKS_EXCLUDED(cs_main) {
    AssertLockNotHeld(cs_main);
    if (GetMainSignals().CallbacksPending() > 10) {
        SyncWithValidationInterfaceQueue();
    }
}

bool Chainstate::ActivateBestChain(BlockValidationState& state, std::shared_ptr<const CBlock> pblock)
// SYSCOIN BEGIN: Preserve ordinary activation and privately bound recovery retries.
{
    return ActivateBestChainInternal(state, std::move(pblock), nullptr);
}

// SYSCOIN: Only Core's locally classified engine and transport failures are
// retryable here. A failed replay can wrap that same reason with its block height.
static bool IsRetryableNEVMImportError(std::string_view reason)
{
    constexpr std::string_view replay_prefix{"nevm-live-recovery-connect:"};
    if (reason.starts_with(replay_prefix)) {
        reason.remove_prefix(replay_prefix.size());
        const auto separator{reason.find_first_not_of("0123456789")};
        if (separator == 0 || separator == std::string_view::npos || reason[separator] != ':') return false;
        reason.remove_prefix(separator + 1);
    }
    return reason == "nevm-connect-response-invalid-data" || reason == "nevm-connect-not-sent" ||
        reason == "nevm-response-not-found" || reason == "nevm-not-connected" ||
        reason == "nevm-flush-unavailable" || reason == "nevm-blockinfo-unavailable" ||
        reason == "nevm-header-not-sent" || reason == "ZMQ_RCVTIMEO" ||
        reason == "nevm-pending-connect-durability-unavailable";
}

bool Chainstate::ActivateBestChainForImport(BlockValidationState& state, std::shared_ptr<const CBlock> pblock)
{
    for (;;) {
        bool retry{false};
        if (ActivateBestChainInternal(state, pblock, nullptr, false, &retry)) return true;
        if (!retry || m_chainman.m_interrupt) return false;
        LogPrint(BCLog::REINDEX, "Retrying disk import after NEVM connect failure: %s\n", state.ToString());
        // The import thread owns this retry while the periodic worker is gated.
        // Drop activation locks and observe shutdown throughout the backoff.
        for (int i{0}; i < 25 && !m_chainman.m_interrupt; ++i) {
            UninterruptibleSleep(std::chrono::milliseconds{200});
        }
        if (m_chainman.m_interrupt) return false;
        state = BlockValidationState{};
    }
}

bool Chainstate::ActivateBestChainInternal(BlockValidationState& state,
    std::shared_ptr<const CBlock> pblock, const CBlockIndex* nevm_pending,
    bool nevm_continuation, bool* retry_nevm_import)
// SYSCOIN END: The internal entry acquires the ordinary activation locks.
{
    AssertLockNotHeld(m_chainstate_mutex);

    // Note that while we're often called here from ProcessNewBlock, this is
    // far from a guarantee. Things in the P2P/RPC will often end up calling
    // us in the middle of ProcessNewBlock - do not assume pblock is set
    // sanely for performance or correctness!
    AssertLockNotHeld(cs_main);
    // ABC maintains a fair degree of expensive-to-calculate internal state
    // because this function periodically releases cs_main so that it does not lock up other threads for too long
    // during large connects - and to allow for e.g. the callback queue to drain
    // we use m_chainstate_mutex to enforce mutual exclusion so that only one caller may execute this function at a time
    LOCK(m_chainstate_mutex);

    // Belt-and-suspenders check that we aren't attempting to advance the background
    // chainstate past the snapshot base block.
    if (WITH_LOCK(::cs_main, return m_disabled)) {
        LogPrintf("m_disabled is set - this chainstate should not be in operation. "
            "Please report this as a bug. %s\n", PACKAGE_BUGREPORT);
        return false;
    }
    // SYSCOIN: Persistence failure must not permit another activation to
    // mutate or replace the unrecorded external attempt before shutdown.
    if (WITH_LOCK(cs_main, return m_chainman.m_nevm_pending_connect_record &&
        !m_chainman.m_nevm_pending_connect_durable)) {
        return state.Error("nevm-pending-connect-not-durable");
    }

    // SYSCOIN BEGIN: Consume aligned recovery's ordinary continuation once.
    if (nevm_continuation) {
        LOCK(cs_main);
        if (this != &m_chainman.ActiveChainstate() || !m_nevm_activation_continuation ||
            !m_chainman.m_nevm_prefix_recovery_needed || !m_chainman.NEVMPrefixRecoveryAllowed()) {
            return state.Error("nevm-live-recovery-continuation-changed");
        }
        // SYSCOIN: Another activation may have applied a new lost-ACK child
        // during the worker's lock handoff, even reapplying the same identity.
        // Prove the current Core pair before consuming any retained attempt.
        const CBlockIndex* tip{m_chain.Tip()};
        uint64_t count{0};
        uint256 syscoin_hash;
        std::string error;
        if (!FlushAndGetNEVMBlockInfo(count, syscoin_hash, error)) return state.Error(error);
        const int64_t start{m_chainman.GetConsensus().nNEVMStartBlock};
        if (tip == nullptr || (tip->nHeight < start ? (count != 0 || !syscoin_hash.IsNull()) :
            !DoesNEVMBlockInfoMatchSyscoinBlock(start, count, tip->nHeight,
                                               syscoin_hash, tip->GetBlockHash()))) {
            return state.Error("nevm-live-recovery-continuation-pair-changed");
        }
        if (!m_chainman.ClearNEVMPendingConnect(count, syscoin_hash, error)) return state.Error(error);
        m_nevm_activation_continuation = false;
        m_nevm_pending_connect.reset();
    }
    // SYSCOIN END: The normal selector and finality checks choose all further work.

    CBlockIndex *pindexMostWork = nullptr;
    CBlockIndex *pindexNewTip = nullptr;
    bool base_sync_completed{false};
    bool waiting_for_nevm_status{false};
    bool blocks_connected_this_call{false};
    do {
        std::optional<NEVMBlockReject> rejection;
        // SYSCOIN: Keep the failed step's selection even if the work cache resets.
        std::optional<NEVMPayloadRepairSelection> repair_selection;
        // Block until the validation queue drains. This should largely
        // never happen in normal operation, however may happen during
        // reindex, causing memory blowup if we run too far ahead.
        // Note that if a validationinterface callback ends up calling
        // ActivateBestChain this may lead to a deadlock! We should
        // probably have a DEBUG_LOCKORDER test for this in the future.
        LimitValidationInterfaceQueue();
        {
            LOCK(cs_main);
            // Lock transaction pool for at least as long as it takes for connectTrace to be consumed
            LOCK(MempoolMutex());
            // SYSCOIN: Cache priority follows base-chain sync even when PQ
            // authentication keeps the public IBD latch active.
            const bool was_base_sync_complete{
                m_chainman.IsBaseBlockSyncComplete()};
            const CBlockIndex* recovering_nevm_pair{nullptr};
            if (this == &m_chainman.ActiveChainstate() &&
                m_chainman.HasPendingNEVMStartupPair()) {
                const auto pair{*m_chainman.m_nevm_startup_pair};
                const CBlockIndex* applied{m_blockman.LookupBlockIndex(pair.block_hash)};
                std::string startup_pair_error;
                if (applied == nullptr) {
                    if (m_chainman.GetPQLegacyUpgrade() &&
                        !m_chainman.MaybeCompleteNEVMStartupPair(startup_pair_error)) {
                        return state.Error(startup_pair_error);
                    }
                    if (m_chain.Tip() != nullptr || pair.height <= 0) return true;
                    // Startup waits for genesis before opening Core's peer
                    // network. Activate only genesis while the applied pair's
                    // ancestry is unknown, even if other candidates are indexed.
                    pindexMostWork = m_blockman.LookupBlockIndex(
                        m_chainman.GetConsensus().hashGenesisBlock);
                    if (pindexMostWork == nullptr ||
                        !(pindexMostWork->nStatus & BLOCK_HAVE_DATA) ||
                        (pindexMostWork->nStatus &
                         (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK))) {
                        return true;
                    }
                } else {
                    recovering_nevm_pair = applied;
                    // Missing data may wait, but a newly known or conflicted
                    // applied pair must still fail closed before selection.
                    if (!m_chainman.CheckNEVMStartupConnect(*applied, startup_pair_error) ||
                        (m_chain.Tip() != nullptr && m_chain.Height() < pair.height &&
                         !m_chainman.CheckNEVMStartupConnect(*m_chain.Tip(), startup_pair_error))) {
                        return state.Error(startup_pair_error);
                    }
                }
                if (!m_chainman.MaybeCompleteNEVMStartupPair(startup_pair_error)) {
                    return state.Error(startup_pair_error);
                }
                if (m_chainman.HasPendingNEVMStartupPair() &&
                    m_chain.Height() >= pair.height) {
                    // Pause at the recovered prefix until a fresh status is
                    // available. Still flush any blocks connected this call.
                    waiting_for_nevm_status = true;
                    break;
                }
            }
            CBlockIndex* starting_tip = m_chain.Tip();
            bool blocks_connected = false;
            // SYSCOIN: Retired candidates and deferred receipt branches yield
            // immediately to another already-known candidate.
            bool select_alternative{false};
            do {
                select_alternative = false;
                // We absolutely may not unlock cs_main until we've made forward progress
                // (with the exception of shutdown due to hardware issues, low disk space, etc).
                ConnectTrace connectTrace; // Destructed before cs_main is unlocked

                if (pindexMostWork == nullptr) {
                    pindexMostWork = FindMostWorkChain();
                }

                // Whether we have anything to do at all.
                if (pindexMostWork == nullptr || pindexMostWork == m_chain.Tip()) {
                    break;
                }

                // SYSCOIN BEGIN: Revalidate after the scheduler releases its locks.
                if (nevm_pending) {
                    if (!m_chainman.m_nevm_prefix_recovery_needed || !m_chainman.NEVMPrefixRecoveryAllowed() ||
                        NEVMPendingConnectCandidate() != nevm_pending) {
                        return state.Error("nevm-live-recovery-pending-changed");
                    }
                    // Keep ordinary finality and validation checks, but finish
                    // only this child even when selection has more descendants.
                    pindexMostWork = m_blockman.LookupBlockIndex(nevm_pending->GetBlockHash());
                }
                // SYSCOIN END: Bound this activation to the exact pending child.

                bool fInvalidFound = false;
                bool fReceiptCandidateDeferred = false;
                std::shared_ptr<const CBlock> nullBlockPtr;
                // SYSCOIN: Bootstrap genesis before applying durable finality
                // to retained candidates, then resume the cached highest work.
                CBlockIndex* step_target{m_chain.Tip() == nullptr
                    ? pindexMostWork->GetAncestor(0) : pindexMostWork};
                // SYSCOIN BEGIN: Keep a scheduled publication gated until a fresh pair check.
                const bool step_completed{ActivateBestChainStep(state, step_target, pblock && pblock->GetHash() == step_target->GetBlockHash() ? pblock : nullBlockPtr, fInvalidFound, fReceiptCandidateDeferred, connectTrace, rejection, repair_selection)};
                if (nevm_pending || nevm_continuation) m_chainman.m_nevm_prefix_recovery_needed = true;
                if (!step_completed) {
                    // SYSCOIN: Preflight failures rearm selection in the step.
                    // Retain new unresolved connects too, but do not create a
                    // retry loop for unrelated noncacheable validation refusal.
                    if (nevm_continuation && m_nevm_pending_connect) {
                        m_nevm_activation_continuation = true;
                    }
                    // SYSCOIN: Capture ownership under activation's own locks.
                    // A later import retry still goes through normal selection.
                    if (retry_nevm_import && this == &m_chainman.ActiveChainstate() && state.IsError() && !rejection &&
                        IsRetryableNEVMImportError(state.GetRejectReason()) &&
                        m_chainman.m_nevm_pending_connect_durable && m_chainman.m_nevm_pending_connect_record) {
                        const auto& [parent, child]{*m_chainman.m_nevm_pending_connect_record};
                        const auto* recorded{m_blockman.LookupBlockIndex(child)};
                        // The next connect can also be waiting for a durability
                        // fence on the child Core has just published.
                        *retry_nevm_import = recorded && recorded->pprev && recorded->pprev->GetBlockHash() == parent &&
                            (m_chain.Contains(recorded) || recorded == NEVMPendingConnectCandidate());
                    }
                    // A system error occurred
                    return false;
                }
                // SYSCOIN END: A synchronous predecessor retry cannot clear this obligation.
                // SYSCOIN: A pending auxiliary certificate can end this step
                // without connecting a block. Consume ConnectTrace's
                // single-use result exactly once while distinguishing that
                // case from real chain progress.
                auto& connected_blocks = connectTrace.GetBlocksConnected();
                blocks_connected = blocks_connected ||
                                   starting_tip != m_chain.Tip() ||
                                   !connected_blocks.empty();
                blocks_connected_this_call = blocks_connected_this_call || blocks_connected;

                // SYSCOIN BEGIN: Reselect only a different eligible candidate.
                if (fInvalidFound) {
                    // Reselect through the ancestry filter: a rejected ancestor
                    // may not have marked the selected descendant failed yet.
                    // A noncacheable representation can remain best, so only
                    // continue immediately when selection finds another branch.
                    const CBlockIndex* attempted{pindexMostWork};
                    pindexMostWork = nullptr;
                    if (!m_chainman.m_interrupt) {
                        CBlockIndex* next{FindMostWorkChain()};
                        select_alternative = next != nullptr &&
                            next != attempted && next != m_chain.Tip();
                        if (select_alternative) pindexMostWork = next;
                    }
                }
                // SYSCOIN END: Reselect only a different eligible candidate.
                if (recovering_nevm_pair != nullptr && blocks_connected &&
                    m_chain.Height() >= recovering_nevm_pair->nHeight) {
                    // Revisit the fresh-status gate even when the selected
                    // recovery prefix is now the tip, then resume fork choice
                    // in this call once reconciliation completes.
                    // Below that endpoint retain Bitcoin's ordinary cached
                    // target: selecting again after each block would rescan
                    // the entire remaining recovery ancestry quadratically.
                    pindexMostWork = nullptr;
                }
                pindexNewTip = m_chain.Tip();

                for (const PerBlockConnectTrace& trace : connected_blocks) {
                    assert(trace.pblock && trace.pindex);
                    GetMainSignals().BlockConnected(this->GetRole(), trace.pblock, trace.pindex);
                }

                if (rejection) break;

                // SYSCOIN: One pending-child attempt must not select a sibling
                // after a finality refusal or deferred auxiliary dependency.
                if (nevm_pending) break;

                if (fReceiptCandidateDeferred) {
                    // The quarantined branch is deliberately absent from the
                    // work set. Select again immediately so an already-known
                    // verifiable sibling can make progress without waiting for
                    // another block or scheduler tick.
                    pindexMostWork = nullptr;
                    select_alternative = true;
                    continue;
                }

                // This will have been toggled in
                // ActivateBestChainStep -> ConnectTip -> MaybeCompleteSnapshotValidation,
                // if at all, so we should catch it here.
                //
                // Break this do-while to ensure we don't advance past the base snapshot.
                if (m_disabled) {
                    break;
                }
            } while (select_alternative ||
                     !m_chain.Tip() ||
                     (starting_tip && CBlockIndexWorkComparator()(
                                          m_chain.Tip(), starting_tip)));
            if (!blocks_connected && !rejection) {
                // A recovery iteration may have connected a prefix before
                // this one ran out of eligible work. Preserve its final flush.
                if (blocks_connected_this_call) break;
                return true;
            }
            const CBlockIndex* pindexFork = m_chain.FindFork(starting_tip);
            bool still_in_ibd = m_chainman.IsInitialBlockDownload();
            base_sync_completed = base_sync_completed ||
                                  (!was_base_sync_complete &&
                                   m_chainman.IsBaseBlockSyncComplete());

            // Notify external listeners about the new tip.
            // Enqueue while holding cs_main to ensure that UpdatedBlockTip is called in the order in which blocks are connected
            if (this == &m_chainman.ActiveChainstate() && pindexFork != pindexNewTip) {
                // SYSCOIN Notify ValidationInterface subscribers
                if(deterministicMNManager)
                    deterministicMNManager->UpdatedBlockTip(pindexNewTip);
                GetMainSignals().UpdatedBlockTip(pindexNewTip, pindexFork, m_chainman, still_in_ibd);
                // Always notify the UI if a new block tip was connected
                if (kernel::IsInterrupted(m_chainman.GetNotifications().blockTip(GetSynchronizationState(still_in_ibd), *pindexNewTip))) {
                    if (rejection) {
                        return state.Error("nevm-rejected-block-invalidation-interrupted");
                    }
                    // Just breaking and returning success for now. This could
                    // be changed to bubble up the kernel::Interrupted value to
                    // the caller so the caller could distinguish between
                    // completed and interrupted operations.
                    break;
                }
            }
        }
        if (rejection) {
            // No connection view, mempool lock or unpublished trace survives
            // here. Reuse ordinary invalidation while retaining activation
            // exclusion across the verified engine endpoint and local undo.
            // SYSCOIN: Replay callers have no authority to select an inactive fork.
            if (!ReconcileRejectedNEVMBlock(state, *rejection,
                    repair_selection ? &*repair_selection : nullptr)) return false;
            pindexNewTip = WITH_LOCK(cs_main, return m_chain.Tip());
            pindexMostWork = nullptr;
            pblock.reset();
            blocks_connected_this_call = true;
        }
        // When we reach this point, we switched to a new tip (stored in pindexNewTip).

        if (base_sync_completed) {
            // PQ authentication can extend public IBD beyond block sync. Move
            // cache priority to background snapshot validation as soon as the
            // active base chain itself is current.
            LOCK(::cs_main);
            m_chainman.MaybeRebalanceCaches();
            base_sync_completed = false;
        }

        if (WITH_LOCK(::cs_main, return m_disabled)) {
            // Background chainstate has reached the snapshot base block, so exit.

            // Restart indexes to resume indexing for all blocks unique to the snapshot
            // chain. This resumes indexing "in order" from where the indexing on the
            // background validation chain left off.
            //
            // This cannot be done while holding cs_main (within
            // MaybeCompleteSnapshotValidation) or a cs_main deadlock will occur.
            if (m_chainman.restart_indexes) {
                m_chainman.restart_indexes();
            }
            break;
        }

        // We check interrupt only after giving ActivateBestChainStep a chance to run once so that we
        // never interrupt before connecting the genesis block during LoadChainTip(). Previously this
        // caused an assert() failure during interrupt in such cases as the UTXO DB flushing checks
        // that the best block hash is non-null.
        // SYSCOIN: A scheduled pending-child retry performs only one step.
        if (nevm_pending || m_chainman.m_interrupt) break;
    } while (pindexNewTip != pindexMostWork);

    if (this == &m_chainman.ActiveChainstate() && !waiting_for_nevm_status) {
        LOCK(cs_main);
        std::string startup_pair_error;
        if (!m_chainman.MaybeCompleteNEVMStartupPair(startup_pair_error)) {
            // The connected blocks and notifications are already published.
            // A confirmed pair mismatch is a local error, not block invalidity.
            return state.Error(startup_pair_error);
        }
    }

    m_chainman.CheckBlockIndex();

    // Write changes periodically to disk, after relay.
    if (!FlushStateToDisk(state, FlushStateMode::PERIODIC)) {
        return false;
    }
    return true;
}

bool Chainstate::PreciousBlock(BlockValidationState& state, CBlockIndex* pindex)
{
    {
        LOCK(cs_main);
        if (pindex->nChainWork < m_chain.Tip()->nChainWork) {
            // Nothing to do, this block is not at the tip.
            return true;
        }
        if (m_chain.Tip()->nChainWork > m_chainman.nLastPreciousChainwork) {
            // The chain has been extended since the last call, reset the counter.
            m_chainman.nBlockReverseSequenceId = -1;
        }
        m_chainman.nLastPreciousChainwork = m_chain.Tip()->nChainWork;
        setBlockIndexCandidates.erase(pindex);
        pindex->nSequenceId = m_chainman.nBlockReverseSequenceId;
        if (m_chainman.nBlockReverseSequenceId > std::numeric_limits<int32_t>::min()) {
            // We can't keep reducing the counter if somebody really wants to
            // call preciousblock 2**31-1 times on the same set of tips...
            m_chainman.nBlockReverseSequenceId--;
        }
        // SYSCOIN
        if (pindex->IsValid(BLOCK_VALID_TRANSACTIONS) && !(pindex->nStatus & BLOCK_CONFLICT_CHAINLOCK) && pindex->HaveNumChainTxs()) {
            setBlockIndexCandidates.insert(pindex);
            PruneBlockIndexCandidates();
        }
    }

    return ActivateBestChain(state, std::shared_ptr<const CBlock>());
}
// SYSCOIN BEGIN: PQ ChainLock enforcement with explicit provenance.
bool Chainstate::EnforceBestChainLock(
    const CBlockIndex* bestChainLockBlockIndex,
    const CBlockIndex* finalized_predecessor,
    ChainLockEnforcementProvenance provenance,
    const std::function<void(ChainLockPreDisconnectFailure)>& on_pre_disconnect_failure)
{
    AssertLockNotHeld(m_chainstate_mutex);
    AssertLockNotHeld(cs_main);
    if (!bestChainLockBlockIndex) {
        // we don't have the header/block, so we can't do anything right now
        return true;
    }
    BlockValidationState state;
    // Go backwards through the chain referenced by clsig until we find a block that is part of the main chain and invalidate the fork block (next block in main chain).
    LogPrint(BCLog::CHAINLOCKS, "Chainstate::%s -- enforcing block %s via CLSIG\n", __func__, bestChainLockBlockIndex->GetBlockHash().ToString());
    if (!EnforceBlock(state, bestChainLockBlockIndex,
                      finalized_predecessor, provenance, on_pre_disconnect_failure)) {
        return false;
    }
    // no cs_main allowed
    const bool activateNeeded = WITH_LOCK(::cs_main, return m_chain.Tip()->GetAncestor(bestChainLockBlockIndex->nHeight)) != bestChainLockBlockIndex;
    if (!activateNeeded) {
        const auto [tip_hash, tip_height, ancestor_hash] = WITH_LOCK(::cs_main, {
            const CBlockIndex* tip = m_chain.Tip();
            const CBlockIndex* ancestor = tip ? tip->GetAncestor(bestChainLockBlockIndex->nHeight) : nullptr;
            return std::make_tuple(
                tip ? tip->GetBlockHash().ToString() : std::string("null"),
                tip ? tip->nHeight : -1,
                ancestor ? ancestor->GetBlockHash().ToString() : std::string("null"));
        });
        LogPrint(BCLog::CHAINLOCKS, "Chainstate::%s -- no activation needed, tip=%s@%d ancestor_at_cl=%s cl=%s@%d\n",
                __func__, tip_hash, tip_height, ancestor_hash, bestChainLockBlockIndex->GetBlockHash().ToString(), bestChainLockBlockIndex->nHeight);
    }
    if (activateNeeded) {
        if(!ActivateBestChain(state, nullptr)) {
            LogPrintf("Chainstate::%s -- ActivateBestChain failed: %s\n", __func__, state.ToString());
            return false;
        }
    }
    return true;
}
bool Chainstate::EnforceBlock(
    BlockValidationState& state, const CBlockIndex* pindex,
    const CBlockIndex* finalized_predecessor,
    ChainLockEnforcementProvenance provenance,
    const std::function<void(ChainLockPreDisconnectFailure)>& on_pre_disconnect_failure)
{
    AssertLockNotHeld(m_chainstate_mutex);
    AssertLockNotHeld(cs_main);
    // We do not allow ActivateBestChain() to run while InvalidateBlock()/MarkConflictingBlock() is
    // running, as that could cause the tip to change while we disconnect
    // blocks.
    LOCK(m_chainstate_mutex);
    LOCK(cs_main);
    if (pindex == nullptr || finalized_predecessor == nullptr) {
        LogPrintf("Chainstate::%s -- refusing ChainLock with an unavailable "
                  "finality interval\n", __func__);
        return false;
    }
    const bool exact_local{
        provenance == ChainLockEnforcementProvenance::EXACT_LOCAL};
    const bool verified_durable{
        provenance == ChainLockEnforcementProvenance::
                          VERIFIED_DURABLE_CERTIFICATE};
    // An active ancestor needs no reconnect, so pruning its already-validated
    // body cannot strand durable finality on restart. Changing branches still
    // requires the candidate bytes before any conflict is published.
    const bool already_active{m_chain.Contains(pindex)};
    constexpr uint32_t exact_local_provenance{
        BLOCK_PQ_BTCC_INDEX_VALIDATED |
        BLOCK_PQ_RECEIPT_INDEX_VALIDATED};
    const bool receipt_provenance{
        exact_local
            ? (pindex->nStatus & exact_local_provenance) ==
                  exact_local_provenance
            : (pindex->nStatus &
               BLOCK_PQ_RECEIPT_INDEX_VALIDATED) != 0};
    const CBlockIndex* resolved_predecessor{pindex};
    while (resolved_predecessor != nullptr &&
           resolved_predecessor->nHeight >
               finalized_predecessor->nHeight) {
        resolved_predecessor = resolved_predecessor->pprev;
    }
    const bool valid_finality_range{
        finalized_predecessor->nHeight < pindex->nHeight &&
        resolved_predecessor == finalized_predecessor};
    if (!valid_finality_range || (!exact_local && !verified_durable) ||
        (!already_active && !(pindex->nStatus & BLOCK_HAVE_DATA)) ||
        (pindex->nStatus & BLOCK_FAILED_MASK) ||
        pindex->IsAssumedValid() || !receipt_provenance ||
        !pindex->IsValid(BLOCK_VALID_SCRIPTS) ||
        (CSuperblock::IsValidBlockHeight(pindex->nHeight) &&
         !verified_durable &&
         !(pindex->nStatus & BLOCK_GOVERNANCE_VALIDATED))) {
        LogPrintf("Chainstate::%s -- refusing invalid or unverified ChainLock target %s\n",
                  __func__, pindex->GetBlockHash().ToString());
        return false;
    }
    // Every certificate authenticates an exact, bounded successor interval.
    // Mark siblings throughout that interval even when the target is already
    // active; otherwise a branch indexed before acceptance can later extend
    // above the best ChainLock height and evade the height-local admission
    // check.
    // SYSCOIN BEGIN: Publish all interval conflicts in one indexed batch.
    std::vector<CBlockIndex*> conflict_roots;
    const CBlockIndex* pindex_walk = pindex;
    while (pindex_walk &&
           pindex_walk->nHeight >= finalized_predecessor->nHeight) {
        // Mark all blocks that have the same prevBlockHash but are not equal to blockHash as conflicting
        if (pindex_walk->pprev != nullptr) {
            auto itp = m_blockman.LookupBlockIndexPrev(
                pindex_walk->pprev->GetBlockHash());
            for (auto jt = itp.first; jt != itp.second; ++jt) {
                if (jt->second == pindex_walk ||
                    (jt->second->nStatus & BLOCK_CONFLICT_CHAINLOCK)) {
                    continue;
                }
                conflict_roots.push_back(jt->second);
            }
        }
        pindex_walk = pindex_walk->pprev;
    }
    if (!already_active && !m_chainman.CheckWinnerPoDA(*pindex)) {
        if (on_pre_disconnect_failure) on_pre_disconnect_failure(ChainLockPreDisconnectFailure::PODA_UNAVAILABLE);
        return state.Error("chainlock-poda-unavailable");
    }

    // Establish any unapplied suffix before conflict publication or undo.
    // Failure here is retryable; no partial finality unwind has begun.
    std::optional<NEVMDisconnectPrefix> nevm_prefix;
    bool transport_unavailable{false};
    if (std::any_of(conflict_roots.begin(), conflict_roots.end(),
                    [this](const CBlockIndex* root) { return m_chain.Contains(root); }) &&
        !PrepareNEVMDisconnectPrefix(state, nevm_prefix, &transport_unavailable)) {
        // SYSCOIN: publish the outcome before another attempt can change this branch.
        if (on_pre_disconnect_failure) {
            on_pre_disconnect_failure(transport_unavailable
                ? ChainLockPreDisconnectFailure::NEVM_TRANSPORT_UNAVAILABLE
                : ChainLockPreDisconnectFailure::NEVM_PREFLIGHT_ERROR);
        }
        return false;
    }
    bool interrupted_before_disconnect{false};
    if (!conflict_roots.empty() &&
        !MarkConflictingBlocks(
            state, conflict_roots,
            ChainLockConflictMarkingMode::DISCONNECT_ACTIVE,
            nevm_prefix ? &*nevm_prefix : nullptr, &interrupted_before_disconnect)) {
        if (interrupted_before_disconnect) {
            if (on_pre_disconnect_failure) on_pre_disconnect_failure(ChainLockPreDisconnectFailure::SHUTDOWN_REQUESTED);
            return false;
        }
        LogPrintf("Chainstate::%s -- batched conflict marking failed: %s\n",
                  __func__, state.ToString());
        // A partially disconnected finality interval is unsafe to continue.
        assert(false);
    }
    for (const CBlockIndex* conflict_root : conflict_roots) {
        LogPrintf("Chainstate::%s -- marked block %s as conflicting\n",
                  __func__, conflict_root->GetBlockHash().ToString());
    }
    // SYSCOIN END: Publish all interval conflicts in one indexed batch.
    return true;
}
// SYSCOIN END: PQ ChainLock enforcement with explicit provenance.
// SYSCOIN
bool Chainstate::InvalidateBlock(BlockValidationState& state, CBlockIndex *pindex, bool bReverify, bool bUpdateSpecialTxState)
{
    AssertLockNotHeld(m_chainstate_mutex);
    // Serialize administrative invalidation with activation, as before.
    LOCK(m_chainstate_mutex);
    return InvalidateBlockLocked(state, pindex, bReverify, bUpdateSpecialTxState);
}

bool Chainstate::ReconcileRejectedNEVMBlock(
    BlockValidationState& state, const NEVMBlockReject& rejection,
    const NEVMPayloadRepairSelection* selection)
{
    AssertLockHeld(m_chainstate_mutex);
    AssertLockNotHeld(cs_main);
    if (rejection.IsPayload()) {
        LOCK(cs_main);
        if (this != &m_chainman.ActiveChainstate()) {
            return state.Error("nevm-payload-repair-not-active-chainstate");
        }
        // SYSCOIN: Forward only the activation attempt's branch-bound authority.
        if (!m_chainman.QueueNEVMPayloadRepair(rejection, state, selection)) return false;
        return state.Error("nevm-payload-repair-pending");
    }
    CBlockIndex* rejected{nullptr};
    {
        LOCK(cs_main);
        rejected = m_blockman.LookupBlockIndex(rejection.syscoin_hash);
        if (rejected == nullptr) {
            return state.Error("nevm-rejected-block-unknown");
        }
    }
    if (!InvalidateBlockLocked(state, rejected, true, true, &rejection)) {
        return false;
    }
    LOCK(cs_main);
    // Administrative invalidation can return after a partial shutdown unwind.
    // Never treat that as completion or resume another branch in that state.
    if (m_chainman.m_interrupt || m_chain.Contains(rejected) ||
        !(rejected->nStatus & BLOCK_FAILED_VALID)) {
        return state.Error("nevm-rejected-block-invalidation-interrupted");
    }
    return FlushStateToDisk(state, FlushStateMode::ALWAYS);
}

bool Chainstate::InvalidateBlockLocked(BlockValidationState& state,
                                      CBlockIndex* pindex, bool bReverify,
                                      bool bUpdateSpecialTxState,
                                      const NEVMBlockReject* rejection)
{
    AssertLockHeld(m_chainstate_mutex);
    AssertLockNotHeld(cs_main);
    if (m_mempool) AssertLockNotHeld(m_mempool->cs);
    // SYSCOIN: Preserve retirement ordering even during fatal-error shutdown.
    if (WITH_LOCK(cs_main, return m_chainman.m_nevm_pending_connect_record &&
        !m_chainman.m_nevm_pending_connect_durable)) {
        return state.Error("nevm-pending-connect-not-durable");
    }

    // The NEVM body is outside the Syscoin block identity. Its rejection
    // cannot invalidate the committed Syscoin header or its descendants.
    if (rejection != nullptr && rejection->IsPayload()) {
        return state.Error("nevm-payload-repair-required");
    }

    // Genesis block can't be invalidated
    assert(pindex);
    if (pindex->nHeight == 0) return false;

    CBlockIndex* to_mark_failed = pindex;
    bool pindex_was_in_chain = false;
    int disconnected = 0;

    std::optional<NEVMDisconnectPrefix> nevm_prefix;
    if (rejection != nullptr) {
        LOCK(cs_main);
        if (this != &m_chainman.ActiveChainstate() || !fNEVMConnection ||
            rejection->nevm_hash.IsNull() || rejection->syscoin_hash.IsNull() ||
            pindex->GetBlockHash() != rejection->syscoin_hash ||
            !m_chain.Contains(pindex)) {
            return state.Error("nevm-rejected-block-not-active");
        }
        const int64_t start{m_chainman.GetConsensus().nNEVMStartBlock};
        if (start < 0 || start > pindex->nHeight) {
            return state.Error("nevm-rejected-block-before-activation");
        }
        CBlock block;
        CNEVMHeader header;
        if (!m_blockman.ReadBlockFromDisk(block, *pindex)) {
            return state.Error("nevm-rejected-block-read-failed");
        }
        BlockValidationState header_state;
        if (!GetNEVMData(header_state, block, header) ||
            header.nBlockHash != rejection->nevm_hash) {
            return state.Error("nevm-rejected-block-pair-mismatch");
        }
        uint64_t count{0};
        uint256 applied_hash;
        std::string error;
        if (!FlushAndGetNEVMBlockInfo(count, applied_hash, error)) {
            return state.Error("nevm-rejected-block-status:" + error);
        }
        // Buffered insertion commits preceding blocks before rejecting the
        // next one. Require that exact predecessor so replacement selection
        // cannot later disconnect a retained but externally unapplied parent.
        if (count != static_cast<uint64_t>(pindex->nHeight - start) ||
            (count == 0 && !applied_hash.IsNull())) {
            return state.Error("nevm-rejected-block-applied-prefix-mismatch");
        }
        const int32_t height{static_cast<int32_t>(start + static_cast<int64_t>(count) - 1)};
        const CBlockIndex* applied{height < 0 ? nullptr : m_chain[height]};
        if ((height >= 0 && applied == nullptr) ||
            (count != 0 && (applied == nullptr ||
                           applied->GetBlockHash() != applied_hash))) {
            return state.Error("nevm-rejected-block-applied-branch-mismatch");
        }
        nevm_prefix.emplace(NEVMDisconnectPrefix{
            height, applied == nullptr ? uint256{} : applied->GetBlockHash()});
    }

    // SYSCOIN BEGIN: Protect durable finality during administrative invalidation.
    bool invalidates_active_chain{false};
    {
        LOCK(cs_main);
        invalidates_active_chain = m_chain.Contains(pindex);
    }
    if (llmq::chainLocksHandler != nullptr) {
        LOCK(cs_main);
        const CBlockIndex* durable_finality_floor{nullptr};
        const CBlockIndex* durable_finality_target{nullptr};
        std::string finality_floor_error;
        if (!llmq::chainLocksHandler->GetDurableFinalityRecoveryFloor(
                durable_finality_floor, durable_finality_target,
                finality_floor_error)) {
            return state.Error(strprintf(
                "cannot establish durable finality recovery floor: %s",
                finality_floor_error));
        }
        if ((durable_finality_floor == nullptr) !=
            (durable_finality_target == nullptr)) {
            return state.Error(
                "incomplete durable finality recovery boundary");
        }
        const bool crosses_active_floor{
            invalidates_active_chain && durable_finality_floor != nullptr &&
            pindex->nHeight <= durable_finality_floor->nHeight};
        const bool crosses_durable_target{
            durable_finality_target != nullptr &&
            pindex->nHeight <= durable_finality_target->nHeight &&
            durable_finality_target->GetAncestor(pindex->nHeight) == pindex};
        if (crosses_active_floor || crosses_durable_target) {
            return state.Error(strprintf(
                "refusing to invalidate height %d through durable ChainLock "
                "target %d (active recovery floor %d)",
                pindex->nHeight, durable_finality_target->nHeight,
                durable_finality_floor->nHeight));
        }
    }
    // SYSCOIN END: Protect durable finality during administrative invalidation.

    if (invalidates_active_chain && rejection == nullptr && bReverify) {
        LOCK(cs_main);
        if (!PrepareNEVMDisconnectPrefix(state, nevm_prefix)) return false;
    }

    // We'll be acquiring and releasing cs_main below, to allow the validation
    // callbacks to run. However, we should keep the block index in a
    // consistent state as we disconnect blocks -- in particular we need to
    // add equal-work blocks to setBlockIndexCandidates as we disconnect.
    // To avoid walking the block index repeatedly in search of candidates,
    // build a map once so that we can look up candidate blocks by chain
    // work as we go.
    std::multimap<const arith_uint256, CBlockIndex *> candidate_blocks_by_work;

    {
        LOCK(cs_main);
        for (auto& entry : m_blockman.m_block_index) {
            CBlockIndex* candidate = &entry.second;
            // We don't need to put anything in our active chain into the
            // multimap, because those candidates will be found and considered
            // as we disconnect.
            // Instead, consider only non-active-chain blocks that have at
            // least as much work as where we expect the new tip to end up.
            if (!m_chain.Contains(candidate) &&
                    !CBlockIndexWorkComparator()(candidate, pindex->pprev) &&
                    candidate->IsValid(BLOCK_VALID_TRANSACTIONS) &&
                    candidate->HaveNumChainTxs()) {
                candidate_blocks_by_work.insert(std::make_pair(candidate->nChainWork, candidate));
            }
        }
    }

    // Disconnect (descendants of) pindex, and mark them invalid.
    while (true) {
        if (m_chainman.m_interrupt) break;

        if (m_invalidate_block_step_for_testing) {
            m_invalidate_block_step_for_testing(disconnected);
        }

        // Make sure the queue of validation callbacks doesn't grow unboundedly.
        LimitValidationInterfaceQueue();

        LOCK(cs_main);
        // Lock for as long as disconnectpool is in scope to make sure MaybeUpdateMempoolForReorg is
        // called after DisconnectTip without unlocking in between
        LOCK(MempoolMutex());
        if (!m_chain.Contains(pindex)) break;
        pindex_was_in_chain = true;
        CBlockIndex *invalid_walk_tip = m_chain.Tip();

        // ActivateBestChain considers blocks already in m_chain
        // unconditionally valid already, so force disconnect away from it.
        DisconnectedBlockTransactions disconnectpool{MAX_DISCONNECTED_TX_POOL_SIZE * 1000};
        bool ret = DisconnectTip(state, &disconnectpool, bReverify, bUpdateSpecialTxState,
                                 nevm_prefix && nevm_prefix->ContainsUnapplied(*invalid_walk_tip)
                                     ? &*nevm_prefix : nullptr);
        // DisconnectTip will add transactions to disconnectpool.
        // Adjust the mempool to be consistent with the new tip, adding
        // transactions back to the mempool if disconnecting was successful,
        // and we're not doing a very deep invalidation (in which case
        // keeping the mempool up to date is probably futile anyway).
        MaybeUpdateMempoolForReorg(disconnectpool, /* fAddToMempool = */ (++disconnected <= 10) && ret);
        if (!ret) return false;
        assert(invalid_walk_tip->pprev == m_chain.Tip());

        // We immediately mark the disconnected blocks as invalid.
        // This prevents a case where pruned nodes may fail to invalidateblock
        // and be left unable to start as they have no tip candidates (as there
        // are no blocks that meet the "have data and are not invalid per
        // nStatus" criteria for inclusion in setBlockIndexCandidates).
        m_chainman.UpdateBlockFailureFlags(*invalid_walk_tip, BLOCK_FAILED_VALID);
        m_blockman.m_dirty_blockindex.insert(invalid_walk_tip);
        setBlockIndexCandidates.erase(invalid_walk_tip);
        setBlockIndexCandidates.insert(invalid_walk_tip->pprev);
        if (invalid_walk_tip->pprev == to_mark_failed && (to_mark_failed->nStatus & BLOCK_FAILED_VALID)) {
            // We only want to mark the last disconnected block as BLOCK_FAILED_VALID; its children
            // need to be BLOCK_FAILED_CHILD instead.
            m_chainman.UpdateBlockFailureFlags(*to_mark_failed, BLOCK_FAILED_CHILD, BLOCK_FAILED_VALID);
            m_blockman.m_dirty_blockindex.insert(to_mark_failed);
        }

        // Add any equal or more work headers to setBlockIndexCandidates
        auto candidate_it = candidate_blocks_by_work.lower_bound(invalid_walk_tip->pprev->nChainWork);
        while (candidate_it != candidate_blocks_by_work.end()) {
            if (!CBlockIndexWorkComparator()(candidate_it->second, invalid_walk_tip->pprev)) {
                setBlockIndexCandidates.insert(candidate_it->second);
                candidate_it = candidate_blocks_by_work.erase(candidate_it);
            } else {
                ++candidate_it;
            }
        }

        // Track the last disconnected block, so we can correct its BLOCK_FAILED_CHILD status in future
        // iterations, or, if it's the last one, call InvalidChainFound on it.
        to_mark_failed = invalid_walk_tip;
    }

    m_chainman.CheckBlockIndex();

    {
        LOCK(cs_main);
        if (m_chain.Contains(to_mark_failed)) {
            // If the to-be-marked invalid block is in the active chain, something is interfering and we can't proceed.
            return false;
        }

        // Mark pindex (or the last disconnected block) as invalid, even when it never was in the main chain
        m_chainman.UpdateBlockFailureFlags(*to_mark_failed, BLOCK_FAILED_VALID);
        m_blockman.m_dirty_blockindex.insert(to_mark_failed);
        setBlockIndexCandidates.erase(to_mark_failed);
        m_chainman.m_failed_blocks.insert(to_mark_failed);
        // SYSCOIN: Quarantined BTCC descendants bypass the ordinary
        // FindMostWorkChain failed-child walk, so invalidate their carrier
        // dependency at the root instead of leaving a stale GETCLSIG target.
        RemoveDeferredBTCCReceiptCandidatesThrough(*pindex);

        // If any new blocks somehow arrived while we were disconnecting
        // (above), then the pre-calculation of what should go into
        // setBlockIndexCandidates may have missed entries. This would
        // technically be an inconsistency in the block index, but if we clean
        // it up here, this should be an essentially unobservable error.
        // Loop back over all block index entries and add any missing entries
        // to setBlockIndexCandidates.
        for (auto& [_, block_index] : m_blockman.m_block_index) {
            // SYSCOIN
            if (!(block_index.nStatus & BLOCK_CONFLICT_CHAINLOCK) && block_index.IsValid(BLOCK_VALID_TRANSACTIONS) && block_index.HaveNumChainTxs() && !setBlockIndexCandidates.value_comp()(&block_index, m_chain.Tip())) {
                setBlockIndexCandidates.insert(&block_index);
            }
        }

        InvalidChainFound(to_mark_failed);
        // SYSCOIN
        if (this == &m_chainman.ActiveChainstate() &&
            deterministicMNManager) {
            deterministicMNManager->UpdatedBlockTip(m_chain.Tip());
        }
    }
    // Only notify about a new block tip if the active chain was modified.
    if (pindex_was_in_chain) {
        // Ignoring return value for now, this could be changed to bubble up
        // kernel::Interrupted value to the caller so the caller could
        // distinguish between completed and interrupted operations. It might
        // also make sense for the blockTip notification to have an enum
        // parameter indicating the source of the tip change so hooks can
        // distinguish user-initiated invalidateblock changes from other
        // changes.
        (void)m_chainman.GetNotifications().blockTip(GetSynchronizationState(m_chainman.IsInitialBlockDownload()), *to_mark_failed->pprev);
    }
    return true;
}
// SYSCOIN BEGIN: Batched ChainLock-conflict marking.
bool Chainstate::MarkConflictingBlock(BlockValidationState& state,
                                      CBlockIndex* pindex)
{
    std::optional<NEVMDisconnectPrefix> nevm_prefix;
    if (pindex != nullptr && m_chain.Contains(pindex) &&
        !PrepareNEVMDisconnectPrefix(state, nevm_prefix)) return false;
    std::array<CBlockIndex*, 1> roots{pindex};
    return MarkConflictingBlocks(
        state, roots, ChainLockConflictMarkingMode::DISCONNECT_ACTIVE,
        nevm_prefix ? &*nevm_prefix : nullptr);
}

bool Chainstate::MarkConflictingBlocksInactive(
    BlockValidationState& state,
    std::span<CBlockIndex* const> roots)
{
    return MarkConflictingBlocks(
        state, roots, ChainLockConflictMarkingMode::REQUIRE_INACTIVE, nullptr);
}

ChainLockConflictMarkingStatsForTesting
Chainstate::GetChainLockConflictMarkingStatsForTesting() const
{
    AssertLockHeld(cs_main);
    return m_chainlock_conflict_marking_stats;
}

void Chainstate::ResetChainLockConflictMarkingStatsForTesting()
{
    AssertLockHeld(cs_main);
    m_chainlock_conflict_marking_stats = {};
}

bool Chainstate::MarkConflictingBlocks(
    BlockValidationState& state,
    std::span<CBlockIndex* const> roots,
    ChainLockConflictMarkingMode mode,
    const NEVMDisconnectPrefix* nevm_prefix,
    bool* interrupted_before_disconnect)
{
    AssertLockHeld(cs_main);
    if (interrupted_before_disconnect) *interrupted_before_disconnect = false;
    // SYSCOIN: A failed intent write cannot be followed by durable retirement.
    if (m_chainman.m_nevm_pending_connect_record &&
        !m_chainman.m_nevm_pending_connect_durable) {
        return state.Error("nevm-pending-connect-not-durable");
    }
    const bool disconnect_active{
        mode == ChainLockConflictMarkingMode::DISCONNECT_ACTIVE};
    if (disconnect_active && m_mempool != nullptr) {
        AssertLockNotHeld(m_mempool->cs);
    }

    std::vector<CBlockIndex*> unique_roots;
    unique_roots.reserve(roots.size());
    std::unordered_set<const CBlockIndex*> root_set;
    root_set.reserve(roots.size());
    for (CBlockIndex* root : roots) {
        if (root == nullptr) {
            return state.Error("null ChainLock conflict root");
        }
        if (root_set.insert(root).second) {
            unique_roots.push_back(root);
        }
    }
    if (unique_roots.empty()) return true;

    CBlockIndex* active_root{nullptr};
    for (CBlockIndex* root : unique_roots) {
        if (!m_chain.Contains(root)) continue;
        if (!disconnect_active) {
            return state.Error("active ChainLock conflict in inactive batch");
        }
        if (active_root == nullptr || root->nHeight < active_root->nHeight) {
            active_root = root;
        }
    }

    ++m_chainlock_conflict_marking_stats.batch_calls;
    m_chainlock_conflict_marking_stats.input_roots += unique_roots.size();

    bool active_chain_changed{false};
    int disconnected{0};
    DisconnectedBlockTransactions disconnectpool{
        MAX_DISCONNECTED_TX_POOL_SIZE * 1000};
    if (disconnect_active) {
        CBlockIndex* const previous_best_header{m_chainman.m_best_header};
        for (const CBlockIndex* root : unique_roots) {
            if (root == m_chainman.m_best_header) {
                m_chainman.m_best_header = root->pprev;
                break;
            }
        }
        while (active_root != nullptr && m_chain.Contains(active_root)) {
            if (m_chainman.m_interrupt) {
                if (!active_chain_changed) {
                    // SYSCOIN: No undo has started. Leave the branch intact for restart.
                    m_chainman.m_best_header = previous_best_header;
                    if (interrupted_before_disconnect) *interrupted_before_disconnect = true;
                    return state.Error("ChainLock shutdown before first disconnect");
                }
                break;
            }

            // Preserve the existing disconnect/mempool transaction boundary;
            // batching removes repeated subtree scans, not reorg semantics.
            LOCK(MempoolMutex());
            const CBlockIndex* old_tip{m_chain.Tip()};
            active_chain_changed = true;
            ++m_chainlock_conflict_marking_stats.disconnect_tip_calls;
            const bool disconnected_tip{DisconnectTip(
                state, &disconnectpool, true, true,
                nevm_prefix && nevm_prefix->ContainsUnapplied(*old_tip)
                    ? nevm_prefix : nullptr)};
            MaybeUpdateMempoolForReorg(
                disconnectpool,
                /*fAddToMempool=*/(++disconnected <= 10) && disconnected_tip);
            if (!disconnected_tip) return false;
            if (old_tip == m_chainman.m_best_header) {
                m_chainman.m_best_header = m_chainman.m_best_header->pprev;
            }
        }
        if (active_root != nullptr && m_chain.Contains(active_root)) {
            return state.Error("failed to disconnect active ChainLock conflict");
        }
    }

    const auto chainstates{m_chainman.GetAll()};
    std::deque<CBlockIndex*> pending(unique_roots.begin(), unique_roots.end());
    std::unordered_set<const CBlockIndex*> conflicting_blocks;
    while (!pending.empty()) {
        CBlockIndex* const conflict{pending.front()};
        pending.pop_front();
        if (!conflicting_blocks.insert(conflict).second) continue;

        conflict->nStatus |= BLOCK_CONFLICT_CHAINLOCK;
        m_blockman.m_dirty_blockindex.insert(conflict);
        for (Chainstate* chainstate : chainstates) {
            chainstate->setBlockIndexCandidates.erase(conflict);
        }
        const auto children{
            m_blockman.LookupBlockIndexPrev(conflict->GetBlockHash())};
        for (auto child{children.first}; child != children.second; ++child) {
            pending.push_back(child->second);
        }
    }
    m_chainlock_conflict_marking_stats.visited_blocks +=
        conflicting_blocks.size();
    for (Chainstate* chainstate : chainstates) {
        chainstate->RemoveDeferredBTCCReceiptCandidatesIn(conflicting_blocks);
    }

    if (disconnect_active) {
        // Preserve single-root behavior: even an inactive root completes the
        // empty disconnect-pool reconciliation before tip publication.
        LOCK(MempoolMutex());
        MaybeUpdateMempoolForReorg(disconnectpool, true);
    }

    // Descendants were found through the maintained parent->children index.
    // Scan the block index exactly once to restore the best surviving header
    // and any eligible candidates displaced by an active-chain disconnect.
    ++m_chainlock_conflict_marking_stats.block_index_scans;
    m_chainman.m_best_header = nullptr;
    for (auto& [_, block_index] : m_blockman.m_block_index) {
        if (!(block_index.nStatus &
              (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) &&
            block_index.IsValid(BLOCK_VALID_TREE) &&
            (m_chainman.m_best_header == nullptr ||
             CBlockIndexWorkComparator()(m_chainman.m_best_header,
                                         &block_index))) {
            m_chainman.m_best_header = &block_index;
        }
        if (!(block_index.nStatus & BLOCK_CONFLICT_CHAINLOCK) &&
            block_index.IsValid(BLOCK_VALID_TRANSACTIONS) &&
            block_index.HaveNumChainTxs() &&
            !setBlockIndexCandidates.value_comp()(&block_index,
                                                   m_chain.Tip())) {
            setBlockIndexCandidates.insert(&block_index);
        }
    }

    CBlockIndex* representative{unique_roots.front()};
    for (CBlockIndex* root : unique_roots) {
        if (root->nChainWork > representative->nChainWork) {
            representative = root;
        }
    }
    ConflictingChainFound(representative);

    // ActivateBestChainStep publishes its own final tip after preflight. The
    // inactive-only entry point therefore performs no callbacks while its
    // caller holds the mempool lock.
    if (disconnect_active) {
        if (deterministicMNManager) {
            deterministicMNManager->UpdatedBlockTip(m_chain.Tip());
        }
        GetMainSignals().UpdatedBlockTip(
            m_chain.Tip(), nullptr, m_chainman,
            m_chainman.IsInitialBlockDownload());
        ++m_chainlock_conflict_marking_stats.tip_publications;

        if (active_chain_changed) {
            (void)m_chainman.GetNotifications().blockTip(
                GetSynchronizationState(
                    m_chainman.IsInitialBlockDownload()),
                *Assert(m_chain.Tip()));
        }
    }
    return true;
}
// SYSCOIN END: Batched ChainLock-conflict marking.
bool Chainstate::ResetLastBlock() {
    AssertLockHeld(cs_main);
    if(m_chainman.m_best_invalid && m_chainman.m_best_invalid->GetAncestor(m_chain.Height()) == m_chain.Tip()) {
        LogPrintf("%s: Found invalid best block, resetting %s\n", __func__, m_chainman.m_best_invalid->GetBlockHash().ToString());
        uint256 hash(m_chainman.m_best_invalid->GetBlockHash());
        CBlockIndex* pblockindex = m_blockman.LookupBlockIndex(hash);
        if (!pblockindex) {
            LogPrintf("%s: Block not found\n", __func__);
            return false;
        }
        ResetBlockFailureFlags(pblockindex);
    }
    return true;
}
void Chainstate::ResetBlockFailureFlags(CBlockIndex *pindex) {
    AssertLockHeld(cs_main);
    // SYSCOIN
    if ( !pindex) {
        if (llmq::AreChainLocksEnabled() && m_chainman.m_best_invalid && m_chainman.m_best_invalid->GetAncestor(m_chain.Height()) == m_chain.Tip()) {
            LogPrintf("%s: the best known invalid block (%s) is ahead of our tip, reconsidering\n",
                    __func__, m_chainman.m_best_invalid->GetBlockHash().ToString());
            pindex = m_chainman.m_best_invalid;
        } else {
            return;
        }
    }
    int nHeight = pindex->nHeight;

    // Remove the invalidity flag from this block and all its descendants.
    for (auto& [_, block_index] : m_blockman.m_block_index) {
        if (!block_index.IsValid() && block_index.GetAncestor(nHeight) == pindex) {
            m_chainman.UpdateBlockFailureFlags(block_index, 0, BLOCK_FAILED_MASK);
            m_blockman.m_dirty_blockindex.insert(&block_index);
            // SYSCOIN
            if (!(block_index.nStatus & BLOCK_CONFLICT_CHAINLOCK) && block_index.IsValid(BLOCK_VALID_TRANSACTIONS) && block_index.HaveNumChainTxs() && setBlockIndexCandidates.value_comp()(m_chain.Tip(), &block_index)) {
                setBlockIndexCandidates.insert(&block_index);
            }
            if (&block_index == m_chainman.m_best_invalid) {
                // Reset invalid block marker if it was pointing to one of those.
                m_chainman.m_best_invalid = nullptr;
            }
            m_chainman.m_failed_blocks.erase(&block_index);
        }
    }

    // Remove the invalidity flag from all ancestors too.
    while (pindex != nullptr) {
        if (pindex->nStatus & BLOCK_FAILED_MASK) {
            m_chainman.UpdateBlockFailureFlags(*pindex, 0, BLOCK_FAILED_MASK);
            m_blockman.m_dirty_blockindex.insert(pindex);
            // SYSCOIN
            if (pindex->IsValid(BLOCK_VALID_TRANSACTIONS) && !(pindex->nStatus & BLOCK_CONFLICT_CHAINLOCK) && pindex->HaveNumChainTxs() && setBlockIndexCandidates.value_comp()(m_chain.Tip(), pindex)) {
                setBlockIndexCandidates.insert(pindex);
            }
            if (pindex == m_chainman.m_best_invalid) {
                // Reset invalid block marker if it was pointing to one of those.
                m_chainman.m_best_invalid = nullptr;
            }
            m_chainman.m_failed_blocks.erase(pindex);
            // Mark all nearest BLOCK_FAILED_CHILD descendants (if any) as BLOCK_FAILED_VALID
            auto itp = m_blockman.m_prev_block_index.equal_range(pindex->GetBlockHash());
            for (auto jt = itp.first; jt != itp.second; ++jt) {
                if (jt->second->nStatus & BLOCK_FAILED_CHILD) {
                    m_chainman.UpdateBlockFailureFlags(*jt->second, BLOCK_FAILED_VALID);
                    m_chainman.m_failed_blocks.insert(jt->second);
                    m_blockman.m_dirty_blockindex.insert(jt->second);
                    setBlockIndexCandidates.erase(jt->second);
                }
            }
        }
        pindex = pindex->pprev;
    }
}

void Chainstate::TryAddBlockIndexCandidate(CBlockIndex* pindex)
{
    AssertLockHeld(cs_main);
    // SYSCOIN: Preserve certificate-deferred quarantine across generic
    // candidate-repopulation paths.
    if (const auto dependency{FindDeferredBTCCReceiptDependency(*pindex)}) {
        AddDeferredBTCCReceiptCandidate(
            dependency->first, *dependency->second, *pindex);
        return;
    }
    // The block only is a candidate for the most-work-chain if it has the same
    // or more work than our current tip.
    if (m_chain.Tip() != nullptr &&
        setBlockIndexCandidates.value_comp()(pindex, m_chain.Tip())) {
        return;
    }
    bool is_active_chainstate = this == &m_chainman.ActiveChainstate();
    if (is_active_chainstate) {
        // The active chainstate should always add entries that have more
        // work than the tip.
        setBlockIndexCandidates.insert(pindex);
    } else if (!m_disabled) {
        // For the background chainstate, we only consider connecting blocks
        // towards the snapshot base (which can't be nullptr or else we'll
        // never make progress).
        const CBlockIndex* snapshot_base{Assert(m_chainman.GetSnapshotBaseBlock())};
        if (snapshot_base->GetAncestor(pindex->nHeight) == pindex) {
            setBlockIndexCandidates.insert(pindex);
        }
    }
}

/** Mark a block as having its data received and checked (up to BLOCK_VALID_TRANSACTIONS). */
void ChainstateManager::ReceivedBlockTransactions(const CBlock& block, CBlockIndex* pindexNew, const FlatFilePos& pos)
{
    pindexNew->nTx = block.vtx.size();
    pindexNew->nChainTx = 0;
    pindexNew->nFile = pos.nFile;
    pindexNew->nDataPos = pos.nPos;
    pindexNew->nUndoPos = 0;
    pindexNew->nStatus |= BLOCK_HAVE_DATA;
    if (DeploymentActiveAt(*pindexNew, *this, Consensus::DEPLOYMENT_SEGWIT)) {
        pindexNew->nStatus |= BLOCK_OPT_WITNESS;
    }
    pindexNew->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
    m_blockman.m_dirty_blockindex.insert(pindexNew);

    if (pindexNew->pprev == nullptr || pindexNew->pprev->HaveNumChainTxs()) {
        // If pindexNew is the genesis block or all parents are BLOCK_VALID_TRANSACTIONS.
        std::deque<CBlockIndex*> queue;
        queue.push_back(pindexNew);

        // Recursively process any descendant blocks that now may be eligible to be connected.
        while (!queue.empty()) {
            CBlockIndex *pindex = queue.front();
            queue.pop_front();
            pindex->nChainTx = (pindex->pprev ? pindex->pprev->nChainTx : 0) + pindex->nTx;
            pindex->nSequenceId = nBlockSequenceId++;
            // SYSCOIN
            if (!(pindex->nStatus & BLOCK_CONFLICT_CHAINLOCK)) {
                for (Chainstate *c : GetAll()) {
                    c->TryAddBlockIndexCandidate(pindex);
                }
            }
            std::pair<std::multimap<CBlockIndex*, CBlockIndex*>::iterator, std::multimap<CBlockIndex*, CBlockIndex*>::iterator> range = m_blockman.m_blocks_unlinked.equal_range(pindex);
            while (range.first != range.second) {
                std::multimap<CBlockIndex*, CBlockIndex*>::iterator it = range.first;
                queue.push_back(it->second);
                range.first++;
                m_blockman.m_blocks_unlinked.erase(it);
            }
        }
    } else {
        if (pindexNew->pprev && pindexNew->pprev->IsValid(BLOCK_VALID_TREE)) {
            m_blockman.m_blocks_unlinked.insert(std::make_pair(pindexNew->pprev, pindexNew));
        }
    }
}

static bool CheckBlockHeader(const CBlockHeader& block, BlockValidationState& state, const Consensus::Params& consensusParams, bool fCheckPOW = true)
{
    // Check proof of work matches claimed amount
    if (fCheckPOW) {
        // SYSCOIN BEGIN: A bad parent wrapper must not poison the pure child ID.
        const auto pow_result{CheckBlockProofOfWork(block, consensusParams)};
        if (pow_result == BlockProofOfWorkResult::INVALID_CHILD_HEADER) {
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER,
                                 "high-hash", "proof of work failed");
        }
        if (pow_result ==
            BlockProofOfWorkResult::INVALID_AUXPOW_WRAPPER) {
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED,
                                 "high-hash",
                                 "auxiliary proof of work failed");
        }
        // SYSCOIN END: Preserve child validity across mutable wrappers.
    }

    return true;
}

// SYSCOIN: Only child-committed bytes can establish a permanent size failure.
// The actual received size limits still include the replaceable AuxPoW wrapper
// and PoDA sidecars; this measure is used only to classify their rejection.
static size_t GetBlockSizeForFailureCache(const CBlock& block, int version)
{
    const size_t size{::GetSerializeSize(block, version, SER_SIZE | SER_NO_PODA)};
    return block.IsAuxpow()
        ? size - ::GetSerializeSize(*block.auxpow, version, SER_SIZE | SER_NO_PODA)
        : size;
}

bool CheckBlock(const CBlock& block, BlockValidationState& state, const Consensus::Params& consensusParams, bool fCheckPOW, bool fCheckMerkleRoot)
{
    // These are checks that are independent of context.

    if (block.fChecked)
        return true;

    // Check that the header is valid (particularly PoW).  This is mostly
    // redundant with the call in AcceptBlockHeader.
    if (!CheckBlockHeader(block, state, consensusParams, fCheckPOW))
        return false;

    // Signet only: check block solution
    if (consensusParams.signet_blocks && fCheckPOW && !CheckSignetBlockSolution(block, consensusParams)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-signet-blksig", "signet block signature validation failure");
    }

    // Check the merkle root.
    if (fCheckMerkleRoot) {
        bool mutated;
        uint256 hashMerkleRoot2 = BlockMerkleRoot(block, &mutated);
        if (block.hashMerkleRoot != hashMerkleRoot2)
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-txnmrklroot", "hashMerkleRoot mismatch");

        // Check for merkle tree malleability (CVE-2012-2459): repeating sequences
        // of transactions in a block without affecting the merkle root of a block,
        // while still invalidating it.
        if (mutated)
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-txns-duplicate", "duplicate transaction");
    }

    // All potential-corruption validation must be done before we do any
    // transaction validation, as otherwise we may mark the header as invalid
    // because we receive the wrong transactions for it.
    // Note that witness malleability is checked in ContextualCheckBlock, so no
    // checks that use witness data may be performed here.

    // Size limits
    if (block.vtx.empty() || block.vtx.size() * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT || ::GetSerializeSize(block, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT) {
        // SYSCOIN, pre NEVM we had larger blocks for SPTs mainly
        if(block.GetBlockTime() >= Params().GetConsensus().nNEVMStartTime) {
            const bool committed_invalid = block.vtx.empty() || block.vtx.size() * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT ||
                GetBlockSizeForFailureCache(block, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT;
            return state.Invalid(committed_invalid ? BlockValidationResult::BLOCK_CONSENSUS : BlockValidationResult::BLOCK_AUX_DATA_INVALID,
                                 "bad-blk-length", "size limits failed");
        }
    }
    // SYSCOIN
    if(block.IsNEVM() && block.vchNEVMBlockData.empty() && !fRegTest) {
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "nevm-data-not-found");
    }

    if(block.vchNEVMBlockData.size() > MAX_NEVM_BLOCK_SIZE) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "nevm-block-size");
    }
    // First transaction must be coinbase, the rest must not be
    if (block.vtx.empty() || !block.vtx[0]->IsCoinBase())
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-missing", "first tx is not coinbase");
    for (unsigned int i = 1; i < block.vtx.size(); i++)
        if (block.vtx[i]->IsCoinBase())
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-multiple", "more than one coinbase");

    // Check transactions
    // Must check for duplicate inputs (see CVE-2018-17144)
    for (const auto& tx : block.vtx) {
        TxValidationState tx_state;
        if (!CheckTransaction(*tx, tx_state)) {
            assert(tx_state.GetResult() == TxValidationResult::TX_CONSENSUS ||
                   tx_state.GetResult() == TxValidationResult::TX_AUX_DATA_INVALID);
            return state.Invalid(tx_state.GetResult() == TxValidationResult::TX_AUX_DATA_INVALID ?
                                     BlockValidationResult::BLOCK_AUX_DATA_INVALID : BlockValidationResult::BLOCK_CONSENSUS,
                                 tx_state.GetRejectReason(),
                                 strprintf("Transaction check failed (tx hash %s) %s", tx->GetHash().ToString(), tx_state.GetDebugMessage()));
        }
    }
    unsigned int nSigOps = 0;
    for (const auto& tx : block.vtx)
    {
        nSigOps += GetLegacySigOpCount(*tx);
    }
    if (nSigOps * WITNESS_SCALE_FACTOR > MAX_BLOCK_SIGOPS_COST)
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-sigops", "out-of-bounds SigOpCount");

    if (fCheckPOW && fCheckMerkleRoot)
        block.fChecked = true;
    return true;
}

void ChainstateManager::UpdateUncommittedBlockStructures(CBlock& block, const CBlockIndex* pindexPrev) const
{
    int commitpos = GetWitnessCommitmentIndex(block);
    static const std::vector<unsigned char> nonce(32, 0x00);
    if (commitpos != NO_WITNESS_COMMITMENT && DeploymentActiveAfter(pindexPrev, *this, Consensus::DEPLOYMENT_SEGWIT) && !block.vtx[0]->HasWitness()) {
        CMutableTransaction tx(*block.vtx[0]);
        tx.vin[0].scriptWitness.stack.resize(1);
        tx.vin[0].scriptWitness.stack[0] = nonce;
        block.vtx[0] = MakeTransactionRef(std::move(tx));
    }
}
// SYSCOIN
std::vector<unsigned char> ChainstateManager::GenerateCoinbaseCommitment(CBlock& block, const CBlockIndex* pindexPrev, const std::vector<unsigned char> &vchExtraData) const
{
    std::vector<unsigned char> commitment;
    int commitpos = GetWitnessCommitmentIndex(block);
    std::vector<unsigned char> ret(32, 0x00);
    if (commitpos == NO_WITNESS_COMMITMENT) {
        uint256 witnessroot = BlockWitnessMerkleRoot(block, nullptr);
        CHash256().Write(witnessroot).Write(ret).Finalize(witnessroot);
        CTxOut out;
        out.nValue = 0;
        out.scriptPubKey.resize(MINIMUM_WITNESS_COMMITMENT);
        out.scriptPubKey[0] = OP_RETURN;
        out.scriptPubKey[1] = 0x24;
        out.scriptPubKey[2] = 0xaa;
        out.scriptPubKey[3] = 0x21;
        out.scriptPubKey[4] = 0xa9;
        out.scriptPubKey[5] = 0xed;
        memcpy(&out.scriptPubKey[6], witnessroot.begin(), 32);
        // SYSCOIN push extra data to stack
        if(!vchExtraData.empty())
            out.scriptPubKey << vchExtraData;
        commitment = std::vector<unsigned char>(out.scriptPubKey.begin(), out.scriptPubKey.end());
        CMutableTransaction tx(*block.vtx[0]);
        tx.vout.push_back(out);
        block.vtx[0] = MakeTransactionRef(std::move(tx));
    }
    UpdateUncommittedBlockStructures(block, pindexPrev);
    return commitment;
}

bool HasValidProofOfWork(const std::vector<CBlockHeader>& headers, const Consensus::Params& consensusParams)
{
    // SYSCOIN
    return std::all_of(headers.cbegin(), headers.cend(),
            [&](const auto& header) { return CheckProofOfWork(header, consensusParams);});
}

arith_uint256 CalculateHeadersWork(const std::vector<CBlockHeader>& headers)
{
    arith_uint256 total_work{0};
    for (const CBlockHeader& header : headers) {
        CBlockIndex dummy(header);
        total_work += GetBlockProof(dummy);
    }
    return total_work;
}

// SYSCOIN BEGIN: Apply height-dependent child-ID rules and validate the mutable
// parent-chain wrapper independently from the child identity in the block index.
static bool CheckContextualAuxPow(const CBlockHeader& block,
                                     BlockValidationState& state,
                                     const Consensus::Params& consensus,
                                     const CBlockIndex* pindexPrev)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    assert(pindexPrev != nullptr);
    const int nHeight{pindexPrev->nHeight + 1};
    if (!block.IsAuxpow()) {
        return true;
    }
    // The context-free proof check retains the historical legacy-ID fallback.
    // Once PQ activates, every admitted child must use the configured modern ID.
    if (nHeight >= consensus.nPQActivationHeight &&
        block.GetChainId() != consensus.nAuxpowChainId) {
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-auxpow-chainid",
                             "Non-canonical AuxPoW child chain identifier");
    }
    // SYSCOIN: Parent witness does not enter the coinbase txid or authenticate
    // the child. Canonicalize new proofs at PQ activation without changing
    // historical serialization or poisoning the replaceable child wrapper.
    if (nHeight >= consensus.nPQActivationHeight && block.auxpow) {
        const auto coinbase{block.auxpow->getCoinbaseTx()};
        if (coinbase && coinbase->HasWitness()) {
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED,
                                 "bad-auxpow-witness",
                                 "AuxPoW parent coinbase must be witness-free");
        }
    }
    if (nHeight < consensus.nNexusStartBlock) {
        return true;
    }
    if (!block.auxpow) {
        return state.Invalid(BlockValidationResult::BLOCK_MUTATED,
                             "missing-auxpow", "Missing AuxPoW data");
    }
    const CTransactionRef coinbaseTx{block.auxpow->getCoinbaseTx()};
    if (!coinbaseTx) {
        return state.Invalid(BlockValidationResult::BLOCK_MUTATED,
                             "missing-auxpow-cb",
                             "Missing AuxPoW coinbase data");
    }

    int nActiveHeight{pindexPrev->nHeight - 5};
    nActiveHeight -= nActiveHeight % 10;
    const CBlockIndex* refIndex{pindexPrev->GetAncestor(nActiveHeight)};
    if (!refIndex) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-auxpow-ref",
                             "Referenced mod-10 block missing");
    }

    CDataStream expectedData{SER_NETWORK, PROTOCOL_VERSION};
    expectedData << refIndex->GetBlockHash()
                 << static_cast<uint32_t>(refIndex->nHeight);
    const auto expectedBytes{MakeUCharSpan(expectedData)};
    CDataStream canonicalData{SER_NETWORK, PROTOCOL_VERSION};
    canonicalData << pchSyscoinHeader << refIndex->GetBlockHash()
                  << static_cast<uint32_t>(refIndex->nHeight);
    const auto canonicalBytes{MakeUCharSpan(canonicalData)};
    const CScript canonicalScript{
        CScript{} << OP_RETURN <<
            std::vector<unsigned char>{canonicalBytes.begin(), canonicalBytes.end()}};
    const unsigned char* const sysHeaderBegin{pchSyscoinHeader};
    const unsigned char* const sysHeaderEnd{
        sysHeaderBegin + sizeof(pchSyscoinHeader)};
    const size_t tagLen{static_cast<size_t>(sysHeaderEnd - sysHeaderBegin)};
    bool foundSysTag{false};

    for (const auto& txout : coinbaseTx->vout) {
        if (!txout.scriptPubKey.IsUnspendable()) continue;
        const auto pcHead{std::search(txout.scriptPubKey.begin(),
                                      txout.scriptPubKey.end(),
                                      sysHeaderBegin, sysHeaderEnd)};
        if (pcHead == txout.scriptPubKey.end()) continue;
        const auto pc{std::search(pcHead + tagLen,
                                  txout.scriptPubKey.end(),
                                  expectedBytes.begin(),
                                  expectedBytes.end())};
        if (pc == txout.scriptPubKey.end()) {
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED,
                                 "bad-auxpow-tag",
                                 "SYSCOIN AuxPoW tag mismatch (hash or height)");
        }
        // The activated format binds the sole record to this exact output,
        // preventing a later record from satisfying a different first tag.
        if (nHeight >= consensus.nPQActivationHeight &&
            txout.scriptPubKey != canonicalScript) {
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED,
                                 "bad-auxpow-tag-format",
                                 "Non-canonical SYSCOIN AuxPoW tag output");
        }
        if (foundSysTag) {
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED,
                                 "multiple-syscoin-tags",
                                 "Multiple SYSCOIN AuxPoW tags detected");
        }
        foundSysTag = true;
    }

    if (!foundSysTag) {
        return state.Invalid(BlockValidationResult::BLOCK_MUTATED,
                             "missing-syscoin-tag",
                             "No SYSCOIN AuxPoW tag detected");
    }
    return true;
}
// SYSCOIN END: Contextual AuxPoW wrapper validation.

/** Context-dependent validity checks.
 *  By "context", we mean only the previous block headers, but not the UTXO
 *  set; UTXO-related validity checks are done in ConnectBlock().
 *  NOTE: This function is not currently invoked by ConnectBlock(), so we
 *  should consider upgrade issues if we change which consensus rules are
 *  enforced in this function (eg by adding a new consensus rule). See comment
 *  in ConnectBlock().
 *  Note that -reindex-chainstate skips the validation that happens here!
 */
static bool ContextualCheckBlockHeader(const CBlockHeader& block, BlockValidationState& state, BlockManager& blockman, const ChainstateManager& chainman, const CBlockIndex* pindexPrev, NodeClock::time_point now) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    assert(pindexPrev != nullptr);
    const int nHeight = pindexPrev->nHeight + 1;

    // Check proof of work
    const Consensus::Params& consensusParams = chainman.GetConsensus();
    // Disallow legacy blocks after merge-mining start.
    if (!consensusParams.AllowLegacyBlocks(nHeight) && block.IsLegacy()){
        LogPrintf("ERROR: %s: legacy block after auxpow start\n", __func__);
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "late-legacy-block");
     }
    if (block.nBits != GetNextWorkRequired(pindexPrev, &block, consensusParams))
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-diffbits", "incorrect proof of work");

    // Check against checkpoints
    if (chainman.m_options.checkpoints_enabled) {
        // Don't accept any forks from the main chain prior to last checkpoint.
        // GetLastCheckpoint finds the last checkpoint in MapCheckpoints that's in our
        // BlockIndex().
        const CBlockIndex* pcheckpoint = blockman.GetLastCheckpoint(chainman.GetParams().Checkpoints());
        if (pcheckpoint && nHeight < pcheckpoint->nHeight) {
            LogPrintf("ERROR: %s: forked chain older than last checkpoint (height %d)\n", __func__, nHeight);
            return state.Invalid(BlockValidationResult::BLOCK_CHECKPOINT, "bad-fork-prior-to-checkpoint");
        }
    }

    // Check timestamp against prev
    if (block.GetBlockTime() <= pindexPrev->GetMedianTimePast())
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "time-too-old", "block's timestamp is too early");

    // Check timestamp
    if (block.Time() > now + std::chrono::seconds{MAX_FUTURE_BLOCK_TIME}) {
        return state.Invalid(BlockValidationResult::BLOCK_TIME_FUTURE, "time-too-new", "block timestamp too far in the future");
    }
    // SYSCOIN
    if((pindexPrev->nHeight+1) >= consensusParams.nNEVMStartBlock) {
        if(!block.IsNEVM() && !fRegTest) {
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "nevm-version-expected");
        }
    }
    // Reject outdated version blocks when 95% (75% on testnet) of the network has upgraded:
    // check for version 2, 3 and 4 upgrades
    // SYSCOIN
    if(nHeight >= consensusParams.DIP0003Height) {
        // if valid Chain ID (> 0) then it should always be nAuxpowChainId after DIP0003Height block
        const int32_t nChainID = block.GetChainId();
        const auto baseVer = block.GetBaseVersion();
        if(!fTestNet && ((baseVer < 2 && nHeight >= consensusParams.BIP34Height) ||
        (baseVer < 3 && nHeight >= consensusParams.BIP66Height) ||
        (baseVer < 4 && nHeight >= consensusParams.BIP65Height) ||
        !CPureBlockHeader::IsValidBaseVersion(baseVer) ||
        (nChainID > 0 && nChainID != consensusParams.nAuxpowChainId)))
                return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, strprintf("bad-version(0x%08x)", baseVer),
                                    strprintf("rejected nVersion=0x%08x block", block.nVersion));
    } else {
        const auto baseVer = block.GetOldBaseVersion();
        if((baseVer < 2 && nHeight >= consensusParams.BIP34Height) ||
        (baseVer < 3 && nHeight >= consensusParams.BIP66Height) ||
        (baseVer < 4 && nHeight >= consensusParams.BIP65Height))
                return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, strprintf("bad-version(0x%08x)", baseVer),
                                    strprintf("rejected nVersion=0x%08x block", block.nVersion));
    }
    return CheckContextualAuxPow(block, state, consensusParams, pindexPrev); // SYSCOIN: Apply contextual AuxPoW rules.
}

// SYSCOIN BEGIN: Share Bitcoin's witness checks with compact-block reconstruction.
bool CheckWitnessMalleation(const CBlock& block, BlockValidationState& state, bool expect_witness)
{
    // Validation for witness commitments.
    // * We compute the witness hash (which is the hash including witnesses) of all the block's transactions, except the
    //   coinbase (where 0x0000....0000 is used instead).
    // * The coinbase scriptWitness is a stack of a single 32-byte vector, containing a witness reserved value (unconstrained).
    // * We build a merkle tree with all those witness hashes as leaves (similar to the hashMerkleRoot in the block header).
    // * There must be at least one output whose scriptPubKey is a single 36-byte push, the first 4 bytes of which are
    //   {0xaa, 0x21, 0xa9, 0xed}, and the following 32 bytes are SHA256^2(witness root, witness reserved value). In case there are
    //   multiple, the last one is used.
    bool fHaveWitness = false;
    if (expect_witness) {
        int commitpos = GetWitnessCommitmentIndex(block);
        if (commitpos != NO_WITNESS_COMMITMENT) {
            bool malleated = false;
            uint256 hashWitness = BlockWitnessMerkleRoot(block, &malleated);
            // The malleation check is ignored; as the transaction tree itself
            // already does not permit it, it is impossible to trigger in the
            // witness tree.
            if (block.vtx[0]->vin[0].scriptWitness.stack.size() != 1 || block.vtx[0]->vin[0].scriptWitness.stack[0].size() != 32) {
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-witness-nonce-size", strprintf("%s : invalid witness reserved value size", __func__));
            }
            CHash256().Write(hashWitness).Write(block.vtx[0]->vin[0].scriptWitness.stack[0]).Finalize(hashWitness);
            if (memcmp(hashWitness.begin(), &block.vtx[0]->vout[commitpos].scriptPubKey[6], 32)) {
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-witness-merkle-match", strprintf("%s : witness merkle commitment mismatch", __func__));
            }
            fHaveWitness = true;
        }
    }

    // No witness data is allowed in blocks that don't commit to witness data, as this would otherwise leave room for spam
    if (!fHaveWitness) {
      for (const auto& tx : block.vtx) {
            if (tx->HasWitness()) {
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "unexpected-witness", strprintf("%s : unexpected witness data found", __func__));
            }
        }
    }
    return true;
}

// SYSCOIN END: Share Bitcoin's witness checks with compact-block reconstruction.
/** NOTE: This function is not currently invoked by ConnectBlock(), so we
 *  should consider upgrade issues if we change which consensus rules are
 *  enforced in this function (eg by adding a new consensus rule). See comment
 *  in ConnectBlock().
 *  Note that -reindex-chainstate skips the validation that happens here!
 */
static bool ContextualCheckBlock(const CBlock& block, BlockValidationState& state, const ChainstateManager& chainman, const CBlockIndex* pindexPrev)
{
    const int nHeight = pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1;

    if (!CheckDirectBlockNotAuxpowParent(block, state, nHeight, chainman.GetConsensus())) {
        return false;
    }

    // Enforce BIP113 (Median Time Past).
    bool enforce_locktime_median_time_past{false};
    if (DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_CSV)) {
        assert(pindexPrev != nullptr);
        enforce_locktime_median_time_past = true;
    }

    const int64_t nLockTimeCutoff{enforce_locktime_median_time_past ?
                                      pindexPrev->GetMedianTimePast() :
                                      block.GetBlockTime()};

    // Check that all transactions are finalized
    for (const auto& tx : block.vtx) {
        if (!IsFinalTx(*tx, nHeight, nLockTimeCutoff)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-nonfinal", "non-final transaction");
        }
    }
    // Enforce rule that the coinbase starts with serialized block height
    if (DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_HEIGHTINCB))
    {
        CScript expect = CScript() << nHeight;
        if (block.vtx[0]->vin[0].scriptSig.size() < expect.size() ||
            !std::equal(expect.begin(), expect.end(), block.vtx[0]->vin[0].scriptSig.begin())) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-height", "block height mismatch in coinbase");
        }
    }

    // SYSCOIN: Bitcoin witness checks were moved into the shared helper above.
    if (!CheckWitnessMalleation(block, state, DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_SEGWIT))) {
        return false;
    }
    // SYSCOIN: Contextual checks reject malformed candidates before storing them. The
    // same helper also runs in ConnectBlock and rollforward because those paths
    // can be reached without ContextualCheckBlock during state reconstruction.
    if (!CheckBTCPREVCommitment(block, state, nHeight,
                                chainman.GetConsensus())) {
        return false;
    }
    if (!CheckBTCCReceiptCommitment(block, state, nHeight,
                                    chainman.GetConsensus())) {
        return false;
    }
    const uint256 recovery_carrier_hash{block.GetHash()};
    CBlockIndex recovery_carrier{block};
    recovery_carrier.phashBlock = &recovery_carrier_hash;
    recovery_carrier.pprev = const_cast<CBlockIndex*>(pindexPrev);
    recovery_carrier.nHeight = nHeight;
    if (!CheckRecoveryRefreshWorkCommitment(
            block, state, recovery_carrier, chainman.GetConsensus())) {
        return false;
    }
    const auto audit_chainlock_schedule{
        llmq::pq::MakeChainLockScheduleConfig(
            chainman.GetConsensus().nPQChainLockEpochOrigin)};
    const auto audit_btcc_schedule{
        llmq::pq::GetBTCCScheduleConfig(chainman.GetConsensus())};
    if (audit_chainlock_schedule && audit_btcc_schedule.IsValid()) {
        const llmq::pq::PaymentAuditScheduleConfig audit_schedule{
            *audit_chainlock_schedule, audit_btcc_schedule};
        if (!audit_schedule.IsValid()) {
            return state.Error("pq-payment-audit-invalid-schedule");
        }
        if (!CheckPaymentAuditReceiptCommitment(
                block, state, nHeight, audit_schedule)) {
            return false;
        }
    } else if (HasPaymentAuditReceiptCommitment(block)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-pq-payment-audit-disabled");
    }
    // After the coinbase witness reserved value and commitment are verified,
    // we can check if the block weight passes (before we've checked the
    // coinbase witness, it would be possible for the weight to be too
    // large by filling up the coinbase witness, which doesn't change
    // the block hash, so we couldn't mark the block as permanently
    // failed).
    // SYSCOIN BEGIN: Modify Bitcoin's weight check for NEVM activation and
    // distinguish replaceable AuxPoW and PoDA data from committed block weight.
    // Bitcoin original:
    // if (GetBlockWeight(block) > MAX_BLOCK_WEIGHT) {
    //     return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-weight", strprintf("%s : weight limit failed", __func__));
    // }
    const auto& consensusParams = chainman.GetParams().GetConsensus();
    bool nevmContext = nHeight >= consensusParams.nNEVMStartBlock;
    if ((fRegTest || nevmContext) && GetBlockWeight(block) > MAX_BLOCK_WEIGHT) {
        // Preserve the child's committed witness weight. Parent witness and
        // the rest of the AuxPoW wrapper cannot establish child invalidity.
        const int64_t committed_weight =
            GetBlockSizeForFailureCache(block, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) * (WITNESS_SCALE_FACTOR - 1) +
            GetBlockSizeForFailureCache(block, PROTOCOL_VERSION);
        return state.Invalid(committed_weight > MAX_BLOCK_WEIGHT ? BlockValidationResult::BLOCK_CONSENSUS : BlockValidationResult::BLOCK_AUX_DATA_INVALID,
                             "bad-blk-weight", strprintf("%s : weight limit failed", __func__));
    }
    // SYSCOIN END: Apply NEVM weight rules and classify replaceable data failures.
    // SYSCOIN BEGIN: Enforce Nexus coinbase and masternode transaction versions.
    bool fNexusActive = nHeight >= consensusParams.nNexusStartBlock;
    // Ensure the coinbase transaction is either standard or explicitly allowed
    if (fNexusActive && (!(block.vtx[0]->nVersion <= CTransaction::CURRENT_VERSION || 
        block.vtx[0]->nVersion == SYSCOIN_TX_VERSION_MN_QUORUM_COMMITMENT))) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-version", 
                            strprintf("Coinbase transaction must be standard or explicitly allowed MN versions: %d", block.vtx[0]->nVersion));
    }

    for (const auto& txRef : block.vtx)
    {
        if (!txRef->IsCoinBase() && txRef->nVersion == SYSCOIN_TX_VERSION_MN_QUORUM_COMMITMENT) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-mn-version", "Bad version for non-coinbase masternode transaction");
        }
    }
    // SYSCOIN END: Enforce Nexus coinbase and masternode transaction versions.
    return true;
}
bool ChainstateManager::AcceptBlockHeader(const CBlockHeader& block, BlockValidationState& state, CBlockIndex** ppindex, bool min_pow_checked, bool bForBlock)
{
    AssertLockHeld(cs_main);
    // Check for duplicate
    uint256 hash = block.GetHash();
    BlockMap::iterator miSelf{m_blockman.m_block_index.find(hash)};
    // SYSCOIN
    BlockStatus nStatus = BLOCK_VALID_TREE;
    CBlockIndex *pindex = nullptr;
    if (hash != GetConsensus().hashGenesisBlock) {
        if (miSelf != m_blockman.m_block_index.end()) {
            // Block header is already known.
            pindex = &(miSelf->second);
            if (ppindex)
                *ppindex = pindex;
            if (pindex->nStatus & BLOCK_FAILED_MASK) {
                LogPrint(BCLog::VALIDATION, "%s: block %s is marked invalid\n", __func__, hash.ToString());
                return state.Invalid(BlockValidationResult::BLOCK_CACHED_INVALID, "duplicate");
            }
            // SYSCOIN
            if (pindex->nStatus & BLOCK_CONFLICT_CHAINLOCK) {
                LogPrintf("ERROR: %s: block %s is marked conflicting\n", __func__, hash.ToString());
                return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK, "duplicate");
            }
            // SYSCOIN BEGIN: Revalidate AuxPoW for known child headers and their first stored wrapper.
            // Recheck activated rules even for an indexed header. A first full
            // block must also validate the wrapper that can become stored data.
            if (pindex->pprev &&
                (pindex->nHeight >= GetConsensus().nPQActivationHeight ||
                 (bForBlock && !(pindex->nStatus & BLOCK_HAVE_DATA))) &&
                !CheckContextualAuxPow(block, state, GetConsensus(), pindex->pprev)) {
                LogPrint(BCLog::VALIDATION,
                         "%s: contextual AuxPoW wrapper check failed for %s: %s\n",
                         __func__, hash.ToString(), state.ToString());
                return false;
            }
            // SYSCOIN END: Revalidate AuxPoW for known child headers and their first stored wrapper.
            return true;
        }

        if (!CheckBlockHeader(block, state, GetConsensus())) {
            LogPrint(BCLog::VALIDATION, "%s: Consensus::CheckBlockHeader: %s, %s\n", __func__, hash.ToString(), state.ToString());
            return false;
        }

        // Get prev block index
        CBlockIndex* pindexPrev = nullptr;
        BlockMap::iterator mi{m_blockman.m_block_index.find(block.hashPrevBlock)};
        if (mi == m_blockman.m_block_index.end()) {
            LogPrint(BCLog::VALIDATION, "header %s has prev block not found: %s\n", hash.ToString(), block.hashPrevBlock.ToString());
            return state.Invalid(BlockValidationResult::BLOCK_MISSING_PREV, "prev-blk-not-found");
        }
        pindexPrev = &((*mi).second);
        if (pindexPrev->nStatus & BLOCK_FAILED_MASK) {
            LogPrint(BCLog::VALIDATION, "header %s has prev block invalid: %s\n", hash.ToString(), block.hashPrevBlock.ToString());
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_PREV, "bad-prevblk");
        }
        // SYSCOIN
        if (pindexPrev->nStatus & BLOCK_CONFLICT_CHAINLOCK) {
            // it's ok-ish, the other node is probably missing the latest chainlock
            return state.Invalid(BlockValidationResult::BLOCK_MISSING_PREV, "bad-prevblk-chainlock");
        }
        if (!ContextualCheckBlockHeader(block, state, m_blockman, *this, pindexPrev, m_options.adjusted_time_callback())) {
            LogPrint(BCLog::VALIDATION, "%s: Consensus::ContextualCheckBlockHeader: %s, %s\n", __func__, hash.ToString(), state.ToString());
            return false;
        }

        /* Determine if this block descends from any block which has been found
         * invalid (m_failed_blocks), then mark pindexPrev and any blocks between
         * them as failed. For example:
         *
         *                D3
         *              /
         *      B2 - C2
         *    /         \
         *  A             D2 - E2 - F2
         *    \
         *      B1 - C1 - D1 - E1
         *
         * In the case that we attempted to reorg from E1 to F2, only to find
         * C2 to be invalid, we would mark D2, E2, and F2 as BLOCK_FAILED_CHILD
         * but NOT D3 (it was not in any of our candidate sets at the time).
         *
         * In any case D3 will also be marked as BLOCK_FAILED_CHILD at restart
         * in LoadBlockIndex.
         */
        if (!pindexPrev->IsValid(BLOCK_VALID_SCRIPTS)) {
            // The above does not mean "invalid": it checks if the previous block
            // hasn't been validated up to BLOCK_VALID_SCRIPTS. This is a performance
            // optimization, in the common case of adding a new block to the tip,
            // we don't need to iterate over the failed blocks list.
            for (const CBlockIndex* failedit : m_failed_blocks) {
                if (pindexPrev->GetAncestor(failedit->nHeight) == failedit) {
                    assert(failedit->nStatus & BLOCK_FAILED_VALID);
                    CBlockIndex* invalid_walk = pindexPrev;
                    while (invalid_walk != failedit) {
                        UpdateBlockFailureFlags(*invalid_walk, BLOCK_FAILED_CHILD);
                        m_blockman.m_dirty_blockindex.insert(invalid_walk);
                        invalid_walk = invalid_walk->pprev;
                    }
                    LogPrint(BCLog::VALIDATION, "header %s has prev block invalid: %s\n", hash.ToString(), block.hashPrevBlock.ToString());
                    return state.Invalid(BlockValidationResult::BLOCK_INVALID_PREV, "bad-prevblk");
                }
            }
        }
        // SYSCOIN
        if (llmq::chainLocksHandler->HasConflictingChainLock(pindexPrev->nHeight + 1, hash)) {
            // if processing block or if min_pow_checked is true (otherwise we want to reject block as semantically invalid so lock is removed)
            // for block it will check in ConnectBlock() for a conflicting chainlock and return state back to ActivateBestChainStep which will call InvalidBlockFound
            // there if the block is semantically invalid (anything other than BLOCK_CHAINLOCK) we will remove the lock if it exists on the block
            // the nuance here is that we want to check the header here but we want to check for the rest of the block consensus including transactions to know if its semantically valid
            // before deciding to enforce a chainlock in a conflict
            nStatus = BLOCK_CONFLICT_CHAINLOCK;
            if(min_pow_checked && !bForBlock) {
                if(pindex == nullptr)
                    pindex = m_blockman.AddToBlockIndex(block, m_best_header, nStatus);

                if (ppindex)
                    *ppindex = pindex;
                return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK, "bad-chainlock");
            }
        }
    }
    if (!min_pow_checked) {
        LogPrint(BCLog::VALIDATION, "%s: not adding new block header %s, missing anti-dos proof-of-work validation\n", __func__, hash.ToString());
        return state.Invalid(BlockValidationResult::BLOCK_HEADER_LOW_WORK, "too-little-chainwork");
    }
    if(pindex == nullptr)
        pindex = m_blockman.AddToBlockIndex(block, m_best_header, nStatus);

    if (ppindex)
        *ppindex = pindex;

    // Since this is the earliest point at which we have determined that a
    // header is both new and valid, log here.
    //
    // These messages are valuable for detecting potential selfish mining behavior;
    // if multiple displacing headers are seen near simultaneously across many
    // nodes in the network, this might be an indication of selfish mining. Having
    // this log by default when not in IBD ensures broad availability of this data
    // in case investigation is merited.
    const auto msg = strprintf(
        "Saw new header hash=%s height=%d", hash.ToString(), pindex->nHeight);

    if (IsInitialBlockDownload()) {
        LogPrintLevel(BCLog::VALIDATION, BCLog::Level::Debug, "%s\n", msg);
    } else {
        LogPrintf("%s\n", msg);
    }

    return true;
}

// Exposed wrapper for AcceptBlockHeader
bool ChainstateManager::ProcessNewBlockHeaders(const std::vector<CBlockHeader>& headers, bool min_pow_checked, BlockValidationState& state, const CBlockIndex** ppindex)
{
    AssertLockNotHeld(cs_main);
    {
        LOCK(cs_main);
        for (const CBlockHeader& header : headers) {
            CBlockIndex *pindex = nullptr; // Use a temp pindex instead of ppindex to avoid a const_cast
            // SYSCOIN
            bool accepted{AcceptBlockHeader(header, state, &pindex, min_pow_checked, false)};
            CheckBlockIndex();

            if (!accepted) {
                return false;
            }
            if (ppindex) {
                *ppindex = pindex;
            }
        }
    }
    if (NotifyHeaderTip(*this)) {
        if (IsInitialBlockDownload() && ppindex && *ppindex) {
            const CBlockIndex& last_accepted{**ppindex};
            const int64_t blocks_left{(GetTime() - last_accepted.GetBlockTime()) / GetConsensus().nPowTargetSpacing};
            const double progress{100.0 * last_accepted.nHeight / (last_accepted.nHeight + blocks_left)};
            LogPrintf("Synchronizing blockheaders, height: %d (~%.2f%%)\n", last_accepted.nHeight, progress);
        }
    }
    return true;
}

void ChainstateManager::ReportHeadersPresync(const arith_uint256& work, int64_t height, int64_t timestamp)
{
    AssertLockNotHeld(cs_main);
    {
        LOCK(cs_main);
        // Don't report headers presync progress if we already have a post-minchainwork header chain.
        // This means we lose reporting for potentially legimate, but unlikely, deep reorgs, but
        // prevent attackers that spam low-work headers from filling our logs.
        if (m_best_header->nChainWork >= UintToArith256(GetConsensus().nMinimumChainWork)) return;
        // Rate limit headers presync updates to 4 per second, as these are not subject to DoS
        // protection.
        auto now = std::chrono::steady_clock::now();
        if (now < m_last_presync_update + std::chrono::milliseconds{250}) return;
        m_last_presync_update = now;
    }
    bool initial_download = IsInitialBlockDownload();
    GetNotifications().headerTip(GetSynchronizationState(initial_download), height, timestamp, /*presync=*/true);
    if (initial_download) {
        const int64_t blocks_left{(GetTime() - timestamp) / GetConsensus().nPowTargetSpacing};
        const double progress{100.0 * height / (height + blocks_left)};
        LogPrintf("Pre-synchronizing blockheaders, height: %d (~%.2f%%)\n", height, progress);
    }
}

/** Store block on disk. If dbp is non-nullptr, the file is known to already reside on disk */
bool ChainstateManager::AcceptBlock(const std::shared_ptr<const CBlock>& pblock, BlockValidationState& state, CBlockIndex** ppindex, bool fRequested, const FlatFilePos* dbp, bool* fNewBlock, bool min_pow_checked, bool from_disk)
{
    const CBlock& block = *pblock;

    if (fNewBlock) *fNewBlock = false;
    AssertLockHeld(cs_main);

    CBlockIndex *pindexDummy = nullptr;
    CBlockIndex *&pindex = ppindex ? *ppindex : pindexDummy;

    bool accepted_header{AcceptBlockHeader(block, state, &pindex, min_pow_checked)};
    CheckBlockIndex();

    if (!accepted_header)
        return false;

    // Check all requested blocks that we do not already have for validity and
    // save them to disk. Skip processing of unrequested blocks as an anti-DoS
    // measure, unless the blocks have more work than the active chain tip, and
    // aren't too far ahead of it, so are likely to be attached soon.
    bool fAlreadyHave = pindex->nStatus & BLOCK_HAVE_DATA;
    bool fHasMoreOrSameWork = (ActiveTip() ? pindex->nChainWork >= ActiveTip()->nChainWork : true);
    // Blocks that are too out-of-order needlessly limit the effectiveness of
    // pruning, because pruning will not delete block files that contain any
    // blocks which are too close in height to the tip.  Apply this test
    // regardless of whether pruning is enabled; it should generally be safe to
    // not process unrequested blocks.
    bool fTooFarAhead{pindex->nHeight > ActiveHeight() + int(MIN_BLOCKS_TO_KEEP)};

    // TODO: Decouple this function from the block download logic by removing fRequested
    // This requires some new chain data structure to efficiently look up if a
    // block is in a chain leading to a candidate for best tip, despite not
    // being such a candidate itself.
    // Note that this would break the getblockfrompeer RPC

    // TODO: deal better with return value and error conditions for duplicate
    // and unrequested blocks.
    if (fAlreadyHave) {
        // A requested copy can repair a pending carrier. Never replace the
        // stored block or cache a failure against it for a bad response.
        if (!fRequested || dbp || !pnevmdatadb) return true;
        const bool pending_repair{GetPendingPoDARepair() == pindex};
        if (!pending_repair && (!(pindex->nStatus & BLOCK_PODA_UNCHECKED) || !ActiveChain().Contains(pindex))) return true;
        if (!CheckBlock(block, state, GetConsensus(), true, true) ||
            !ContextualCheckBlock(block, state, *this, pindex->pprev)) return false;

        PoDAMAPMemory mapPoDA;
        bool missing_data{false};
        const auto result = ProcessNEVMData(*this, block, *pindex, mapPoDA, &missing_data);
        if (result == ProcessNEVMDataResult::VERIFIER_UNAVAILABLE) return state.Error("native-verifier-unavailable");
        if (result != ProcessNEVMDataResult::VALID || missing_data || mapPoDA.empty()) {
            return state.Invalid(BlockValidationResult::BLOCK_AUX_DATA_INVALID, "poda-aux-data-invalid");
        }
        try {
            pnevmdatadb->FlushDataToCache(mapPoDA, PoDAFlushSource::VerifiedRepair, ActiveTip());
        } catch (const dbwrapper_error& e) {
            return state.Error(e.what());
        }
        if (pending_repair) {
            // Only reconnecting the block may publish active-chain provenance.
            m_poda_repair.reset();
            return true;
        }
        pindex->nStatus &= ~BLOCK_PODA_UNCHECKED;
        m_blockman.m_dirty_blockindex.insert(pindex);
        // Later pending carriers delimit the affected portion of this branch.
        for (auto* cursor = pindex; cursor && cursor->m_last_unchecked_poda == pindex; cursor = ActiveChain().Next(cursor)) {
            cursor->m_last_unchecked_poda = pindex->pprev ? pindex->pprev->m_last_unchecked_poda : nullptr;
        }
        return true;
    }

    if (!fRequested) {  // If we didn't ask for it:
        if (pindex->nTx != 0) return true;    // This is a previously-processed block that was pruned
        if (!fHasMoreOrSameWork) return true; // Don't process less-work chains
        if (fTooFarAhead) return true;        // Block height is too high

        // Protect against DoS attacks from low-work chains.
        // If our tip is behind, a peer could try to send us
        // low-work blocks on a fake chain that we would never
        // request; don't process these.
        if (pindex->nChainWork < MinimumChainWork()) return true;
    }

    const CChainParams& params{GetParams()};
    if (!CheckBlock(block, state, params.GetConsensus(), true, true)) {
        if (state.IsInvalid() && IsBlockRejectionCacheable(state.GetResult())) {
            UpdateBlockFailureFlags(*pindex, BLOCK_FAILED_VALID);
            m_blockman.m_dirty_blockindex.insert(pindex);
        }
        return error("%s: %s", __func__, state.ToString());
    }
    // SYSCOIN ProcessNEVMData/FlushDataToCache so we have the data from processing out-of-order blocks and it reads from disk (recreating PoDA data in block) prior to validation in ConnectTip()
    bool PODAContext = pindex->nHeight >= params.GetConsensus().nPODAStartBlock;
    PoDAMAPMemory mapPoDA;
    bool missing_data{false};
    if(PODAContext) {
        // A sequential -loadblock import has no file position or future headers.
        // Use the same cold replay rule as ConnectBlock, only for disk input.
        const bool disk_replay = (dbp && fReindex) ||
            (from_disk && m_blockman.LoadingBlocks() && !HasCompletedInitialBlockDownload());
        const auto poda_result = ProcessNEVMData(*this, block, *pindex, mapPoDA, &missing_data, disk_replay);
        if (poda_result == ProcessNEVMDataResult::VERIFIER_UNAVAILABLE) return state.Error("native-verifier-unavailable");
        if(poda_result == ProcessNEVMDataResult::CONSENSUS_INVALID) {
            state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "poda-validation-failed");
            UpdateBlockFailureFlags(*pindex, BLOCK_FAILED_VALID);
            m_blockman.m_dirty_blockindex.insert(pindex);
            return error("%s: %s", __func__, state.ToString());
        }
        if(poda_result == ProcessNEVMDataResult::AUX_DATA_INVALID) {
            state.Invalid(BlockValidationResult::BLOCK_AUX_DATA_INVALID, "poda-aux-data-invalid");
            return error("%s: %s", __func__, state.ToString());
        }
    }
    if (!ContextualCheckBlock(block, state, *this, pindex->pprev)) {
        if (state.IsInvalid() && IsBlockRejectionCacheable(state.GetResult())) {
            UpdateBlockFailureFlags(*pindex, BLOCK_FAILED_VALID);
            m_blockman.m_dirty_blockindex.insert(pindex);
        }
        return error("%s: %s", __func__, state.ToString());
    }
    // Reject replaceable omissions before BLOCK_HAVE_DATA suppresses retries.
    const bool ibd{IsInitialBlockDownload()};
    bool unchecked{false};
    if (missing_data && pindex->nHeight >= PoDAHistoryStart(params.GetConsensus()) &&
        !CheckMissingPoDA(*this, *pindex, state, unchecked)) {
        return false;
    }
    // SYSCOIN: cache the contextually validated BTCPREV so ConnectBlock can reuse it
    // without reparsing the coinbase payload in the common accept->connect flow.
    {
        const bool btcp_required = llmq::pq::IsBTCPREVCommitmentHeight(params.GetConsensus(), pindex->nHeight) &&
                                   block.auxpow;
        if (btcp_required) {
            pindex->m_btcp_prev_contextually_validated = true;
            pindex->m_btcp_prev_contextual_commitment = block.auxpow->getParentPrevBlockHash();
        }
    }
    if(pnevmdatadb)
        pnevmdatadb->FlushDataToCache(mapPoDA, PoDAFlushSource::Block, ActiveTip());

    // Header is valid/has work, merkle tree and segwit merkle tree are good...RELAY NOW
    // (but if it does not build on our best tip, let the SendMessages loop relay it)
    if (!ibd && ActiveTip() == pindex->pprev)
        GetMainSignals().NewPoWValidBlock(pindex, pblock);

    // Write block to history file
    if (fNewBlock) *fNewBlock = true;
    try {
        FlatFilePos blockPos{m_blockman.SaveBlockToDisk(block, pindex->nHeight, dbp)};
        if (blockPos.IsNull()) {
            state.Error(strprintf("%s: Failed to find position to write new block to disk", __func__));
            return false;
        }
        ReceivedBlockTransactions(block, pindex, blockPos);
    } catch (const std::runtime_error& e) {
        return FatalError(GetNotifications(), state, std::string("System error: ") + e.what());
    }

    // TODO: FlushStateToDisk() handles flushing of both block and chainstate
    // data, so we should move this to ChainstateManager so that we can be more
    // intelligent about how we flush.
    // For now, since FlushStateMode::NONE is used, all that can happen is that
    // the block files may be pruned, so we can just call this on one
    // chainstate (particularly if we haven't implemented pruning with
    // background validation yet).
    ActiveChainstate().FlushStateToDisk(state, FlushStateMode::NONE);

    CheckBlockIndex();

    return true;
}
bool ChainstateManager::ProcessNewBlock(const std::shared_ptr<const CBlock>& block, bool force_processing, bool min_pow_checked, bool* new_block)
{
    AssertLockNotHeld(cs_main);
    // SYSCOIN: Track whether this exact AuxPoW wrapper became canonical data.
    bool accepted_new_block{false};

    {
        CBlockIndex *pindex = nullptr;
        if (new_block) *new_block = false;
        BlockValidationState state;

        // CheckBlock() does not support multi-threaded block validation because CBlock::fChecked can cause data race.
        // Therefore, the following critical section must include the CheckBlock() call as well.
        LOCK(cs_main);

        // Skipping AcceptBlock() for CheckBlock() failures means that we will never mark a block as invalid if
        // CheckBlock() fails.  This is protective against consensus failure if there are any unknown forms of block
        // malleability that cause CheckBlock() to fail; see e.g. CVE-2012-2459 and
        // https://lists.linuxfoundation.org/pipermail/bitcoin-dev/2019-February/016697.html.  Because CheckBlock() is
        // not very expensive, the anti-DoS benefits of caching failure (of a definitely-invalid block) are not substantial.
        bool ret = CheckBlock(*block, state, GetConsensus(), true, true);
        if (ret) {
            // Store to disk
            ret = AcceptBlock(block, state, &pindex, force_processing, nullptr,
                              &accepted_new_block, min_pow_checked);
            if (new_block) *new_block = accepted_new_block;
        }
        if (!ret) {
            GetMainSignals().BlockChecked(*block, state);
            return error("%s: AcceptBlock FAILED (%s)", __func__, state.ToString());
        }
    }

    NotifyHeaderTip(*this);

    // SYSCOIN BEGIN: AcceptBlock may ignore an alternate representation for
    // an already stored child hash. Only the representation just persisted is
    // safe to substitute for the canonical disk block during connection.
    const std::shared_ptr<const CBlock> activation_block{
        accepted_new_block ? block : std::shared_ptr<const CBlock>{}};
    BlockValidationState state; // Only used to report errors, not invalidity - ignore it
    if (!ActiveChainstate().ActivateBestChain(state, activation_block)) {
        return error("%s: ActivateBestChain failed (%s)", __func__, state.ToString());
    }

    Chainstate* bg_chain{WITH_LOCK(cs_main, return BackgroundSyncInProgress() ? m_ibd_chainstate.get() : nullptr)};
    BlockValidationState bg_state;
    if (bg_chain && !bg_chain->ActivateBestChain(bg_state,
                                                  activation_block)) {
        return error("%s: [background] ActivateBestChain failed (%s)", __func__, bg_state.ToString());
     }
    // SYSCOIN END: Never activate an unpersisted alternate AuxPoW wrapper.

    return true;
}

MempoolAcceptResult ChainstateManager::ProcessTransaction(const CTransactionRef& tx, bool test_accept)
{
    AssertLockHeld(cs_main);
    Chainstate& active_chainstate = ActiveChainstate();
    if (!active_chainstate.GetMempool()) {
        TxValidationState state;
        state.Invalid(TxValidationResult::TX_NO_MEMPOOL, "no-mempool");
        return MempoolAcceptResult::Failure(state);
    }
    auto result = AcceptToMemoryPool(active_chainstate, tx, GetTime(), /*bypass_limits=*/ false, test_accept);
    active_chainstate.GetMempool()->check(active_chainstate.CoinsTip(), active_chainstate.m_chain.Height() + 1);
    return result;
}

bool TestBlockValidity(BlockValidationState& state,
                       const CChainParams& chainparams,
                       Chainstate& chainstate,
                       const CBlock& block,
                       CBlockIndex* pindexPrev,
                       const std::function<NodeClock::time_point()>& adjusted_time_callback,
                       bool fCheckPOW,
                       bool fCheckMerkleRoot)
{
    AssertLockHeld(cs_main);
    assert(pindexPrev && pindexPrev == chainstate.m_chain.Tip());
    CCoinsViewCache viewNew(&chainstate.CoinsTip());
    // SYSCOIN
    uint256 block_hash(block.GetHash());
    if (llmq::chainLocksHandler->HasConflictingChainLock(pindexPrev->nHeight + 1, block_hash)) {
        return state.Invalid(BlockValidationResult::BLOCK_CHAINLOCK, "bad-chainlock");
    }

    CBlockIndex indexDummy(block);
    indexDummy.pprev = pindexPrev;
    indexDummy.nHeight = pindexPrev->nHeight + 1;
    indexDummy.phashBlock = &block_hash;

    // NOTE: CheckBlockHeader is called by CheckBlock
    if (!ContextualCheckBlockHeader(block, state, chainstate.m_blockman, chainstate.m_chainman, pindexPrev, adjusted_time_callback()))
        return error("%s: Consensus::ContextualCheckBlockHeader: %s", __func__, state.ToString());
    if (!CheckBlock(block, state, chainparams.GetConsensus(), fCheckPOW, fCheckMerkleRoot))
        return error("%s: Consensus::CheckBlock: %s", __func__, state.ToString());
    if (!ContextualCheckBlock(block, state, chainstate.m_chainman, pindexPrev))
        return error("%s: Consensus::ContextualCheckBlock: %s", __func__, state.ToString());
    if (!chainstate.ConnectBlock(block, state, &indexDummy, viewNew, true)) {
        return false;
    }
    assert(state.IsValid());

    return true;
}

// SYSCOIN: Validate an AuxPoW template against its policy-selected Bitcoin parent.
bool TestAuxpowBlockTemplateValidity(
    BlockValidationState& state,
    const CChainParams& chainparams,
    Chainstate& chainstate,
    const CBlock& block,
    CBlockIndex* pindexPrev,
    const uint256& expected_btc_prev,
    const std::function<NodeClock::time_point()>& adjusted_time_callback)
{
    AssertLockHeld(cs_main);
    const int32_t height{pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1};
    uint256 committed;
    if (pindexPrev == nullptr || block.IsAuxpow() || block.auxpow ||
        expected_btc_prev.IsNull() ||
        !llmq::pq::IsBTCPREVCommitmentHeight(
            chainparams.GetConsensus(), height) ||
        !ExtractBTCPREVCommitment(block, committed) ||
        committed != expected_btc_prev) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-btcp-template-context");
    }

    // SYSCOIN: Nexus validates a chain-reference output in the parent
    // coinbase. Build that exact output on a copied template so all ordinary
    // block checks run unchanged before the real parent proof is available.
    int32_t active_height{pindexPrev->nHeight - 5};
    active_height -= active_height % 10;
    const CBlockIndex* const reference{
        pindexPrev->GetAncestor(active_height)};
    if (reference == nullptr || reference->nHeight < 0) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-btcp-template-reference");
    }
    CDataStream tag_data{SER_NETWORK, PROTOCOL_VERSION};
    tag_data << pchSyscoinHeader << reference->GetBlockHash() <<
        static_cast<uint32_t>(reference->nHeight);
    const auto tag_bytes{MakeUCharSpan(tag_data)};
    const CScript tag_script{
        CScript{} << OP_RETURN <<
            std::vector<unsigned char>{tag_bytes.begin(), tag_bytes.end()}};

    CBlock validation_block{block};
    validation_block.fChecked = false;
    // SYSCOIN: generic template assembly and weight accounting must retain
    // Bitcoin's invariant that an AuxPoW version always has a proof.  Mark
    // only this private validation copy before constructing its synthetic
    // parent; AuxpowMiner marks the returned proof-less work afterward.
    validation_block.SetAuxpowVersion(true);
    const uint256 expected_work_hash{validation_block.GetHash()};
    validation_block.SetAuxpow(CAuxPow::createAuxPowForTemplate(
        validation_block, expected_btc_prev, tag_script));
    if (!validation_block.auxpow ||
        validation_block.auxpow->getParentPrevBlockHash() !=
            expected_btc_prev ||
        validation_block.GetHash() != expected_work_hash) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-btcp-template-proof");
    }
    return TestBlockValidity(
        state, chainparams, chainstate, validation_block, pindexPrev,
        adjusted_time_callback, /*fCheckPOW=*/false,
        /*fCheckMerkleRoot=*/false);
}

/* This function is called from the RPC code for pruneblockchain */
void PruneBlockFilesManual(Chainstate& active_chainstate, int nManualPruneHeight)
{
    BlockValidationState state;
    if (!active_chainstate.FlushStateToDisk(
            state, FlushStateMode::NONE, nManualPruneHeight)) {
        LogPrintf("%s: failed to flush state (%s)\n", __func__, state.ToString());
    }
}

bool Chainstate::LoadChainTip()
{
    AssertLockHeld(cs_main);
    const CCoinsViewCache& coins_cache = CoinsTip();
    assert(!coins_cache.GetBestBlock().IsNull()); // Never called when the coins view is empty
    const CBlockIndex* tip = m_chain.Tip();

    if (tip && tip->GetBlockHash() == coins_cache.GetBestBlock()) {
        return true;
    }

    // Load pointer to end of best chain
    CBlockIndex* pindex = m_blockman.LookupBlockIndex(coins_cache.GetBestBlock());
    if (!pindex) {
        return false;
    }
    m_chain.SetTip(*pindex);
    PruneBlockIndexCandidates();

    tip = m_chain.Tip();
    LogPrintf("Loaded best chain: hashBestChain=%s height=%d date=%s progress=%f\n",
              tip->GetBlockHash().ToString(),
              m_chain.Height(),
              FormatISO8601DateTime(tip->GetBlockTime()),
              GuessVerificationProgress(m_chainman.GetParams().TxData(), tip));
    return true;
}

CVerifyDB::CVerifyDB(Notifications& notifications)
    : m_notifications{notifications}
{
    m_notifications.progress(_("Verifying blocks…"), 0, false);
}

CVerifyDB::~CVerifyDB()
{
    m_notifications.progress(bilingual_str{}, 100, false);
}

VerifyDBResult CVerifyDB::VerifyDB(
    Chainstate& chainstate,
    const Consensus::Params& consensus_params,
    CCoinsView& coinsview,
    int nCheckLevel, int nCheckDepth)
{
    AssertLockHeld(cs_main);

    if (chainstate.m_chain.Tip() == nullptr || chainstate.m_chain.Tip()->pprev == nullptr) {
        return VerifyDBResult::SUCCESS;
    }
    // Verify blocks in the best chain
    if (nCheckDepth <= 0 || nCheckDepth > chainstate.m_chain.Height()) {
        nCheckDepth = chainstate.m_chain.Height();
    }
    nCheckLevel = std::max(0, std::min(4, nCheckLevel));
    // SYSCOIN: Level-4 reconnect only isolates the coins view. PQ receipt and
    // probation state, index provenance, and archive pins remain live, and GC
    // may already have retired the historical state needed to reconnect.
    // Every checked suffix includes the tip; reject before any verification
    // can mutate that auxiliary state or revoke a durable index attestation.
    if (nCheckLevel >= 4 &&
        Consensus::CheckPQPaymentEligibility(
            consensus_params, chainstate.m_chain.Height()) ==
            Consensus::PQPaymentEligibilityResult::ROOT_REQUIRED) {
        LogPrintf("VerifyDB(): check level 4 is unavailable after PQ activation; use check levels 0 through 3\n");
        return VerifyDBResult::UNSUPPORTED_CHECK_LEVEL;
    }
    LogPrintf("Verifying last %i blocks at level %i\n", nCheckDepth, nCheckLevel);
    CCoinsViewCache coins(&coinsview);
    CBlockIndex* pindex;
    CBlockIndex* pindexFailure = nullptr;
    int nGoodTransactions = 0;
    BlockValidationState state;
    int reportDone = 0;
    bool skipped_no_block_data{false};
    bool skipped_l3_checks{false};
    LogPrintf("Verification progress: 0%%\n");

    const bool is_snapshot_cs{chainstate.m_from_snapshot_blockhash};
    // SYSCOIN
    NEVMMintTxSet setMintTxs;
    std::vector<uint256> vecNEVMBlocks;
    std::vector<std::pair<uint256,uint32_t> > vecTXIDPairs;

    for (pindex = chainstate.m_chain.Tip(); pindex && pindex->pprev; pindex = pindex->pprev) {
        const int percentageDone = std::max(1, std::min(99, (int)(((double)(chainstate.m_chain.Height() - pindex->nHeight)) / (double)nCheckDepth * (nCheckLevel >= 4 ? 50 : 100))));
        if (reportDone < percentageDone / 10) {
            // report every 10% step
            LogPrintf("Verification progress: %d%%\n", percentageDone);
            reportDone = percentageDone / 10;
        }
        m_notifications.progress(_("Verifying blocks…"), percentageDone, false);
        if (pindex->nHeight <= chainstate.m_chain.Height() - nCheckDepth) {
            break;
        }
        if ((chainstate.m_blockman.IsPruneMode() || is_snapshot_cs) && !(pindex->nStatus & BLOCK_HAVE_DATA)) {
            // If pruning or running under an assumeutxo snapshot, only go
            // back as far as we have data.
            LogPrintf("VerifyDB(): block verification stopping at height %d (no data). This could be due to pruning or use of an assumeutxo snapshot.\n", pindex->nHeight);
            skipped_no_block_data = true;
            break;
        }
        CBlock block;
        // check level 0: read from disk
        if (!chainstate.m_blockman.ReadBlockFromDisk(block, *pindex)) {
            LogPrintf("Verification error: ReadBlockFromDisk failed at %d, hash=%s\n", pindex->nHeight, pindex->GetBlockHash().ToString());
            return VerifyDBResult::CORRUPTED_BLOCK_DB;
        }
        // check level 1: verify block validity
        if (nCheckLevel >= 1 && !CheckBlock(block, state, consensus_params, true, true)) {
            LogPrintf("Verification error: found bad block at %d, hash=%s (%s)\n",
                      pindex->nHeight, pindex->GetBlockHash().ToString(), state.ToString());
            return VerifyDBResult::CORRUPTED_BLOCK_DB;
        }
        // check level 2: verify undo validity
        if (nCheckLevel >= 2 && pindex) {
            CBlockUndo undo;
            if (!pindex->GetUndoPos().IsNull()) {
                if (!chainstate.m_blockman.UndoReadFromDisk(undo, *pindex)) {
                    LogPrintf("Verification error: found bad undo data at %d, hash=%s\n", pindex->nHeight, pindex->GetBlockHash().ToString());
                    return VerifyDBResult::CORRUPTED_BLOCK_DB;
                }
            }
        }
        // check level 3: check for inconsistencies during memory-only disconnect of tip blocks
        size_t curr_coins_usage = coins.DynamicMemoryUsage() + chainstate.CoinsTip().DynamicMemoryUsage();

        if (nCheckLevel >= 3) {
            if (curr_coins_usage <= chainstate.m_coinstip_cache_size_bytes) {
                // SYSCOIN
                DisconnectResult res = chainstate.DisconnectBlock(block, pindex, coins, setMintTxs, vecNEVMBlocks, vecTXIDPairs, false /*bReverify*/, false /*bReplay*/, false /*bUpdateSpecialTxState*/);
                if (res == DISCONNECT_FAILED) {
                    LogPrintf("Verification error: irrecoverable inconsistency in block data at %d, hash=%s\n", pindex->nHeight, pindex->GetBlockHash().ToString());
                    return VerifyDBResult::CORRUPTED_BLOCK_DB;
                }
                if (res == DISCONNECT_UNCLEAN) {
                    nGoodTransactions = 0;
                    pindexFailure = pindex;
                } else {
                    nGoodTransactions += block.vtx.size();
                }
            } else {
                skipped_l3_checks = true;
            }
        }
        if (chainstate.m_chainman.m_interrupt) return VerifyDBResult::INTERRUPTED;
    }
    if (pindexFailure) {
        LogPrintf("Verification error: coin database inconsistencies found (last %i blocks, %i good transactions before that)\n", chainstate.m_chain.Height() - pindexFailure->nHeight + 1, nGoodTransactions);
        return VerifyDBResult::CORRUPTED_BLOCK_DB;
    }
    if (skipped_l3_checks) {
        LogPrintf("Skipped verification of level >=3 (insufficient database cache size). Consider increasing -dbcache.\n");
    }

    // store block count as we move pindex at check level >= 4
    int block_count = chainstate.m_chain.Height() - pindex->nHeight;

    // check level 4: try reconnecting blocks
    if (nCheckLevel >= 4 && !skipped_l3_checks) {
        while (pindex != chainstate.m_chain.Tip()) {
            const int percentageDone = std::max(1, std::min(99, 100 - (int)(((double)(chainstate.m_chain.Height() - pindex->nHeight)) / (double)nCheckDepth * 50)));
            if (reportDone < percentageDone / 10) {
                // report every 10% step
                LogPrintf("Verification progress: %d%%\n", percentageDone);
                reportDone = percentageDone / 10;
            }
            m_notifications.progress(_("Verifying blocks…"), percentageDone, false);
            pindex = chainstate.m_chain.Next(pindex);
            CBlock block;
            if (!chainstate.m_blockman.ReadBlockFromDisk(block, *pindex)) {
                LogPrintf("Verification error: ReadBlockFromDisk failed at %d, hash=%s\n", pindex->nHeight, pindex->GetBlockHash().ToString());
                return VerifyDBResult::CORRUPTED_BLOCK_DB;
            }
            // SYSCOIN
            if (!chainstate.ConnectBlock(block, state, pindex, coins, false /*bJustCheck*/, false /*bReverify*/)) {
                LogPrintf("Verification error: found unconnectable block at %d, hash=%s (%s)\n", pindex->nHeight, pindex->GetBlockHash().ToString(), state.ToString());
                return VerifyDBResult::CORRUPTED_BLOCK_DB;
            }
            if (chainstate.m_chainman.m_interrupt) return VerifyDBResult::INTERRUPTED;
        }
    }

    LogPrintf("Verification: No coin database inconsistencies in last %i blocks (%i transactions)\n", block_count, nGoodTransactions);

    if (skipped_l3_checks) {
        return VerifyDBResult::SKIPPED_L3_CHECKS;
    }
    if (skipped_no_block_data) {
        return VerifyDBResult::SKIPPED_MISSING_BLOCKS;
    }
    return VerifyDBResult::SUCCESS;
}

// SYSCOIN BEGIN: Recover external registration collateral from the validated replay branch.
class Chainstate::ReplayExternalCollateral
{
    const CBlockIndex& m_tip;
    // An empty Coin marks a registration whose spend has not been found.
    std::unordered_map<COutPoint, Coin, SaltedOutpointHasher> m_spent;
    bool m_scanned{false};

    static std::optional<COutPoint> ExternalCollateral(const CTransaction& tx)
    {
        if (tx.nVersion != SYSCOIN_TX_VERSION_MN_REGISTER) return std::nullopt;
        CProRegTx registration;
        if (!GetTxPayload(tx, registration) || registration.collateralOutpoint.hash.IsNull()) return std::nullopt;
        return registration.collateralOutpoint;
    }

    bool IndexBlock(const node::BlockManager& blockman, const CBlockIndex& index, const CBlock& block,
                    const CCoinsViewCache& inputs) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        for (const auto& tx : block.vtx) {
            const auto outpoint{ExternalCollateral(*tx)};
            if (outpoint && !inputs.HaveCoin(*outpoint)) m_spent.try_emplace(*outpoint);
        }
        std::optional<CBlockUndo> undo;
        for (size_t i = 1; i < block.vtx.size(); ++i) {
            const auto& vin{block.vtx[i]->vin};
            for (size_t j = 0; j < vin.size(); ++j) {
                const auto it{m_spent.find(vin[j].prevout)};
                if (it == m_spent.end() || !it->second.IsSpent()) continue;
                if (!undo) {
                    undo.emplace();
                    bool mutated{false};
                    if (!index.IsValid(BLOCK_VALID_SCRIPTS) || index.IsAssumedValid() ||
                        BlockMerkleRoot(block, &mutated) != index.hashMerkleRoot || mutated ||
                        !blockman.UndoReadFromDisk(*undo, index) || undo->vtxundo.size() != block.vtx.size() - 1) {
                        return error("Cannot read validated external collateral undo for block %s", index.GetBlockHash().ToString());
                    }
                }
                const auto& prevouts{undo->vtxundo[i - 1].vprevout};
                if (prevouts.size() != vin.size() || prevouts[j].IsSpent()) {
                    return error("Inconsistent external collateral undo for %s in block %s",
                                 vin[j].prevout.ToString(), index.GetBlockHash().ToString());
                }
                it->second = prevouts[j];
            }
        }
        return true;
    }

    bool Scan(const node::BlockManager& blockman, const CBlockIndex& first, const CBlock& current,
              const CCoinsViewCache& inputs) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        // Walk this suffix once. Read an undo file only for a block that spends
        // a known missing external collateral, including same-block spends.
        std::vector<const CBlockIndex*> suffix;
        const CBlockIndex* cursor{&m_tip};
        while (cursor && cursor->nHeight > first.nHeight) {
            suffix.push_back(cursor);
            cursor = cursor->pprev;
        }
        if (cursor != &first) return error("External collateral replay range is on a different branch");
        if (!IndexBlock(blockman, first, current, inputs)) return false;
        for (auto it = suffix.rbegin(); it != suffix.rend(); ++it) {
            CBlock block;
            if (!blockman.ReadBlockFromDisk(block, **it, /*load_auxiliary_data=*/false) ||
                !IndexBlock(blockman, **it, block, inputs)) return false;
        }
        m_scanned = true;
        return true;
    }

public:
    explicit ReplayExternalCollateral(const CBlockIndex& tip) : m_tip(tip) {}

    bool RestoreForBlock(const node::BlockManager& blockman, const CBlockIndex& index, const CBlock& block,
                         CCoinsViewCache& inputs, std::optional<CCoinsViewCache>& overlay) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        for (const auto& tx : block.vtx) {
            const auto outpoint{ExternalCollateral(*tx)};
            if (!outpoint || inputs.HaveCoin(*outpoint)) continue;
            if (!overlay) {
                bool mutated{false};
                if (!index.IsValid(BLOCK_VALID_SCRIPTS) || index.IsAssumedValid() ||
                    BlockMerkleRoot(block, &mutated) != index.hashMerkleRoot || mutated) {
                    return error("Unvalidated external collateral registration at %s", index.GetBlockHash().ToString());
                }
                overlay.emplace(&inputs);
            }
            if (!m_scanned && !Scan(blockman, index, block, inputs)) return false;
            const auto it{m_spent.find(*outpoint)};
            if (it == m_spent.end() || it->second.IsSpent()) {
                return error("Missing historical external collateral %s for registration %s", outpoint->ToString(), tx->GetHash().ToString());
            }
            if (it->second.nHeight == 0) {
                return error("External collateral undo has unknown funding height for %s", outpoint->ToString());
            }
            if (it->second.nHeight >= static_cast<uint32_t>(index.nHeight)) {
                return error("External collateral %s did not exist at the registration parent", outpoint->ToString());
            }
            if (!overlay->HaveCoin(*outpoint)) overlay->AddCoin(*outpoint, Coin{it->second}, false);
        }
        return true;
    }
};
// SYSCOIN END: Recover external registration collateral from the validated replay branch.

/** Apply the effects of a block on the utxo cache, ignoring that it may already have been applied. */
// SYSCOIN: Rollforward reconstructs branch-bound receipt state before NEVM replay.
bool Chainstate::RollforwardBlock(CBlockIndex* pindex, CCoinsViewCache& inputs, NEVMTxRootMap &mapNEVMTxRoots, NEVMMintTxSet &setMintTxs, PoDAMAPMemory &mapPoDA, std::vector<std::pair<uint256, uint32_t> > &vecTXIDPairs, ReplayExternalCollateral& collateral)
{
    // TODO: merge with ConnectBlock
    CBlock block;
    // SYSCOIN
    const auto& chainParams = m_chainman.GetParams().GetConsensus();
    if (!m_blockman.ReadBlockFromDisk(block, *pindex)) {
        return error("ReplayBlock(): ReadBlockFromDisk failed at %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
    }
    // SYSCOIN: Never resurrect historical spent outputs in the recovering UTXO database.
    std::optional<CCoinsViewCache> collateral_overlay;
    if (!collateral.RestoreForBlock(m_blockman, *pindex, block, inputs, collateral_overlay)) return false;
    const bool had_recovery_work_provenance{pindex->pqRecoveryRefreshWorkValidated};
    if (had_recovery_work_provenance) {
        pindex->pqRecoveryRefreshWorkValidated = false;
        m_chainman.NotePQProvenanceRevoked();
        m_blockman.m_dirty_blockindex.insert(pindex);
    }
    BlockValidationState state;
    std::optional<llmq::pq::ValidatedRecoveryRefreshWorkSample> recovery_work;
    // SYSCOIN BEGIN: Enforce activated AuxPoW rules during crash-recovery replay.
    if (pindex->pprev && pindex->nHeight >= chainParams.nPQActivationHeight &&
        !CheckContextualAuxPow(block, state, chainParams, pindex->pprev)) {
        return error("%s: Contextual AuxPoW check failed: %s", __func__, state.ToString());
    }
    // SYSCOIN END: Enforce activated AuxPoW rules during crash-recovery replay.
    if (!CheckRecoveryRefreshWorkCommitment(
            block, state, *pindex, chainParams, &recovery_work)) {
        return error("ReplayBlock(): CheckRecoveryRefreshWorkCommitment failed at %d, "
                     "hash=%s state=%s", pindex->nHeight,
                     pindex->GetBlockHash().ToString(), state.ToString());
    }
    const bool recovery_work_changed{SetIndexedRecoveryRefreshWork(*pindex, recovery_work)};
    if (recovery_work_changed) m_blockman.m_dirty_blockindex.insert(pindex);
    if (!CheckBTCPREVCommitment(block, state, pindex->nHeight, chainParams)) {
        return error("ReplayBlock(): CheckBTCPREVCommitment failed at %d, "
                     "hash=%s state=%s", pindex->nHeight,
                     pindex->GetBlockHash().ToString(), state.ToString());
    }
    if (!CheckBTCCReceiptCommitment(block, state, pindex->nHeight,
                                    chainParams)) {
        return error("ReplayBlock(): CheckBTCCReceiptCommitment failed at %d, "
                     "hash=%s state=%s", pindex->nHeight,
                     pindex->GetBlockHash().ToString(), state.ToString());
    }
    // SYSCOIN: A coins-database rollforward must recompute and reauthorize the
    // receipt accumulator before it can notify NEVM. A crash-persisted pre-seal
    // keeps the block replayable without ever substituting zero for a real hash.
    bool btcc_receipt_state_changed{false};
    if (!ConnectBTCCReceiptState(
            m_chainman, block, *pindex, state,
            &btcc_receipt_state_changed,
            /*require_live_certificate=*/true,
            /*allow_historical_preseal=*/true)) {
        return error("ReplayBlock(): ConnectBTCCReceiptState failed at %d, "
                     "hash=%s state=%s", pindex->nHeight,
                     pindex->GetBlockHash().ToString(), state.ToString());
    }
    if (btcc_receipt_state_changed) {
        // SYSCOIN: A valid provenance bit and its accumulator share one block
        // index record, so rollforward should never observe one without the
        // other. If recovery does rewrite the accumulator, fail closed rather
        // than carrying an attestation across an unexpected state change.
        constexpr uint32_t provenance_mask{
            BLOCK_PQ_BTCC_INDEX_VALIDATED |
            BLOCK_PQ_RECEIPT_INDEX_VALIDATED};
        if (pindex->nStatus & provenance_mask) {
            m_chainman.NotePQProvenanceRevoked();
            pindex->nStatus = static_cast<BlockStatus>(
                pindex->nStatus & ~provenance_mask);
        }
        m_blockman.m_dirty_blockindex.insert(pindex);
    }
    bool payment_audit_state_changed{false};
    std::optional<AppliedPaymentAuditArchiveReference>
        payment_audit_archive_reference;
    if (!ConnectPaymentAuditReceiptState(
            m_chainman, block, *pindex, state,
            /*fJustCheck=*/false,
            /*allow_historical_preseal=*/true,
            &payment_audit_state_changed,
            &payment_audit_archive_reference)) {
        return error(
            "ReplayBlock(): ConnectPaymentAuditReceiptState failed at %d, "
            "hash=%s state=%s",
            pindex->nHeight, pindex->GetBlockHash().ToString(),
            state.ToString());
    }
    if (payment_audit_state_changed) {
        constexpr uint32_t provenance_mask{
            BLOCK_PQ_BTCC_INDEX_VALIDATED |
            BLOCK_PQ_RECEIPT_INDEX_VALIDATED};
        if (pindex->nStatus & provenance_mask) {
            m_chainman.NotePQProvenanceRevoked();
            pindex->nStatus = static_cast<BlockStatus>(
                pindex->nStatus & ~provenance_mask);
        }
        m_blockman.m_dirty_blockindex.insert(pindex);
    }
    // SYSCOIN
    // MUST process special txes before updating UTXO to ensure consistency between mempool and block processing
    const bool ibd = m_chainman.IsInitialBlockDownload();
    CDeterministicMNListNEVMAddressDiff diff;
    // SYSCOIN: Rollforward only reapplies database effects for blocks which completed
    // full validation before an interrupted coins-database flush.
    if (!ProcessSpecialTxsInBlock(
            m_chainman, block, pindex, state, diff, collateral_overlay ? *collateral_overlay : inputs,
            false /*fJustCheck*/, false /*fScriptChecks*/, ibd,
            SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD)) {
        return error("%s: ProcessSpecialTxsInBlock for block %s failed with %s", __func__,
            pindex->GetBlockHash().ToString(), state.ToString());
    }
    if (ProcessNEVMData(m_chainman, block, *pindex, mapPoDA, /*missing_data=*/nullptr, /*disk_replay=*/true) != ProcessNEVMDataResult::VALID) {
        return error("ReplayBlock(): poda-validation-failed");
    }
    for (const CTransactionRef& tx : block.vtx) {
        if (!tx->IsCoinBase()) {
            const uint256& txHash = tx->GetHash();
            // Replay must remain idempotent even if the base cache is partially applied.
            // Avoid strict input re-validation here and just apply effects like upstream replay.
            if (IsSyscoinMintTx(tx->nVersion)) {
                const CMintSyscoin mintSyscoin(*tx);
                if (mintSyscoin.IsNull()) {
                    return error("%s: invalid mint payload while replaying tx=%s", __func__, txHash.ToString());
                }
                setMintTxs.insert(mintSyscoin.nTxHash);
            }
            for (const CTxIn& txin : tx->vin) {
                inputs.SpendCoin(txin.prevout);
            }
            vecTXIDPairs.emplace_back(txHash, pindex->nHeight);
        }
        // Pass check = true as every addition may be an overwrite.
        AddCoins(inputs, *tx, pindex->nHeight, true);
    }
    bool bRegTestContext = !fRegTest || (fRegTest && fNEVMConnection);
    if (bRegTestContext && pindex->nHeight >= chainParams.nNEVMStartBlock) {
        if (!ConnectNEVMCommitment(state, mapNEVMTxRoots, block, pindex, pindex->GetBlockHash(), pindex->nHeight, false, mapPoDA, diff,
                /*btcc_prefix_authenticated=*/false,
                NEVMNotificationContext::ALREADY_VALIDATED_COINS_RECOVERY)) {
            return error("RollforwardBlock(): ConnectNEVMCommitment() failed at %d, hash=%s state=%s", pindex->nHeight, pindex->GetBlockHash().ToString(), state.ToString());
        }
        if (!state.IsValid()) {
            return false;
        }
    }
    if (!PinAppliedPaymentAuditArchiveReference(
            payment_audit_archive_reference, state)) {
        return error(
            "ReplayBlock(): payment-audit archive pin failed at %d, "
            "hash=%s state=%s",
            pindex->nHeight, pindex->GetBlockHash().ToString(),
            state.ToString());
    }
    // Rollforward can preserve an existing full-validation attestation after
    // raw proof rechecking; it cannot manufacture one from script-valid flags.
    if (had_recovery_work_provenance && !recovery_work_changed && recovery_work &&
        pindex->IsValid(BLOCK_VALID_SCRIPTS) && !pindex->IsAssumedValid()) {
        pindex->pqRecoveryRefreshWorkValidated = true;
        m_blockman.m_dirty_blockindex.insert(pindex);
    }
    return true;
}

bool Chainstate::ReplayBlocks()
{
    LOCK(cs_main);
    CCoinsView& db = this->CoinsDB();
    CCoinsViewCache cache(&db);
    std::vector<uint256> hashHeads = db.GetHeadBlocks();
    // SYSCOIN
    PoDAMAPMemory mapPoDAConnect;
    NEVMMintTxSet setMintTxsDisconnect, setMintTxsConnect;
    std::vector<uint256> vecNEVMBlocks;
    std::vector<std::pair<uint256,uint32_t> > vecTXIDPairs;
    BlockValidationState state;
    // SYSCOIN: Coins can be consistent while an independent root revocation
    // is incomplete. Recover the shared root store against the active coins
    // branch, even when there is no interrupted coins batch to replay.
    const auto root_disconnect{
        this == &m_chainman.ActiveChainstate() && pnevmtxrootsdb
            ? pnevmtxrootsdb->GetPendingDisconnect()
            : std::nullopt};
    const auto published_root_tip{
        this == &m_chainman.ActiveChainstate() && pnevmtxrootsdb
            ? pnevmtxrootsdb->GetPublishedTip()
            : std::nullopt};
    const bool root_recovery{root_disconnect || published_root_tip};
    if (this == &m_chainman.ActiveChainstate() && pnevmtxrootsdb &&
        (!fRegTest || fNEVMConnection)) {
        const auto* target{m_blockman.LookupBlockIndex(
            hashHeads.size() == 2 ? hashHeads[0] : db.GetBestBlock())};
        NEVMRootUndo undo;
        if (target && target->nHeight >= m_chainman.GetConsensus().nNEVMStartBlock &&
            (!root_recovery || !ReadNEVMRootUndo(*target, undo))) {
            return error("ReplayBlocks(): Missing NEVM root ownership baseline; restart with -reindex");
        }
    }
    const auto recover_roots = [&](bool coins_synced)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        if (!root_recovery) return true;
        const uint256 recovered_hash{db.GetBestBlock()};
        // An empty/reindexed coins view causes startup to recreate the roots
        // store. Preserve its recovery metadata until that rebuild takes place.
        if (recovered_hash.IsNull() && db.GetHeadBlocks().empty()) return true;
        const CBlockIndex* recovered{m_blockman.LookupBlockIndex(recovered_hash)};
        if (recovered == nullptr || !db.GetHeadBlocks().empty()) {
            return error("ReplayBlocks(): Cannot establish coins ancestry for NEVM root recovery");
        }
        if (hashHeads.empty() && !root_disconnect && published_root_tip == recovered_hash) return true;

        std::vector<const CBlockIndex*> sources;
        if (published_root_tip) {
            const auto* source{m_blockman.LookupBlockIndex(*published_root_tip)};
            if (!source) return error("ReplayBlocks(): Unknown published NEVM root branch");
            sources.push_back(source);
        }
        if (hashHeads.size() == 2 && !hashHeads[1].IsNull()) {
            const auto* source{m_blockman.LookupBlockIndex(hashHeads[1])};
            if (!source) return error("ReplayBlocks(): Unknown prior coins branch for NEVM root recovery");
            sources.push_back(source);
        }
        std::map<uint256, std::optional<NEVMTxRoot>> recovered_roots;
        if (root_disconnect) {
            const auto* carrier{m_blockman.LookupBlockIndex(root_disconnect->carrier)};
            NEVMRootUndo undo;
            NEVMMintTxSet mints;
            if (!carrier || !ReadNEVMRootUndo(*carrier, undo) ||
                undo.block_hash != root_disconnect->block_hash ||
                undo.roots.nTxRoot != root_disconnect->tx_root ||
                undo.roots.nReceiptRoot != root_disconnect->receipt_root ||
                !ReadNEVMRecoveryMints(m_blockman, *carrier, undo, mints)) {
                return error("ReplayBlocks(): NEVM root recovery does not match its carrier");
            }
            sources.push_back(carrier);
            if (recovered->GetAncestor(carrier->nHeight) == carrier) {
                recovered_roots[undo.block_hash] = undo.roots;
            }
        }
        int canonical_fork_height{recovered->nHeight};
        NEVMMintTxSet discarded_mints, canonical_mints;
        for (const auto* source : sources) {
            const auto* fork{LastCommonAncestor(source, recovered)};
            if (!fork) return error("ReplayBlocks(): NEVM root branches have no common ancestor");
            canonical_fork_height = std::min(canonical_fork_height, fork->nHeight);
            for (auto* index = source; index != fork; index = index->pprev) {
                if (index->nHeight < m_chainman.GetConsensus().nNEVMStartBlock) break;
                NEVMRootUndo undo;
                if (!ReadNEVMRootUndo(*index, undo) ||
                    !ReadNEVMRecoveryMints(m_blockman, *index, undo, discarded_mints)) {
                    return error("ReplayBlocks(): Cannot recover discarded NEVM roots at %s",
                                 index->GetBlockHash().ToString());
                }
                recovered_roots[undo.block_hash] = undo.previous;
            }
        }
        // Undo records restore common-prefix aliases directly. Only the
        // replacement suffix needs to be reapplied, in connection order.
        const int first_height{std::max(canonical_fork_height + 1,
                                       m_chainman.GetConsensus().nNEVMStartBlock)};
        for (int height = first_height; height <= recovered->nHeight; ++height) {
            const auto* index{recovered->GetAncestor(height)};
            NEVMRootUndo undo;
            if (!ReadNEVMRootUndo(*index, undo) ||
                !ReadNEVMRecoveryMints(m_blockman, *index, undo, canonical_mints)) {
                return error("ReplayBlocks(): Cannot recover canonical NEVM roots at %s",
                             index->GetBlockHash().ToString());
            }
            recovered_roots[undo.block_hash] = undo.roots;
        }
        // SYSCOIN: A previously validated discarded mint cannot also occur in
        // its common prefix. Only the recovered replacement suffix can own
        // the same proof again; preserve it even if its outputs were spent.
        for (const auto& hash : canonical_mints) discarded_mints.erase(hash);
        if (!discarded_mints.empty() && !pnevmtxmintdb) {
            return error("ReplayBlocks(): Mint database unavailable for NEVM recovery");
        }
        // Pin the recovered coins endpoint before any destructive cleanup or
        // restoration. A second crash must recover to this same branch while
        // the old source endpoints still describe the unfinished root work.
        if (!coins_synced) {
            cache.SetBestBlock(recovered_hash);
            if (!CoinsDB().FlushWithSync(cache)) {
                return error("ReplayBlocks(): Failed to synchronize coins for NEVM root recovery");
            }
        }
        NEVMTxRootMap canonical_roots;
        std::vector<uint256> erased_roots;
        for (const auto& [hash, roots] : recovered_roots) {
            if (roots) canonical_roots.emplace(hash, *roots);
            else erased_roots.push_back(hash);
        }
        if (!pnevmtxrootsdb->FlushErase(erased_roots)) {
            return error("ReplayBlocks(): Failed to erase discarded NEVM roots");
        }
        pnevmtxrootsdb->FlushDataToCache(canonical_roots);
        if (!pnevmtxrootsdb->FlushCacheToDisk(/*CHUNK_ITEMS=*/100000, /*fSync=*/true) ||
            !pnevmtxrootsdb->Sync()) {
            return error("ReplayBlocks(): Failed to synchronize recovered NEVM roots");
        }
        // SYSCOIN: Keep the journal/source cursor until these erasures are
        // durable too. A second restart can reconstruct the same cleanup even
        // though the coins database no longer has interrupted-batch heads.
        if (!discarded_mints.empty() && !pnevmtxmintdb->FlushErase(discarded_mints)) {
            return error("ReplayBlocks(): Failed to erase recovered orphan mint markers");
        }
        std::optional<NEVMTxRoot> pending_root;
        if (root_disconnect) {
            const auto it{canonical_roots.find(root_disconnect->block_hash)};
            if (it != canonical_roots.end()) pending_root = it->second;
        }
        if (!pnevmtxrootsdb->CompleteRootRecovery(recovered_hash, pending_root)) {
            return error("ReplayBlocks(): Failed to complete NEVM root recovery");
        }
        return true;
    };
    if (hashHeads.empty()) return recover_roots(/*coins_synced=*/false);
    if (hashHeads.size() != 2) return error("ReplayBlocks(): unknown inconsistent state");

    m_chainman.GetNotifications().progress(_("Replaying blocks…"), 0, false);
    LogPrintf("Replaying blocks\n");

    const CBlockIndex* pindexOld = nullptr;  // Old tip during the interrupted flush.
    const CBlockIndex* pindexNew;            // New tip during the interrupted flush.
    const CBlockIndex* pindexFork = nullptr; // Latest block common to both the old and the new tip.

    if (m_blockman.m_block_index.count(hashHeads[0]) == 0) {
        return error("ReplayBlocks(): reorganization to unknown block requested");
    }
    pindexNew = &(m_blockman.m_block_index[hashHeads[0]]);

    if (!hashHeads[1].IsNull()) { // The old tip is allowed to be 0, indicating it's the first flush.
        if (m_blockman.m_block_index.count(hashHeads[1]) == 0) {
            return error("ReplayBlocks(): reorganization from unknown block requested");
        }
        pindexOld = &(m_blockman.m_block_index[hashHeads[1]]);
        pindexFork = LastCommonAncestor(pindexOld, pindexNew);
        assert(pindexFork != nullptr);
    }
    // SYSCOIN: Interrupted-flush replay touches branch-bound DMN/PQ stores
    // before LoadChainTip(). Publish the active recovered target first so a
    // crash-restored GC floor is authenticated against the intended chain.
    // Background AssumeUTXO replay deliberately keeps that active authority.
    if (this == &m_chainman.ActiveChainstate() &&
        deterministicMNManager &&
        !deterministicMNManager->UpdatedBlockTipForStartup(
            pindexNew,
            [this](const uint256& hash)
                EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
                return m_blockman.LookupBlockIndex(hash);
            },
            llmq::chainLocksHandler
                ? llmq::chainLocksHandler
                      ->GetDurableFinalityTargetForStartup()
                : std::nullopt)) {
        return error(
            "ReplayBlocks(): auxiliary-history GC authorization is not "
            "compatible with recovered head %s",
            pindexNew->GetBlockHash().ToString());
    }
    // Rollback along the old branch.
    while (pindexOld != pindexFork) {
        if (pindexOld->nHeight > 0) { // Never disconnect the genesis block.
            CBlock block;
            if (!m_blockman.ReadBlockFromDisk(block, *pindexOld)) {
                return error("RollbackBlock(): ReadBlockFromDisk() failed at %d, hash=%s", pindexOld->nHeight, pindexOld->GetBlockHash().ToString());
            }
            LogPrintf("Rolling back %s (%i)\n", pindexOld->GetBlockHash().ToString(), pindexOld->nHeight);
            // SYSCOIN
            DisconnectResult res = DisconnectBlock(block, pindexOld, cache, setMintTxsDisconnect, vecNEVMBlocks, vecTXIDPairs, true /*bReverify*/, true /*bReplay*/);
            if (res == DISCONNECT_FAILED) {
                return error("RollbackBlock(): DisconnectBlock failed at %d, hash=%s", pindexOld->nHeight, pindexOld->GetBlockHash().ToString());
            }
            // If DISCONNECT_UNCLEAN is returned, it means a non-existing UTXO was deleted, or an existing UTXO was
            // overwritten. It corresponds to cases where the block-to-be-disconnect never had all its operations
            // applied to the UTXO set. However, as both writing a UTXO and deleting a UTXO are idempotent operations,
            // the result is still a version of the UTXO set with the effects of that block undone.
        }
        pindexOld = pindexOld->pprev;
    }
    if (pblockindexdb) {
        pblockindexdb->EraseCache(vecTXIDPairs);
        if (!pblockindexdb->FlushErase(vecTXIDPairs)) {
            return error("RollbackBlock(): Error flushing disconnected transaction index");
        }
    }
    vecTXIDPairs.clear();
    // Roll forward from the forking point to the new tip.
    int nForkHeight = pindexFork ? pindexFork->nHeight : 0;
    ReplayExternalCollateral collateral{*pindexNew};
    for (int nHeight = nForkHeight + 1; nHeight <= pindexNew->nHeight; ++nHeight) {
        const CBlockIndex* ancestor{Assert(pindexNew->GetAncestor(nHeight))};
        // SYSCOIN: Receipt replay mutates the persisted accumulator on the
        // canonical in-memory index entry, not an immutable ancestor view.
        CBlockIndex* pindex{Assert(
            m_blockman.LookupBlockIndex(ancestor->GetBlockHash()))};
        LogPrintf("Rolling forward %s (%i)\n", pindex->GetBlockHash().ToString(), nHeight);
        m_chainman.GetNotifications().progress(_("Replaying blocks…"), (int)((nHeight - nForkHeight) * 100.0 / (pindexNew->nHeight - nForkHeight)), false);
        // SYSCOIN
        NEVMTxRootMap roots;
        if (!RollforwardBlock(pindex, cache, roots, setMintTxsConnect, mapPoDAConnect, vecTXIDPairs, collateral)) return false;
    }

    cache.SetBestBlock(pindexNew->GetBlockHash());
    // SYSCOIN: additions before UTXO commit; erasures after.
    NEVMMintTxSet setMintDisconnectOnly;
    if (pnevmtxmintdb) {
        for (const auto& hash : setMintTxsDisconnect) {
            if (!setMintTxsConnect.count(hash)) {
                setMintDisconnectOnly.insert(hash);
            }
        }
        pnevmtxmintdb->FlushDataToCache(setMintTxsConnect);
        if (!pnevmtxmintdb->FlushCacheToDisk(/*CHUNK_ITEMS=*/256, /*fSync=*/true)) {
            return error("ReplayBlocks(): Failed to persist mint replay additions");
        }
    }
    // Replay mutates the same branch-bound DMN/PQ databases as normal block
    // connection. Order those asynchronous writes before publishing the
    // recovered UTXO best-block marker.
    if (deterministicMNManager &&
        !deterministicMNManager->FlushPendingSnapshotsToDisk(
            /*fSync=*/true)) {
        return error(
            "ReplayBlocks(): Failed to persist deterministic masternode state");
    }
    // SYSCOIN: Keep both source endpoints until the recovered coins branch is
    // durable, then reconcile roots against it. Publishing replacement roots
    // before this barrier could leave them outside the recorded source branch.
    const bool coins_flushed = root_recovery ||
            (pnevmtxmintdb && !setMintDisconnectOnly.empty())
        ? CoinsDB().FlushWithSync(cache)
        : cache.Flush();
    if (!coins_flushed) {
        return error("ReplayBlocks(): Failed to commit replayed UTXO state");
    }
    if (pnevmtxmintdb && !setMintDisconnectOnly.empty() &&
        !pnevmtxmintdb->FlushErase(setMintDisconnectOnly)) {
        return error("ReplayBlocks(): Failed to erase disconnected mint markers");
    }
    if(pnevmdatadb) {
        pnevmdatadb->FlushDataToCache(mapPoDAConnect, PoDAFlushSource::ConnectedBlock, pindexNew);
    }
    if(pblockindexdb) {
        pblockindexdb->FlushDataToCache(vecTXIDPairs);
    }
    if (!recover_roots(/*coins_synced=*/true)) return false;
    m_chainman.GetNotifications().progress(bilingual_str{}, 100, false);
    return true;
}

bool Chainstate::NeedsRedownload() const
{
    AssertLockHeld(cs_main);

    // At and above m_params.SegwitHeight, segwit consensus rules must be validated
    CBlockIndex* block{m_chain.Tip()};

    while (block != nullptr && DeploymentActiveAt(*block, m_chainman, Consensus::DEPLOYMENT_SEGWIT)) {
        if (!(block->nStatus & BLOCK_OPT_WITNESS)) {
            // block is insufficiently validated for a segwit client
            return true;
        }
        block = block->pprev;
    }

    return false;
}

void Chainstate::ClearBlockIndexCandidates()
{
    AssertLockHeld(::cs_main);
    setBlockIndexCandidates.clear();
    // SYSCOIN: Candidate reset also discards transient receipt quarantine.
    m_deferred_btcc_receipt_candidates.clear();
}

bool ChainstateManager::LoadBlockIndex()
{
    AssertLockHeld(cs_main);
    // Load block index from databases
    bool needs_init = fReindex;
    if (!fReindex) {
        bool ret{m_blockman.LoadBlockIndexDB(SnapshotBlockhash())};
        if (!ret) return false;

        // SYSCOIN BEGIN: Move Bitcoin's startup cleanup after the NEVM evidence
        // audit in CompleteChainstateInitialization(); retain the original call here.
        // m_blockman.ScanAndUnlinkAlreadyPrunedFiles();
        // SYSCOIN END: Move startup cleanup after the NEVM evidence audit.
        std::vector<CBlockIndex*> vSortedByHeight{m_blockman.GetAllBlockIndices()};
        std::sort(vSortedByHeight.begin(), vSortedByHeight.end(),
                  CBlockIndexHeightOnlyComparator());

        const int poda_history_start{PoDAHistoryStart(GetConsensus())};
        for (CBlockIndex* pindex : vSortedByHeight) {
            if (m_interrupt) return false;
            pindex->UpdatePoDAHistory(poda_history_start);
            // If we have an assumeutxo-based chainstate, then the snapshot
            // block will be a candidate for the tip, but it may not be
            // VALID_TRANSACTIONS (eg if we haven't yet downloaded the block),
            // so we special-case the snapshot block as a potential candidate
            // here.
            if (pindex == GetSnapshotBaseBlock() ||
                    (pindex->IsValid(BLOCK_VALID_TRANSACTIONS) &&
                    // SYSCOIN
                    !(pindex->nStatus & BLOCK_CONFLICT_CHAINLOCK) &&
                     (pindex->HaveNumChainTxs() || pindex->pprev == nullptr))) {

                for (Chainstate* chainstate : GetAll()) {
                    chainstate->TryAddBlockIndexCandidate(pindex);
                }
            }
            if (pindex->nStatus & BLOCK_FAILED_MASK && (!m_best_invalid || pindex->nChainWork > m_best_invalid->nChainWork)) {
                m_best_invalid = pindex;
            }
            if (!(pindex->nStatus &
                  (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) &&
                pindex->IsValid(BLOCK_VALID_TREE) &&
                (m_best_header == nullptr ||
                 CBlockIndexWorkComparator()(m_best_header, pindex)))
                m_best_header = pindex;
        }

        needs_init = m_blockman.m_block_index.empty();
    }

    if (needs_init) {
        // Everything here is for *new* reindex/DBs. Thus, though
        // LoadBlockIndexDB may have set fReindex if we shut down
        // mid-reindex previously, we don't check fReindex and
        // instead only check it prior to LoadBlockIndexDB to set
        // needs_init.

        LogPrintf("Initializing databases...\n");
    }
    return true;
}

bool Chainstate::LoadGenesisBlock()
{
    LOCK(cs_main);

    const CChainParams& params{m_chainman.GetParams()};

    // Check whether we're already initialized by checking for genesis in
    // m_blockman.m_block_index. Note that we can't use m_chain here, since it is
    // set based on the coins db, not the block index db, which is the only
    // thing loaded at this point.
    if (m_blockman.m_block_index.count(params.GenesisBlock().GetHash()))
        return true;

    try {
        const CBlock& block = params.GenesisBlock();
        FlatFilePos blockPos{m_blockman.SaveBlockToDisk(block, 0, nullptr)};
        if (blockPos.IsNull()) {
            return error("%s: writing genesis block to disk failed", __func__);
        }
        CBlockIndex* pindex = m_blockman.AddToBlockIndex(block, m_chainman.m_best_header);
        m_chainman.ReceivedBlockTransactions(block, pindex, blockPos);
    } catch (const std::runtime_error& e) {
        return error("%s: failed to write genesis block: %s", __func__, e.what());
    }

    return true;
}

// SYSCOIN BEGIN: Authenticate repaired NEVM payloads encountered during full reindex.
// Full reindex discards the block-index DB and encounters the original record
// before an appended repair. Only differing duplicate payloads need this check.
static bool RecoverReindexedNEVMPayload(BlockManager& blockman,
                                        CBlockIndex& index,
                                        const CBlock& candidate,
                                        const FlatFilePos& pos,
                                        std::string& error)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    if (!fReindex || !candidate.IsNEVM()) return true;
    CBlock original;
    if (!blockman.ReadBlockFromDisk(original, index, /*load_auxiliary_data=*/false)) {
        error = "nevm-payload-reindex-original-unavailable";
        return false;
    }
    if (candidate.vchNEVMBlockData == original.vchNEVMBlockData) return true;
    if (!fNEVMConnection) {
        error = "Differing NEVM payload records require the configured Geth recovery validator during reindex";
        return false;
    }
    CNEVMHeader header;
    BlockValidationState state;
    if (!GetNEVMData(state, original, header)) {
        error = "nevm-payload-reindex-commitment-unavailable";
        return false;
    }
    bool valid{false};
    std::optional<NEVMBlockReject> rejection;
    GetMainSignals().NotifyNEVMPayloadCheck(header, original,
        index.GetBlockHash(), valid, error, &rejection);
    // SYSCOIN: Keep proof of an immutable contradiction for normal activation.
    if (valid || MatchesNEVMCommitmentRejection(rejection, header, index.GetBlockHash())) return true;
    if (!rejection || !rejection->IsPayload() ||
        rejection->nevm_hash != header.nBlockHash ||
        rejection->syscoin_hash != index.GetBlockHash() ||
        !MatchesNEVMPayloadRejection(*rejection, header, original.vchNEVMBlockData)) {
        error = "nevm-payload-reindex-old-check-unavailable:" + error;
        return false;
    }
    original.vchNEVMBlockData = candidate.vchNEVMBlockData;
    rejection.reset();
    GetMainSignals().NotifyNEVMPayloadCheck(header, original,
        index.GetBlockHash(), valid, error, &rejection);
    if (!valid && !MatchesNEVMCommitmentRejection(rejection, header, index.GetBlockHash())) {
        // Another rejected representation may precede the repaired record.
        if (rejection && rejection->IsPayload() &&
            rejection->nevm_hash == header.nBlockHash &&
            rejection->syscoin_hash == index.GetBlockHash() &&
            MatchesNEVMPayloadRejection(*rejection, header, original.vchNEVMBlockData)) return true;
        error = "nevm-payload-reindex-new-check-unavailable:" + error;
        return false;
    }
    if (!blockman.AdoptNEVMBlockDataForReindex(state, index, candidate, pos)) {
        // A different AuxPoW wrapper is not a payload-only replacement.
        if (state.GetRejectReason() == "nevm-payload-reindex-core-block-mismatch") return true;
        error = state.ToString();
        return false;
    }
    return true;
}

// SYSCOIN END: Authenticate repaired NEVM payloads during full reindex.

void ChainstateManager::LoadExternalBlockFile(
    CAutoFile& file_in,
    FlatFilePos* dbp,
    std::multimap<uint256, FlatFilePos>* blocks_with_unknown_parent)
{
    // Either both should be specified (-reindex), or neither (-loadblock).
    assert(!dbp == !blocks_with_unknown_parent);

    const auto start{SteadyClock::now()};
    const CChainParams& params{GetParams()};

    int nLoaded = 0;
    try {
        BufferedFile blkdat{file_in, 2 * MAX_BLOCK_SERIALIZED_SIZE, MAX_BLOCK_SERIALIZED_SIZE + 8};
        // nRewind indicates where to resume scanning in case something goes wrong,
        // such as a block fails to deserialize.
        uint64_t nRewind = blkdat.GetPos();
        while (!blkdat.eof()) {
            if (m_interrupt) return;

            blkdat.SetPos(nRewind);
            nRewind++; // start one byte further next time, in case of failure
            blkdat.SetLimit(); // remove former limit
            unsigned int nSize = 0;
            try {
                // locate a header
                MessageStartChars buf;
                blkdat.FindByte(std::byte(params.MessageStart()[0]));
                nRewind = blkdat.GetPos() + 1;
                blkdat >> buf;
                if (buf != params.MessageStart()) {
                    continue;
                }
                // read size
                blkdat >> nSize;
                if (nSize < 80 || nSize > MAX_BLOCK_SERIALIZED_SIZE)
                    continue;
            } catch (const std::exception&) {
                // no valid block header found; don't complain
                // (this happens at the end of every blk.dat file)
                break;
            }
            try {
                // read block header
                const uint64_t nBlockPos{blkdat.GetPos()};
                if (dbp)
                    dbp->nPos = nBlockPos;
                blkdat.SetLimit(nBlockPos + nSize);
                CBlockHeader header;
                blkdat >> header;
                const uint256 hash{header.GetHash()};
                // Skip the rest of this block (this may read from disk into memory); position to the marker before the
                // next block, but it's still possible to rewind to the start of the current block (without a disk read).
                nRewind = nBlockPos + nSize;
                blkdat.SkipTo(nRewind);

                std::shared_ptr<CBlock> pblock{}; // needs to remain available after the cs_main lock is released to avoid duplicate reads from disk

                {
                    LOCK(cs_main);
                    // detect out of order blocks, and store them for later
                    if (hash != params.GetConsensus().hashGenesisBlock && !m_blockman.LookupBlockIndex(header.hashPrevBlock)) {
                        LogPrint(BCLog::REINDEX, "%s: Out of order block %s, parent %s not known\n", __func__, hash.ToString(),
                                 header.hashPrevBlock.ToString());
                        if (dbp && blocks_with_unknown_parent) {
                            blocks_with_unknown_parent->emplace(header.hashPrevBlock, *dbp);
                        }
                        continue;
                    }
                    // process in case the block isn't known yet
                    CBlockIndex* pindex = m_blockman.LookupBlockIndex(hash);
                    if (!pindex || (pindex->nStatus & BLOCK_HAVE_DATA) == 0) {
                        pblock = std::make_shared<CBlock>();
                        // SYSCOIN
                        bool fReadBlockOk = false;
                        if (dbp) {
                            // SYSCOIN: Only reuse the current scan record, never a queued child or a duplicate repair.
                            if (m_blockman.ReadBlockFromDisk(*pblock, *dbp, fReindex && !dbp->IsNull() ? &blkdat : nullptr) &&
                                pblock->GetHash() == hash) {
                                fReadBlockOk = true;
                            } else {
                                LogPrint(BCLog::REINDEX, "Failed to read block %s using ReadBlockFromDisk\n", hash.ToString());
                            }
                        } else {
                            // Use direct stream reading when dbp is null (e.g., -loadblock)
                            // This avoids repeated file opens from ReadBlockFromDisk in sequential scan mode.
                            try {
                                // This block can be processed immediately; rewind to its start, read and deserialize it.
                                blkdat.SetPos(nBlockPos);
                                blkdat >> *pblock;
                                nRewind = blkdat.GetPos();
                                fReadBlockOk = true;
                            } catch (const std::exception& e) {
                                LogPrint(BCLog::REINDEX, "%s: Deserialize or I/O error - %s at %s\n", __func__, e.what(), hash.ToString());
                            }
                        }

                        if (!fReadBlockOk) {
                            // Break the loop if we failed to read the block by either method
                            break;
                        }

                        // Now proceed with AcceptBlock using the populated pblock
                        BlockValidationState state;
                        if (AcceptBlock(pblock, state, nullptr, true, dbp, nullptr, true, /*from_disk=*/true)) {
                            nLoaded++;
                        }
                        if (state.IsError()) {
                            break;
                        }
                    // SYSCOIN BEGIN: Extend Bitcoin reindex imports to recover
                    // a repaired representation of an already indexed NEVM block.
                    } else if (fReindex && dbp && header.IsNEVM()) {
                        CBlock duplicate;
                        std::string error;
                        if (!m_blockman.ReadBlockFromDisk(duplicate, *dbp) ||
                            !RecoverReindexedNEVMPayload(m_blockman, *pindex, duplicate, *dbp, error)) {
                            GetNotifications().fatalError("Cannot recover duplicate NEVM payload during reindex: " + error);
                            return;
                        }
                    // SYSCOIN END: Recover an already indexed NEVM payload representation.
                    } else if (hash != params.GetConsensus().hashGenesisBlock && pindex->nHeight % 1000 == 0) {
                        LogPrint(BCLog::REINDEX, "Block Import: already had block %s at height %d\n", hash.ToString(), pindex->nHeight);
                    }
                }

                // Activate the genesis block so normal node progress can continue
                // SYSCOIN: This can also connect pending blocks from an earlier file.
                if (hash == params.GetConsensus().hashGenesisBlock) {
                    bool genesis_activation_failure = false;
                    for (auto c : GetAll()) {
                        BlockValidationState state;
                        if (!c->ActivateBestChainForImport(state)) {
                            genesis_activation_failure = true;
                            break;
                        }
                    }
                    if (genesis_activation_failure) {
                        break;
                    }
                }

                if (m_blockman.IsPruneMode() && !fReindex && pblock) {
                    // must update the tip for pruning to work while importing with -loadblock.
                    // this is a tradeoff to conserve disk space at the expense of time
                    // spent updating the tip to be able to prune.
                    // otherwise, ActivateBestChain won't be called by the import process
                    // until after all of the block files are loaded. ActivateBestChain can be
                    // called by concurrent network message processing. but, that is not
                    // reliable for the purpose of pruning while importing.
                    bool activation_failure = false;
                    for (auto c : GetAll()) {
                        BlockValidationState state;
                        // SYSCOIN: Retry temporary NEVM failures before reading the next -loadblock record.
                        if (!c->ActivateBestChainForImport(state, pblock)) {
                            LogPrint(BCLog::REINDEX, "failed to activate chain (%s)\n", state.ToString());
                            activation_failure = true;
                            break;
                        }
                    }
                    if (activation_failure) {
                        break;
                    }
                }

                NotifyHeaderTip(*this);

                if (!blocks_with_unknown_parent) continue;

                // Recursively process earlier encountered successors of this block
                std::deque<uint256> queue;
                queue.push_back(hash);
                while (!queue.empty()) {
                    uint256 head = queue.front();
                    queue.pop_front();
                    auto range = blocks_with_unknown_parent->equal_range(head);
                    while (range.first != range.second) {
                        std::multimap<uint256, FlatFilePos>::iterator it = range.first;
                        std::shared_ptr<CBlock> pblockrecursive = std::make_shared<CBlock>();
                        if (m_blockman.ReadBlockFromDisk(*pblockrecursive, it->second)) {
                            LogPrint(BCLog::REINDEX, "%s: Processing out of order child %s of %s\n", __func__, pblockrecursive->GetHash().ToString(),
                                    head.ToString());
                            LOCK(cs_main);
                            BlockValidationState dummy;
                            // SYSCOIN BEGIN: Recover repaired NEVM payloads when
                            // Bitcoin's out-of-order import queue revisits a stored block.
                            if (auto* existing{m_blockman.LookupBlockIndex(pblockrecursive->GetHash())};
                                existing && (existing->nStatus & BLOCK_HAVE_DATA)) {
                                std::string error;
                                if (!RecoverReindexedNEVMPayload(m_blockman, *existing,
                                        *pblockrecursive, it->second, error)) {
                                    GetNotifications().fatalError("Cannot recover queued NEVM payload during reindex: " + error);
                                    return;
                                }
                            }
                            // SYSCOIN END: Recover payload repairs from the import queue.
                            if (AcceptBlock(pblockrecursive, dummy, nullptr, true, &it->second, nullptr, true, /*from_disk=*/true)) {
                                nLoaded++;
                                queue.push_back(pblockrecursive->GetHash());
                            }
                        }
                        range.first++;
                        blocks_with_unknown_parent->erase(it);
                        NotifyHeaderTip(*this);
                    }
                }
            } catch (const std::exception& e) {
                // historical bugs added extra data to the block files that does not deserialize cleanly.
                // commonly this data is between readable blocks, but it does not really matter. such data is not fatal to the import process.
                // the code that reads the block files deals with invalid data by simply ignoring it.
                // it continues to search for the next {4 byte magic message start bytes + 4 byte length + block} that does deserialize cleanly
                // and passes all of the other block validation checks dealing with POW and the merkle root, etc...
                // we merely note with this informational log message when unexpected data is encountered.
                // we could also be experiencing a storage system read error, or a read of a previous bad write. these are possible, but
                // less likely scenarios. we don't have enough information to tell a difference here.
                // the reindex process is not the place to attempt to clean and/or compact the block files. if so desired, a studious node operator
                // may use knowledge of the fact that the block files are not entirely pristine in order to prepare a set of pristine, and
                // perhaps ordered, block files for later reindexing.
                LogPrint(BCLog::REINDEX, "%s: unexpected data at file offset 0x%x - %s. continuing\n", __func__, (nRewind - 1), e.what());
            }
        }
    } catch (const std::runtime_error& e) {
        GetNotifications().fatalError(std::string("System error: ") + e.what());
    }
    LogPrintf("Loaded %i blocks from external file in %dms\n", nLoaded, Ticks<std::chrono::milliseconds>(SteadyClock::now() - start));
}

void ChainstateManager::CheckBlockIndex()
{
    if (!ShouldCheckBlockIndex()) {
        return;
    }

    LOCK(cs_main);

    // During a reindex, we read the genesis block and call CheckBlockIndex before ActivateBestChain,
    // so we have the genesis block in m_blockman.m_block_index but no active chain. (A few of the
    // tests when iterating the block tree require that m_chain has been initialized.)
    if (ActiveChain().Height() < 0) {
        assert(m_blockman.m_block_index.size() <= 1);
        return;
    }

    // Build forward-pointing map of the entire block tree.
    std::multimap<CBlockIndex*,CBlockIndex*> forward;
    for (auto& [_, block_index] : m_blockman.m_block_index) {
        forward.emplace(block_index.pprev, &block_index);
    }

    assert(forward.size() == m_blockman.m_block_index.size());

    std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> rangeGenesis = forward.equal_range(nullptr);
    CBlockIndex *pindex = rangeGenesis.first->second;
    rangeGenesis.first++;
    assert(rangeGenesis.first == rangeGenesis.second); // There is only one index entry with parent nullptr.

    // Iterate over the entire block tree, using depth-first search.
    // Along the way, remember whether there are blocks on the path from genesis
    // block being explored which are the first to have certain properties.
    size_t nNodes = 0;
    int nHeight = 0;
    CBlockIndex* pindexFirstInvalid = nullptr; // Oldest ancestor of pindex which is invalid.
    // SYSCOIN
    CBlockIndex* pindexFirstConflicting = nullptr; // Oldest ancestor of pindex which has BLOCK_CONFLICT_CHAINLOCK
    CBlockIndex* pindexFirstMissing = nullptr; // Oldest ancestor of pindex which does not have BLOCK_HAVE_DATA.
    CBlockIndex* pindexFirstNeverProcessed = nullptr; // Oldest ancestor of pindex for which nTx == 0.
    CBlockIndex* pindexFirstNotTreeValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_TREE (regardless of being valid or not).
    CBlockIndex* pindexFirstNotTransactionsValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_TRANSACTIONS (regardless of being valid or not).
    CBlockIndex* pindexFirstNotChainValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_CHAIN (regardless of being valid or not).
    CBlockIndex* pindexFirstNotScriptsValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_SCRIPTS (regardless of being valid or not).
    CBlockIndex* pindexFirstAssumeValid = nullptr; // Oldest ancestor of pindex which has BLOCK_ASSUMED_VALID
    while (pindex != nullptr) {
        nNodes++;
        // Make sure nChainTx sum is correctly computed.
        unsigned int prev_chain_tx = pindex->pprev ? pindex->pprev->nChainTx : 0;
        assert((pindex->nChainTx == pindex->nTx + prev_chain_tx)
               // For testing, allow transaction counts to be completely unset.
               || (pindex->nChainTx == 0 && pindex->nTx == 0)
               // For testing, allow this nChainTx to be unset if previous is also unset.
               || (pindex->nChainTx == 0 && prev_chain_tx == 0 && pindex->pprev));

        if (pindexFirstAssumeValid == nullptr && pindex->nStatus & BLOCK_ASSUMED_VALID) pindexFirstAssumeValid = pindex;
        if (pindexFirstInvalid == nullptr && pindex->nStatus & BLOCK_FAILED_VALID) pindexFirstInvalid = pindex;
        // SYSCOIN
        if (pindexFirstConflicting == nullptr && pindex->nStatus & BLOCK_CONFLICT_CHAINLOCK) {
            pindexFirstConflicting = pindex;
        }
        if (pindexFirstMissing == nullptr && !(pindex->nStatus & BLOCK_HAVE_DATA)) {
            pindexFirstMissing = pindex;
        }
        if (pindexFirstNeverProcessed == nullptr && pindex->nTx == 0) pindexFirstNeverProcessed = pindex;
        if (pindex->pprev != nullptr && pindexFirstNotTreeValid == nullptr && (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_TREE) pindexFirstNotTreeValid = pindex;

        if (pindex->pprev != nullptr && !pindex->IsAssumedValid()) {
            // Skip validity flag checks for BLOCK_ASSUMED_VALID index entries, since these
            // *_VALID_MASK flags will not be present for index entries we are temporarily assuming
            // valid.
            if (pindexFirstNotTransactionsValid == nullptr &&
                    (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_TRANSACTIONS) {
                pindexFirstNotTransactionsValid = pindex;
            }

            if (pindexFirstNotChainValid == nullptr &&
                    (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_CHAIN) {
                pindexFirstNotChainValid = pindex;
            }

            if (pindexFirstNotScriptsValid == nullptr &&
                    (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_SCRIPTS) {
                pindexFirstNotScriptsValid = pindex;
            }
        }

        // Begin: actual consistency checks.
        if (pindex->pprev == nullptr) {
            // Genesis block checks.
            assert(pindex->GetBlockHash() == GetConsensus().hashGenesisBlock); // Genesis block's hash must match.
            for (auto c : GetAll()) {
                if (c->m_chain.Genesis() != nullptr) {
                    assert(pindex == c->m_chain.Genesis()); // The chain's genesis block must be this block.
                }
            }
        }
        if (!pindex->HaveNumChainTxs()) assert(pindex->nSequenceId <= 0); // nSequenceId can't be set positive for blocks that aren't linked (negative is used for preciousblock)
        // VALID_TRANSACTIONS is equivalent to nTx > 0 for all nodes (whether or not pruning has occurred).
        // HAVE_DATA is only equivalent to nTx > 0 (or VALID_TRANSACTIONS) if no pruning has occurred.
        // Unless these indexes are assumed valid and pending block download on a
        // background chainstate.
        if (!m_blockman.m_have_pruned && !pindex->IsAssumedValid()) {
            // If we've never pruned, then HAVE_DATA should be equivalent to nTx > 0
            assert(!(pindex->nStatus & BLOCK_HAVE_DATA) == (pindex->nTx == 0));
            if (pindexFirstAssumeValid == nullptr) {
                // If we've got some assume valid blocks, then we might have
                // missing blocks (not HAVE_DATA) but still treat them as
                // having been processed (with a fake nTx value). Otherwise, we
                // can assert that these are the same.
                assert(pindexFirstMissing == pindexFirstNeverProcessed);
            }
        } else {
            // If we have pruned, then we can only say that HAVE_DATA implies nTx > 0
            if (pindex->nStatus & BLOCK_HAVE_DATA) assert(pindex->nTx > 0);
        }
        if (pindex->nStatus & BLOCK_HAVE_UNDO) assert(pindex->nStatus & BLOCK_HAVE_DATA);
        if (pindex->IsAssumedValid()) {
            // Assumed-valid blocks should have some nTx value.
            assert(pindex->nTx > 0);
            // Assumed-valid blocks should connect to the main chain.
            assert((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TREE);
        } else {
            // Otherwise there should only be an nTx value if we have
            // actually seen a block's transactions.
            assert(((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TRANSACTIONS) == (pindex->nTx > 0)); // This is pruning-independent.
        }
        // All parents having had data (at some point) is equivalent to all parents being VALID_TRANSACTIONS, which is equivalent to HaveNumChainTxs().
        assert((pindexFirstNeverProcessed == nullptr) == pindex->HaveNumChainTxs());
        assert((pindexFirstNotTransactionsValid == nullptr) == pindex->HaveNumChainTxs());
        assert(pindex->nHeight == nHeight); // nHeight must be consistent.
        assert(pindex->pprev == nullptr || pindex->nChainWork >= pindex->pprev->nChainWork); // For every block except the genesis block, the chainwork must be larger than the parent's.
        assert(nHeight < 2 || (pindex->pskip && (pindex->pskip->nHeight < nHeight))); // The pskip pointer must point back for all but the first 2 blocks.
        assert(pindexFirstNotTreeValid == nullptr); // All m_blockman.m_block_index entries must at least be TREE valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TREE) assert(pindexFirstNotTreeValid == nullptr); // TREE valid implies all parents are TREE valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_CHAIN) assert(pindexFirstNotChainValid == nullptr); // CHAIN valid implies all parents are CHAIN valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_SCRIPTS) assert(pindexFirstNotScriptsValid == nullptr); // SCRIPTS valid implies all parents are SCRIPTS valid
        if (pindexFirstInvalid == nullptr) {
            // Checks for not-invalid blocks.
            assert((pindex->nStatus & BLOCK_FAILED_MASK) == 0); // The failed mask cannot be set for blocks without invalid parents.
        }
        // SYSCOIN
        if (pindexFirstConflicting == nullptr) {
            // Checks for not-conflicting blocks.
            assert((pindex->nStatus & BLOCK_CONFLICT_CHAINLOCK) == 0); // The conflicting mask cannot be set for blocks without conflicting parents.
        }
        // Chainstate-specific checks on setBlockIndexCandidates
        for (auto c : GetAll()) {
            if (c->m_chain.Tip() == nullptr) continue;
            if (!CBlockIndexWorkComparator()(pindex, c->m_chain.Tip()) && pindexFirstNeverProcessed == nullptr) {
                // SYSCOIN
                if (pindexFirstInvalid == nullptr && pindexFirstConflicting == nullptr) {
                    const bool is_active = c == &ActiveChainstate();
                    // If this block sorts at least as good as the current tip and
                    // is valid and we have all data for its parents, it must be in
                    // setBlockIndexCandidates.  m_chain.Tip() must also be there
                    // even if some data has been pruned.
                    //
                    if ((pindexFirstMissing == nullptr || pindex == c->m_chain.Tip())) {
                        // The active chainstate should always have this block
                        // as a candidate, but a background chainstate should
                        // only have it if it is an ancestor of the snapshot base.
                        if (is_active || GetSnapshotBaseBlock()->GetAncestor(pindex->nHeight) == pindex) {
                            assert(c->setBlockIndexCandidates.count(pindex) ||
                                   c->IsBTCCReceiptCandidateDeferred(*pindex));
                        }
                    }
                    // If some parent is missing, then it could be that this block was in
                    // setBlockIndexCandidates but had to be removed because of the missing data.
                    // In this case it must be in m_blocks_unlinked -- see test below.
                }
            } else { // If this block sorts worse than the current tip or some ancestor's block has never been seen, it cannot be in setBlockIndexCandidates.
                assert(c->setBlockIndexCandidates.count(pindex) == 0);
            }
        }
        // Check whether this block is in m_blocks_unlinked.
        std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> rangeUnlinked = m_blockman.m_blocks_unlinked.equal_range(pindex->pprev);
        bool foundInUnlinked = false;
        while (rangeUnlinked.first != rangeUnlinked.second) {
            assert(rangeUnlinked.first->first == pindex->pprev);
            if (rangeUnlinked.first->second == pindex) {
                foundInUnlinked = true;
                break;
            }
            rangeUnlinked.first++;
        }
        if (pindex->pprev && (pindex->nStatus & BLOCK_HAVE_DATA) && pindexFirstNeverProcessed != nullptr && pindexFirstInvalid == nullptr) {
            // If this block has block data available, some parent was never received, and has no invalid parents, it must be in m_blocks_unlinked.
            assert(foundInUnlinked);
        }
        if (!(pindex->nStatus & BLOCK_HAVE_DATA)) assert(!foundInUnlinked); // Can't be in m_blocks_unlinked if we don't HAVE_DATA
        if (pindexFirstMissing == nullptr) assert(!foundInUnlinked); // We aren't missing data for any parent -- cannot be in m_blocks_unlinked.
        if (pindex->pprev && (pindex->nStatus & BLOCK_HAVE_DATA) && pindexFirstNeverProcessed == nullptr && pindexFirstMissing != nullptr) {
            // We HAVE_DATA for this block, have received data for all parents at some point, but we're currently missing data for some parent.
            assert(m_blockman.m_have_pruned || pindexFirstAssumeValid != nullptr); // We must have pruned, or else we're using a snapshot (causing us to have faked the received data for some parent(s)).
            // This block may have entered m_blocks_unlinked if:
            //  - it has a descendant that at some point had more work than the
            //    tip, and
            //  - we tried switching to that descendant but were missing
            //    data for some intermediate block between m_chain and the
            //    tip.
            // So if this block is itself better than any m_chain.Tip() and it wasn't in
            // setBlockIndexCandidates, then it must be in m_blocks_unlinked.
            for (auto c : GetAll()) {
                const bool is_active = c == &ActiveChainstate();
                // SYSCOIN: Receipt-deferred candidates are intentionally absent
                // from the ordinary work set and need not be unlinked.
                if (!CBlockIndexWorkComparator()(pindex, c->m_chain.Tip()) &&
                    c->setBlockIndexCandidates.count(pindex) == 0 &&
                    !c->IsBTCCReceiptCandidateDeferred(*pindex)) {
                    if (pindexFirstInvalid == nullptr) {
                        if (is_active || GetSnapshotBaseBlock()->GetAncestor(pindex->nHeight) == pindex) {
                            assert(foundInUnlinked);
                        }
                    }
                }
            }
        }
        // assert(pindex->GetBlockHash() == pindex->GetBlockHeader().GetHash()); // Perhaps too slow
        // End: actual consistency checks.

        // Try descending into the first subnode.
        std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> range = forward.equal_range(pindex);
        if (range.first != range.second) {
            // A subnode was found.
            pindex = range.first->second;
            nHeight++;
            continue;
        }
        // This is a leaf node.
        // Move upwards until we reach a node of which we have not yet visited the last child.
        while (pindex) {
            // We are going to either move to a parent or a sibling of pindex.
            // If pindex was the first with a certain property, unset the corresponding variable.
            if (pindex == pindexFirstInvalid) pindexFirstInvalid = nullptr;
            // SYSCOIN
            if (pindex == pindexFirstConflicting) pindexFirstConflicting = nullptr;
            if (pindex == pindexFirstMissing) pindexFirstMissing = nullptr;
            if (pindex == pindexFirstNeverProcessed) pindexFirstNeverProcessed = nullptr;
            if (pindex == pindexFirstNotTreeValid) pindexFirstNotTreeValid = nullptr;
            if (pindex == pindexFirstNotTransactionsValid) pindexFirstNotTransactionsValid = nullptr;
            if (pindex == pindexFirstNotChainValid) pindexFirstNotChainValid = nullptr;
            if (pindex == pindexFirstNotScriptsValid) pindexFirstNotScriptsValid = nullptr;
            if (pindex == pindexFirstAssumeValid) pindexFirstAssumeValid = nullptr;
            // Find our parent.
            CBlockIndex* pindexPar = pindex->pprev;
            // Find which child we just visited.
            std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> rangePar = forward.equal_range(pindexPar);
            while (rangePar.first->second != pindex) {
                assert(rangePar.first != rangePar.second); // Our parent must have at least the node we're coming from as child.
                rangePar.first++;
            }
            // Proceed to the next one.
            rangePar.first++;
            if (rangePar.first != rangePar.second) {
                // Move to the sibling.
                pindex = rangePar.first->second;
                break;
            } else {
                // Move up further.
                pindex = pindexPar;
                nHeight--;
                continue;
            }
        }
    }

    // Check that we actually traversed the entire map.
    assert(nNodes == forward.size());
}

// SYSCOIN: fill recent PQ BTCPREV candidate commitments if missing.
void ChainstateManager::BackfillRecentBTCPREVCommitments()
{
    LOCK(cs_main);

    const auto& consensus = GetConsensus();
    const auto config{llmq::pq::GetBTCCScheduleConfig(consensus)};
    if (!config.IsValid()) return;

    const int start = config.candidate_origin;
    const int tip = ActiveHeight();
    if (tip < 0 || tip < start) return;

    // The deterministic NEVM lag and live cursor validation only need a small
    // recent window; older values are populated during normal block replay.
    const int low = std::max(start, tip - static_cast<int>(config.candidate_period * 2));

    for (int h = tip; h >= low; --h) {
        if (!llmq::pq::IsBTCPREVCommitmentHeight(consensus, h)) continue;
        CBlockIndex* pindex = ActiveChain()[h];
        if (!pindex) continue;
        if (!(pindex->nStatus & BLOCK_HAVE_DATA)) continue;

        CBlock block;
        if (!m_blockman.ReadBlockFromDisk(block, *pindex)) continue;
        if (!block.auxpow) continue;

        BlockValidationState validation_state;
        if (!CheckBlock(block, validation_state, consensus,
                        /*fCheckPOW=*/true, /*fCheckMerkleRoot=*/true) ||
            !CheckBTCPREVCommitment(block, validation_state, h,
                                    consensus)) {
            LogPrintf("%s: retained candidate failed validation at height "
                      "%d: %s\n", __func__, h,
                      validation_state.ToString());
            continue;
        }

        uint256 btcp;
        if (!ExtractBTCPREVCommitment(block, btcp)) continue;
        if (btcp != block.auxpow->getParentPrevBlockHash()) continue;
        if (!pindex->btcpPrevCommitment.IsNull() &&
            pindex->btcpPrevCommitment != btcp) {
            LogPrintf("%s: retained block disagrees with block-index Bitcoin "
                      "metadata at height %d\n", __func__, h);
            constexpr uint32_t provenance_mask{
                BLOCK_PQ_BTCC_INDEX_VALIDATED |
                BLOCK_PQ_RECEIPT_INDEX_VALIDATED};
            if (pindex->nStatus & provenance_mask) {
                NotePQProvenanceRevoked();
                pindex->nStatus = static_cast<BlockStatus>(
                    pindex->nStatus & ~provenance_mask);
            }
            pindex->btcpPrevCommitment.SetNull();
            m_blockman.m_dirty_blockindex.insert(pindex);
            continue;
        }
        if (pindex->btcpPrevCommitment == btcp) continue;

        pindex->btcpPrevCommitment = btcp;
        m_blockman.m_dirty_blockindex.insert(pindex);
    }
}

std::string Chainstate::ToString()
{
    CBlockIndex* tip = m_chain.Tip();
    return strprintf("Chainstate [%s] @ height %d (%s)",
                     m_from_snapshot_blockhash ? "snapshot" : "ibd",
                     tip ? tip->nHeight : -1, tip ? tip->GetBlockHash().ToString() : "null");
}

bool Chainstate::ResizeCoinsCaches(size_t coinstip_size, size_t coinsdb_size)
{
    if (coinstip_size == m_coinstip_cache_size_bytes &&
            coinsdb_size == m_coinsdb_cache_size_bytes) {
        // Cache sizes are unchanged, no need to continue.
        return true;
    }
    size_t old_coinstip_size = m_coinstip_cache_size_bytes;
    size_t old_coinsdb_size = m_coinsdb_cache_size_bytes;
    m_coinstip_cache_size_bytes = coinstip_size;
    m_coinsdb_cache_size_bytes = coinsdb_size;
    CoinsDB().ResizeCache(coinsdb_size);

    LogPrintf("[%s] resized coinsdb cache to %.1f MiB\n",
        this->ToString(), coinsdb_size * (1.0 / 1024 / 1024));
    LogPrintf("[%s] resized coinstip cache to %.1f MiB\n",
        this->ToString(), coinstip_size * (1.0 / 1024 / 1024));

    BlockValidationState state;
    bool ret;

    // SYSCOIN: consider both coinstip and coinsdb deltas when deciding flush mode.
    // if (coinstip_size > old_coinstip_size) {
    const bool any_shrank = coinstip_size < old_coinstip_size || coinsdb_size < old_coinsdb_size;
    if (!any_shrank) {
        // Likely no need to flush if cache sizes have grown.
        ret = FlushStateToDisk(state, FlushStateMode::IF_NEEDED);
    } else {
        // Otherwise, flush state to disk and deallocate the in-memory coins map.
        ret = FlushStateToDisk(state, FlushStateMode::ALWAYS);
    }
    return ret;
}

//! Guess how far we are in the verification process at the given block index
//! require cs_main if pindex has not been validated yet (because nChainTx might be unset)
double GuessVerificationProgress(const ChainTxData& data, const CBlockIndex *pindex) {
    if (pindex == nullptr)
        return 0.0;

    int64_t nNow = time(nullptr);

    double fTxTotal;

    if (pindex->nChainTx <= data.nTxCount) {
        fTxTotal = data.nTxCount + (nNow - data.nTime) * data.dTxRate;
    } else {
        fTxTotal = pindex->nChainTx + (nNow - pindex->GetBlockTime()) * data.dTxRate;
    }

    return std::min<double>(pindex->nChainTx / fTxTotal, 1.0);
}

std::optional<uint256> ChainstateManager::SnapshotBlockhash() const
{
    LOCK(::cs_main);
    if (m_active_chainstate && m_active_chainstate->m_from_snapshot_blockhash) {
        // If a snapshot chainstate exists, it will always be our active.
        return m_active_chainstate->m_from_snapshot_blockhash;
    }
    return std::nullopt;
}

std::vector<Chainstate*> ChainstateManager::GetAll()
{
    LOCK(::cs_main);
    std::vector<Chainstate*> out;

    for (Chainstate* cs : {m_ibd_chainstate.get(), m_snapshot_chainstate.get()}) {
        if (this->IsUsable(cs)) out.push_back(cs);
    }

    return out;
}

// SYSCOIN: Retain shared DMN/PQ state for every crash-visible chainstate
// recovery marker, including disabled snapshot chainstates awaiting cleanup.
std::vector<Chainstate*> ChainstateManager::GetAllForPersistence()
{
    LOCK(::cs_main);
    std::vector<Chainstate*> out;

    for (Chainstate* cs : {m_ibd_chainstate.get(), m_snapshot_chainstate.get()}) {
        if (cs != nullptr && cs->CanFlushToDisk()) out.push_back(cs);
    }

    return out;
}

std::optional<std::vector<uint256>>
ChainstateManager::GetCoinsRecoveryMarkers(
    const uint256& best_block,
    std::span<const uint256> head_blocks,
    const uint256& coins_tip,
    std::string& error)
{
    error.clear();
    std::vector<uint256> markers;
    const auto add_marker = [&](const uint256& marker) {
        if (!marker.IsNull() &&
            std::find(markers.begin(), markers.end(), marker) ==
                markers.end()) {
            markers.push_back(marker);
        }
    };

    if (!best_block.IsNull()) {
        if (!head_blocks.empty()) {
            error = strprintf(
                "CoinsDB has both best block %s and %u head blocks",
                best_block.ToString(),
                static_cast<unsigned>(head_blocks.size()));
            return std::nullopt;
        }
        add_marker(best_block);
    } else if (!head_blocks.empty()) {
        if (head_blocks.size() != 2 || head_blocks.front().IsNull()) {
            error = strprintf(
                "CoinsDB without a best block has %u invalid head blocks",
                static_cast<unsigned>(head_blocks.size()));
            return std::nullopt;
        }
        if (!coins_tip.IsNull() && coins_tip != head_blocks.front()) {
            error = strprintf(
                "CoinsTip %s does not match interrupted CoinsDB head %s",
                coins_tip.ToString(), head_blocks.front().ToString());
            return std::nullopt;
        }
        for (const uint256& head : head_blocks) add_marker(head);
    }
    add_marker(coins_tip);
    return markers;
}

[[nodiscard]] static bool AddChainstateRecoveryBlockIndex(
    node::BlockManager& blockman,
    const uint256& marker,
    std::vector<const CBlockIndex*>& indexes,
    std::string& error) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    if (marker.IsNull()) return true;
    const CBlockIndex* pindex{blockman.LookupBlockIndex(marker)};
    if (pindex == nullptr) {
        error = strprintf("unknown chainstate recovery block %s",
                          marker.ToString());
        return false;
    }
    if (std::find(indexes.begin(), indexes.end(), pindex) == indexes.end()) {
        indexes.push_back(pindex);
    }
    return true;
}

std::optional<std::vector<const CBlockIndex*>>
ChainstateManager::GetAllRecoveryBlockIndexes(std::string& error)
{
    LOCK(::cs_main);
    error.clear();
    std::vector<const CBlockIndex*> indexes;

    for (Chainstate* chainstate : GetAllForPersistence()) {
        try {
            const auto markers{GetCoinsRecoveryMarkers(
                chainstate->CoinsDB().GetBestBlock(),
                chainstate->CoinsDB().GetHeadBlocks(),
                chainstate->CoinsTip().GetBestBlock(), error)};
            if (!markers) return std::nullopt;
            for (const uint256& marker : *markers) {
                if (!AddChainstateRecoveryBlockIndex(
                        m_blockman, marker, indexes, error)) {
                    return std::nullopt;
                }
            }
        } catch (const std::exception& exception) {
            error = strprintf(
                "failed to read chainstate recovery markers: %s",
                exception.what());
            return std::nullopt;
        }
    }
    // SYSCOIN: Pin the external child's inverse metadata before the first
    // marker write as well as throughout recovery after reopening.
    if (m_nevm_pending_connect_record && !m_nevm_pending_connect_rebuild &&
        !AddChainstateRecoveryBlockIndex(m_blockman,
            m_nevm_pending_connect_record->second, indexes, error)) return std::nullopt;
    return indexes;
}

Chainstate& ChainstateManager::InitializeChainstate(CTxMemPool* mempool)
{
    AssertLockHeld(::cs_main);
    assert(!m_ibd_chainstate);
    assert(!m_active_chainstate);

    m_ibd_chainstate = std::make_unique<Chainstate>(mempool, m_blockman, *this);
    m_active_chainstate = m_ibd_chainstate.get();
    return *m_active_chainstate;
}

[[nodiscard]] static bool DeleteCoinsDBFromDisk(const fs::path db_path, bool is_snapshot)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);

    if (is_snapshot) {
        fs::path base_blockhash_path = db_path / node::SNAPSHOT_BLOCKHASH_FILENAME;

        try {
            bool existed = fs::remove(base_blockhash_path);
            if (!existed) {
                LogPrintf("[snapshot] snapshot chainstate dir being removed lacks %s file\n",
                          fs::PathToString(node::SNAPSHOT_BLOCKHASH_FILENAME));
            }
        } catch (const fs::filesystem_error& e) {
            LogPrintf("[snapshot] failed to remove file %s: %s\n",
                    fs::PathToString(base_blockhash_path), fsbridge::get_filesystem_error_message(e));
        }
    }

    std::string path_str = fs::PathToString(db_path);
    LogPrintf("Removing leveldb dir at %s\n", path_str);

    // We have to destruct before this call leveldb::DB in order to release the db
    // lock, otherwise `DestroyDB` will fail. See `leveldb::~DBImpl()`.
    const bool destroyed = DestroyDB(path_str);

    if (!destroyed) {
        LogPrintf("error: leveldb DestroyDB call failed on %s\n", path_str);
    }

    // Datadir should be removed from filesystem; otherwise initialization may detect
    // it on subsequent statups and get confused.
    //
    // If the base_blockhash_path removal above fails in the case of snapshot
    // chainstates, this will return false since leveldb won't remove a non-empty
    // directory.
    return destroyed && !fs::exists(db_path);
}

bool ChainstateManager::ActivateSnapshot(
        AutoFile& coins_file,
        const SnapshotMetadata& metadata,
        bool in_memory)
{
    // SYSCOIN: A snapshot must not jump over real block reconnection and
    // thereby complete pairing without recovering the already-applied prefix.
    if (HasPendingNEVMStartupPair()) {
        LogPrintf("[snapshot] waiting for NEVM startup pair recovery\n");
        return false;
    }
    uint256 base_blockhash = metadata.m_base_blockhash;

    if (this->SnapshotBlockhash()) {
        LogPrintf("[snapshot] can't activate a snapshot-based chainstate more than once\n");
        return false;
    }

    {
        LOCK(::cs_main);
        const auto* base{m_blockman.LookupBlockIndex(base_blockhash)};
        if ((!fRegTest || fNEVMConnection) && base &&
            base->nHeight >= GetConsensus().nNEVMStartBlock) {
            LogPrintf("[snapshot] NEVM root ownership requires block synchronization\n");
            return false;
        }
        if (Assert(m_active_chainstate->GetMempool())->size() > 0) {
            LogPrintf("[snapshot] can't activate a snapshot when mempool not empty\n");
            return false;
        }
    }

    int64_t current_coinsdb_cache_size{0};
    int64_t current_coinstip_cache_size{0};

    // Cache percentages to allocate to each chainstate.
    //
    // These particular percentages don't matter so much since they will only be
    // relevant during snapshot activation; caches are rebalanced at the conclusion of
    // this function. We want to give (essentially) all available cache capacity to the
    // snapshot to aid the bulk load later in this function.
    static constexpr double IBD_CACHE_PERC = 0.01;
    static constexpr double SNAPSHOT_CACHE_PERC = 0.99;

    {
        LOCK(::cs_main);
        // Resize the coins caches to ensure we're not exceeding memory limits.
        //
        // Allocate the majority of the cache to the incoming snapshot chainstate, since
        // (optimistically) getting to its tip will be the top priority. We'll need to call
        // `MaybeRebalanceCaches()` once we're done with this function to ensure
        // the right allocation (including the possibility that no snapshot was activated
        // and that we should restore the active chainstate caches to their original size).
        //
        current_coinsdb_cache_size = this->ActiveChainstate().m_coinsdb_cache_size_bytes;
        current_coinstip_cache_size = this->ActiveChainstate().m_coinstip_cache_size_bytes;

        // Temporarily resize the active coins cache to make room for the newly-created
        // snapshot chain.
        this->ActiveChainstate().ResizeCoinsCaches(
            static_cast<size_t>(current_coinstip_cache_size * IBD_CACHE_PERC),
            static_cast<size_t>(current_coinsdb_cache_size * IBD_CACHE_PERC));
    }

    auto snapshot_chainstate = WITH_LOCK(::cs_main,
        return std::make_unique<Chainstate>(
            /*mempool=*/nullptr, m_blockman, *this, base_blockhash));

    {
        LOCK(::cs_main);
        snapshot_chainstate->InitCoinsDB(
            static_cast<size_t>(current_coinsdb_cache_size * SNAPSHOT_CACHE_PERC),
            in_memory, false, "chainstate");
        snapshot_chainstate->InitCoinsCache(
            static_cast<size_t>(current_coinstip_cache_size * SNAPSHOT_CACHE_PERC));
    }

    auto cleanup_bad_snapshot = [&](const char* reason) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        LogPrintf("[snapshot] activation failed - %s\n", reason);
        this->MaybeRebalanceCaches();

        // PopulateAndValidateSnapshot can return (in error) before the leveldb datadir
        // has been created, so only attempt removal if we got that far.
        if (auto snapshot_datadir = node::FindSnapshotChainstateDir(m_options.datadir)) {
            // We have to destruct leveldb::DB in order to release the db lock, otherwise
            // DestroyDB() (in DeleteCoinsDBFromDisk()) will fail. See `leveldb::~DBImpl()`.
            // Destructing the chainstate (and so resetting the coinsviews object) does this.
            snapshot_chainstate.reset();
            bool removed = DeleteCoinsDBFromDisk(*snapshot_datadir, /*is_snapshot=*/true);
            if (!removed) {
                GetNotifications().fatalError(strprintf("Failed to remove snapshot chainstate dir (%s). "
                    "Manually remove it before restarting.\n", fs::PathToString(*snapshot_datadir)));
            }
        }
        return false;
    };

    if (!this->PopulateAndValidateSnapshot(*snapshot_chainstate, coins_file, metadata)) {
        LOCK(::cs_main);
        return cleanup_bad_snapshot("population failed");
    }

    LOCK(::cs_main);  // cs_main required for rest of snapshot activation.

    // Do a final check to ensure that the snapshot chainstate is actually a more
    // work chain than the active chainstate; a user could have loaded a snapshot
    // very late in the IBD process, and we wouldn't want to load a useless chainstate.
    if (!CBlockIndexWorkComparator()(ActiveTip(), snapshot_chainstate->m_chain.Tip())) {
        return cleanup_bad_snapshot("work does not exceed active chainstate");
    }
    // If not in-memory, persist the base blockhash for use during subsequent
    // initialization.
    if (!in_memory) {
        if (!node::WriteSnapshotBaseBlockhash(*snapshot_chainstate)) {
            return cleanup_bad_snapshot("could not write base blockhash");
        }
    }

    assert(!m_snapshot_chainstate);
    m_snapshot_chainstate.swap(snapshot_chainstate);
    const bool chaintip_loaded = m_snapshot_chainstate->LoadChainTip();
    assert(chaintip_loaded);

    // Transfer possession of the mempool to the snapshot chainstate.
    // SYSCOIN: upstream assumes m_active_chainstate is always non-null.
    // Mempool is empty at this point because we're still in IBD.
    // Assert(m_active_chainstate->m_mempool->size() == 0);
    Assert(!m_snapshot_chainstate->m_mempool);
    if (m_active_chainstate != nullptr) {
        Assert(m_active_chainstate->m_mempool == nullptr || m_active_chainstate->m_mempool->size() == 0);
        m_snapshot_chainstate->m_mempool = m_active_chainstate->m_mempool;
        m_active_chainstate->m_mempool = nullptr;
    }
    m_active_chainstate = m_snapshot_chainstate.get();
    m_blockman.m_snapshot_height = this->GetSnapshotBaseHeight();

    LogPrintf("[snapshot] successfully activated snapshot %s\n", base_blockhash.ToString());
    LogPrintf("[snapshot] (%.2f MB)\n",
        m_snapshot_chainstate->CoinsTip().DynamicMemoryUsage() / (1000 * 1000));

    this->MaybeRebalanceCaches();
    return true;
}

static void FlushSnapshotToDisk(CCoinsViewCache& coins_cache, bool snapshot_loaded)
{
    LOG_TIME_MILLIS_WITH_CATEGORY_MSG_ONCE(
        strprintf("%s (%.2f MB)",
                  snapshot_loaded ? "saving snapshot chainstate" : "flushing coins cache",
                  coins_cache.DynamicMemoryUsage() / (1000 * 1000)),
        BCLog::LogFlags::ALL);

    coins_cache.Flush();
}

struct StopHashingException : public std::exception
{
    const char* what() const noexcept override
    {
        return "ComputeUTXOStats interrupted.";
    }
};

static void SnapshotUTXOHashBreakpoint(const util::SignalInterrupt& interrupt)
{
    if (interrupt) throw StopHashingException();
}

bool ChainstateManager::PopulateAndValidateSnapshot(
    Chainstate& snapshot_chainstate,
    AutoFile& coins_file,
    const SnapshotMetadata& metadata)
{
    // It's okay to release cs_main before we're done using `coins_cache` because we know
    // that nothing else will be referencing the newly created snapshot_chainstate yet.
    CCoinsViewCache& coins_cache = *WITH_LOCK(::cs_main, return &snapshot_chainstate.CoinsTip());

    uint256 base_blockhash = metadata.m_base_blockhash;

    CBlockIndex* snapshot_start_block = WITH_LOCK(::cs_main, return m_blockman.LookupBlockIndex(base_blockhash));

    if (!snapshot_start_block) {
        // Needed for ComputeUTXOStats to determine the
        // height and to avoid a crash when base_blockhash.IsNull()
        LogPrintf("[snapshot] Did not find snapshot start blockheader %s\n",
                  base_blockhash.ToString());
        return false;
    }

    int base_height = snapshot_start_block->nHeight;
    const auto& maybe_au_data = GetParams().AssumeutxoForHeight(base_height);

    if (!maybe_au_data) {
        LogPrintf("[snapshot] assumeutxo height in snapshot metadata not recognized "
                  "(%d) - refusing to load snapshot\n", base_height);
        return false;
    }

    const AssumeutxoData& au_data = *maybe_au_data;

    // This work comparison is a duplicate check with the one performed later in
    // ActivateSnapshot(), but is done so that we avoid doing the long work of staging
    // a snapshot that isn't actually usable.
    if (WITH_LOCK(::cs_main, return !CBlockIndexWorkComparator()(ActiveTip(), snapshot_start_block))) {
        LogPrintf("[snapshot] activation failed - work does not exceed active chainstate\n");
        return false;
    }

    COutPoint outpoint;
    Coin coin;
    const uint64_t coins_count = metadata.m_coins_count;
    uint64_t coins_left = metadata.m_coins_count;

    LogPrintf("[snapshot] loading coins from snapshot %s\n", base_blockhash.ToString());
    int64_t coins_processed{0};

    while (coins_left > 0) {
        try {
            coins_file >> outpoint;
            coins_file >> coin;
        } catch (const std::ios_base::failure&) {
            LogPrintf("[snapshot] bad snapshot format or truncated snapshot after deserializing %d coins\n",
                      coins_count - coins_left);
            return false;
        }
        if (coin.nHeight > base_height ||
            outpoint.n >= std::numeric_limits<decltype(outpoint.n)>::max() // Avoid integer wrap-around in coinstats.cpp:ApplyHash
        ) {
            LogPrintf("[snapshot] bad snapshot data after deserializing %d coins\n",
                      coins_count - coins_left);
            return false;
        }
        if (!MoneyRange(coin.out.nValue)) {
            LogPrintf("[snapshot] bad snapshot data after deserializing %d coins - bad tx out value\n",
                      coins_count - coins_left);
            return false;
        }

        coins_cache.EmplaceCoinInternalDANGER(std::move(outpoint), std::move(coin));

        --coins_left;
        ++coins_processed;

        if (coins_processed % 1000000 == 0) {
            LogPrintf("[snapshot] %d coins loaded (%.2f%%, %.2f MB)\n",
                coins_processed,
                static_cast<float>(coins_processed) * 100 / static_cast<float>(coins_count),
                coins_cache.DynamicMemoryUsage() / (1000 * 1000));
        }

        // Batch write and flush (if we need to) every so often.
        //
        // If our average Coin size is roughly 41 bytes, checking every 120,000 coins
        // means <5MB of memory imprecision.
        if (coins_processed % 120000 == 0) {
            if (m_interrupt) {
                return false;
            }

            const auto snapshot_cache_state = WITH_LOCK(::cs_main,
                return snapshot_chainstate.GetCoinsCacheSizeState());

            if (snapshot_cache_state >= CoinsCacheSizeState::CRITICAL) {
                // This is a hack - we don't know what the actual best block is, but that
                // doesn't matter for the purposes of flushing the cache here. We'll set this
                // to its correct value (`base_blockhash`) below after the coins are loaded.
                coins_cache.SetBestBlock(GetRandHash());

                // No need to acquire cs_main since this chainstate isn't being used yet.
                FlushSnapshotToDisk(coins_cache, /*snapshot_loaded=*/false);
            }
        }
    }

    // Important that we set this. This and the coins_cache accesses above are
    // sort of a layer violation, but either we reach into the innards of
    // CCoinsViewCache here or we have to invert some of the Chainstate to
    // embed them in a snapshot-activation-specific CCoinsViewCache bulk load
    // method.
    coins_cache.SetBestBlock(base_blockhash);

    bool out_of_coins{false};
    try {
        coins_file >> outpoint;
    } catch (const std::ios_base::failure&) {
        // We expect an exception since we should be out of coins.
        out_of_coins = true;
    }
    if (!out_of_coins) {
        LogPrintf("[snapshot] bad snapshot - coins left over after deserializing %d coins\n",
            coins_count);
        return false;
    }

    LogPrintf("[snapshot] loaded %d (%.2f MB) coins from snapshot %s\n",
        coins_count,
        coins_cache.DynamicMemoryUsage() / (1000 * 1000),
        base_blockhash.ToString());

    // No need to acquire cs_main since this chainstate isn't being used yet.
    FlushSnapshotToDisk(coins_cache, /*snapshot_loaded=*/true);

    assert(coins_cache.GetBestBlock() == base_blockhash);

    // As above, okay to immediately release cs_main here since no other context knows
    // about the snapshot_chainstate.
    CCoinsViewDB* snapshot_coinsdb = WITH_LOCK(::cs_main, return &snapshot_chainstate.CoinsDB());

    std::optional<CCoinsStats> maybe_stats;

    try {
        maybe_stats = ComputeUTXOStats(
            CoinStatsHashType::HASH_SERIALIZED, snapshot_coinsdb, m_blockman, [&interrupt = m_interrupt] { SnapshotUTXOHashBreakpoint(interrupt); });
    } catch (StopHashingException const&) {
        return false;
    }
    if (!maybe_stats.has_value()) {
        LogPrintf("[snapshot] failed to generate coins stats\n");
        return false;
    }

    // Assert that the deserialized chainstate contents match the expected assumeutxo value.
    if (AssumeutxoHash{maybe_stats->hashSerialized} != au_data.hash_serialized) {
        LogPrintf("[snapshot] bad snapshot content hash: expected %s, got %s\n",
            au_data.hash_serialized.ToString(), maybe_stats->hashSerialized.ToString());
        return false;
    }

    snapshot_chainstate.m_chain.SetTip(*snapshot_start_block);

    // The remainder of this function requires modifying data protected by cs_main.
    LOCK(::cs_main);

    // Fake various pieces of CBlockIndex state:
    CBlockIndex* index = nullptr;

    // Don't make any modifications to the genesis block.
    // This is especially important because we don't want to erroneously
    // apply BLOCK_ASSUMED_VALID to genesis, which would happen if we didn't skip
    // it here (since it apparently isn't BLOCK_VALID_SCRIPTS).
    constexpr int AFTER_GENESIS_START{1};

    for (int i = AFTER_GENESIS_START; i <= snapshot_chainstate.m_chain.Height(); ++i) {
        index = snapshot_chainstate.m_chain[i];

        // Fake nTx so that LoadBlockIndex() loads assumed-valid CBlockIndex
        // entries (among other things)
        if (!index->nTx) {
            index->nTx = 1;
        }
        // Fake nChainTx so that GuessVerificationProgress reports accurately
        index->nChainTx = index->pprev->nChainTx + index->nTx;

        // Mark unvalidated block index entries beneath the snapshot base block as assumed-valid.
        if (!index->IsValid(BLOCK_VALID_SCRIPTS)) {
            // This flag will be removed once the block is fully validated by a
            // background chainstate.
            index->nStatus |= BLOCK_ASSUMED_VALID;
        }

        // Fake BLOCK_OPT_WITNESS so that Chainstate::NeedsRedownload()
        // won't ask to rewind the entire assumed-valid chain on startup.
        if (DeploymentActiveAt(*index, *this, Consensus::DEPLOYMENT_SEGWIT)) {
            index->nStatus |= BLOCK_OPT_WITNESS;
        }

        index->UpdatePoDAHistory(PoDAHistoryStart(GetConsensus()));
        m_blockman.m_dirty_blockindex.insert(index);
        // Changes to the block index will be flushed to disk after this call
        // returns in `ActivateSnapshot()`, when `MaybeRebalanceCaches()` is
        // called, since we've added a snapshot chainstate and therefore will
        // have to downsize the IBD chainstate, which will result in a call to
        // `FlushStateToDisk(ALWAYS)`.
    }

    assert(index);
    index->nChainTx = au_data.nChainTx;
    snapshot_chainstate.setBlockIndexCandidates.insert(snapshot_start_block);

    LogPrintf("[snapshot] validated snapshot (%.2f MB)\n",
        coins_cache.DynamicMemoryUsage() / (1000 * 1000));
    return true;
}

// Currently, this function holds cs_main for its duration, which could be for
// multiple minutes due to the ComputeUTXOStats call. This hold is necessary
// because we need to avoid advancing the background validation chainstate
// farther than the snapshot base block - and this function is also invoked
// from within ConnectTip, i.e. from within ActivateBestChain, so cs_main is
// held anyway.
//
// Eventually (TODO), we could somehow separate this function's runtime from
// maintenance of the active chain, but that will either require
//
//  (i) setting `m_disabled` immediately and ensuring all chainstate accesses go
//      through IsUsable() checks, or
//
//  (ii) giving each chainstate its own lock instead of using cs_main for everything.
SnapshotCompletionResult ChainstateManager::MaybeCompleteSnapshotValidation()
{
    AssertLockHeld(cs_main);
    if (m_ibd_chainstate.get() == &this->ActiveChainstate() ||
            !this->IsUsable(m_snapshot_chainstate.get()) ||
            !this->IsUsable(m_ibd_chainstate.get()) ||
            !m_ibd_chainstate->m_chain.Tip()) {
       // Nothing to do - this function only applies to the background
       // validation chainstate.
       return SnapshotCompletionResult::SKIPPED;
    }
    const int snapshot_tip_height = this->ActiveHeight();
    const int snapshot_base_height = *Assert(this->GetSnapshotBaseHeight());
    const CBlockIndex& index_new = *Assert(m_ibd_chainstate->m_chain.Tip());

    if (index_new.nHeight < snapshot_base_height) {
        // Background IBD not complete yet.
        return SnapshotCompletionResult::SKIPPED;
    }

    assert(SnapshotBlockhash());
    uint256 snapshot_blockhash = *Assert(SnapshotBlockhash());

    auto handle_invalid_snapshot = [&]() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        bilingual_str user_error = strprintf(_(
            "%s failed to validate the -assumeutxo snapshot state. "
            "This indicates a hardware problem, or a bug in the software, or a "
            "bad software modification that allowed an invalid snapshot to be "
            "loaded. As a result of this, the node will shut down and stop using any "
            "state that was built on the snapshot, resetting the chain height "
            "from %d to %d. On the next "
            "restart, the node will resume syncing from %d "
            "without using any snapshot data. "
            "Please report this incident to %s, including how you obtained the snapshot. "
            "The invalid snapshot chainstate will be left on disk in case it is "
            "helpful in diagnosing the issue that caused this error."),
            PACKAGE_NAME, snapshot_tip_height, snapshot_base_height, snapshot_base_height, PACKAGE_BUGREPORT
        );

        LogPrintf("[snapshot] !!! %s\n", user_error.original);
        LogPrintf("[snapshot] deleting snapshot, reverting to validated chain, and stopping node\n");

        m_active_chainstate = m_ibd_chainstate.get();
        m_snapshot_chainstate->m_disabled = true;
        assert(!this->IsUsable(m_snapshot_chainstate.get()));
        assert(this->IsUsable(m_ibd_chainstate.get()));

        auto rename_result = m_snapshot_chainstate->InvalidateCoinsDBOnDisk();
        if (!rename_result) {
            user_error = strprintf(Untranslated("%s\n%s"), user_error, util::ErrorString(rename_result));
        }

        GetNotifications().fatalError(user_error.original, user_error);
    };

    if (index_new.GetBlockHash() != snapshot_blockhash) {
        LogPrintf("[snapshot] supposed base block %s does not match the "
          "snapshot base block %s (height %d). Snapshot is not valid.\n",
          index_new.ToString(), snapshot_blockhash.ToString(), snapshot_base_height);
        handle_invalid_snapshot();
        return SnapshotCompletionResult::BASE_BLOCKHASH_MISMATCH;
    }

    assert(index_new.nHeight == snapshot_base_height);

    int curr_height = m_ibd_chainstate->m_chain.Height();

    assert(snapshot_base_height == curr_height);
    assert(snapshot_base_height == index_new.nHeight);
    assert(this->IsUsable(m_snapshot_chainstate.get()));
    assert(this->GetAll().size() == 2);

    CCoinsViewDB& ibd_coins_db = m_ibd_chainstate->CoinsDB();
    m_ibd_chainstate->ForceFlushStateToDisk();

    const auto& maybe_au_data = m_options.chainparams.AssumeutxoForHeight(curr_height);
    if (!maybe_au_data) {
        LogPrintf("[snapshot] assumeutxo data not found for height "
            "(%d) - refusing to validate snapshot\n", curr_height);
        handle_invalid_snapshot();
        return SnapshotCompletionResult::MISSING_CHAINPARAMS;
    }

    const AssumeutxoData& au_data = *maybe_au_data;
    std::optional<CCoinsStats> maybe_ibd_stats;
    LogPrintf("[snapshot] computing UTXO stats for background chainstate to validate "
        "snapshot - this could take a few minutes\n");
    try {
        maybe_ibd_stats = ComputeUTXOStats(
            CoinStatsHashType::HASH_SERIALIZED,
            &ibd_coins_db,
            m_blockman,
            [&interrupt = m_interrupt] { SnapshotUTXOHashBreakpoint(interrupt); });
    } catch (StopHashingException const&) {
        return SnapshotCompletionResult::STATS_FAILED;
    }

    // XXX note that this function is slow and will hold cs_main for potentially minutes.
    if (!maybe_ibd_stats) {
        LogPrintf("[snapshot] failed to generate stats for validation coins db\n");
        // While this isn't a problem with the snapshot per se, this condition
        // prevents us from validating the snapshot, so we should shut down and let the
        // user handle the issue manually.
        handle_invalid_snapshot();
        return SnapshotCompletionResult::STATS_FAILED;
    }
    const auto& ibd_stats = *maybe_ibd_stats;

    // Compare the background validation chainstate's UTXO set hash against the hard-coded
    // assumeutxo hash we expect.
    //
    // TODO: For belt-and-suspenders, we could cache the UTXO set
    // hash for the snapshot when it's loaded in its chainstate's leveldb. We could then
    // reference that here for an additional check.
    if (AssumeutxoHash{ibd_stats.hashSerialized} != au_data.hash_serialized) {
        LogPrintf("[snapshot] hash mismatch: actual=%s, expected=%s\n",
            ibd_stats.hashSerialized.ToString(),
            au_data.hash_serialized.ToString());
        handle_invalid_snapshot();
        return SnapshotCompletionResult::HASH_MISMATCH;
    }

    LogPrintf("[snapshot] snapshot beginning at %s has been fully validated\n",
        snapshot_blockhash.ToString());

    // Background validation replaced assumed provenance below the snapshot
    // base. Refresh the already-connected snapshot descendants in order.
    const int poda_history_start{PoDAHistoryStart(GetConsensus())};
    for (int height{std::max(snapshot_base_height + 1, poda_history_start)};
         height <= ActiveHeight(); ++height) {
        ActiveChain()[height]->UpdatePoDAHistory(poda_history_start);
    }
    m_ibd_chainstate->m_disabled = true;
    this->MaybeRebalanceCaches();

    return SnapshotCompletionResult::SUCCESS;
}

Chainstate& ChainstateManager::ActiveChainstate() const
{
    LOCK(::cs_main);
    assert(m_active_chainstate);
    return *m_active_chainstate;
}

bool ChainstateManager::IsSnapshotActive() const
{
    LOCK(::cs_main);
    return m_snapshot_chainstate && m_active_chainstate == m_snapshot_chainstate.get();
}


// SYSCOIN BEGIN: Retain pending index writes and deletions until batch success.
bool CBlockIndexDB::ReadBlockHeight(const uint256& txid, uint32_t& nHeight) {
    if (m_pending_erases.contains(txid)) return false;
    auto it = mapCache.find(txid);
    if(it != mapCache.end()){
        nHeight = it->second;
        return true;
    } else {
        return Read(txid, nHeight);
    }
    return false;
}
bool CBlockIndexDB::FlushErase(const std::vector<std::pair<uint256,uint32_t> > &vecTXIDPairs) {
    if(vecTXIDPairs.empty())
        return true;
    EraseCache(vecTXIDPairs);
    CDBBatch batch(*this);
    for (const auto& txid : m_pending_erases) batch.Erase(txid);
    if (!WriteCacheBatch(batch, /*sync=*/true)) return false;
    m_pending_erases.clear();
    m_pending_erase_sync = false;
    return true;
}
void CBlockIndexDB::EraseCache(const std::vector<std::pair<uint256,uint32_t> > &vecTXIDPairs) {
    StageErase(vecTXIDPairs);
    if (!vecTXIDPairs.empty()) m_pending_erase_sync = true;
}
void CBlockIndexDB::StageErase(const std::vector<std::pair<uint256,uint32_t> > &vecTXIDPairs) {
    for (const auto &pair : vecTXIDPairs) {
        m_pending_erases.insert(pair.first);
        mapCache.erase(pair.first);
    }
    if(vecTXIDPairs.size() > 0)
        LogPrint(BCLog::SYS, "Staged %d block index removals\n", vecTXIDPairs.size());
}
void CBlockIndexDB::FlushDataToCache(const std::vector<std::pair<uint256,uint32_t> > &vecTXIDPairs) {
    if(vecTXIDPairs.empty()) {
        return;
    }
    for (auto const& [key, val] : vecTXIDPairs) {
        m_pending_erases.erase(key);
        mapCache.try_emplace(key, val);
    }
    if (m_pending_erases.empty()) m_pending_erase_sync = false;
}
bool CBlockIndexDB::FlushCacheToDisk(const uint32_t &nHeight,
                                     std::size_t CHUNK_ITEMS,
                                     bool fSync)
{
    if (mapCache.empty() && m_pending_erases.empty()) return true;

    CDBBatch batch(*this);
    std::size_t count = 0;
    // Keep pruning in the first existing batch, including a prune-only batch.
    if (!Prune(nHeight)) return false;
    for (const auto& txid : m_pending_erases) batch.Erase(txid);

    auto first = mapCache.begin();
    do {
        auto last = first;
        std::size_t items{0};
        while (last != mapCache.end() && (CHUNK_ITEMS == 0 || items < CHUNK_ITEMS)) {
            batch.Write(last->first, last->second);
            ++last;
            ++items;
        }
        if (batch.SizeEstimate() == 0) break;
        // Explicit erase retries retain their original synchronous requirement.
        // A failed batch leaves its complete range and all deletion intents pending.
        if (!WriteCacheBatch(batch, fSync || m_pending_erase_sync)) return false;
        first = mapCache.erase(first, last);
        m_pending_erases.clear();
        m_pending_erase_sync = false;
        count += items;
        batch.Clear();
    } while (first != mapCache.end());

    LogPrint(BCLog::SYS,
             "Flushed %zu block-index entries (chunk=%zu)\n",
             count, CHUNK_ITEMS);
    return true;
}

bool CBlockIndexDB::Prune(const uint32_t &nHeight) {
    if(MAX_BLOCK_INDEX > nHeight) {
        LogPrintf("PruneIndex not enough blocks, not pruning\n");
        return true;
    }
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->SeekToFirst();
    uint32_t nValue = 0;
    uint32_t cutoffHeight = nHeight - MAX_BLOCK_INDEX;
    std::vector<std::pair<uint256,uint32_t> > vecTXIDPairs;
    uint256 nKey;
    while (pcursor->Valid()) {
        try {
            if(pcursor->GetValue(nValue) && nValue < cutoffHeight && pcursor->GetKey(nKey)) {
                // A newer cached height supersedes an obsolete disk row.
                const auto cached = mapCache.find(nKey);
                if (cached == mapCache.end() || cached->second < cutoffHeight) {
                    vecTXIDPairs.emplace_back(std::make_pair(nKey, nValue));
                }
            }
            pcursor->Next();
        }
        catch (const std::exception&) {
            return error("%s() : deserialize error", __func__);
        }
    }
    StageErase(vecTXIDPairs);
    return true;
}
// SYSCOIN END: Retain pending index writes and deletions until batch success.

size_t write_data(void *ptr, size_t size, size_t nmemb, FILE *stream) {
    size_t written = fwrite(ptr, size, nmemb, stream);
    return written;
}

std::vector<std::string> SanitizeGethCmdLine(const std::vector<std::string> &cmdLine, const fs::path& binaryURL, const fs::path& dataDir) {
    std::vector<std::string> cmdLineRet;
    cmdLineRet.push_back(fs::PathToString(binaryURL));
    for(const auto &cmd: cmdLine){
        cmdLineRet.push_back(cmd);
    }
    /*cmdLineRet.push_back("--db.engine");
    cmdLineRet.push_back("leveldb");
    cmdLineRet.push_back("--state.scheme");
    cmdLineRet.push_back("hash");*/
    cmdLineRet.push_back("--datadir");
    cmdLineRet.push_back(fs::PathToString(dataDir));
    if(fTestNet || fRegTest) {
        cmdLineRet.push_back("--tanenbaum");
    } else {
        cmdLineRet.push_back("--syscoin");
    }
    // Geth should subscribe to our publisher
    cmdLineRet.push_back("--nevmpub");
#if ENABLE_ZMQ
    cmdLineRet.push_back(fNEVMSub);
#endif
    return cmdLineRet;
}
bool Chainstate::RestartGethNode() {
    LOCK(cs_main);
#if ENABLE_ZMQ
    if(fNEVMSub.empty()) {
        LogPrintf("RestartGethNode: Could not start Geth. zmqpubnevm not defined\n");
        return false;
    }
#endif
    if (!StopGethNode()) return false;
    m_chainman.ResetNEVMNetworkStart();
#if ENABLE_ZMQ
    // Keep notification callbacks and PUB sockets alive across an engine
    // restart. A callback may already be running and waiting for cs_main.
    if (!g_zmq_notification_interface || !g_zmq_notification_interface->ResetNEVMConnection()) {
        LogPrintf("RestartGethNode: Could not reset NEVM ZMQ connection\n");
        return false;
    }
#endif
    if(!StartGethNode()) {
        LogPrintf("RestartGethNode: Could not start Geth\n");
        return false;
    }
    if(!ResetLastBlock()) {
        LogPrintf("RestartGethNode: Could not reset last invalid block\n");
        return false;
    }
    // The connect caller reconciles the applied prefix before requesting
    // networking. Starting the process alone does not restore its buffer.
    return true;
}
fs::path FindExecPath(std::string &binArchitectureTag) {
    fs::path fpathDefault;
    #ifdef MAC_OSX
        binArchitectureTag = "darwin";
        char buf [PATH_MAX];
        uint32_t bufsize = PATH_MAX;
        if(!_NSGetExecutablePath(buf, &bufsize))
            puts(buf);
        fpathDefault = fs::u8path(std::string(buf));
        fpathDefault = fpathDefault.parent_path();
        return fpathDefault;
    #elif !defined(WIN32)
        binArchitectureTag = "linux";
        char pszExePath[MAX_PATH+1];
        ssize_t r = readlink("/proc/self/exe", pszExePath, sizeof(pszExePath) - 1);
        if (r == -1)
            return fpathDefault;
        pszExePath[r] = '\0';
        fpathDefault = fs::u8path(std::string(pszExePath));
        fpathDefault = fpathDefault.parent_path();
        return fpathDefault;
    #endif
    return fpathDefault;
}
std::string GetGethFilename(){
    return "sysgeth";
}

namespace {
int GetManagedBTCHeaderDefaultP2PPort(ChainType chain_type)
{
    switch (chain_type) {
    case ChainType::MAIN: return DEFAULT_BTC_HEADER_MAINNET_P2P_PORT;
    case ChainType::TESTNET: return DEFAULT_BTC_HEADER_TESTNET_P2P_PORT;
    case ChainType::SIGNET: return DEFAULT_BTC_HEADER_SIGNET_P2P_PORT;
    case ChainType::REGTEST: return DEFAULT_BTC_HEADER_REGTEST_P2P_PORT;
    }
    return DEFAULT_BTC_HEADER_MAINNET_P2P_PORT;
}

int GetManagedBTCHeaderDefaultRPCPort(ChainType chain_type)
{
    switch (chain_type) {
    case ChainType::MAIN: return DEFAULT_BTC_HEADER_MAINNET_RPC_PORT;
    case ChainType::TESTNET: return DEFAULT_BTC_HEADER_TESTNET_RPC_PORT;
    case ChainType::SIGNET: return DEFAULT_BTC_HEADER_SIGNET_RPC_PORT;
    case ChainType::REGTEST: return DEFAULT_BTC_HEADER_REGTEST_RPC_PORT;
    }
    return DEFAULT_BTC_HEADER_MAINNET_RPC_PORT;
}

bool ParseManagedBTCHeaderPorts(int& p2p_port_out, int& rpc_port_out)
{
    const int64_t p2p_port{gArgs.GetIntArg(
        "-btcheaderport",
        GetManagedBTCHeaderDefaultP2PPort(Params().GetChainType()))};
    const int64_t rpc_port{gArgs.GetIntArg(
        "-btcheaderrpcport",
        GetManagedBTCHeaderDefaultRPCPort(Params().GetChainType()))};
    if (p2p_port < 1 || p2p_port > 65535 ||
        rpc_port < 1 || rpc_port > 65535 || p2p_port == rpc_port) {
        LogPrintf("Invalid managed BTC header ports (p2p=%d rpc=%d)\n",
                  p2p_port, rpc_port);
        return false;
    }
    p2p_port_out = static_cast<int>(p2p_port);
    rpc_port_out = static_cast<int>(rpc_port);
    return true;
}

std::string GetBTCHeaderNodeFilename()
{
#ifdef WIN32
    return "bitcoind.exe";
#else
    return "bitcoind";
#endif
}

std::string GetBTCHeaderCliFilename()
{
#ifdef WIN32
    return "bitcoin-cli.exe";
#else
    return "bitcoin-cli";
#endif
}

void AppendBTCHeaderNetworkArg(std::vector<std::string>& args)
{
    switch (Params().GetChainType()) {
    case ChainType::MAIN: break;
    case ChainType::TESTNET: args.emplace_back("-testnet=1"); break;
    case ChainType::SIGNET: args.emplace_back("-signet=1"); break;
    case ChainType::REGTEST: args.emplace_back("-regtest=1"); break;
    }
}

std::vector<std::string> BuildManagedBTCHeaderRPCArgs(
    const fs::path& cli_binary, const fs::path& data_dir, int rpc_port)
{
    std::vector<std::string> args{
        fs::PathToString(cli_binary),
        strprintf("-datadir=%s", fs::PathToString(data_dir)),
        strprintf("-rpcport=%d", rpc_port),
    };
    AppendBTCHeaderNetworkArg(args);
    return args;
}

fs::path ResolveFirstExistingPath(const std::vector<fs::path>& candidates)
{
    for (fs::path candidate : candidates) {
        if (candidate.empty()) continue;
        candidate.make_preferred();
        if (fs::is_regular_file(candidate)) return candidate;
    }
    return {};
}

fs::path AppendPath(fs::path base, const fs::path& child)
{
    base /= child;
    return base;
}

fs::path ResolveManagedBTCHeaderBinaryPath(
    const fs::path& exec_path, const fs::path& datadir_base,
    const std::string& filename)
{
    const std::string configured{gArgs.GetArg("-btcheaderbinary", "")};
    if (!configured.empty()) {
        const fs::path path{fs::PathFromString(configured)};
        if (fs::is_regular_file(path)) return path;
        LogPrintf("Configured -btcheaderbinary not found: %s\n",
                  fs::PathToString(path));
        return {};
    }
    const fs::path name{fs::PathFromString(filename)};
    return ResolveFirstExistingPath({
        AppendPath(exec_path / "../Resources" / "btcheadernode" / "bin", name),
        AppendPath(exec_path / "bin" / "btcheadernode" / "bin", name),
        AppendPath(exec_path / "btcheadernode" / "bin", name),
        AppendPath(exec_path / "../Resources", name),
        AppendPath(exec_path, name),
        AppendPath(exec_path / "daemon", name),
        AppendPath(datadir_base / "btcheadernode" / "bin", name),
#ifndef WIN32
        AppendPath(fs::PathFromString("/usr/local/bin"), name),
        AppendPath(fs::PathFromString("/usr/bin"), name),
#endif
    });
}

fs::path ResolveManagedBTCHeaderCliPath(
    const fs::path& bitcoind_path, const fs::path& exec_path,
    const fs::path& datadir_base, const std::string& filename)
{
    const std::string configured{gArgs.GetArg("-btcheaderclibinary", "")};
    if (!configured.empty()) {
        const fs::path path{fs::PathFromString(configured)};
        if (fs::is_regular_file(path)) return path;
        LogPrintf("Configured -btcheaderclibinary not found: %s\n",
                  fs::PathToString(path));
        return {};
    }
    const fs::path name{fs::PathFromString(filename)};
    return ResolveFirstExistingPath({
        AppendPath(bitcoind_path.parent_path(), name),
        AppendPath(exec_path / "../Resources" / "btcheadernode" / "bin", name),
        AppendPath(exec_path / "bin" / "btcheadernode" / "bin", name),
        AppendPath(exec_path / "btcheadernode" / "bin", name),
        AppendPath(exec_path / "../Resources", name),
        AppendPath(exec_path, name),
        AppendPath(exec_path / "daemon", name),
        AppendPath(datadir_base / "btcheadernode" / "bin", name),
#ifndef WIN32
        AppendPath(fs::PathFromString("/usr/local/bin"), name),
        AppendPath(fs::PathFromString("/usr/bin"), name),
#endif
    });
}

bool IsUnsafeManagedBTCHeaderDataDir(const fs::path& data_dir,
                                     const fs::path& syscoin_data_dir)
{
    try {
        // SYSCOIN: Resolve all existing symlink components before doing ancestry and
        // equivalence checks. The caller repeats this after mkdir and passes
        // the resolved path to both daemon and CLI, so an alias cannot turn a
        // dedicated child datadir into the Syscoin datadir or filesystem root.
        const fs::path child{
            fs::weakly_canonical(fs::absolute(data_dir))};
        const fs::path syscoin{
            fs::weakly_canonical(fs::absolute(syscoin_data_dir))};
        if (child.empty() || child == child.root_path() || child == syscoin) {
            return true;
        }
        auto child_it{child.begin()};
        auto syscoin_it{syscoin.begin()};
        while (child_it != child.end() && syscoin_it != syscoin.end() &&
               *child_it == *syscoin_it) {
            ++child_it;
            ++syscoin_it;
        }
        if (child_it == child.end()) return true;
        if ((fs::exists(child) && !fs::is_directory(child)) ||
            !fs::is_directory(syscoin) ||
            (fs::exists(child) && fs::equivalent(child, syscoin))) {
            return true;
        }
    } catch (const fs::filesystem_error&) {
        return true;
    }
    return false;
}

bool IsProtectedBTCHeaderArg(const std::string& arg)
{
    if (arg.empty() || arg.front() != '-') return false;
    const std::size_t name_end{arg.find('=')};
    std::string name{arg.substr(0, name_end)};
    while (!name.empty() && name.front() == '-') name.erase(name.begin());
    if (name.rfind("no", 0) == 0) name.erase(0, 2);
    // SYSCOIN: Headers-only must remain transaction-relay-free even if an
    // operator appends a conflicting child argument after the fixed profile.
    static const std::array<const char*, 13> protected_names{
        "chain", "testnet", "signet", "regtest", "datadir", "port",
        "rpcport", "server", "daemon", "headersonly", "blocksonly", "reindex",
        "uacomment"};
    return std::any_of(protected_names.begin(), protected_names.end(),
                       [&](const char* protected_name) {
                           return name == protected_name;
                       });
}

std::optional<std::vector<std::string>> BuildManagedBTCHeaderNodeArgs(
    const std::vector<std::string>& extra_args,
    const fs::path& binary, const fs::path& data_dir,
    int p2p_port, int rpc_port, bool force_reindex,
    const std::string& owner_comment)
{
    if (extra_args.size() > 64 || owner_comment.empty() ||
        owner_comment.size() > 128 ||
        owner_comment.find_first_not_of(
            "abcdefghijklmnopqrstuvwxyz0123456789_") != std::string::npos) {
        return std::nullopt;
    }
    std::vector<std::string> args{fs::PathToString(binary)};
    for (const std::string& arg : extra_args) {
        if (arg.size() > 4096 || arg.find('\0') != std::string::npos ||
            IsProtectedBTCHeaderArg(arg)) {
            return std::nullopt;
        }
        args.push_back(arg);
    }
    args.emplace_back("-headersonly=1");
    args.emplace_back("-blocksonly=1");
    args.emplace_back("-server=1");
    args.emplace_back("-daemon=0");
    args.emplace_back(strprintf("-datadir=%s", fs::PathToString(data_dir)));
    args.emplace_back(strprintf("-port=%d", p2p_port));
    args.emplace_back(strprintf("-rpcport=%d", rpc_port));
    args.emplace_back("-uacomment=" + owner_comment);
    if (force_reindex) args.emplace_back("-reindex=1");
    AppendBTCHeaderNetworkArg(args);
    return args;
}

// SYSCOIN: The owner record persists the observed Bitcoin tip and wall-clock
// time so a child restart cannot reset the configured no-progress/eclipse window.
constexpr int MANAGED_BTC_HEADER_OWNER_VERSION{1};
constexpr std::size_t MAX_MANAGED_BTC_HEADER_OWNER_FILE{8192};
constexpr std::string_view MANAGED_BTC_HEADER_OWNER_FILENAME{
    ".syscoin-btcheader-owner.json"};
constexpr std::string_view MANAGED_BTC_HEADER_OWNER_PREFIX{
    "syscoinbtcc_"};
constexpr int64_t MANAGED_BTC_HEADER_OWNER_MAX_FUTURE_TIME{300};

struct ManagedBTCHeaderOwnerRecord {
    std::string comment;
    fs::path node_binary;
    fs::path cli_binary;
    std::string chain;
    int p2p_port{0};
    int rpc_port{0};
    int64_t pid{-1};
    int64_t last_tip_height{-1};
    uint256 last_tip_hash;
    int64_t last_progress_time{0};
};

std::optional<ManagedBTCHeaderOwnerRecord> g_managed_btcheader_owner_record
    GUARDED_BY(cs_btcheader);

bool IsValidManagedBTCHeaderOwnerComment(const std::string& comment)
{
    if (comment.size() != MANAGED_BTC_HEADER_OWNER_PREFIX.size() + 64 ||
        comment.compare(0, MANAGED_BTC_HEADER_OWNER_PREFIX.size(),
                        MANAGED_BTC_HEADER_OWNER_PREFIX.data(),
                        MANAGED_BTC_HEADER_OWNER_PREFIX.size()) != 0) {
        return false;
    }
    const std::string token{
        comment.substr(MANAGED_BTC_HEADER_OWNER_PREFIX.size())};
    return IsHex(token) && token.find_first_not_of('0') != std::string::npos;
}

bool ParseOwnerInteger(const UniValue& object, const char* key,
                       int64_t& value)
{
    const UniValue& encoded{object.find_value(key)};
    if (!encoded.isNum()) return false;
    try {
        value = encoded.getInt<int64_t>();
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

bool ReadManagedBTCHeaderOwnerRecord(
    const fs::path& owner_path, const fs::path& expected_node_binary,
    const fs::path& expected_cli_binary, const std::string& expected_chain,
    int expected_p2p_port, int expected_rpc_port,
    ManagedBTCHeaderOwnerRecord& record, std::string& error)
{
    error.clear();
    try {
        if (!fs::exists(owner_path)) {
            error = "owner-record-missing";
            return false;
        }
        if (fs::is_symlink(owner_path) || !fs::is_regular_file(owner_path)) {
            error = "owner-record-not-regular-file";
            return false;
        }
    } catch (const fs::filesystem_error& e) {
        error = strprintf("owner-record-stat-failed:%s", e.what());
        return false;
    }

    const auto [read_ok, contents]{ReadBinaryFile(
        owner_path, MAX_MANAGED_BTC_HEADER_OWNER_FILE + 1)};
    if (!read_ok || contents.size() > MAX_MANAGED_BTC_HEADER_OWNER_FILE) {
        error = "owner-record-read-failed";
        return false;
    }
    UniValue object;
    if (!object.read(contents) || !object.isObject()) {
        error = "owner-record-invalid-json";
        return false;
    }

    int64_t version{0};
    int64_t p2p_port{0};
    int64_t rpc_port{0};
    int64_t pid{-1};
    int64_t last_tip_height{-1};
    int64_t last_progress_time{0};
    const UniValue& comment{object.find_value("comment")};
    const UniValue& node_binary{object.find_value("node_binary")};
    const UniValue& cli_binary{object.find_value("cli_binary")};
    const UniValue& chain{object.find_value("chain")};
    const UniValue& last_tip_hash{object.find_value("last_tip_hash")};
    if (!ParseOwnerInteger(object, "version", version) ||
        version != MANAGED_BTC_HEADER_OWNER_VERSION ||
        !ParseOwnerInteger(object, "p2p_port", p2p_port) ||
        !ParseOwnerInteger(object, "rpc_port", rpc_port) ||
        !ParseOwnerInteger(object, "pid", pid) ||
        !ParseOwnerInteger(object, "last_tip_height", last_tip_height) ||
        !ParseOwnerInteger(object, "last_progress_time", last_progress_time) ||
        !comment.isStr() || !node_binary.isStr() || !cli_binary.isStr() ||
        !chain.isStr() || !last_tip_hash.isStr() ||
        !IsValidManagedBTCHeaderOwnerComment(comment.get_str()) ||
        p2p_port != expected_p2p_port || rpc_port != expected_rpc_port ||
        (pid != -1 && pid <= 0)) {
        error = "owner-record-invalid-fields";
        return false;
    }

    uint256 parsed_tip_hash;
    if (last_tip_hash.get_str().size() != 64 ||
        !IsHex(last_tip_hash.get_str())) {
        error = "owner-record-invalid-progress";
        return false;
    }
    parsed_tip_hash.SetHex(last_tip_hash.get_str());
    const bool progress_unset{
        last_tip_height == -1 && parsed_tip_hash.IsNull() &&
        last_progress_time == 0};
    const bool progress_set{
        last_tip_height >= 0 && !parsed_tip_hash.IsNull() &&
        last_progress_time > 0 &&
        last_progress_time <=
            GetTime() + MANAGED_BTC_HEADER_OWNER_MAX_FUTURE_TIME};
    if (!progress_unset && !progress_set) {
        error = "owner-record-invalid-progress";
        return false;
    }

    record = ManagedBTCHeaderOwnerRecord{
        comment.get_str(), fs::PathFromString(node_binary.get_str()),
        fs::PathFromString(cli_binary.get_str()), chain.get_str(),
        static_cast<int>(p2p_port), static_cast<int>(rpc_port), pid,
        last_tip_height, parsed_tip_hash, last_progress_time};
    if (record.node_binary != expected_node_binary ||
        record.cli_binary != expected_cli_binary ||
        record.chain != expected_chain) {
        error = "owner-record-config-mismatch";
        return false;
    }
    return true;
}

bool WriteManagedBTCHeaderOwnerRecord(
    const fs::path& owner_path, const ManagedBTCHeaderOwnerRecord& record,
    std::string& error)
{
    error.clear();
    if (!IsValidManagedBTCHeaderOwnerComment(record.comment) ||
        record.node_binary.empty() || record.cli_binary.empty() ||
        record.chain.empty() || record.p2p_port <= 0 ||
        record.rpc_port <= 0 || (record.pid != -1 && record.pid <= 0)) {
        error = "owner-record-invalid-fields";
        return false;
    }
    const bool progress_unset{
        record.last_tip_height == -1 && record.last_tip_hash.IsNull() &&
        record.last_progress_time == 0};
    const bool progress_set{
        record.last_tip_height >= 0 && !record.last_tip_hash.IsNull() &&
        record.last_progress_time > 0 &&
        record.last_progress_time <=
            GetTime() + MANAGED_BTC_HEADER_OWNER_MAX_FUTURE_TIME};
    if (!progress_unset && !progress_set) {
        error = "owner-record-invalid-progress";
        return false;
    }

    UniValue object(UniValue::VOBJ);
    object.pushKV("version", MANAGED_BTC_HEADER_OWNER_VERSION);
    object.pushKV("comment", record.comment);
    object.pushKV("node_binary", fs::PathToString(record.node_binary));
    object.pushKV("cli_binary", fs::PathToString(record.cli_binary));
    object.pushKV("chain", record.chain);
    object.pushKV("p2p_port", record.p2p_port);
    object.pushKV("rpc_port", record.rpc_port);
    object.pushKV("pid", record.pid);
    object.pushKV("last_tip_height", record.last_tip_height);
    object.pushKV("last_tip_hash", record.last_tip_hash.GetHex());
    object.pushKV("last_progress_time", record.last_progress_time);

    const fs::path temporary_path{fs::PathFromString(
        fs::PathToString(owner_path) + ".tmp." + record.comment)};
    if (!WriteBinaryFile(temporary_path, object.write() + "\n") ||
        !RenameOver(temporary_path, owner_path)) {
        try {
            fs::remove(temporary_path);
        } catch (const fs::filesystem_error&) {
        }
        error = "owner-record-write-failed";
        return false;
    }
    return true;
}

void RestoreManagedBTCHeaderProgress(
    const ManagedBTCHeaderOwnerRecord& record)
    EXCLUSIVE_LOCKS_REQUIRED(cs_btcheader)
{
    g_btcheader_last_tip_height = record.last_tip_height;
    g_btcheader_last_tip_hash = record.last_tip_hash;
    g_btcheader_last_progress_time = record.last_progress_time;
}

bool PersistManagedBTCHeaderProgress(int64_t tip_height,
                                     const uint256& tip_hash,
                                     int64_t progress_time,
                                     std::string& error)
    EXCLUSIVE_LOCKS_REQUIRED(cs_btcheader)
{
    if (!g_managed_btcheader_owner_record ||
        g_managed_btcheader_owner_path.empty()) {
        error = "owner-record-runtime-missing";
        return false;
    }
    ManagedBTCHeaderOwnerRecord updated{
        *g_managed_btcheader_owner_record};
    updated.last_tip_height = tip_height;
    updated.last_tip_hash = tip_hash;
    updated.last_progress_time = progress_time;
    if (!WriteManagedBTCHeaderOwnerRecord(
            g_managed_btcheader_owner_path, updated, error)) {
        return false;
    }
    g_managed_btcheader_owner_record = std::move(updated);
    return true;
}

void PersistStoppedManagedBTCHeaderOwner()
    EXCLUSIVE_LOCKS_REQUIRED(cs_btcheader)
{
    if (!g_managed_btcheader_owner_record ||
        g_managed_btcheader_owner_path.empty()) {
        return;
    }
    ManagedBTCHeaderOwnerRecord stopped{
        *g_managed_btcheader_owner_record};
    stopped.pid = -1;
    std::string error;
    if (!WriteManagedBTCHeaderOwnerRecord(
            g_managed_btcheader_owner_path, stopped, error)) {
        // SYSCOIN: The previous record still contains the same authenticated token and
        // progress observation. Its PID is diagnostic only and is never used
        // as process ownership, so retaining it is safer than erasing state.
        LogPrintf("Unable to mark managed Bitcoin header owner stopped: %s\n",
                  error);
        return;
    }
    g_managed_btcheader_owner_record = std::move(stopped);
}

bool VerifyManagedBTCHeaderEndpoint(const std::string& owner_comment,
                                    std::string& error)
{
    if (!IsValidManagedBTCHeaderOwnerComment(owner_comment)) {
        error = "owner-comment-invalid";
        return false;
    }
    UniValue chain_info;
    if (!llmq::pq::RunConfiguredBTCHeaderCommand(
            {"getblockchaininfo"}, chain_info, error) ||
        !chain_info.isObject()) {
        if (error.empty()) error = "managed-chaininfo-invalid";
        return false;
    }
    const UniValue& chain{chain_info.find_value("chain")};
    const UniValue& headers_only{chain_info.find_value("headersonly")};
    if (!chain.isStr() || chain.get_str() != Params().GetChainTypeString() ||
        !headers_only.isBool() || !headers_only.get_bool()) {
        error = "managed-endpoint-not-expected-headers-only-chain";
        return false;
    }

    UniValue network_info;
    if (!llmq::pq::RunConfiguredBTCHeaderCommand(
            {"getnetworkinfo"}, network_info, error) ||
        !network_info.isObject()) {
        if (error.empty()) error = "managed-networkinfo-invalid";
        return false;
    }
    const UniValue& subversion{network_info.find_value("subversion")};
    if (!subversion.isStr() ||
        subversion.get_str().find(owner_comment) == std::string::npos) {
        error = "managed-endpoint-owner-token-mismatch";
        return false;
    }
    error.clear();
    return true;
}

#ifndef WIN32
// SYSCOIN: Distinguish a child we just reaped from a PID that was never ours.
// Only the former authorizes deleting the durable ownership record and
// starting a replacement without first authenticating an orphaned endpoint.
enum class OwnedBTCHeaderChildState : uint8_t {
    MISSING = 0,
    RUNNING,
    EXITED_REAPED,
    NOT_OWNED,
};

OwnedBTCHeaderChildState GetOwnedBTCHeaderChildState(
    std::string* reason = nullptr)
    EXCLUSIVE_LOCKS_REQUIRED(cs_btcheader)
{
    if (btcheaderpid <= 0) {
        if (reason != nullptr) *reason = "pid-missing";
        return OwnedBTCHeaderChildState::MISSING;
    }
    int status{0};
    pid_t result{-1};
    do {
        result = waitpid(btcheaderpid, &status, WNOHANG);
    } while (result == -1 && errno == EINTR);
    if (result == 0) {
        if (reason != nullptr) reason->clear();
        return OwnedBTCHeaderChildState::RUNNING;
    }
    if (result == btcheaderpid) {
        if (reason != nullptr) {
            *reason = strprintf("owned-child-exited(status=%d)", status);
        }
        btcheaderpid = -1;
        return OwnedBTCHeaderChildState::EXITED_REAPED;
    }
    // SYSCOIN: ECHILD means this PID is not ours (for example after a syscoind crash).
    // Never fall back to kill(pid, 0): PID reuse could otherwise make a later
    // Stop or watchdog signal an unrelated process.
    if (reason != nullptr) {
        *reason = strprintf("owned-child-wait-failed(errno=%d)", errno);
    }
    btcheaderpid = -1;
    return OwnedBTCHeaderChildState::NOT_OWNED;
}
#endif

void ClearManagedBTCHeaderRuntime(bool remove_owner_record)
    EXCLUSIVE_LOCKS_REQUIRED(cs_btcheader)
{
    if (remove_owner_record && !g_managed_btcheader_owner_path.empty()) {
        try {
            fs::remove(g_managed_btcheader_owner_path);
        } catch (const fs::filesystem_error& e) {
            LogPrintf("Failed removing managed Bitcoin header ownership "
                      "record %s: %s\n",
                      fs::PathToString(g_managed_btcheader_owner_path),
                      e.what());
        }
    }
    btcheaderpid = -1;
    g_managed_btcheader_adopted = false;
    g_managed_btcheader_owner_token.clear();
    g_managed_btcheader_owner_path.clear();
    g_managed_btcheader_owner_record.reset();
    g_managed_btcheader_rpc_args.clear();
    g_btcheader_startup_time.reset();
}

#ifndef WIN32
bool SpawnDetachedProcessWithStderrLog(const std::vector<std::string>& cmdline, const fs::path& log_path, pid_t& pid_out, std::string& err_out)
{
    pid_out = -1;
    err_out.clear();

    if (cmdline.empty()) {
        err_out = "empty-command";
        return false;
    }

    const int fd = open(fs::PathToString(log_path).c_str(), O_RDWR | O_CREAT | O_APPEND, 0600);
    if (fd == -1) {
        err_out = strprintf("open-log-failed(errno=%d)", errno);
        return false;
    }

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        close(fd);
        err_out = "spawn-file-actions-init-failed";
        return false;
    }

    int action_result = posix_spawn_file_actions_adddup2(&actions, fd, STDERR_FILENO);
    if (action_result == 0) {
        action_result = posix_spawn_file_actions_addclose(&actions, fd);
    }
    if (action_result != 0) {
        posix_spawn_file_actions_destroy(&actions);
        close(fd);
        err_out = strprintf("spawn-file-actions-config-failed(errno=%d)", action_result);
        return false;
    }

    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr) != 0) {
        posix_spawn_file_actions_destroy(&actions);
        close(fd);
        err_out = "spawn-attr-init-failed";
        return false;
    }

    short spawn_flags{0};
#ifdef POSIX_SPAWN_SETSID
    spawn_flags |= POSIX_SPAWN_SETSID;
#endif
    if (spawn_flags != 0) {
        const int flags_result = posix_spawnattr_setflags(&attr, spawn_flags);
        if (flags_result != 0) {
            posix_spawnattr_destroy(&attr);
            posix_spawn_file_actions_destroy(&actions);
            close(fd);
            err_out = strprintf("spawn-attr-setflags-failed(errno=%d)", flags_result);
            return false;
        }
    }

    std::vector<char*> argv;
    argv.reserve(cmdline.size() + 1);
    for (const std::string& arg : cmdline) {
        argv.push_back(const_cast<char*>(arg.c_str()));
    }
    argv.push_back(nullptr);

    pid_t child_pid{-1};
    const int spawn_result = posix_spawn(&child_pid, argv[0], &actions, &attr, argv.data(), ::environ);

    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    close(fd);

    if (spawn_result != 0) {
        err_out = strprintf("spawn-failed(errno=%d)", spawn_result);
        return false;
    }

    pid_out = child_pid;
    return true;
}
#endif
} // namespace

// SYSCOIN: A shared ZMQ address alone does not identify the managed database.
bool node::RequestManagedGethControl(const fs::path& data_dir, bool stop)
{
#ifdef WIN32
    return false;
#else
    const std::string nonce{GetRandHash().GetHex()};
    const fs::path marker{data_dir / "geth" / "geth" / fs::u8path(".syscoin-nevm-owner-" + nonce)};
    const int fd{::open(marker.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)};
    if (fd < 0) {
        LogPrintf("Could not create managed Geth ownership challenge (errno=%d)\n", errno);
        return false;
    }
    ::close(fd);
    struct RemoveMarker {
        const fs::path& path;
        ~RemoveMarker() { std::error_code ec; fs::remove(path, ec); }
    } cleanup{marker};
    bool response{false};
    GetMainSignals().NotifyNEVMComms((stop ? "managed-stop-v1:" : "managed-status-v1:") + nonce, response);
    return response;
#endif
}

bool Chainstate::StartGethNode()
{
    LOCK(cs_geth);

#ifdef WIN32
    LogPrintf("%s: SysGeth management is not supported on WIN32 builds\n", __func__);
    return false;
#else
    LogPrintf("%s: Starting SysGeth\n", __func__);
    fs::path gethFilename = fs::u8path(GetGethFilename());
    std::string binArchitectureTag;
    const fs::path fpathDefault = FindExecPath(binArchitectureTag);

    fs::path binaryURL = fpathDefault / "../Resources" / gethFilename;
    binaryURL = binaryURL.make_preferred();
    // current executable path
    if(!fs::exists(binaryURL)) {
        fs::path binaryURLTmp = binaryURL;
        binaryURL = fpathDefault / gethFilename;
        binaryURL = binaryURL.make_preferred();
        LogPrintf("Could not find sysgeth in %s, trying %s\n", fs::PathToString(binaryURLTmp), fs::PathToString(binaryURL));
        // current executable path + daemon subdirectory (legacy layout)
        if(!fs::exists(binaryURL)) {
            fs::path binaryURLTmp = binaryURL;
            binaryURL = fpathDefault / "daemon" / gethFilename;
            binaryURL = binaryURL.make_preferred();
            LogPrintf("Could not find sysgeth in %s, trying %s\n", fs::PathToString(binaryURLTmp), fs::PathToString(binaryURL));
            // current executable path + bin/[os]
            if(!fs::exists(binaryURL)) {
                fs::path binaryURLTmp = binaryURL;
                binaryURL = fpathDefault / fs::u8path("bin") / fs::u8path(binArchitectureTag) / gethFilename;
                binaryURL = binaryURL.make_preferred();
                LogPrintf("Could not find sysgeth in %s, trying %s\n", fs::PathToString(binaryURLTmp), fs::PathToString(binaryURL));
                // $path
                if(!fs::exists(binaryURL)) {
                    fs::path binaryURLTmp = binaryURL;
                    binaryURL = gethFilename;
                    binaryURL = binaryURL.make_preferred();
                    LogPrintf("Could not find sysgeth in %s, trying %s\n", fs::PathToString(binaryURLTmp), fs::PathToString(binaryURL));
                    // $path + bin/[os]
                    if(!fs::exists(binaryURL)) {
                        fs::path binaryURLTmp = binaryURL;
                        binaryURL = fs::u8path("bin") / fs::u8path(binArchitectureTag) / gethFilename;
                        binaryURL = binaryURL.make_preferred();
                        LogPrintf("Could not find sysgeth in %s, trying %s\n", fs::PathToString(binaryURLTmp), fs::PathToString(binaryURL));
                        // usr/local/bin
                        if(!fs::exists(binaryURL)) {
                            fs::path binaryURLTmp = binaryURL;
                            binaryURL = fs::u8path("/usr/local/bin") / gethFilename;
                            binaryURL = binaryURL.make_preferred();
                            LogPrintf("Could not find sysgeth in %s, trying %s\n", fs::PathToString(binaryURLTmp), fs::PathToString(binaryURL));
                            if(!fs::exists(binaryURL)) {
                                fs::path binaryURLTmp = binaryURL;
                                binaryURL = m_chainman.m_options.datadir_base / gethFilename;
                                binaryURL = binaryURL.make_preferred();
                                LogPrintf("Could not find sysgeth in %s, trying %s\n", fs::PathToString(binaryURLTmp), fs::PathToString(binaryURL));
                            }
                        }
                    }
                }
            }
        }
    }
    if(!fs::exists(binaryURL)) {
        LogPrintf("Could not find sysgeth\n");
        return false;
    }
    // Every managed launch, including RPC restart, must refuse ambiguous old
    // backups. Only a requested reindex clears the reconstructible database.
    const bool reindex = fReindexGeth.load();
    std::string preparation_error;
    bool stop_requested{false};
    const bool prepared = node::PrepareGethDataDirectory(m_chainman.m_options.datadir, reindex, preparation_error, [&] {
        if (m_chainman.m_interrupt) return false;
        LogPrintf("%s: stopping the configured Geth instance before startup\n", __func__);
        stop_requested = true;
        return node::RequestManagedGethControl(m_chainman.m_options.datadir, /*stop=*/true);
    });
#if ENABLE_ZMQ
    // Retire the old REQ socket before launching its replacement, including
    // when the old instance stopped before its acknowledgement arrived.
    if (stop_requested && (!g_zmq_notification_interface || !g_zmq_notification_interface->ResetNEVMConnection())) {
        LogPrintf("%s: failed to reset the NEVM connection after stopping Geth\n", __func__);
        return false;
    }
#endif
    if (!prepared) {
        LogPrintf("%s: %s\n", __func__, preparation_error);
        return false;
    }
    if (m_chainman.m_interrupt) return false;
    const fs::path dataDir = m_chainman.m_options.datadir / "geth";
    const fs::path bootstrap_status_path = dataDir / "geth" / GETH_STATE_BOOTSTRAP_STATUS_FILENAME;
    if (fs::exists(bootstrap_status_path)) {
        fs::remove(bootstrap_status_path);
    }
    std::vector<std::string> vecCmdLineStr = SanitizeGethCmdLine(m_chainman.GethCommandLine(), binaryURL, dataDir);
    const fs::path log = m_chainman.m_options.datadir / "sysgeth.log";
    std::string spawn_error;
    if (!SpawnDetachedProcessWithStderrLog(vecCmdLineStr, log, gethpid, spawn_error)) {
        LogPrintf("%s: Could not start Geth (%s)\n", __func__, spawn_error);
        gethpid = -1;
        return false;
    }
    if(gethpid > 0)
        LogPrintf("%s: Geth Started with pid %d\n", __func__, gethpid);
    if (reindex) fReindexGeth = false;
    return true;
#endif
}

#ifndef WIN32
namespace {
// SYSCOIN: A direct child cannot have its PID reused until we reap it.
// All production calls are serialized under cs_geth.
bool GethChildRunning(pid_t& pid, int wait_options = WNOHANG)
{
    if (pid <= 0) return false;
    int status{0};
    pid_t result;
    do {
        result = waitpid(pid, &status, wait_options);
    } while (result < 0 && errno == EINTR);
    if (result == 0) return true;
    if (result == pid) {
        if (WIFEXITED(status)) LogPrintf("Sysgeth pid %d exited with code %d\n", pid, WEXITSTATUS(status));
        if (WIFSIGNALED(status)) LogPrintf("Sysgeth pid %d exited on signal %d\n", pid, WTERMSIG(status));
        pid = -1;
    } else {
        const int wait_error{errno};
        LogPrintf("Could not verify sysgeth child pid %d (errno=%d)\n", pid, wait_error);
        if (wait_error == ECHILD) pid = -1;
    }
    return false;
}
} // namespace

bool node::StopOwnedGethProcess(pid_t& pid, bool force)
{
    if (!GethChildRunning(pid)) return pid <= 0;
    if (!force) {
        // The Sysgeth signal handler closes the node and flushes pending imports.
        if (::kill(pid, SIGTERM) != 0 && errno != ESRCH) return false;
        const auto deadline{std::chrono::steady_clock::now() + std::chrono::seconds{40}};
        do {
            if (!GethChildRunning(pid)) return pid <= 0;
            UninterruptibleSleep(std::chrono::milliseconds{100});
        } while (std::chrono::steady_clock::now() < deadline);
    }
    if (!GethChildRunning(pid)) return pid <= 0;
    LogPrintf("Forcing owned sysgeth pid %d to stop\n", pid);
    if (::kill(pid, SIGKILL) != 0 && errno != ESRCH) return false;
    GethChildRunning(pid, /*wait_options=*/0);
    return pid <= 0;
}
#endif

bool Chainstate::IsGethNodeRunning()
{
    LOCK(cs_geth);
#ifdef WIN32
    return false;
#else
    return GethChildRunning(gethpid);
#endif
}

bool Chainstate::StopGethNode(bool bOnStart)
{
    LOCK(cs_geth);
#ifdef WIN32
    LogPrintf("%s: SysGeth management is not supported on WIN32 builds\n", __func__);
    return false;
#else
    return node::StopOwnedGethProcess(gethpid, /*force=*/bOnStart);
#endif
}

bool Chainstate::DoGethStartupProcedure() {
    if(m_chainman.m_interrupt) {
        return false;
    }
    LogPrintf("%s: Stopping Geth\n", __func__);
    if (!StopGethNode(true)) return false;
    LogPrintf("%s: Starting Geth\n", __func__);
    if(!StartGethNode()) {
        LogPrintf("%s: Failed to start Geth\n", __func__);
        return false;
    }
    return true;
}

bool Chainstate::RestartBTCHeaderNode(bool force_reindex)
{
    LOCK(cs_btcheader);
    if (!gArgs.GetBoolArg("-btcheadermanaged", DEFAULT_BTC_HEADER_MANAGED)) {
        LogPrintf("%s: managed Bitcoin header node is disabled\n", __func__);
        return false;
    }
    const bool had_runtime{btcheaderpid > 0 || g_managed_btcheader_adopted ||
                           !g_managed_btcheader_owner_token.empty() ||
                           !g_managed_btcheader_rpc_args.empty()};
    if (!StopBTCHeaderNodeInternal(/*bOnStart=*/false) && had_runtime) {
        LogPrintf("%s: authenticated managed Bitcoin header backend did not "
                  "stop; refusing to start or adopt a replacement\n", __func__);
        return false;
    }
    // SYSCOIN: Start/adoption restores the persisted observation. A managed
    // child restart must never grant a fresh no-progress window.
    return StartBTCHeaderNodeInternal(force_reindex);
}

bool Chainstate::StartBTCHeaderNode(bool force_reindex)
{
    LOCK(cs_btcheader);
    return StartBTCHeaderNodeInternal(force_reindex);
}

bool Chainstate::StartBTCHeaderNodeInternal(bool force_reindex)
{
    if (!gArgs.GetBoolArg("-btcheadermanaged", DEFAULT_BTC_HEADER_MANAGED)) {
        LogPrintf("%s: managed Bitcoin header node is disabled\n", __func__);
        return false;
    }
#ifdef WIN32
    LogPrintf("%s: managed Bitcoin header node is unsupported on Windows\n",
              __func__);
    return false;
#else
    // SYSCOIN: The bundled helper is pinned to Bitcoin's standard signet.
    // Syscoin signet deployments can use different challenge parameters, so
    // silently treating that view as authoritative would approve the wrong
    // chain. Require an explicitly configured external backend instead.
    if (Params().GetChainType() == ChainType::SIGNET) {
        LogPrintf("%s: managed Bitcoin header node is unsupported on signet; "
                  "use -btcheadermanaged=0 with an explicit -btcheadercmd\n",
                  __func__);
        return false;
    }

    const OwnedBTCHeaderChildState child_state{
        GetOwnedBTCHeaderChildState()};
    if (child_state == OwnedBTCHeaderChildState::RUNNING) {
        LogPrintf("%s: managed Bitcoin header node is already running (pid=%d)\n",
                  __func__, btcheaderpid);
        return true;
    }
    if (child_state == OwnedBTCHeaderChildState::EXITED_REAPED) {
        // SYSCOIN: The waitpid result proves this was our child and prevents PID reuse
        // until it was reaped, so its ownership record can be retired safely.
        PersistStoppedManagedBTCHeaderOwner();
        ClearManagedBTCHeaderRuntime(/*remove_owner_record=*/false);
    } else if (child_state == OwnedBTCHeaderChildState::NOT_OWNED) {
        // SYSCOIN: Keep the record for authenticated orphan adoption below. Never use
        // the stale numeric PID as proof that signalling is safe.
        btcheaderpid = -1;
    }
    if (g_managed_btcheader_adopted &&
        !g_managed_btcheader_owner_token.empty()) {
        std::string adoption_error;
        if (VerifyManagedBTCHeaderEndpoint(
                g_managed_btcheader_owner_token, adoption_error)) {
            return true;
        }
        LogPrintf("%s: previously adopted Bitcoin header backend is no "
                  "longer ready: %s\n", __func__, adoption_error);
        g_managed_btcheader_adopted = false;
    }

    int p2p_port{0};
    int rpc_port{0};
    if (!ParseManagedBTCHeaderPorts(p2p_port, rpc_port)) return false;

    std::string architecture;
    const fs::path exec_path{FindExecPath(architecture)};
    fs::path node_binary{ResolveManagedBTCHeaderBinaryPath(
        exec_path, m_chainman.m_options.datadir_base,
        GetBTCHeaderNodeFilename())};
    if (node_binary.empty()) {
        LogPrintf("%s: bitcoind not found; set -btcheaderbinary or build the "
                  "pinned btcheadernode helper\n", __func__);
        return false;
    }
    fs::path cli_binary{ResolveManagedBTCHeaderCliPath(
        node_binary, exec_path, m_chainman.m_options.datadir_base,
        GetBTCHeaderCliFilename())};
    if (cli_binary.empty()) {
        LogPrintf("%s: bitcoin-cli not found; set -btcheaderclibinary\n",
                  __func__);
        return false;
    }
    try {
        node_binary = fs::weakly_canonical(fs::absolute(node_binary));
        cli_binary = fs::weakly_canonical(fs::absolute(cli_binary));
    } catch (const fs::filesystem_error& e) {
        LogPrintf("%s: failed to canonicalize managed Bitcoin binaries: %s\n",
                  __func__, e.what());
        return false;
    }

    fs::path data_dir{gArgs.GetPathArg(
        "-btcheaderdatadir", m_chainman.m_options.datadir / "btcheader")};
    if (IsUnsafeManagedBTCHeaderDataDir(data_dir,
                                       m_chainman.m_options.datadir)) {
        LogPrintf("%s: refusing unsafe -btcheaderdatadir=%s\n", __func__,
                  fs::PathToString(data_dir));
        return false;
    }
    try {
        fs::create_directories(data_dir);
        data_dir = fs::weakly_canonical(fs::absolute(data_dir));
    } catch (const fs::filesystem_error& e) {
        LogPrintf("%s: failed to create managed Bitcoin header datadir %s: %s\n",
                  __func__, fs::PathToString(data_dir), e.what());
        return false;
    }
    if (IsUnsafeManagedBTCHeaderDataDir(data_dir,
                                       m_chainman.m_options.datadir)) {
        LogPrintf("%s: managed Bitcoin header datadir became unsafe after "
                  "canonicalization: %s\n", __func__,
                  fs::PathToString(data_dir));
        return false;
    }

    g_managed_btcheader_rpc_args =
        BuildManagedBTCHeaderRPCArgs(cli_binary, data_dir, rpc_port);
    g_managed_btcheader_owner_path = data_dir /
        fs::PathFromString(std::string{MANAGED_BTC_HEADER_OWNER_FILENAME});

    ManagedBTCHeaderOwnerRecord owner_record;
    std::string owner_error;
    const bool reusable_owner_record{ReadManagedBTCHeaderOwnerRecord(
        g_managed_btcheader_owner_path, node_binary, cli_binary,
        Params().GetChainTypeString(), p2p_port, rpc_port, owner_record,
        owner_error)};
    if (reusable_owner_record) {
        g_managed_btcheader_owner_token = owner_record.comment;
        g_managed_btcheader_owner_record = owner_record;
        RestoreManagedBTCHeaderProgress(owner_record);
        std::string adoption_error;
        if (VerifyManagedBTCHeaderEndpoint(owner_record.comment,
                                           adoption_error)) {
            g_managed_btcheader_adopted = true;
            btcheaderpid = -1;
            LogPrintf("%s: adopted the authenticated orphaned managed "
                      "Bitcoin headers-only backend (recorded pid=%d)\n",
                      __func__, owner_record.pid);
            return true;
        }
        LogPrintf("%s: ownership record found but its backend is not ready "
                  "for adoption: %s\n", __func__, adoption_error);
    } else if (owner_error != "owner-record-missing") {
        LogPrintf("%s: existing ownership record is unusable: %s\n",
                  __func__, owner_error);
        // SYSCOIN: Never overwrite a corrupt progress/ownership record and
        // grant a fresh eclipse window. Operators must resolve the dedicated
        // backend state explicitly.
        ClearManagedBTCHeaderRuntime(/*remove_owner_record=*/false);
        return false;
    }

    if (!reusable_owner_record) {
        owner_record = ManagedBTCHeaderOwnerRecord{
            std::string{MANAGED_BTC_HEADER_OWNER_PREFIX} +
                GetRandHash().GetHex(),
            node_binary, cli_binary, Params().GetChainTypeString(),
            p2p_port, rpc_port, -1, g_btcheader_last_tip_height,
            g_btcheader_last_tip_hash, g_btcheader_last_progress_time};
        if (!WriteManagedBTCHeaderOwnerRecord(
                g_managed_btcheader_owner_path, owner_record,
                owner_error)) {
            LogPrintf("%s: cannot persist managed Bitcoin header ownership "
                      "record before spawn: %s\n", __func__, owner_error);
            ClearManagedBTCHeaderRuntime(/*remove_owner_record=*/false);
            return false;
        }
    }
    g_managed_btcheader_owner_token = owner_record.comment;
    g_managed_btcheader_owner_record = owner_record;
    g_managed_btcheader_adopted = false;

    const auto child_args{BuildManagedBTCHeaderNodeArgs(
        gArgs.GetArgs("-btcheadercommandline"), node_binary, data_dir,
        p2p_port, rpc_port, force_reindex, owner_record.comment)};
    if (!child_args) {
        LogPrintf("%s: invalid or protected -btcheadercommandline argument\n",
                  __func__);
        ClearManagedBTCHeaderRuntime(/*remove_owner_record=*/false);
        return false;
    }

    // SYSCOIN: If a backend with this dedicated datadir survived a syscoind crash, it
    // was adopted above only after the RPC cookie, chain, headers-only flag,
    // and random user-agent token all matched. We never signal the recorded
    // PID; if adoption failed, a new child must acquire the datadir lock and
    // ports itself.

    const fs::path log_path{m_chainman.m_options.datadir /
                            "btcheadernode.log"};
    std::string spawn_error;
    if (!SpawnDetachedProcessWithStderrLog(
            *child_args, log_path, btcheaderpid, spawn_error)) {
        LogPrintf("%s: failed to start managed Bitcoin header node: %s\n",
                  __func__, spawn_error);
        ClearManagedBTCHeaderRuntime(/*remove_owner_record=*/false);
        return false;
    }

    owner_record.pid = btcheaderpid;
    if (!WriteManagedBTCHeaderOwnerRecord(
            g_managed_btcheader_owner_path, owner_record, owner_error)) {
        // SYSCOIN: The pre-spawn record already binds the random child token, so crash
        // recovery remains authenticated even if this informational PID
        // update cannot be committed.
        LogPrintf("%s: warning: could not update ownership record PID: %s\n",
                  __func__, owner_error);
    } else {
        g_managed_btcheader_owner_record = owner_record;
    }

    LogPrintf("%s: managed Bitcoin header node started (pid=%d reindex=%d)\n",
              __func__, btcheaderpid, force_reindex);
    for (int i = 0; i < 15; ++i) {
        int status{0};
        const pid_t result{waitpid(btcheaderpid, &status, WNOHANG)};
        if (result == btcheaderpid || result == -1) {
            LogPrintf("%s: managed Bitcoin header node exited during startup "
                      "(status=%d errno=%d)\n",
                      __func__, status, errno);
            if (result == btcheaderpid) {
                PersistStoppedManagedBTCHeaderOwner();
            }
            ClearManagedBTCHeaderRuntime(/*remove_owner_record=*/false);
            return false;
        }
        UninterruptibleSleep(std::chrono::milliseconds{200});
    }
    return true;
#endif
}

bool Chainstate::StopBTCHeaderNode(bool bOnStart)
{
    LOCK(cs_btcheader);
    return StopBTCHeaderNodeInternal(bOnStart);
}

bool Chainstate::StopBTCHeaderNodeInternal(bool bOnStart)
{
    if (!gArgs.GetBoolArg("-btcheadermanaged", DEFAULT_BTC_HEADER_MANAGED)) {
        return false;
    }
#ifdef WIN32
    return false;
#else
    std::string child_reason;
    OwnedBTCHeaderChildState child_state{
        GetOwnedBTCHeaderChildState(&child_reason)};
    if (child_state == OwnedBTCHeaderChildState::EXITED_REAPED) {
        PersistStoppedManagedBTCHeaderOwner();
        ClearManagedBTCHeaderRuntime(/*remove_owner_record=*/false);
        return true;
    }
    bool owned_child{child_state == OwnedBTCHeaderChildState::RUNNING};
    const bool adopted{g_managed_btcheader_adopted};
    if (!owned_child && !adopted) {
        // SYSCOIN: A stale numeric PID is never evidence of ownership. In particular,
        // ECHILD must not fall through to kill(2) after PID reuse.
        ClearManagedBTCHeaderRuntime(/*remove_owner_record=*/false);
        return false;
    }

    bool endpoint_verified{false};
    if (!bOnStart && !g_managed_btcheader_owner_token.empty() &&
        !g_managed_btcheader_rpc_args.empty()) {
        std::string verify_error;
        endpoint_verified = VerifyManagedBTCHeaderEndpoint(
            g_managed_btcheader_owner_token, verify_error);
        if (endpoint_verified) {
            std::string stop_error;
            if (!llmq::pq::RequestManagedBTCHeaderStop(stop_error)) {
                LogPrintf("%s: authenticated bitcoin-cli stop failed: %s\n",
                          __func__, stop_error);
            }
        } else {
            LogPrintf("%s: refusing RPC stop for an unauthenticated managed "
                      "endpoint: %s\n", __func__, verify_error);
        }
    }

    if (adopted) {
        if (!endpoint_verified) {
            // SYSCOIN: An adopted process is not our child. Its recorded PID is only
            // diagnostic and is never signalled.
            return false;
        }
        for (int i{0}; i < 20; ++i) {
            UniValue ignored;
            std::string probe_error;
            if (!llmq::pq::RunConfiguredBTCHeaderCommand(
                    {"getblockchaininfo"}, ignored, probe_error)) {
                PersistStoppedManagedBTCHeaderOwner();
                ClearManagedBTCHeaderRuntime(/*remove_owner_record=*/false);
                return true;
            }
            UninterruptibleSleep(std::chrono::milliseconds{500});
        }
        LogPrintf("%s: authenticated adopted Bitcoin header backend did not "
                  "stop; leaving its ownership record intact\n", __func__);
        return false;
    }

    // SYSCOIN: For a process spawned by this syscoind, waitpid(WNOHANG)==0 is the
    // ownership proof immediately before every signal. An exited but
    // unreaped child also prevents PID reuse, closing the check/signal race.
    if (!endpoint_verified && owned_child) {
        if (kill(btcheaderpid, SIGTERM) != 0 && errno != ESRCH) {
            LogPrintf("%s: SIGTERM failed for owned Bitcoin header pid %d "
                      "(errno=%d)\n", __func__, btcheaderpid, errno);
        }
    }
    for (int i{0}; i < 20 && owned_child; ++i) {
        UninterruptibleSleep(std::chrono::milliseconds{500});
        child_state = GetOwnedBTCHeaderChildState(&child_reason);
        owned_child = child_state == OwnedBTCHeaderChildState::RUNNING;
    }
    if (owned_child &&
        GetOwnedBTCHeaderChildState(&child_reason) ==
            OwnedBTCHeaderChildState::RUNNING) {
        LogPrintf("%s: forcing owned Bitcoin header pid %d to stop\n",
                  __func__, btcheaderpid);
        if (kill(btcheaderpid, SIGKILL) != 0 && errno != ESRCH) {
            LogPrintf("%s: SIGKILL failed for owned pid %d (errno=%d)\n",
                      __func__, btcheaderpid, errno);
            return false;
        }
        int status{0};
        pid_t result{-1};
        do {
            result = waitpid(btcheaderpid, &status, 0);
        } while (result == -1 && errno == EINTR);
        if (result == -1) {
            LogPrintf("%s: waitpid failed after SIGKILL (errno=%d)\n",
                      __func__, errno);
            return false;
        }
        owned_child = false;
    }
    if (owned_child) return false;
    PersistStoppedManagedBTCHeaderOwner();
    ClearManagedBTCHeaderRuntime(/*remove_owner_record=*/false);
    return true;
#endif
}

// SYSCOIN: The watchdog already holds cs_btcheader while it evaluates and
// possibly restarts the backend. Keep the actual probe non-locking to avoid
// recursive public API entry and make the lock contract explicit.
static bool IsManagedBTCHeaderNodeRunningLocked(std::string& reason)
    EXCLUSIVE_LOCKS_REQUIRED(cs_btcheader)
{
    if (!gArgs.GetBoolArg("-btcheadermanaged", DEFAULT_BTC_HEADER_MANAGED)) {
        reason = "managed-disabled";
        return true;
    }
#ifdef WIN32
    reason = "managed-unsupported-win32";
    return false;
#else
    const OwnedBTCHeaderChildState child_state{
        GetOwnedBTCHeaderChildState(&reason)};
    if (child_state == OwnedBTCHeaderChildState::RUNNING) return true;
    if (child_state == OwnedBTCHeaderChildState::EXITED_REAPED) {
        PersistStoppedManagedBTCHeaderOwner();
        ClearManagedBTCHeaderRuntime(/*remove_owner_record=*/false);
        return false;
    }
    if (!g_managed_btcheader_adopted ||
        g_managed_btcheader_owner_token.empty()) {
        return false;
    }
    if (!VerifyManagedBTCHeaderEndpoint(g_managed_btcheader_owner_token,
                                        reason)) {
        reason = "adopted-backend-unhealthy:" + reason;
        return false;
    }
    reason.clear();
    return true;
#endif
}

bool Chainstate::IsManagedBTCHeaderNodeRunning(std::string& reason)
{
    LOCK(cs_btcheader);
    return IsManagedBTCHeaderNodeRunningLocked(reason);
}

// SYSCOIN: These helpers make the watchdog's ownership/health mutations
// statically auditable. Capturing a held mutex in a lambda loses Clang's
// capability proof and previously hid the public-method recursive lock bug.
static bool RecordBTCHeaderHealthFailure(int64_t now,
                                         const std::string& failure,
                                         std::string& reason)
    EXCLUSIVE_LOCKS_REQUIRED(cs_btcheader)
{
    g_btcheader_last_probe_time = now;
    g_btcheader_last_probe_healthy = false;
    g_btcheader_last_probe_reason = failure;
    reason = failure;
    return false;
}

bool Chainstate::RestartBTCHeaderNodeForWatchdog(
    bool recover,
    int64_t now,
    const std::string& cause,
    std::string& reason)
{
    const int64_t cooldown{std::max<int64_t>(
        1, gArgs.GetIntArg("-btcheaderwatchdogrestartcooldown",
                           DEFAULT_BTC_HEADER_WATCHDOG_RESTART_COOLDOWN))};
    if (!recover) return false;
    if (g_btcheader_last_restart_time > 0 &&
        now - g_btcheader_last_restart_time < cooldown) {
        reason = strprintf("btcheader-watchdog-restart-cooldown(%d):%s",
                           cooldown -
                               (now - g_btcheader_last_restart_time),
                           cause);
        return false;
    }

    const int64_t reindex_after{std::max<int64_t>(
        0, gArgs.GetIntArg("-btcheaderwatchdogreindexafter",
                           DEFAULT_BTC_HEADER_WATCHDOG_REINDEX_AFTER))};
    const bool force_reindex{
        reindex_after > 0 && !g_btcheader_reindex_attempted &&
        g_btcheader_restart_failures >= reindex_after};
    if (force_reindex) g_btcheader_reindex_attempted = true;
    g_btcheader_last_restart_time = now;

    // SYSCOIN: Stop either proves waitpid ownership of this process's child or
    // authenticates an adopted orphan through its dedicated RPC cookie,
    // headers-only chain view, and random user-agent token. It never signals a
    // recorded/stale PID.
    const bool had_runtime{
        btcheaderpid > 0 || g_managed_btcheader_adopted ||
        !g_managed_btcheader_owner_token.empty() ||
        !g_managed_btcheader_rpc_args.empty()};
    if (!StopBTCHeaderNodeInternal(/*bOnStart=*/false) && had_runtime) {
        reason = "btcheader-watchdog-authenticated-stop-failed:" + cause;
        return false;
    }
    if (!StartBTCHeaderNodeInternal(force_reindex)) {
        ++g_btcheader_restart_failures;
        reason = strprintf(
            "btcheader-watchdog-restart-failed(reindex=%d failures=%d):%s",
            force_reindex, g_btcheader_restart_failures, cause);
        return false;
    }
    g_btcheader_startup_time = GetTime();
    LogPrintf("Bitcoin header watchdog restarted managed child "
              "(reindex=%d reason=%s)\n", force_reindex, cause);
    return true;
}

bool Chainstate::CheckBTCHeaderNodeHealth(bool recover, std::string& reason)
{
    LOCK(cs_btcheader);
    reason.clear();
    const int64_t now{GetTime()};
    const bool managed{
        gArgs.GetBoolArg("-btcheadermanaged", DEFAULT_BTC_HEADER_MANAGED)};
    recover = recover && managed &&
              gArgs.GetBoolArg("-btcheaderwatchdog",
                               DEFAULT_BTC_HEADER_WATCHDOG);

    const auto probe = [&](UniValue& chain_info,
                           std::string& probe_error) {
        return llmq::pq::RunConfiguredBTCHeaderCommand(
                   {"getblockchaininfo"}, chain_info, probe_error) &&
               chain_info.isObject();
    };

    bool restarted{false};
    if (managed) {
        std::string process_reason;
        if (!IsManagedBTCHeaderNodeRunningLocked(process_reason)) {
            if (!RestartBTCHeaderNodeForWatchdog(
                    recover, now, "process-not-running:" + process_reason,
                    reason)) {
                return RecordBTCHeaderHealthFailure(
                    now, reason.empty() ? process_reason : reason, reason);
            }
            restarted = true;
        }
    }

    UniValue chain_info;
    std::string probe_error;
    if (!probe(chain_info, probe_error)) {
        if (!restarted && g_btcheader_startup_time) {
            const int64_t startup_age{GetTime() - *g_btcheader_startup_time};
            if (startup_age < 0) {
                return RecordBTCHeaderHealthFailure(
                    now, "btcheader-startup-clock-regressed", reason);
            }
            const int64_t startup_grace{std::max<int64_t>(
                0, gArgs.GetIntArg("-btcheaderwatchdogstartupgrace",
                                   DEFAULT_BTC_HEADER_WATCHDOG_STARTUP_GRACE))};
            if (startup_age < startup_grace) {
                // SYSCOIN: A live replacement may still be initializing RPC.
                // Keep policy fail-closed without resetting its startup budget
                // or the durable header-progress clock on each failed probe.
                return RecordBTCHeaderHealthFailure(
                    now, "btcheader-watchdog-startup-pending:" + probe_error,
                    reason);
            }
        }
        if (!restarted && !RestartBTCHeaderNodeForWatchdog(
                recover, now, "rpc-unreachable:" + probe_error, reason)) {
            return RecordBTCHeaderHealthFailure(
                now, reason.empty() ? probe_error : reason, reason);
        }
        // SYSCOIN: Both restart paths must probe the new child before another
        // restart can be considered. A new process can need a short interval
        // to publish its RPC cookie and bind the endpoint. Keep the scheduler
        // bounded while permitting recovery from a transient crash.
        for (int attempt{0}; attempt < 10; ++attempt) {
            UninterruptibleSleep(std::chrono::milliseconds{200});
            probe_error.clear();
            if (probe(chain_info, probe_error)) break;
        }
        if (!chain_info.isObject()) {
            ++g_btcheader_restart_failures;
            return RecordBTCHeaderHealthFailure(
                now,
                "btcheader-watchdog-rpc-unreachable-after-restart:" +
                    probe_error,
                reason);
        }
    }

    const UniValue& ibd_value{chain_info.find_value("initialblockdownload")};
    const UniValue& headers_value{chain_info.find_value("headers")};
    const UniValue& blocks_value{chain_info.find_value("blocks")};
    const UniValue& best_hash_value{chain_info.find_value("bestblockhash")};
    const UniValue& chain_value{chain_info.find_value("chain")};
    const UniValue& headers_only_value{chain_info.find_value("headersonly")};
    if (!ibd_value.isBool() ||
        (!headers_value.isNum() && !blocks_value.isNum()) ||
        !best_hash_value.isStr() || best_hash_value.get_str().size() != 64 ||
        !IsHex(best_hash_value.get_str()) ||
        !chain_value.isStr() ||
        chain_value.get_str() != Params().GetChainTypeString() ||
        (managed && (!headers_only_value.isBool() ||
                     !headers_only_value.get_bool()))) {
        return RecordBTCHeaderHealthFailure(
            now, "btcheader-watchdog-invalid-chaininfo", reason);
    }
    const bool ibd{ibd_value.get_bool()};
    const int64_t tip_height{headers_value.isNum()
                                 ? headers_value.getInt<int64_t>()
                                 : blocks_value.getInt<int64_t>()};
    if (tip_height < 0) {
        return RecordBTCHeaderHealthFailure(
            now, "btcheader-watchdog-negative-tip", reason);
    }
    uint256 tip_hash;
    tip_hash.SetHex(best_hash_value.get_str());
    if (tip_hash.IsNull()) {
        return RecordBTCHeaderHealthFailure(
            now, "btcheader-watchdog-null-tip", reason);
    }
    g_btcheader_startup_time.reset();

    const bool tip_changed{
        g_btcheader_last_progress_time == 0 ||
        tip_height != g_btcheader_last_tip_height ||
        tip_hash != g_btcheader_last_tip_hash};
    if (tip_changed) {
        if (managed) {
            std::string persist_error;
            if (!PersistManagedBTCHeaderProgress(
                    tip_height, tip_hash, now, persist_error)) {
                return RecordBTCHeaderHealthFailure(
                    now,
                    "btcheader-progress-persistence-failed:" +
                        persist_error,
                    reason);
            }
        }
        g_btcheader_last_progress_time = now;
        g_btcheader_last_tip_height = tip_height;
        g_btcheader_last_tip_hash = tip_hash;
    } else if (now < g_btcheader_last_progress_time) {
        return RecordBTCHeaderHealthFailure(
            now, "btcheader-progress-clock-regressed", reason);
    }
    const int64_t stall_timeout{std::max<int64_t>(
        0, gArgs.GetIntArg("-btcheaderwatchdogstalltimeout",
                           DEFAULT_BTC_HEADER_WATCHDOG_STALL_TIMEOUT))};
    if (ibd && stall_timeout > 0 &&
        now - g_btcheader_last_progress_time >= stall_timeout) {
        const std::string stalled{strprintf(
            "ibd-stalled(headers=%d seconds=%d)", tip_height,
            now - g_btcheader_last_progress_time)};
        if (!RestartBTCHeaderNodeForWatchdog(
                recover, now, stalled, reason)) {
            return RecordBTCHeaderHealthFailure(
                now, reason.empty() ? stalled : reason, reason);
        }
        ++g_btcheader_restart_failures;
        return RecordBTCHeaderHealthFailure(
            now, "btcheader-watchdog-restarted-stalled-backend", reason);
    }
    const int64_t maximum_no_progress{std::max<int64_t>(
        0, gArgs.GetIntArg("-btcheadertipmaxnoprogress",
                           DEFAULT_BTC_HEADER_TIP_MAX_NO_PROGRESS))};
    if (!ibd && maximum_no_progress > 0 &&
        now - g_btcheader_last_progress_time >= maximum_no_progress) {
        return RecordBTCHeaderHealthFailure(
            now,
            strprintf(
                "btcheader-tip-no-progress(headers=%d hash=%s seconds=%d)",
                tip_height, tip_hash.ToString(),
                now - g_btcheader_last_progress_time),
            reason);
    }

    g_btcheader_last_probe_time = now;
    g_btcheader_last_probe_healthy = true;
    g_btcheader_last_probe_reason.clear();
    g_btcheader_restart_failures = 0;
    g_btcheader_reindex_attempted = false;
    return true;
}

bool Chainstate::DoBTCHeaderStartupProcedure()
{
    if (m_chainman.m_interrupt) return false;
    if (!gArgs.GetBoolArg("-btcheadermanaged", DEFAULT_BTC_HEADER_MANAGED)) {
        if (gArgs.GetArg("-btcheadercmd", "").empty()) {
            LogPrintf("%s: external mode requires -btcheadercmd\n", __func__);
            return false;
        }
        LogPrintf("%s: using external Bitcoin header backend\n", __func__);
        return true;
    }
    // SYSCOIN: Start authenticates and adopts an exact dedicated orphan left by a
    // previous syscoind crash. It must not issue an unauthenticated stop to
    // whatever happens to occupy the configured RPC port first.
    return StartBTCHeaderNode();
}

void ChainstateManager::MaybeRebalanceCaches()
{
    AssertLockHeld(::cs_main);
    bool ibd_usable = this->IsUsable(m_ibd_chainstate.get());
    bool snapshot_usable = this->IsUsable(m_snapshot_chainstate.get());
    assert(ibd_usable || snapshot_usable);

    if (ibd_usable && !snapshot_usable) {
        // Allocate everything to the IBD chainstate. This will always happen
        // when we are not using a snapshot.
        m_ibd_chainstate->ResizeCoinsCaches(m_total_coinstip_cache, m_total_coinsdb_cache);
    }
    else if (snapshot_usable && !ibd_usable) {
        // If background validation has completed and snapshot is our active chain...
        LogPrintf("[snapshot] allocating all cache to the snapshot chainstate\n");
        // Allocate everything to the snapshot chainstate.
        m_snapshot_chainstate->ResizeCoinsCaches(m_total_coinstip_cache, m_total_coinsdb_cache);
    }
    else if (ibd_usable && snapshot_usable) {
        // If both chainstates exist, determine who needs more cache based on IBD status.
        //
        // Note: shrink caches first so that we don't inadvertently overwhelm available memory.
        // SYSCOIN: PQ authentication may extend public IBD after cache
        // priority must return to background snapshot validation.
        if (!IsBaseBlockSyncComplete()) {
            m_ibd_chainstate->ResizeCoinsCaches(
                m_total_coinstip_cache * 0.05, m_total_coinsdb_cache * 0.05);
            m_snapshot_chainstate->ResizeCoinsCaches(
                m_total_coinstip_cache * 0.95, m_total_coinsdb_cache * 0.95);
        } else {
            m_snapshot_chainstate->ResizeCoinsCaches(
                m_total_coinstip_cache * 0.05, m_total_coinsdb_cache * 0.05);
            m_ibd_chainstate->ResizeCoinsCaches(
                m_total_coinstip_cache * 0.95, m_total_coinsdb_cache * 0.95);
        }
    }
}

void ChainstateManager::ResetChainstates()
{
    m_ibd_chainstate.reset();
    m_snapshot_chainstate.reset();
    m_active_chainstate = nullptr;
    m_poda_repair.reset();
    // SYSCOIN: The reopened block-tree owns any surviving recovery record.
    m_nevm_pending_connect_record.reset();
    m_nevm_pending_connect_durable = false;
    m_nevm_pending_connect_rebuild = false;
    m_blockman.RemovePruneLock(NEVM_PENDING_CONNECT_PRUNE_LOCK);
}

/**
 * Apply default chain params to nullopt members.
 * This helps to avoid coding errors around the accidental use of the compare
 * operators that accept nullopt, thus ignoring the intended default value.
 */
static ChainstateManager::Options&& Flatten(ChainstateManager::Options&& opts)
{
    if (!opts.check_block_index.has_value()) opts.check_block_index = opts.chainparams.DefaultConsistencyChecks();
    if (!opts.minimum_chain_work.has_value()) opts.minimum_chain_work = UintToArith256(opts.chainparams.GetConsensus().nMinimumChainWork);
    if (!opts.assumed_valid_block.has_value()) opts.assumed_valid_block = opts.chainparams.GetConsensus().defaultAssumeValid;
    Assert(opts.adjusted_time_callback);
    return std::move(opts);
}

ChainstateManager::ChainstateManager(const util::SignalInterrupt& interrupt, Options options, node::BlockManager::Options blockman_options)
    : m_interrupt{interrupt},
      m_options{Flatten(std::move(options))},
      m_blockman{interrupt, std::move(blockman_options)}
{
    // SYSCOIN: A network without a PQ finality store has no historical
    // certificate-authentication gate to hold public readiness.
    if (!llmq::MakePQChainLockFinalityStoreConfig(GetConsensus())) {
        m_pq_history_auth_state = PQHistoryAuthState::READY;
    }
}

ChainstateManager::~ChainstateManager()
{
    LOCK(::cs_main);

    m_versionbitscache.Clear();
}
// SYSCOIN
int RPCSerializationFlags()
{
    int flag = 0;
    if (fRPCSerialVersion == 0)
        flag |= SERIALIZE_TRANSACTION_NO_WITNESS;
    return flag;
}
bool ChainstateManager::DetectSnapshotChainstate()
{
    assert(!m_snapshot_chainstate);
    std::optional<fs::path> path = node::FindSnapshotChainstateDir(m_options.datadir);
    if (!path) {
        return false;
    }
    std::optional<uint256> base_blockhash = node::ReadSnapshotBaseBlockhash(*path);
    if (!base_blockhash) {
        return false;
    }
    LogPrintf("[snapshot] detected active snapshot chainstate (%s) - loading\n",
        fs::PathToString(*path));

    this->ActivateExistingSnapshot(*base_blockhash);
    return true;
}

Chainstate& ChainstateManager::ActivateExistingSnapshot(uint256 base_blockhash)
{
    assert(!m_snapshot_chainstate);
    m_snapshot_chainstate =
        std::make_unique<Chainstate>(nullptr, m_blockman, *this, base_blockhash);
    LogPrintf("[snapshot] switching active chainstate to %s\n", m_snapshot_chainstate->ToString());

    // SYSCOIN: upstream assumes m_active_chainstate is always non-null.
    // Mempool is empty at this point because we're still in IBD.
    // Assert(m_active_chainstate->m_mempool->size() == 0);
    Assert(!m_snapshot_chainstate->m_mempool);
    if (m_active_chainstate != nullptr) {
        Assert(m_active_chainstate->m_mempool == nullptr || m_active_chainstate->m_mempool->size() == 0);
        m_snapshot_chainstate->m_mempool = m_active_chainstate->m_mempool;
        m_active_chainstate->m_mempool = nullptr;
    }
    m_active_chainstate = m_snapshot_chainstate.get();
    return *m_snapshot_chainstate;
}

bool IsBIP30Repeat(const CBlockIndex& block_index)
{
    return (block_index.nHeight==91842 && block_index.GetBlockHash() == uint256S("0x00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec")) ||
           (block_index.nHeight==91880 && block_index.GetBlockHash() == uint256S("0x00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721"));
}

bool IsBIP30Unspendable(const CBlockIndex& block_index)
{
    return (block_index.nHeight==91722 && block_index.GetBlockHash() == uint256S("0x00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e")) ||
           (block_index.nHeight==91812 && block_index.GetBlockHash() == uint256S("0x00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f"));
}

static fs::path GetSnapshotCoinsDBPath(Chainstate& cs) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);
    // Should never be called on a non-snapshot chainstate.
    assert(cs.m_from_snapshot_blockhash);
    auto storage_path_maybe = cs.CoinsDB().StoragePath();
    // Should never be called with a non-existent storage path.
    assert(storage_path_maybe);
    return *storage_path_maybe;
}

util::Result<void> Chainstate::InvalidateCoinsDBOnDisk()
{
    fs::path snapshot_datadir = GetSnapshotCoinsDBPath(*this);

    // Coins views no longer usable.
    m_coins_views.reset();

    auto invalid_path = snapshot_datadir + "_INVALID";
    std::string dbpath = fs::PathToString(snapshot_datadir);
    std::string target = fs::PathToString(invalid_path);
    LogPrintf("[snapshot] renaming snapshot datadir %s to %s\n", dbpath, target);

    // The invalid snapshot datadir is simply moved and not deleted because we may
    // want to do forensics later during issue investigation. The user is instructed
    // accordingly in MaybeCompleteSnapshotValidation().
    try {
        fs::rename(snapshot_datadir, invalid_path);
    } catch (const fs::filesystem_error& e) {
        auto src_str = fs::PathToString(snapshot_datadir);
        auto dest_str = fs::PathToString(invalid_path);

        LogPrintf("%s: error renaming file '%s' -> '%s': %s\n",
                __func__, src_str, dest_str, e.what());
        return util::Error{strprintf(_(
            "Rename of '%s' -> '%s' failed. "
            "You should resolve this by manually moving or deleting the invalid "
            "snapshot directory %s, otherwise you will encounter the same error again "
            "on the next startup."),
            src_str, dest_str, src_str)};
    }
    return {};
}

bool ChainstateManager::DeleteSnapshotChainstate()
{
    AssertLockHeld(::cs_main);
    Assert(m_snapshot_chainstate);
    Assert(m_ibd_chainstate);

    fs::path snapshot_datadir = GetSnapshotCoinsDBPath(*m_snapshot_chainstate);
    if (!DeleteCoinsDBFromDisk(snapshot_datadir, /*is_snapshot=*/ true)) {
        LogPrintf("Deletion of %s failed. Please remove it manually to continue reindexing.\n",
                  fs::PathToString(snapshot_datadir));
        return false;
    }
    m_active_chainstate = m_ibd_chainstate.get();
    m_snapshot_chainstate.reset();
    return true;
}

ChainstateRole Chainstate::GetRole() const
{
    if (m_chainman.GetAll().size() <= 1) {
        return ChainstateRole::NORMAL;
    }
    return (this != &m_chainman.ActiveChainstate()) ?
               ChainstateRole::BACKGROUND :
               ChainstateRole::ASSUMEDVALID;
}

const CBlockIndex* ChainstateManager::GetSnapshotBaseBlock() const
{
    return m_active_chainstate ? m_active_chainstate->SnapshotBase() : nullptr;
}

std::optional<int> ChainstateManager::GetSnapshotBaseHeight() const
{
    const CBlockIndex* base = this->GetSnapshotBaseBlock();
    return base ? std::make_optional(base->nHeight) : std::nullopt;
}

bool ChainstateManager::ValidatedSnapshotCleanup()
{
    AssertLockHeld(::cs_main);
    auto get_storage_path = [](auto& chainstate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) -> std::optional<fs::path> {
        if (!(chainstate && chainstate->HasCoinsViews())) {
            return {};
        }
        return chainstate->CoinsDB().StoragePath();
    };
    std::optional<fs::path> ibd_chainstate_path_maybe = get_storage_path(m_ibd_chainstate);
    std::optional<fs::path> snapshot_chainstate_path_maybe = get_storage_path(m_snapshot_chainstate);

    if (!this->IsSnapshotValidated()) {
        // No need to clean up.
        return false;
    }
    // If either path doesn't exist, that means at least one of the chainstates
    // is in-memory, in which case we can't do on-disk cleanup. You'd better be
    // in a unittest!
    if (!ibd_chainstate_path_maybe || !snapshot_chainstate_path_maybe) {
        LogPrintf("[snapshot] snapshot chainstate cleanup cannot happen with "
                  "in-memory chainstates. You are testing, right?\n");
        return false;
    }

    const auto& snapshot_chainstate_path = *snapshot_chainstate_path_maybe;
    const auto& ibd_chainstate_path = *ibd_chainstate_path_maybe;

    // Since we're going to be moving around the underlying leveldb filesystem content
    // for each chainstate, make sure that the chainstates (and their constituent
    // CoinsViews members) have been destructed first.
    //
    // The caller of this method will be responsible for reinitializing chainstates
    // if they want to continue operation.
    this->ResetChainstates();

    // No chainstates should be considered usable.
    assert(this->GetAll().size() == 0);

    LogPrintf("[snapshot] deleting background chainstate directory (now unnecessary) (%s)\n",
              fs::PathToString(ibd_chainstate_path));

    fs::path tmp_old{ibd_chainstate_path + "_todelete"};

    auto rename_failed_abort = [this](
                                   fs::path p_old,
                                   fs::path p_new,
                                   const fs::filesystem_error& err) {
        LogPrintf("%s: error renaming file (%s): %s\n",
                __func__, fs::PathToString(p_old), err.what());
        GetNotifications().fatalError(strprintf(
            "Rename of '%s' -> '%s' failed. "
            "Cannot clean up the background chainstate leveldb directory.",
            fs::PathToString(p_old), fs::PathToString(p_new)));
    };

    try {
        fs::rename(ibd_chainstate_path, tmp_old);
    } catch (const fs::filesystem_error& e) {
        rename_failed_abort(ibd_chainstate_path, tmp_old, e);
        throw;
    }

    LogPrintf("[snapshot] moving snapshot chainstate (%s) to "
              "default chainstate directory (%s)\n",
              fs::PathToString(snapshot_chainstate_path), fs::PathToString(ibd_chainstate_path));

    try {
        fs::rename(snapshot_chainstate_path, ibd_chainstate_path);
    } catch (const fs::filesystem_error& e) {
        rename_failed_abort(snapshot_chainstate_path, ibd_chainstate_path, e);
        throw;
    }

    if (!DeleteCoinsDBFromDisk(tmp_old, /*is_snapshot=*/false)) {
        // No need to FatalError because once the unneeded bg chainstate data is
        // moved, it will not interfere with subsequent initialization.
        LogPrintf("Deletion of %s failed. Please remove it manually, as the "
                  "directory is now unnecessary.\n",
                  fs::PathToString(tmp_old));
    } else {
        LogPrintf("[snapshot] deleted background chainstate directory (%s)\n",
                  fs::PathToString(ibd_chainstate_path));
    }
    return true;
}

Chainstate& ChainstateManager::GetChainstateForIndexing()
{
    // We can't always return `m_ibd_chainstate` because after background validation
    // has completed, `m_snapshot_chainstate == m_active_chainstate`, but it can be
    // indexed.
    return (this->GetAll().size() > 1) ? *m_ibd_chainstate : *m_active_chainstate;
}

std::pair<int, int> ChainstateManager::GetPruneRange(const Chainstate& chainstate, int last_height_can_prune)
{
    if (chainstate.m_chain.Height() <= 0) {
        return {0, 0};
    }
    int prune_start{0};

    if (this->GetAll().size() > 1 && m_snapshot_chainstate.get() == &chainstate) {
        // Leave the blocks in the background IBD chain alone if we're pruning
        // the snapshot chain.
        prune_start = *Assert(GetSnapshotBaseHeight()) + 1;
    }

    int max_prune = std::max<int>(
        0, chainstate.m_chain.Height() - static_cast<int>(MIN_BLOCKS_TO_KEEP));

    // last block to prune is the lesser of (caller-specified height, MIN_BLOCKS_TO_KEEP from the tip)
    //
    // While you might be tempted to prune the background chainstate more
    // aggressively (i.e. fewer MIN_BLOCKS_TO_KEEP), this won't work with index
    // building - specifically blockfilterindex requires undo data, and if
    // we don't maintain this trailing window, we hit indexing failures.
    int prune_end = std::min(last_height_can_prune, max_prune);

    return {prune_start, prune_end};
}
