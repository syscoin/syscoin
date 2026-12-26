// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/blockstorage.h>

#include <chain.h>
#include <clientversion.h>
#include <consensus/validation.h>
#include <dbwrapper.h>
#include <flatfile.h>
#include <hash.h>
#include <kernel/chain.h>
#include <kernel/chainparams.h>
#include <kernel/messagestartchars.h>
#include <logging.h>
#include <pow.h>
#include <reverse_iterator.h>
#include <signet.h>
#include <streams.h>
#include <sync.h>
#include <undo.h>
#include <util/batchpriority.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/signalinterrupt.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <validation.h>
// SYSCOIN
#include <evo/deterministicmns.h>
#include <dsnotificationinterface.h>
#include <walletinitinterface.h>
#include <primitives/block.h>
#include <node/context.h>
#include <services/nevmconsensus.h>
#include <masternode/activemasternode.h>
#include <algorithm>
#include <array> // SYSCOIN: bounded disk write buffer
#include <cstddef> // SYSCOIN: std::byte
#include <map>
#include <limits>
#include <unordered_map>

namespace kernel {
static constexpr uint8_t DB_BLOCK_FILES{'f'};
static constexpr uint8_t DB_BLOCK_INDEX{'b'};
static constexpr uint8_t DB_FLAG{'F'};
static constexpr uint8_t DB_REINDEX_FLAG{'R'};
static constexpr uint8_t DB_LAST_BLOCK{'l'};
// Keys used in previous version that might still be found in the DB:
// BlockTreeDB::DB_TXINDEX_BLOCK{'T'};
// BlockTreeDB::DB_TXINDEX{'t'}
// BlockTreeDB::ReadFlag("txindex")

bool BlockTreeDB::ReadBlockFileInfo(int nFile, CBlockFileInfo& info)
{
    return Read(std::make_pair(DB_BLOCK_FILES, nFile), info);
}

bool BlockTreeDB::WriteReindexing(bool fReindexing)
{
    if (fReindexing) {
        // SYSCOIN: The migration journal can reach replay-ready before block import starts.
        return Write(DB_REINDEX_FLAG, uint8_t{'1'}, /*fSync=*/true);
    } else {
        return Erase(DB_REINDEX_FLAG);
    }
}

void BlockTreeDB::ReadReindexing(bool& fReindexing)
{
    fReindexing = Exists(DB_REINDEX_FLAG);
}

bool BlockTreeDB::ReadLastBlockFile(int& nFile)
{
    return Read(DB_LAST_BLOCK, nFile);
}

bool BlockTreeDB::WriteBatchSync(const std::vector<std::pair<int, const CBlockFileInfo*>>& fileInfo, int nLastFile, const std::vector<const CBlockIndex*>& blockinfo)
{
    AssertLockHeld(::cs_main);
    CDBBatch batch(*this);
    for (const auto& [file, info] : fileInfo) {
        batch.Write(std::make_pair(DB_BLOCK_FILES, file), *info);
    }
    batch.Write(DB_LAST_BLOCK, nLastFile);
    bool publish_poda{false};
    for (const CBlockIndex* bi : blockinfo) {
        batch.Write(std::make_pair(DB_BLOCK_INDEX, bi->GetBlockHash()), CDiskBlockIndex{bi});
        if ((bi->nStatus & (BLOCK_PODA_CARRIER | BLOCK_PODA_UNCHECKED)) == BLOCK_PODA_CARRIER) publish_poda = true;
    }
    // A checked carrier can survive a crash as soon as this batch commits,
    // including direct payload replacements. Persist bytes and their metadata
    // first without advancing the normal pruning clock.
    if (publish_poda && pnevmdatadb &&
        !pnevmdatadb->FlushCacheToDisk(/*nMedianTime=*/0, /*fSync=*/true,
                                      /*allow_legacy_testnet_expiry=*/false)) return false;
    return WriteBatch(batch, true);
}

bool BlockTreeDB::WriteFlag(const std::string& name, bool fValue)
{
    return Write(std::make_pair(DB_FLAG, name), fValue ? uint8_t{'1'} : uint8_t{'0'});
}

bool BlockTreeDB::ReadFlag(const std::string& name, bool& fValue)
{
    uint8_t ch;
    if (!Read(std::make_pair(DB_FLAG, name), ch)) {
        return false;
    }
    fValue = ch == uint8_t{'1'};
    return true;
}

// SYSCOIN BEGIN: Persist the local BLS-to-PQ activation handoff atomically.
namespace {
const std::string DB_PQ_ACTIVATION_HANDOFF{"pq_activation_handoff_v1"};
}

bool BlockTreeDB::HasPQActivationHandoff() const
{
    return Exists(std::make_pair(DB_FLAG, DB_PQ_ACTIVATION_HANDOFF));
}

bool BlockTreeDB::WritePQActivationHandoff(
    const node::PQActivationHandoffRecord& record)
{
    return Write(std::make_pair(DB_FLAG, DB_PQ_ACTIVATION_HANDOFF), record,
                 /*fSync=*/true);
}

bool BlockTreeDB::ReadPQActivationHandoff(
    node::PQActivationHandoffRecord& record)
{
    return Read(std::make_pair(DB_FLAG, DB_PQ_ACTIVATION_HANDOFF), record);
}
// SYSCOIN END: Persist the local BLS-to-PQ activation handoff atomically.

// SYSCOIN: A previous schedule, even a partial one, requires normal binding checks.
namespace {
const std::array<std::string, 2> PRIOR_SHRINCS_KEYS{"regtest-shrincs-payment-height", "regtest-shrincs-owner-height"};
const std::string SHRINCS_PAYMENT_KEY{"shrincs-scheduled-payment-height"};
const std::string SHRINCS_OWNER_KEY{"shrincs-scheduled-owner-height"};
}

bool BlockTreeDB::HasShrincsPreparationMarkers() const
{
    return Exists(SHRINCS_PAYMENT_KEY) || Exists(SHRINCS_OWNER_KEY) ||
           std::any_of(PRIOR_SHRINCS_KEYS.begin(), PRIOR_SHRINCS_KEYS.end(),
                       [this](const auto& key) { return Exists(key); });
}

bool BlockTreeDB::BindShrincsPreparation(int32_t height, const std::function<bool()>& interrupted, bool regtest)
{
    constexpr int32_t disabled{std::numeric_limits<int32_t>::max()};
    // These keys are compatibility markers, not independent settings. An
    // experimental index with different rules must be rebuilt, not relabeled.
    for (const auto& prior_key : PRIOR_SHRINCS_KEYS) {
        if (Exists(prior_key)) {
            int32_t old_height;
            if (!Read(prior_key, old_height) || old_height != disabled) return false;
        }
    }
    const bool payment_saved{Exists(SHRINCS_PAYMENT_KEY)};
    const bool owner_saved{Exists(SHRINCS_OWNER_KEY)};
    int32_t saved_height;
    if (payment_saved && (!Read(SHRINCS_PAYMENT_KEY, saved_height) || saved_height != height)) return false;
    if (owner_saved && (!Read(SHRINCS_OWNER_KEY, saved_height) || saved_height != height)) return false;
    if (payment_saved && owner_saved) return true;

    // Do not add disabled markers to unscheduled public chains: a future
    // release must be able to pin a schedule before its first effective block.
    if (!regtest && height == disabled) return true;

    // An unmarked payment index may have used either rule. Under a stricter
    // profile cached successes matter, and under a weaker one cached failures
    // matter. An unmarked owner index only predates owner-suite support.
    if (!payment_saved || (!owner_saved && height != disabled)) {
        const std::unique_ptr<CDBIterator> cursor{NewIterator()};
        cursor->Seek(std::make_pair(DB_BLOCK_INDEX, uint256{}));
        while (cursor->Valid()) {
            if (interrupted && interrupted()) return false;
            uint8_t type;
            if (!cursor->GetKey(type)) return false;
            if (type != DB_BLOCK_INDEX) break;
            CDiskBlockIndex index;
            if (!cursor->GetValue(index) || index.nHeight >= height || (index.nStatus & BLOCK_FAILED_MASK)) return false;
            cursor->Next();
        }
        cursor->CheckStatus();
    }
    CDBBatch batch{*this};
    if (!payment_saved) batch.Write(SHRINCS_PAYMENT_KEY, height);
    if (!owner_saved) batch.Write(SHRINCS_OWNER_KEY, height);
    return WriteBatch(batch, /*fSync=*/true);
}

bool BlockTreeDB::LoadBlockIndexGuts(const Consensus::Params& consensusParams, std::function<CBlockIndex*(const uint256&)> insertBlockIndex, const util::SignalInterrupt& interrupt)
{
    AssertLockHeld(::cs_main);
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(std::make_pair(DB_BLOCK_INDEX, uint256()));

    // Load m_block_index
    while (pcursor->Valid()) {
        if (interrupt) return false;
        std::pair<uint8_t, uint256> key;
        if (pcursor->GetKey(key) && key.first == DB_BLOCK_INDEX) {
            CDiskBlockIndex diskindex;
            if (pcursor->GetValue(diskindex)) {
                // SYSCOIN: The final payment-audit cursor binds both the
                // logical statement and the exact 801-report witness. A
                // partial local record cannot be reconstructed safely.
                if (diskindex.pqPaymentAuditReceiptCursorLogicalId.IsNull() !=
                    diskindex.pqPaymentAuditReceiptCursorWitnessId.IsNull()) {
                    return error(
                        "%s: incomplete payment-audit block index; restart "
                        "with -reindex",
                        __func__);
                }
                // Construct block index object
                CBlockIndex* pindexNew = insertBlockIndex(diskindex.ConstructBlockHash());
                pindexNew->pprev          = insertBlockIndex(diskindex.hashPrev);
                pindexNew->nHeight        = diskindex.nHeight;
                pindexNew->nFile          = diskindex.nFile;
                pindexNew->nDataPos       = diskindex.nDataPos;
                pindexNew->nUndoPos       = diskindex.nUndoPos;
                pindexNew->nVersion       = diskindex.nVersion;
                pindexNew->hashMerkleRoot = diskindex.hashMerkleRoot;
                pindexNew->nTime          = diskindex.nTime;
                pindexNew->nBits          = diskindex.nBits;
                pindexNew->nNonce         = diskindex.nNonce;
                // SYSCOIN: Restore BTCPREV and the receipt accumulators before
                // ChainLock import or NEVM replay inspects the block index.
                pindexNew->btcpPrevCommitment = diskindex.btcpPrevCommitment;
                pindexNew->pqBTCCReceiptCursorHeight = diskindex.pqBTCCReceiptCursorHeight;
                pindexNew->pqBTCCReceiptCursorSysHash = diskindex.pqBTCCReceiptCursorSysHash;
                pindexNew->pqBTCCReceiptCursorBTCHash = diskindex.pqBTCCReceiptCursorBTCHash;
                pindexNew->pqBTCCReceiptStateHash = diskindex.pqBTCCReceiptStateHash;
                pindexNew->pqBTCCReceiptLatestTargetHeight =
                    diskindex.pqBTCCReceiptLatestTargetHeight;
                pindexNew->pqBTCCReceiptLatestCarrierHeight =
                    diskindex.pqBTCCReceiptLatestCarrierHeight;
                pindexNew->pqBTCCReceiptLogicalId =
                    diskindex.pqBTCCReceiptLogicalId;
                pindexNew->pqPaymentAuditReceiptCursorHeight =
                    diskindex.pqPaymentAuditReceiptCursorHeight;
                pindexNew->pqPaymentAuditReceiptCursorEpoch =
                    diskindex.pqPaymentAuditReceiptCursorEpoch;
                pindexNew->pqPaymentAuditReceiptCursorSealHash =
                    diskindex.pqPaymentAuditReceiptCursorSealHash;
                pindexNew->pqPaymentAuditReceiptCursorLogicalId =
                    diskindex.pqPaymentAuditReceiptCursorLogicalId;
                pindexNew->pqPaymentAuditReceiptCursorWitnessId =
                    diskindex.pqPaymentAuditReceiptCursorWitnessId;
                pindexNew->pqPaymentAuditReceiptStateHash =
                    diskindex.pqPaymentAuditReceiptStateHash;
                pindexNew->pqPaymentProbationStateHash =
                    diskindex.pqPaymentProbationStateHash;
                pindexNew->pqRecoveryRefreshGroup = diskindex.pqRecoveryRefreshGroup;
                pindexNew->pqRecoveryRefreshEntropyBlockHash = diskindex.pqRecoveryRefreshEntropyBlockHash;
                pindexNew->pqRecoveryRefreshParentWorkHash = diskindex.pqRecoveryRefreshParentWorkHash;
                pindexNew->pqRecoveryRefreshCommitmentHash = diskindex.pqRecoveryRefreshCommitmentHash;
                pindexNew->pqRecoveryRefreshWorkValidated = diskindex.pqRecoveryRefreshWorkValidated;
                pindexNew->nStatus        = diskindex.nStatus;
                pindexNew->nTx            = diskindex.nTx;

               /* Syscoin checks the PoW here.  We don't do this because
                   the CDiskBlockIndex does not contain the auxpow.
                   This check isn't important, since the data on disk should
                   already be valid and can be trusted.  */
                /*
                if (!CheckProofOfWork(pindexNew->GetBlockHash(), pindexNew->nBits, consensusParams)) {
                    return error("%s: CheckProofOfWork failed: %s", __func__, pindexNew->ToString());
                }
                */

                pcursor->Next();
            } else {
                return error("%s: failed to read value", __func__);
            }
        } else {
            break;
        }
    }

    return true;
}
} // namespace kernel

namespace node {
std::atomic_bool fReindex(false);

bool CBlockIndexWorkComparator::operator()(const CBlockIndex* pa, const CBlockIndex* pb) const
{
    // First sort by most total work, ...
    if (pa->nChainWork > pb->nChainWork) return false;
    if (pa->nChainWork < pb->nChainWork) return true;

    // ... then by earliest time received, ...
    if (pa->nSequenceId < pb->nSequenceId) return false;
    if (pa->nSequenceId > pb->nSequenceId) return true;

    // Use pointer address as tie breaker (should only happen with blocks
    // loaded from disk, as those all have id 0).
    if (pa < pb) return false;
    if (pa > pb) return true;

    // Identical blocks.
    return false;
}

bool CBlockIndexHeightOnlyComparator::operator()(const CBlockIndex* pa, const CBlockIndex* pb) const
{
    return pa->nHeight < pb->nHeight;
}

std::vector<CBlockIndex*> BlockManager::GetAllBlockIndices()
{
    AssertLockHeld(cs_main);
    std::vector<CBlockIndex*> rv;
    rv.reserve(m_block_index.size());
    for (auto& [_, block_index] : m_block_index) {
        rv.push_back(&block_index);
    }
    return rv;
}

CBlockIndex* BlockManager::LookupBlockIndex(const uint256& hash)
{
    AssertLockHeld(cs_main);
    BlockMap::iterator it = m_block_index.find(hash);
    return it == m_block_index.end() ? nullptr : &it->second;
}

const CBlockIndex* BlockManager::LookupBlockIndex(const uint256& hash) const
{
    AssertLockHeld(cs_main);
    BlockMap::const_iterator it = m_block_index.find(hash);
    return it == m_block_index.end() ? nullptr : &it->second;
}
// SYSCOIN
std::pair<PrevBlockMap::iterator,PrevBlockMap::iterator> BlockManager::LookupBlockIndexPrev(const uint256& hash)
{
    AssertLockHeld(cs_main);
    return m_prev_block_index.equal_range(hash);
}
CBlockIndex* BlockManager::AddToBlockIndex(const CBlockHeader& block, CBlockIndex*& best_header, enum BlockStatus nStatus)
{
    // SYSCOIN
    assert(!(nStatus & BLOCK_FAILED_MASK)); // no failed blocks allowed
    AssertLockHeld(cs_main);

    auto [mi, inserted] = m_block_index.try_emplace(block.GetHash(), block);
    if (!inserted) {
        return &mi->second;
    }
    CBlockIndex* pindexNew = &(*mi).second;

    // We assign the sequence id to blocks only when the full data is available,
    // to avoid miners withholding blocks but broadcasting headers, to get a
    // competitive advantage.
    pindexNew->nSequenceId = 0;

    pindexNew->phashBlock = &((*mi).first);
    BlockMap::iterator miPrev = m_block_index.find(block.hashPrevBlock);
    if (miPrev != m_block_index.end()) {
        pindexNew->pprev = &(*miPrev).second;
        pindexNew->nHeight = pindexNew->pprev->nHeight + 1;
        pindexNew->BuildSkip();
    }
    pindexNew->nTimeMax = (pindexNew->pprev ? std::max(pindexNew->pprev->nTimeMax, pindexNew->nTime) : pindexNew->nTime);
    pindexNew->nChainWork = (pindexNew->pprev ? pindexNew->pprev->nChainWork : 0) + GetBlockProof(*pindexNew);
    // SYSCOIN
    if (nStatus & BLOCK_VALID_MASK) {
        pindexNew->RaiseValidity(BLOCK_VALID_TREE);
        if (best_header == nullptr || best_header->nChainWork < pindexNew->nChainWork) {
            best_header = pindexNew;
        }
    } else {
        pindexNew->RaiseValidity(BLOCK_VALID_TREE); // required validity level
        pindexNew->nStatus |= nStatus;
    }

    m_dirty_blockindex.insert(pindexNew);
    // SYSCOIN track prevBlockHash -> pindex (multimap)
    if (pindexNew->pprev) {
        m_prev_block_index.emplace(pindexNew->pprev->GetBlockHash(), pindexNew);
    }
    return pindexNew;
}

void BlockManager::PruneOneBlockFile(const int fileNumber)
{
    AssertLockHeld(cs_main);
    LOCK(cs_LastBlockFile);

    for (auto& entry : m_block_index) {
        CBlockIndex* pindex = &entry.second;
        if (pindex->nFile == fileNumber) {
            pindex->nStatus &= ~BLOCK_HAVE_DATA;
            pindex->nStatus &= ~BLOCK_HAVE_UNDO;
            pindex->nFile = 0;
            pindex->nDataPos = 0;
            pindex->nUndoPos = 0;
            m_dirty_blockindex.insert(pindex);

            // Prune from m_blocks_unlinked -- any block we prune would have
            // to be downloaded again in order to consider its chain, at which
            // point it would be considered as a candidate for
            // m_blocks_unlinked or setBlockIndexCandidates.
            auto range = m_blocks_unlinked.equal_range(pindex->pprev);
            while (range.first != range.second) {
                std::multimap<CBlockIndex*, CBlockIndex*>::iterator _it = range.first;
                range.first++;
                if (_it->second == pindex) {
                    m_blocks_unlinked.erase(_it);
                }
            }
        }
    }

    m_blockfile_info.at(fileNumber) = CBlockFileInfo{};
    m_dirty_fileinfo.insert(fileNumber);
}

void BlockManager::FindFilesToPruneManual(
    std::set<int>& setFilesToPrune,
    int nManualPruneHeight,
    const Chainstate& chain,
    ChainstateManager& chainman)
{
    assert(IsPruneMode() && nManualPruneHeight > 0);

    LOCK2(cs_main, cs_LastBlockFile);
    if (chain.m_chain.Height() < 0) {
        return;
    }

    const auto [min_block_to_prune, last_block_can_prune] = chainman.GetPruneRange(chain, nManualPruneHeight);

    int count = 0;
    for (int fileNumber = 0; fileNumber < this->MaxBlockfileNum(); fileNumber++) {
        const auto& fileinfo = m_blockfile_info[fileNumber];
        if (fileinfo.nSize == 0 || fileinfo.nHeightLast > (unsigned)last_block_can_prune || fileinfo.nHeightFirst < (unsigned)min_block_to_prune) {
            continue;
        }

        // SYSCOIN BEGIN: Defer Bitcoin's index mutation until coins are durable.
        // PruneOneBlockFile(fileNumber);
        // SYSCOIN END: Defer Bitcoin's index mutation until coins are durable.
        setFilesToPrune.insert(fileNumber);
        count++;
    }
    LogPrintf("[%s] Prune (Manual): prune_height=%d selected %d blk/rev pairs\n",
        chain.GetRole(), last_block_can_prune, count);
}

void BlockManager::FindFilesToPrune(
    std::set<int>& setFilesToPrune,
    int last_prune,
    const Chainstate& chain,
    ChainstateManager& chainman)
{
    LOCK2(cs_main, cs_LastBlockFile);
    // Distribute our -prune budget over all chainstates.
    const auto target = std::max(
        MIN_DISK_SPACE_FOR_BLOCK_FILES, GetPruneTarget() / chainman.GetAll().size());

    if (chain.m_chain.Height() < 0 || target == 0) {
        return;
    }
    if (static_cast<uint64_t>(chain.m_chain.Height()) <= chainman.GetParams().PruneAfterHeight()) {
        return;
    }

    const auto [min_block_to_prune, last_block_can_prune] = chainman.GetPruneRange(chain, last_prune);

    uint64_t nCurrentUsage = CalculateCurrentUsage();
    // We don't check to prune until after we've allocated new space for files
    // So we should leave a buffer under our target to account for another allocation
    // before the next pruning.
    uint64_t nBuffer = BLOCKFILE_CHUNK_SIZE + UNDOFILE_CHUNK_SIZE;
    uint64_t nBytesToPrune;
    int count = 0;

    if (nCurrentUsage + nBuffer >= target) {
        // On a prune event, the chainstate DB is flushed.
        // To avoid excessive prune events negating the benefit of high dbcache
        // values, we should not prune too rapidly.
        // So when pruning in IBD, increase the buffer a bit to avoid a re-prune too soon.
        if (chainman.IsInitialBlockDownload()) {
            // Since this is only relevant during IBD, we use a fixed 10%
            nBuffer += target / 10;
        }

        for (int fileNumber = 0; fileNumber < this->MaxBlockfileNum(); fileNumber++) {
            const auto& fileinfo = m_blockfile_info[fileNumber];
            nBytesToPrune = fileinfo.nSize + fileinfo.nUndoSize;

            if (fileinfo.nSize == 0) {
                continue;
            }

            if (nCurrentUsage + nBuffer < target) { // are we below our target?
                break;
            }

            // don't prune files that could have a block that's not within the allowable
            // prune range for the chain being pruned.
            if (fileinfo.nHeightLast > (unsigned)last_block_can_prune || fileinfo.nHeightFirst < (unsigned)min_block_to_prune) {
                continue;
            }

            // SYSCOIN BEGIN: Defer Bitcoin's index mutation until coins are durable.
            // PruneOneBlockFile(fileNumber);
            // SYSCOIN END: Defer Bitcoin's index mutation until coins are durable.
            // Queue up the files for removal
            setFilesToPrune.insert(fileNumber);
            nCurrentUsage -= nBytesToPrune;
            count++;
        }
    }

    LogPrint(BCLog::PRUNE, "[%s] target=%dMiB actual=%dMiB diff=%dMiB min_height=%d max_prune_height=%d selected %d blk/rev pairs\n",
             chain.GetRole(), target / 1024 / 1024, nCurrentUsage / 1024 / 1024,
             (int64_t(target) - int64_t(nCurrentUsage)) / 1024 / 1024,
             min_block_to_prune, last_block_can_prune, count);
}

void BlockManager::UpdatePruneLock(const std::string& name, const PruneLockInfo& lock_info) {
    AssertLockHeld(::cs_main);
    m_prune_locks[name] = lock_info;
}

// SYSCOIN: A marker refresh may only retain more history. In particular, a
// deep reorg first rewinds every live lock to the fork height; replay metadata
// must not subsequently raise that conservative rollback floor.
int BlockManager::UpdatePruneLockLowerOnly(
    const std::string& name,
    const PruneLockInfo& lock_info)
{
    AssertLockHeld(::cs_main);
    const auto [entry, inserted]{m_prune_locks.try_emplace(name, lock_info)};
    if (!inserted) {
        entry->second.height_first = std::min(
            entry->second.height_first, lock_info.height_first);
    }
    return entry->second.height_first;
}

// SYSCOIN: Erasing is distinct from setting an unbounded height because reorg
// handling deliberately rewinds every live prune lock.
void BlockManager::RemovePruneLock(const std::string& name)
{
    AssertLockHeld(::cs_main);
    m_prune_locks.erase(name);
}

CBlockIndex* BlockManager::InsertBlockIndex(const uint256& hash)
{
    AssertLockHeld(cs_main);

    if (hash.IsNull()) {
        return nullptr;
    }

    const auto [mi, inserted]{m_block_index.try_emplace(hash)};
    CBlockIndex* pindex = &(*mi).second;
    if (inserted) {
        pindex->phashBlock = &((*mi).first);
    }
    return pindex;
}

bool BlockManager::LoadBlockIndex(const std::optional<uint256>& snapshot_blockhash)
{
    if (!m_block_tree_db->LoadBlockIndexGuts(
            GetConsensus(), [this](const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return this->InsertBlockIndex(hash); }, m_interrupt)) {
        return false;
    }

    if (snapshot_blockhash) {
        const std::optional<AssumeutxoData> maybe_au_data = GetParams().AssumeutxoForBlockhash(*snapshot_blockhash);
        if (!maybe_au_data) {
            m_opts.notifications.fatalError(strprintf("Assumeutxo data not found for the given blockhash '%s'.", snapshot_blockhash->ToString()));
            return false;
        }
        const AssumeutxoData& au_data = *Assert(maybe_au_data);
        m_snapshot_height = au_data.height;
        CBlockIndex* base{LookupBlockIndex(*snapshot_blockhash)};

        // Since nChainTx (responsible for estimated progress) isn't persisted
        // to disk, we must bootstrap the value for assumedvalid chainstates
        // from the hardcoded assumeutxo chainparams.
        base->nChainTx = au_data.nChainTx;
        LogPrintf("[snapshot] set nChainTx=%d for %s\n", au_data.nChainTx, snapshot_blockhash->ToString());
    } else {
        // If this isn't called with a snapshot blockhash, make sure the cached snapshot height
        // is null. This is relevant during snapshot completion, when the blockman may be loaded
        // with a height that then needs to be cleared after the snapshot is fully validated.
        m_snapshot_height.reset();
    }

    Assert(m_snapshot_height.has_value() == snapshot_blockhash.has_value());

    // Calculate nChainWork
    std::vector<CBlockIndex*> vSortedByHeight{GetAllBlockIndices()};
    std::sort(vSortedByHeight.begin(), vSortedByHeight.end(),
              CBlockIndexHeightOnlyComparator());

    CBlockIndex* previous_index{nullptr};
    for (CBlockIndex* pindex : vSortedByHeight) {
        if (m_interrupt) return false;
        if (previous_index && pindex->nHeight > previous_index->nHeight + 1) {
            return error("%s: block index is non-contiguous, index of height %d missing", __func__, previous_index->nHeight + 1);
        }
        previous_index = pindex;
        pindex->nChainWork = (pindex->pprev ? pindex->pprev->nChainWork : 0) + GetBlockProof(*pindex);
        pindex->nTimeMax = (pindex->pprev ? std::max(pindex->pprev->nTimeMax, pindex->nTime) : pindex->nTime);

        // We can link the chain of blocks for which we've received transactions at some point, or
        // blocks that are assumed-valid on the basis of snapshot load (see
        // PopulateAndValidateSnapshot()).
        // Pruned nodes may have deleted the block.
        if (pindex->nTx > 0) {
            if (pindex->pprev) {
                if (m_snapshot_height && pindex->nHeight == *m_snapshot_height &&
                        pindex->GetBlockHash() == *snapshot_blockhash) {
                    // Should have been set above; don't disturb it with code below.
                    Assert(pindex->nChainTx > 0);
                } else if (pindex->pprev->nChainTx > 0) {
                    pindex->nChainTx = pindex->pprev->nChainTx + pindex->nTx;
                } else {
                    pindex->nChainTx = 0;
                    m_blocks_unlinked.insert(std::make_pair(pindex->pprev, pindex));
                }
            } else {
                pindex->nChainTx = pindex->nTx;
            }
        }
        if (!(pindex->nStatus & BLOCK_FAILED_MASK) && pindex->pprev && (pindex->pprev->nStatus & BLOCK_FAILED_MASK)) {
            pindex->nStatus |= BLOCK_FAILED_CHILD;
            m_dirty_blockindex.insert(pindex);
        }
        if (!(pindex->nStatus & BLOCK_CONFLICT_CHAINLOCK) && pindex->pprev && (pindex->pprev->nStatus & BLOCK_CONFLICT_CHAINLOCK)) {
            pindex->nStatus |= BLOCK_CONFLICT_CHAINLOCK;
            m_dirty_blockindex.insert(pindex);
        }
        if (pindex->pprev) {
            // SYSCOIN build mapPrevBlockIndex
            m_prev_block_index.emplace(pindex->pprev->GetBlockHash(), pindex);
            pindex->BuildSkip();
        }
    }

    return true;
}

bool BlockManager::WriteBlockIndexDB()
{
    AssertLockHeld(::cs_main);
    // File metadata may name unfinished undo in an older download file.
    // Persist those streams before publishing their positions or forgetting
    // the dirty entries, including across a later process restart.
    if (!m_dirty_fileinfo.empty() && !FlushBlockFilesForDurability()) return false;
    std::vector<std::pair<int, const CBlockFileInfo*>> vFiles;
    vFiles.reserve(m_dirty_fileinfo.size());
    // SYSCOIN BEGIN: Retain dirty file entries while collecting the Bitcoin database batch.
    for (const int file : m_dirty_fileinfo) {
        vFiles.emplace_back(file, &m_blockfile_info[file]);
        // SYSCOIN: Bitcoin erased here; defer clearing until WriteBatchSync succeeds.
        // m_dirty_fileinfo.erase(it++);
    }
    // SYSCOIN END: Retain dirty file entries while collecting the Bitcoin database batch.
    std::vector<const CBlockIndex*> vBlocks;
    vBlocks.reserve(m_dirty_blockindex.size());
    // SYSCOIN BEGIN: Retain dirty block entries while collecting the Bitcoin database batch.
    for (const CBlockIndex* block : m_dirty_blockindex) {
        vBlocks.push_back(block);
        // SYSCOIN: Bitcoin erased here; defer clearing until WriteBatchSync succeeds.
        // m_dirty_blockindex.erase(it++);
    }
    // SYSCOIN END: Retain dirty block entries while collecting the Bitcoin database batch.
    int max_blockfile = WITH_LOCK(cs_LastBlockFile, return this->MaxBlockfileNum());
    if (!m_block_tree_db->WriteBatchSync(vFiles, max_blockfile, vBlocks)) {
        return false;
    }
    // SYSCOIN: A failed batch must remain retryable. This method holds
    // cs_main, so no caller can add new dirty entries between the snapshots
    // above and here.
    m_dirty_fileinfo.clear();
    m_dirty_blockindex.clear();
    return true;
}

bool BlockManager::LoadBlockIndexDB(const std::optional<uint256>& snapshot_blockhash)
{
    if (!LoadBlockIndex(snapshot_blockhash)) {
        return false;
    }
    int max_blockfile_num{0};

    // Load block file info
    m_block_tree_db->ReadLastBlockFile(max_blockfile_num);
    m_blockfile_info.resize(max_blockfile_num + 1);
    LogPrintf("%s: last block file = %i\n", __func__, max_blockfile_num);
    for (int nFile = 0; nFile <= max_blockfile_num; nFile++) {
        m_block_tree_db->ReadBlockFileInfo(nFile, m_blockfile_info[nFile]);
    }
    LogPrintf("%s: last block file info: %s\n", __func__, m_blockfile_info[max_blockfile_num].ToString());
    for (int nFile = max_blockfile_num + 1; true; nFile++) {
        CBlockFileInfo info;
        if (m_block_tree_db->ReadBlockFileInfo(nFile, info)) {
            m_blockfile_info.push_back(info);
        } else {
            break;
        }
    }

    // Check presence of blk files
    LogPrintf("Checking all blk files are present...\n");
    std::set<int> setBlkDataFiles;
    for (const auto& [_, block_index] : m_block_index) {
        if (block_index.nStatus & BLOCK_HAVE_DATA) {
            setBlkDataFiles.insert(block_index.nFile);
        }
    }
    for (std::set<int>::iterator it = setBlkDataFiles.begin(); it != setBlkDataFiles.end(); it++) {
        FlatFilePos pos(*it, 0);
        if (OpenBlockFile(pos, true).IsNull()) {
            return false;
        }
    }

    {
        // Initialize the blockfile cursors.
        LOCK(cs_LastBlockFile);
        for (size_t i = 0; i < m_blockfile_info.size(); ++i) {
            const auto last_height_in_file = m_blockfile_info[i].nHeightLast;
            m_blockfile_cursors[BlockfileTypeForHeight(last_height_in_file)] = {static_cast<int>(i), 0};
        }
    }

    // Check whether we have ever pruned block & undo files
    m_block_tree_db->ReadFlag("prunedblockfiles", m_have_pruned);
    if (m_have_pruned) {
        LogPrintf("LoadBlockIndexDB(): Block files have previously been pruned\n");
    }

    // Check whether we need to continue reindexing
    bool fReindexing = false;
    m_block_tree_db->ReadReindexing(fReindexing);
    if (fReindexing) fReindex = true;

    return true;
}

bool BlockManager::ScanAndUnlinkAlreadyPrunedFiles()
{
    AssertLockHeld(::cs_main);
    int max_blockfile = WITH_LOCK(cs_LastBlockFile, return this->MaxBlockfileNum());
    if (!m_have_pruned) {
        return true;
    }

    std::set<int> block_files_to_prune;
    for (int file_number = 0; file_number < max_blockfile; file_number++) {
        if (m_blockfile_info[file_number].nSize == 0) {
            block_files_to_prune.insert(file_number);
        }
    }

    UnlinkPrunedFiles(block_files_to_prune);
    return true;
}

const CBlockIndex* BlockManager::GetLastCheckpoint(const CCheckpointData& data)
{
    const MapCheckpoints& checkpoints = data.mapCheckpoints;

    for (const MapCheckpoints::value_type& i : reverse_iterate(checkpoints)) {
        const uint256& hash = i.second;
        const CBlockIndex* pindex = LookupBlockIndex(hash);
        if (pindex) {
            return pindex;
        }
    }
    return nullptr;
}

bool BlockManager::IsBlockPruned(const CBlockIndex* pblockindex)
{
    AssertLockHeld(::cs_main);
    return (m_have_pruned && !(pblockindex->nStatus & BLOCK_HAVE_DATA) && pblockindex->nTx > 0);
}

const CBlockIndex* BlockManager::GetFirstStoredBlock(const CBlockIndex& upper_block, const CBlockIndex* lower_block)
{
    AssertLockHeld(::cs_main);
    const CBlockIndex* last_block = &upper_block;
    assert(last_block->nStatus & BLOCK_HAVE_DATA); // 'upper_block' must have data
    while (last_block->pprev && (last_block->pprev->nStatus & BLOCK_HAVE_DATA)) {
        if (lower_block) {
            // Return if we reached the lower_block
            if (last_block == lower_block) return lower_block;
            // if range was surpassed, means that 'lower_block' is not part of the 'upper_block' chain
            // and so far this is not allowed.
            assert(last_block->nHeight >= lower_block->nHeight);
        }
        last_block = last_block->pprev;
    }
    assert(last_block != nullptr);
    return last_block;
}

bool BlockManager::CheckBlockDataAvailability(const CBlockIndex& upper_block, const CBlockIndex& lower_block)
{
    if (!(upper_block.nStatus & BLOCK_HAVE_DATA)) return false;
    return GetFirstStoredBlock(upper_block, &lower_block) == &lower_block;
}

// If we're using -prune with -reindex, then delete block files that will be ignored by the
// reindex.  Since reindexing works by starting at block file 0 and looping until a blockfile
// is missing, do the same here to delete any later block files after a gap.  Also delete all
// rev files since they'll be rewritten by the reindex anyway.  This ensures that m_blockfile_info
// is in sync with what's actually on disk by the time we start downloading, so that pruning
// works correctly.
void BlockManager::CleanupBlockRevFiles() const
{
    std::map<std::string, fs::path> mapBlockFiles;

    // Glob all blk?????.dat and rev?????.dat files from the blocks directory.
    // Remove the rev files immediately and insert the blk file paths into an
    // ordered map keyed by block file index.
    LogPrintf("Removing unusable blk?????.dat and rev?????.dat files for -reindex with -prune\n");
    for (fs::directory_iterator it(m_opts.blocks_dir); it != fs::directory_iterator(); it++) {
        const std::string path = fs::PathToString(it->path().filename());
        if (fs::is_regular_file(*it) &&
            path.length() == 12 &&
            path.substr(8,4) == ".dat")
        {
            if (path.substr(0, 3) == "blk") {
                mapBlockFiles[path.substr(3, 5)] = it->path();
            } else if (path.substr(0, 3) == "rev") {
                remove(it->path());
            }
        }
    }

    // Remove all block files that aren't part of a contiguous set starting at
    // zero by walking the ordered map (keys are block file indices) by
    // keeping a separate counter.  Once we hit a gap (or if 0 doesn't exist)
    // start removing block files.
    int nContigCounter = 0;
    for (const std::pair<const std::string, fs::path>& item : mapBlockFiles) {
        if (LocaleIndependentAtoi<int>(item.first) == nContigCounter) {
            nContigCounter++;
            continue;
        }
        remove(item.second);
    }
}

CBlockFileInfo* BlockManager::GetBlockFileInfo(size_t n)
{
    LOCK(cs_LastBlockFile);

    return &m_blockfile_info.at(n);
}

// SYSCOIN BEGIN: Batch the small writes from the disk codec without retaining an entire block.
template <typename Sink, typename T>
static void WriteDiskPayload(Sink& output, const T& payload)
{
    struct Buffer {
        Sink& sink;
        std::array<std::byte, 4096> data;
        size_t used{0};

        explicit Buffer(Sink& out) : sink{out} {}
        void flush()
        {
            if (used) sink.write(Span{data}.first(used));
            used = 0;
        }
        void write(Span<const std::byte> bytes)
        {
            if (bytes.size() > data.size() - used) flush();
            if (bytes.size() >= data.size()) return sink.write(bytes);
            std::copy(bytes.begin(), bytes.end(), data.begin() + used);
            used += bytes.size();
        }
    } buffer{output};
    OverrideStream{&buffer, output.GetType(), output.GetVersion()} << payload;
    buffer.flush();
}
bool BlockManager::UndoWriteToDisk(const CBlockUndo& blockundo, FlatFilePos& pos, const uint256& hashBlock, uint64_t serialized_size) const
{
    // Open history file to append
    CAutoFile fileout{OpenUndoFile(pos)};
    if (fileout.IsNull()) {
        return error("%s: OpenUndoFile failed", __func__);
    }

    // Write index header
    if (serialized_size > std::numeric_limits<uint32_t>::max()) {
        return error("%s: undo record size exceeds its framing limit", __func__);
    }
    const uint32_t nSize{static_cast<uint32_t>(serialized_size)};
    fileout << GetParams().MessageStart() << nSize;

    // Write undo data
    const int64_t fileOutPos{FileTell64(fileout.Get())};
    if (fileOutPos < 0) {
        return error("%s: ftell failed", __func__);
    }
    pos.nPos = static_cast<uint64_t>(fileOutPos);
    // SYSCOIN: The parent hash seeds the checksum but is not part of the record.
    HashedSourceWriter writer{fileout, fileout.GetType(), fileout.GetVersion()};
    static_cast<HashWriter&>(writer) << hashBlock;
    WriteDiskPayload(writer, blockundo);
    fileout << writer.GetHash();
    // SYSCOIN END: Keep disk framing and hashing outside the payload buffer.

    return true;
}

bool BlockManager::UndoReadFromDisk(CBlockUndo& blockundo, const CBlockIndex& index) const
{
    const FlatFilePos pos{WITH_LOCK(::cs_main, return index.GetUndoPos())};

    if (pos.IsNull()) {
        return error("%s: no undo data available", __func__);
    }

    // Open history file to read
    CAutoFile filein{OpenUndoFile(pos, true)};
    if (filein.IsNull()) {
        return error("%s: OpenUndoFile failed", __func__);
    }

    // Read block
    uint256 hashChecksum;
    HashVerifier verifier{filein}; // Use HashVerifier as reserializing may lose data, c.f. commit d342424301013ec47dc146a4beb49d5c9319d80a
    try {
        verifier << index.pprev->GetBlockHash();
        verifier >> blockundo;
        filein >> hashChecksum;
    } catch (const std::exception& e) {
        return error("%s: Deserialize or I/O error - %s", __func__, e.what());
    }

    // Verify checksum
    if (hashChecksum != verifier.GetHash()) {
        return error("%s: Checksum mismatch", __func__);
    }

    return true;
}

bool BlockManager::FlushUndoFile(int block_file, bool finalize)
{
    FlatFilePos undo_pos_old(block_file, m_blockfile_info[block_file].nUndoSize);
    if (!UndoFileSeq().Flush(undo_pos_old, finalize)) {
        m_opts.notifications.flushError("Flushing undo file to disk failed. This is likely the result of an I/O error.");
        return false;
    }
    return true;
}

bool BlockManager::FlushBlockFile(int blockfile_num, bool fFinalize, bool finalize_undo)
{
    bool success = true;
    LOCK(cs_LastBlockFile);

    if (m_blockfile_info.size() < 1) {
        // Return if we haven't loaded any blockfiles yet. This happens during
        // chainstate init, when we call ChainstateManager::MaybeRebalanceCaches() (which
        // then calls FlushStateToDisk()), resulting in a call to this function before we
        // have populated `m_blockfile_info` via LoadBlockIndexDB().
        return true;
    }
    assert(static_cast<int>(m_blockfile_info.size()) > blockfile_num);

    FlatFilePos block_pos_old(blockfile_num, m_blockfile_info[blockfile_num].nSize);
    if (!BlockFileSeq().Flush(block_pos_old, fFinalize)) {
        m_opts.notifications.flushError("Flushing block file to disk failed. This is likely the result of an I/O error.");
        success = false;
    }
    // we do not always flush the undo file, as the chain tip may be lagging behind the incoming blocks,
    // e.g. during IBD or a sync after a node going offline
    if (!fFinalize || finalize_undo) {
        if (!FlushUndoFile(blockfile_num, finalize_undo)) {
            success = false;
        }
    }
    return success;
}

BlockfileType BlockManager::BlockfileTypeForHeight(int height)
{
    if (!m_snapshot_height) {
        return BlockfileType::NORMAL;
    }
    return (height >= *m_snapshot_height) ? BlockfileType::ASSUMED : BlockfileType::NORMAL;
}

bool BlockManager::FlushChainstateBlockFile(int tip_height)
{
    LOCK(cs_LastBlockFile);
    auto& cursor = m_blockfile_cursors[BlockfileTypeForHeight(tip_height)];
    // If the cursor does not exist, it means an assumeutxo snapshot is loaded,
    // but no blocks past the snapshot height have been written yet, so there
    // is no data associated with the chainstate, and it is safe not to flush.
    if (cursor) {
        return FlushBlockFile(cursor->file_num, /*fFinalize=*/false, /*finalize_undo=*/false);
    }
    // No need to log warnings in this case.
    return true;
}

// SYSCOIN: Recovery markers must fence all streams whose metadata the next
// index batch can publish. Undo writes can still target older files after a
// download cursor advances, including during AssumeUTXO background validation.
bool BlockManager::FlushBlockFilesForDurability()
{
    AssertLockHeld(::cs_main);
    LOCK(cs_LastBlockFile);
    if (m_blockfile_info.empty()) return true;

    std::set<int> files{m_dirty_fileinfo};
    for (const auto& cursor : m_blockfile_cursors) {
        if (cursor) files.insert(cursor->file_num);
    }
    for (const int file : files) {
        const auto& info{m_blockfile_info.at(file)};
        const auto flush = [&](FlatFileSeq sequence, uint64_t size) {
            // Pruning leaves zero-size tombstones in the dirty batch. A
            // not-yet-connected block can also have no undo stream at all.
            if (size == 0) return true;
            const FlatFilePos pos{file, size};
            std::error_code ec;
            const auto path{sequence.FileName(pos)};
            const auto disk_size{fs::file_size(path, ec)};
            // FlatFileSeq::Open can create an absent file. That must not turn
            // missing or truncated recovery evidence into a successful fence.
            if (ec || disk_size < size) {
                m_opts.notifications.flushError("Recovery block or undo file is missing or truncated.");
                return error("%s: incomplete recovery stream %s", __func__, fs::PathToString(path));
            }
            if (!sequence.Flush(pos, /*finalize=*/false)) {
                m_opts.notifications.flushError("Flushing recovery block or undo file to disk failed.");
                return false;
            }
            return true;
        };
        if (!flush(BlockFileSeq(), info.nSize) ||
            !flush(UndoFileSeq(), info.nUndoSize)) return false;
    }
    // Leave dirty index/file metadata intact until WriteBlockIndexDB succeeds.
    return true;
}

uint64_t BlockManager::CalculateCurrentUsage()
{
    LOCK(cs_LastBlockFile);

    uint64_t retval = 0;
    for (const CBlockFileInfo& file : m_blockfile_info) {
        retval += file.nSize + file.nUndoSize;
    }
    return retval;
}

void BlockManager::UnlinkPrunedFiles(const std::set<int>& setFilesToPrune) const
{
    std::error_code ec;
    for (std::set<int>::iterator it = setFilesToPrune.begin(); it != setFilesToPrune.end(); ++it) {
        FlatFilePos pos(*it, 0);
        const bool removed_blockfile{fs::remove(BlockFileSeq().FileName(pos), ec)};
        const bool removed_undofile{fs::remove(UndoFileSeq().FileName(pos), ec)};
        if (removed_blockfile || removed_undofile) {
            LogPrint(BCLog::BLOCKSTORAGE, "Prune: %s deleted blk/rev (%05u)\n", __func__, *it);
        }
    }
}

FlatFileSeq BlockManager::BlockFileSeq() const
{
    return FlatFileSeq(m_opts.blocks_dir, "blk", m_opts.fast_prune ? 0x4000 /* 16kb */ : BLOCKFILE_CHUNK_SIZE);
}

FlatFileSeq BlockManager::UndoFileSeq() const
{
    return FlatFileSeq(m_opts.blocks_dir, "rev", UNDOFILE_CHUNK_SIZE);
}

CAutoFile BlockManager::OpenBlockFile(const FlatFilePos& pos, bool fReadOnly) const
{
    return CAutoFile{BlockFileSeq().Open(pos, fReadOnly), CLIENT_VERSION};
}

/** Open an undo file (rev?????.dat) */
CAutoFile BlockManager::OpenUndoFile(const FlatFilePos& pos, bool fReadOnly) const
{
    return CAutoFile{UndoFileSeq().Open(pos, fReadOnly), CLIENT_VERSION};
}

fs::path BlockManager::GetBlockPosFilename(const FlatFilePos& pos) const
{
    return BlockFileSeq().FileName(pos);
}

bool BlockManager::FindBlockPos(FlatFilePos& pos, uint64_t nAddSize, unsigned int nHeight, uint64_t nTime, bool fKnown)
{
    LOCK(cs_LastBlockFile);
    const auto max_position{static_cast<uint64_t>(std::numeric_limits<int64_t>::max())};
    if (nAddSize > max_position || (fKnown && pos.nPos > max_position - nAddSize)) {
        return error("%s: block file position overflow", __func__);
    }

    const BlockfileType chain_type = BlockfileTypeForHeight(nHeight);

    if (!m_blockfile_cursors[chain_type]) {
        // If a snapshot is loaded during runtime, we may not have initialized this cursor yet.
        assert(chain_type == BlockfileType::ASSUMED);
        const auto new_cursor = BlockfileCursor{this->MaxBlockfileNum() + 1};
        m_blockfile_cursors[chain_type] = new_cursor;
        LogPrint(BCLog::BLOCKSTORAGE, "[%s] initializing blockfile cursor to %s\n", chain_type, new_cursor);
    }
    const int last_blockfile = m_blockfile_cursors[chain_type]->file_num;

    int nFile = fKnown ? pos.nFile : last_blockfile;
    if (static_cast<int>(m_blockfile_info.size()) <= nFile) {
        m_blockfile_info.resize(nFile + 1);
    }

    bool finalize_undo = false;
    if (!fKnown) {
        uint64_t max_blockfile_size{MAX_BLOCKFILE_SIZE};
        // Use smaller blockfiles in test-only -fastprune mode - but avoid
        // the possibility of having a block not fit into the block file.
        if (m_opts.fast_prune) {
            max_blockfile_size = 0x10000; // 64kiB
            if (nAddSize >= max_blockfile_size) {
                // dynamically adjust the blockfile size to be larger than the added size
                max_blockfile_size = nAddSize + 1;
            }
        }
        assert(nAddSize < max_blockfile_size);

        while (m_blockfile_info[nFile].nSize >= max_blockfile_size - nAddSize) {
            // when the undo file is keeping up with the block file, we want to flush it explicitly
            // when it is lagging behind (more blocks arrive than are being connected), we let the
            // undo block write case handle it
            finalize_undo = (static_cast<int>(m_blockfile_info[nFile].nHeightLast) ==
                    Assert(m_blockfile_cursors[chain_type])->undo_height);

            // Try the next unclaimed blockfile number
            nFile = this->MaxBlockfileNum() + 1;
            // Set to increment MaxBlockfileNum() for next iteration
            m_blockfile_cursors[chain_type] = BlockfileCursor{nFile};

            if (static_cast<int>(m_blockfile_info.size()) <= nFile) {
                m_blockfile_info.resize(nFile + 1);
            }
        }
        pos.nFile = nFile;
        pos.nPos = m_blockfile_info[nFile].nSize;
    }

    if (nFile != last_blockfile) {
        if (!fKnown) {
            LogPrint(BCLog::BLOCKSTORAGE, "Leaving block file %i: %s (onto %i) (height %i)\n",
                last_blockfile, m_blockfile_info[last_blockfile].ToString(), nFile, nHeight);
        }

        // Do not propagate the return code. The flush concerns a previous block
        // and undo file that has already been written to. If a flush fails
        // here, and we crash, there is no expected additional block data
        // inconsistency arising from the flush failure here. However, the undo
        // data may be inconsistent after a crash if the flush is called during
        // a reindex. A flush error might also leave some of the data files
        // untrimmed.
        if (!FlushBlockFile(last_blockfile, !fKnown, finalize_undo)) {
            LogPrintLevel(BCLog::BLOCKSTORAGE, BCLog::Level::Warning,
                          "Failed to flush previous block file %05i (finalize=%i, finalize_undo=%i) before opening new block file %05i\n",
                          last_blockfile, !fKnown, finalize_undo, nFile);
        }
        // No undo data yet in the new file, so reset our undo-height tracking.
        m_blockfile_cursors[chain_type] = BlockfileCursor{nFile};
    }

    m_blockfile_info[nFile].AddBlock(nHeight, nTime);
    if (fKnown) {
        m_blockfile_info[nFile].nSize = std::max(pos.nPos + nAddSize, m_blockfile_info[nFile].nSize);
    } else {
        m_blockfile_info[nFile].nSize += nAddSize;
    }

    if (!fKnown) {
        bool out_of_space;
        size_t bytes_allocated = BlockFileSeq().Allocate(pos, nAddSize, out_of_space);
        if (out_of_space) {
            m_opts.notifications.fatalError("Disk space is too low!", _("Disk space is too low!"));
            return false;
        }
        if (bytes_allocated != 0 && IsPruneMode()) {
            m_check_for_pruning = true;
        }
    }

    m_dirty_fileinfo.insert(nFile);
    return true;
}

bool BlockManager::FindUndoPos(BlockValidationState& state, int nFile, FlatFilePos& pos, uint64_t nAddSize)
{
    pos.nFile = nFile;

    LOCK(cs_LastBlockFile);

    const auto max_position{static_cast<uint64_t>(std::numeric_limits<int64_t>::max())};
    if (m_blockfile_info[nFile].nUndoSize > max_position ||
        nAddSize > max_position - m_blockfile_info[nFile].nUndoSize) {
        return FatalError(m_opts.notifications, state, "Undo file position overflow");
    }
    pos.nPos = m_blockfile_info[nFile].nUndoSize;
    m_blockfile_info[nFile].nUndoSize += nAddSize;
    m_dirty_fileinfo.insert(nFile);

    bool out_of_space;
    size_t bytes_allocated = UndoFileSeq().Allocate(pos, nAddSize, out_of_space);
    if (out_of_space) {
        return FatalError(m_opts.notifications, state, "Disk space is too low!", _("Disk space is too low!"));
    }
    if (bytes_allocated != 0 && IsPruneMode()) {
        m_check_for_pruning = true;
    }

    return true;
}

// SYSCOIN: Use the exact payload length reserved by SaveBlockToDisk.
bool BlockManager::WriteBlockToDisk(const CBlock& block, FlatFilePos& pos, uint64_t serialized_size) const
{
    // Open history file to append
    CAutoFile fileout{OpenBlockFile(pos)};
    if (fileout.IsNull()) {
        return error("WriteBlockToDisk: OpenBlockFile failed");
    }

    // SYSCOIN Write index header
    if (serialized_size > std::numeric_limits<uint32_t>::max()) {
        return error("%s: block record size exceeds its framing limit", __func__);
    }
    const uint32_t nSize{static_cast<uint32_t>(serialized_size)};
    fileout << GetParams().MessageStart() << nSize;

    // Write block
    const int64_t fileOutPos{FileTell64(fileout.Get())};
    if (fileOutPos < 0) {
        return error("WriteBlockToDisk: ftell failed");
    }
    pos.nPos = static_cast<uint64_t>(fileOutPos);
    WriteDiskPayload(fileout, block); // SYSCOIN: Coalesce writes without copying large attachments.

    return true;
}

bool BlockManager::WriteUndoDataForBlock(const CBlockUndo& blockundo, BlockValidationState& state, CBlockIndex& block)
{
    AssertLockHeld(::cs_main);
    const BlockfileType type = BlockfileTypeForHeight(block.nHeight);
    auto& cursor = *Assert(WITH_LOCK(cs_LastBlockFile, return m_blockfile_cursors[type]));

    // Write undo information to disk
    if (block.GetUndoPos().IsNull()) {
        FlatFilePos _pos;
        // SYSCOIN: The allocation includes eight framing bytes and the 32-byte checksum.
        const uint64_t undo_size{::GetSerializeSize(blockundo, CLIENT_VERSION)};
        if (!FindUndoPos(state, block.nFile, _pos, undo_size + 40)) {
            return error("ConnectBlock(): FindUndoPos failed");
        }
        if (!UndoWriteToDisk(blockundo, _pos, block.pprev->GetBlockHash(), undo_size)) {
            return FatalError(m_opts.notifications, state, "Failed to write undo data");
        }
        // rev files are written in block height order, whereas blk files are written as blocks come in (often out of order)
        // we want to flush the rev (undo) file once we've written the last block, which is indicated by the last height
        // in the block file info as below; note that this does not catch the case where the undo writes are keeping up
        // with the block writes (usually when a synced up node is getting newly mined blocks) -- this case is caught in
        // the FindBlockPos function
        if (_pos.nFile < cursor.file_num && static_cast<uint32_t>(block.nHeight) == m_blockfile_info[_pos.nFile].nHeightLast) {
            // Do not propagate the return code, a failed flush here should not
            // be an indication for a failed write. If it were propagated here,
            // the caller would assume the undo data not to be written, when in
            // fact it is. Note though, that a failed flush might leave the data
            // file untrimmed.
            if (!FlushUndoFile(_pos.nFile, true)) {
                LogPrintLevel(BCLog::BLOCKSTORAGE, BCLog::Level::Warning, "Failed to flush undo file %05i\n", _pos.nFile);
            }
        } else if (_pos.nFile == cursor.file_num && block.nHeight > cursor.undo_height) {
            cursor.undo_height = block.nHeight;
        }
        // update nUndoPos in block index
        block.nUndoPos = _pos.nPos;
        block.nStatus |= BLOCK_HAVE_UNDO;
        m_dirty_blockindex.insert(&block);
    }

    return true;
}

// SYSCOIN: Factor Bitcoin disk reading into a shared block/AuxPoW-header template.
/* Generic implementation of block reading that can handle
   both a block and its header.  */

// SYSCOIN BEGIN: The in-order reindex scanner already retains this disk record.
template<typename T>
bool BlockManager::ReadBlockOrHeader(T& block, const FlatFilePos& pos, BufferedFile* buffered) const
{
    block.SetNull();
    try {
        if (buffered && buffered->GetType() == SER_DISK && buffered->GetVersion() == CLIENT_VERSION &&
            buffered->SetPos(pos.nPos)) {
            try {
                *buffered >> block;
            } catch (const std::ios_base::failure&) {
                // Retry once without the scan limit for legacy records with a short length prefix.
                return ReadBlockOrHeader(block, pos, nullptr);
            }
        } else {
            CAutoFile filein{OpenBlockFile(pos, true)};
            if (filein.IsNull()) {
                return error("ReadBlockFromDisk: OpenBlockFile failed for %s", pos.ToString());
            }
            filein >> block;
        }
    } catch (const std::exception& e) {
        return error("%s: Deserialize or I/O error - %s at %s", __func__, e.what(), pos.ToString());
    }
    // SYSCOIN END: The same consensus checks run after either read.
    const auto& consensus = GetConsensus();
    // Check the header
    // SYSCOIN: Replace Bitcoin CheckProofOfWork with AuxPoW-aware header validation.
    if (!HasValidProofOfWork({block}, consensus))
        return error("ReadBlockFromDisk: Errors in block header at %s", pos.ToString());

    // Signet only: check block solution
    if (consensus.signet_blocks && !CheckSignetBlockSolution(block, consensus)) {
        return error("ReadBlockFromDisk: Errors in block solution at %s", pos.ToString());
    }

    return true;
}
// SYSCOIN: Adapt the Bitcoin index-based reader to the block/header template.
template<typename T>
bool BlockManager::ReadBlockOrHeader(T& block, const CBlockIndex& pindex) const
{
    const FlatFilePos block_pos{WITH_LOCK(cs_main, return pindex.GetBlockPos())};

    if (!ReadBlockOrHeader(block, block_pos))
        return false;
    if (block.GetHash() != pindex.GetBlockHash())
        return error("ReadBlockFromDisk(CBlock&, CBlockIndex*): GetHash() doesn't match index for %s at %s",
                pindex.ToString(), block_pos.ToString());
    return true;
}

// SYSCOIN BEGIN: Wrap shared disk readers with optional NEVM auxiliary-data loading.
bool BlockManager::ReadBlockFromDisk(CBlock& block, const FlatFilePos& pos, BufferedFile* buffered) const
{
    if (!ReadBlockOrHeader(block, pos, buffered)) return false;
    if (!FillNEVMData(block)) {
        return error("ReadBlockFromDisk(): FillNEVMData() failed for %s", block.GetHash().GetHex());
    }
    return true;
}

bool BlockManager::ReadBlockFromDisk(CBlock& block, const CBlockIndex& index, bool load_auxiliary_data) const
{
    if (!ReadBlockOrHeader(block, index)) return false;
    if (load_auxiliary_data && !FillNEVMData(block)) {
        return error("ReadBlockFromDisk(): FillNEVMData() failed for %s", index.GetBlockHash().GetHex());
    }
    return true;
}
// SYSCOIN END: Wrap shared disk readers with optional NEVM auxiliary-data loading.

bool BlockManager::ReadBlockHeaderFromDisk(CBlockHeader& block, const CBlockIndex* pindex) const
{
    return ReadBlockOrHeader(block, *pindex);
}

bool BlockManager::ReadRawBlockFromDisk(std::vector<uint8_t>& block, const FlatFilePos& pos) const
{
    FlatFilePos hpos = pos;
    hpos.nPos -= 8; // Seek back 8 bytes for meta header
    CAutoFile filein{OpenBlockFile(hpos, true)};
    if (filein.IsNull()) {
        return error("%s: OpenBlockFile failed for %s", __func__, pos.ToString());
    }

    try {
        MessageStartChars blk_start;
        unsigned int blk_size;

        filein >> blk_start >> blk_size;

        if (blk_start != GetParams().MessageStart()) {
            return error("%s: Block magic mismatch for %s: %s versus expected %s", __func__, pos.ToString(),
                         HexStr(blk_start),
                         HexStr(GetParams().MessageStart()));
        }

        if (blk_size > MAX_SIZE) {
            return error("%s: Block data is larger than maximum deserialization size for %s: %s versus %s", __func__, pos.ToString(),
                         blk_size, MAX_SIZE);
        }

        block.resize(blk_size); // Zeroing of memory is intentional here
        filein.read(MakeWritableByteSpan(block));
    } catch (const std::exception& e) {
        return error("%s: Read from block file failed: %s for %s", __func__, e.what(), pos.ToString());
    }

    return true;
}

FlatFilePos BlockManager::SaveBlockToDisk(const CBlock& block, int nHeight, const FlatFilePos* dbp)
{
    // SYSCOIN: A known position already points past the header.
    const uint64_t serialized_size{::GetSerializeSize(block, CLIENT_VERSION, SER_DISK)};
    uint64_t nBlockSize{serialized_size};
    FlatFilePos blockPos;
    const auto position_known {dbp != nullptr};
    if (position_known) {
        blockPos = *dbp;
    } else {
        // when known, blockPos.nPos points at the offset of the block data in the blk file. that already accounts for
        // the serialization header present in the file (the 4 magic message start bytes + the 4 length bytes = 8 bytes = BLOCK_SERIALIZATION_HEADER_SIZE).
        // we add BLOCK_SERIALIZATION_HEADER_SIZE only for new blocks since they will have the serialization header added when written to disk.
        nBlockSize += static_cast<unsigned int>(BLOCK_SERIALIZATION_HEADER_SIZE);
    }
    if (!FindBlockPos(blockPos, nBlockSize, nHeight, block.GetBlockTime(), position_known)) {
        error("%s: FindBlockPos failed", __func__);
        return FlatFilePos();
    }
    if (!position_known) {
        if (!WriteBlockToDisk(block, blockPos, serialized_size)) { // SYSCOIN: Exclude the file header.
            m_opts.notifications.fatalError("Failed to write block");
            return FlatFilePos();
        }
    }
    return blockPos;
}

// SYSCOIN BEGIN: Durable NEVM payload replacement and reindex adoption.
bool BlockManager::ReplaceNEVMBlockData(BlockValidationState& state,
                                       CBlockIndex& index,
                                       Span<const uint8_t> payload)
{
    AssertLockHeld(cs_main);
    if (!(index.nStatus & BLOCK_HAVE_DATA) || !m_block_tree_db) {
        return state.Error("nevm-payload-replacement-storage-unavailable");
    }
    if (payload.empty() || payload.size() > MAX_NEVM_BLOCK_SIZE) {
        return state.Error("nevm-payload-replacement-size");
    }
    try {
        // A selective replacement batch must not publish a newly accepted
        // child before normal flushing has persisted its indexed ancestry.
        if (!m_block_tree_db->Exists(
                std::make_pair(kernel::DB_BLOCK_INDEX, index.GetBlockHash()))) {
            return state.Error("nevm-payload-replacement-index-not-persisted");
        }
        CBlock block;
        if (!ReadBlockFromDisk(block, index, /*load_auxiliary_data=*/false) ||
            !block.IsNEVM()) {
            return state.Error("nevm-payload-replacement-block-unavailable");
        }
        CBlockUndo undo;
        const bool have_undo{(index.nStatus & BLOCK_HAVE_UNDO) != 0};
        if (have_undo && (index.pprev == nullptr || !UndoReadFromDisk(undo, index))) {
            return state.Error("nevm-payload-replacement-undo-unavailable");
        }
        block.vchNEVMBlockData.assign(payload.begin(), payload.end());

        LOCK(cs_LastBlockFile);
        const FlatFilePos pos{SaveBlockToDisk(block, index.nHeight, nullptr)};
        if (pos.IsNull()) return state.Error("nevm-payload-replacement-write-failed");

        CDiskBlockIndex replacement{&index};
        replacement.nFile = pos.nFile;
        replacement.nDataPos = pos.nPos;
        // Block and undo positions share nFile. Moving the block therefore
        // requires copying its undo before either new position is published.
        if (have_undo && pos.nFile != index.nFile) {
            FlatFilePos undo_pos;
            // SYSCOIN: Reuse the size when moving the undo record to the replacement file.
            const uint64_t undo_size{GetSerializeSize(undo, CLIENT_VERSION)};
            if (!FindUndoPos(state, pos.nFile, undo_pos, undo_size + 40) ||
                !UndoWriteToDisk(undo, undo_pos, index.pprev->GetBlockHash(), undo_size)) {
                return state.Error("nevm-payload-replacement-undo-write-failed");
            }
            replacement.nUndoPos = undo_pos.nPos;
        }
        if (!FlushBlockFile(pos.nFile, /*fFinalize=*/false, /*finalize_undo=*/false)) {
            return state.Error("nevm-payload-replacement-flush-failed");
        }
        // Do not publish other dirty indexes, whose backing files may not
        // have been flushed. Retain their dirty entries for the usual flush.
        if (!m_block_tree_db->WriteBatchSync(
                {{pos.nFile, &m_blockfile_info[pos.nFile]}}, MaxBlockfileNum(),
                {&replacement})) {
            return state.Error("nevm-payload-replacement-index-write-failed");
        }
        index.nFile = replacement.nFile;
        index.nDataPos = replacement.nDataPos;
        index.nUndoPos = replacement.nUndoPos;
        m_dirty_blockindex.erase(&index);
        m_dirty_fileinfo.erase(pos.nFile);
        return true;
    } catch (const std::exception& e) {
        return state.Error(strprintf("nevm-payload-replacement-storage-error:%s", e.what()));
    }
}

bool BlockManager::AdoptNEVMBlockDataForReindex(BlockValidationState& state,
                                              CBlockIndex& index,
                                              const CBlock& candidate,
                                              const FlatFilePos& known_pos)
{
    AssertLockHeld(cs_main);
    if (!fReindex || !(index.nStatus & BLOCK_HAVE_DATA) ||
        (index.nStatus & BLOCK_HAVE_UNDO) || known_pos.nFile < 0 ||
        known_pos.nPos < BLOCK_SERIALIZATION_HEADER_SIZE) {
        return state.Error("nevm-payload-reindex-adoption-unavailable");
    }
    if (candidate.vchNEVMBlockData.empty() ||
        candidate.vchNEVMBlockData.size() > MAX_NEVM_BLOCK_SIZE) {
        return state.Error("nevm-payload-reindex-adoption-size");
    }
    try {
        CBlock original;
        if (!ReadBlockFromDisk(original, index, /*load_auxiliary_data=*/false) ||
            !original.IsNEVM()) {
            return state.Error("nevm-payload-reindex-original-unavailable");
        }
        // A shared pure-header hash does not authenticate the mutable AuxPoW
        // wrapper. Compare the entire disk record after changing only payload.
        original.vchNEVMBlockData = candidate.vchNEVMBlockData;
        CDataStream original_bytes{SER_DISK, CLIENT_VERSION};
        CDataStream candidate_bytes{SER_DISK, CLIENT_VERSION};
        original_bytes << original;
        candidate_bytes << candidate;
        if (!std::equal(original_bytes.begin(), original_bytes.end(),
                        candidate_bytes.begin(), candidate_bytes.end())) {
            return state.Error("nevm-payload-reindex-core-block-mismatch");
        }
        const FlatFilePos pos{SaveBlockToDisk(candidate, index.nHeight, &known_pos)};
        if (pos.IsNull()) return state.Error("nevm-payload-reindex-position-failed");
        m_dirty_blockindex.insert(&index);
        index.nFile = pos.nFile;
        index.nDataPos = pos.nPos;
        return true;
    } catch (const std::exception& e) {
        return state.Error(strprintf("nevm-payload-reindex-storage-error:%s", e.what()));
    }
}
// SYSCOIN END: Durable NEVM payload replacement and reindex adoption.

class ImportingNow
{
    std::atomic<bool>& m_importing;

public:
    ImportingNow(std::atomic<bool>& importing) : m_importing{importing}
    {
        assert(m_importing == false);
        m_importing = true;
    }
    ~ImportingNow()
    {
        assert(m_importing == true);
        m_importing = false;
    }
};
// SYSCOIN
void ImportBlocks(ChainstateManager& chainman, std::vector<fs::path> vImportFiles, CDSNotificationInterface* pdsNotificationInterface, std::unique_ptr<CDeterministicMNManager> &deterministicMNManager, std::unique_ptr<CActiveMasternodeManager> &activeMasternodeManager, const WalletInitInterface &g_wallet_init_interface, node::NodeContext& node)
{
    ScheduleBatchPriority();

    {
        ImportingNow imp{chainman.m_blockman.m_importing};
        // SYSCOIN: Retain the starting reindex state through activation handling.
        const bool reindexing{fReindex.load()};

        // -reindex
        // SYSCOIN: Use the retained reindex state while the durable marker remains set.
        if (reindexing) {
            int nFile = 0;
            // Map of disk positions for blocks with unknown parent (only used for reindex);
            // parent hash -> child disk position, multiple children can have the same parent.
            std::multimap<uint256, FlatFilePos> blocks_with_unknown_parent;
            while (true) {
                FlatFilePos pos(nFile, 0);
                if (!fs::exists(chainman.m_blockman.GetBlockPosFilename(pos))) {
                    break; // No block files left to reindex
                }
                CAutoFile file{chainman.m_blockman.OpenBlockFile(pos, true)};
                if (file.IsNull()) {
                    break; // This error is logged in OpenBlockFile
                }
                LogPrintf("Reindexing block file blk%05u.dat...\n", (unsigned int)nFile);
                chainman.LoadExternalBlockFile(file, &pos, &blocks_with_unknown_parent);
                if (chainman.m_interrupt) {
                    LogPrintf("Interrupt requested. Exit %s\n", __func__);
                    return;
                }
                nFile++;
            }
            // SYSCOIN BEGIN: Move Bitcoin reindex completion after best-chain activation handling.
            // WITH_LOCK(::cs_main, chainman.m_blockman.m_block_tree_db->WriteReindexing(false));
            // fReindex = false;
            // LogPrintf("Reindexing finished\n");
            // SYSCOIN END: Move Bitcoin reindex completion after best-chain activation handling.
            // To avoid ending up in a situation without genesis block, re-try initializing (no-op if reindexing worked):
            chainman.ActiveChainstate().LoadGenesisBlock();
        }

        // -loadblock=
        for (const fs::path& path : vImportFiles) {
            CAutoFile file{fsbridge::fopen(path, "rb"), CLIENT_VERSION};
            if (!file.IsNull()) {
                LogPrintf("Importing blocks file %s...\n", fs::PathToString(path));
                chainman.LoadExternalBlockFile(file);
                if (chainman.m_interrupt) {
                    LogPrintf("Interrupt requested. Exit %s\n", __func__);
                    return;
                }
            } else {
                LogPrintf("Warning: Could not open blocks file %s\n", fs::PathToString(path));
            }
        }

        // scan for better chains in the block chain database, that are not yet connected in the active best chain

        // We can't hold cs_main during ActivateBestChain even though we're accessing
        // the chainman unique_ptrs since ABC requires us not to be holding cs_main, so retrieve
        // the relevant pointers before the ABC call.
        for (Chainstate* chainstate : WITH_LOCK(::cs_main, return chainman.GetAll())) {
            BlockValidationState state;
            // SYSCOIN BEGIN: Retry temporary NEVM import failures and honor shutdown after activation.
            const bool activated{chainstate->ActivateBestChainForImport(state)};
            // Interrupted activation can return success after only a prefix.
            if (chainman.m_interrupt) return;
            // SYSCOIN END: Retry temporary NEVM import failures and honor shutdown after activation.
            if (!activated) {
                // SYSCOIN BEGIN: Allow durable NEVM repair to defer best-chain activation after import.
                if (state.IsError() &&
                    state.GetRejectReason() == "nevm-payload-repair-pending" &&
                    WITH_LOCK(::cs_main, return chainman.HasDurableNEVMPayloadRepair())) {
                    // The durable repair marker protects the indexed ancestry
                    // and active coins. Finish the completed import/reindex
                    // scan so LoadingBlocks() releases the peer network needed
                    // to fetch replacement payload bytes.
                    LogPrintf("Best-chain activation deferred while durable NEVM payload repair is pending\n");
                    continue;
                }
                // SYSCOIN END: Allow durable NEVM repair to defer best-chain activation after import.
                chainman.GetNotifications().fatalError(strprintf("Failed to connect best block (%s)", state.ToString()));
                return;
            }
        }
        // SYSCOIN BEGIN: Complete reindex after activation handling and check durable marker clearing.
        if (reindexing) {
            const bool marker_cleared{WITH_LOCK(
                ::cs_main,
                return chainman.m_blockman.m_block_tree_db->WriteReindexing(
                    false))};
            if (!marker_cleared) {
                chainman.GetNotifications().fatalError(
                    "Failed to clear durable reindex marker after best-chain "
                    "activation");
                return;
            }
            fReindex = false;
            LogPrintf("Reindexing finished\n");
        }
        // SYSCOIN END: Complete reindex after activation handling and check durable marker clearing.
        // SYSCOIN
        if(pdsNotificationInterface)
            pdsNotificationInterface->InitializeCurrentBlockTip(chainman);
        // Get all UTXOs for each MN collateral in one go so that we can fill coin cache early
        // and reduce further locking overhead for cs_main in other parts of code including GUI
        LogPrintf("Filling coin cache with masternode UTXOs...\n");
        int64_t nStart = TicksSinceEpoch<std::chrono::milliseconds>(SystemClock::now());
        auto mnList = deterministicMNManager->GetListAtChainTip();
        mnList.ForEachMN(false, [&](const auto& dmn) {
            std::map<COutPoint, Coin> coins;
            coins[dmn.collateralOutpoint];
            node.chain->findCoins(coins);
        });
        LogPrintf("Filling coin cache with masternode UTXOs: done in %dms\n", TicksSinceEpoch<std::chrono::milliseconds>(SystemClock::now()) - nStart);

        if (fMasternodeMode) {
            assert(activeMasternodeManager);
            // SYSCOIN: queued import notifications may already have published an operator.
            activeMasternodeManager->ReconcileActiveTip();
        }
        g_wallet_init_interface.AutoLockMasternodeCollaterals(node);
    } // End scope of ImportingNow
}

std::ostream& operator<<(std::ostream& os, const BlockfileType& type) {
    switch(type) {
        case BlockfileType::NORMAL: os << "normal"; break;
        case BlockfileType::ASSUMED: os << "assumed"; break;
        default: os.setstate(std::ios_base::failbit);
    }
    return os;
}

std::ostream& operator<<(std::ostream& os, const BlockfileCursor& cursor) {
    os << strprintf("BlockfileCursor(file_num=%d, undo_height=%d)", cursor.file_num, cursor.undo_height);
    return os;
}
} // namespace node

// SYSCOIN: AuxPoW header reconstruction is a block-storage operation. Keeping
// it beside BlockManager prevents the generic chain index from importing the
// validation/storage graph, which would make every PQ branch helper cyclic.
CBlockHeader CBlockIndex::GetBlockHeader(
    const node::BlockManager& blockman) const
{
    CBlockHeader block;
    block.nVersion = nVersion;

    if (block.IsAuxpow()) {
        blockman.ReadBlockHeaderFromDisk(block, this);
        return block;
    }

    if (pprev) block.hashPrevBlock = pprev->GetBlockHash();
    block.hashMerkleRoot = hashMerkleRoot;
    block.nTime = nTime;
    block.nBits = nBits;
    block.nNonce = nNonce;
    return block;
}
