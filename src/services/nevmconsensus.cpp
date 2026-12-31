// Copyright (c) 2013-2019 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <services/nevmconsensus.h>
#include <services/assetconsensus.h>
#include <validation.h>
#include <chainparams.h>
#include <consensus/validation.h>
#include <nevm/nevm.h>
#include <nevm/address.h>
#include <nevm/sha3.h>
#include <messagesigner.h>
#include <util/rbf.h>
#include <undo.h>
#include <validationinterface.h>
#include <timedata.h>
#include <key_io.h>
#include <logging.h>

std::unique_ptr<CBlockIndexDB> pblockindexdb;
std::unique_ptr<CNEVMDataDB> pnevmdatadb;
std::unique_ptr<CNEVMDataBlobDB> pnevmdatablobdb;
bool fNEVMConnection = false;
bool fRegTest = false;
bool fSigNet = false;

namespace {
bool PreferBlockBlobMetadata(const MapPoDAPayloadMeta& candidate,
                             const MapPoDAPayloadMeta& current)
{
    // SYSCOIN: out-of-order blocks must never shorten a blob's retention.
    // Equal-MTP duplicates choose the smaller txid so every arrival order
    // converges on the same informational transaction reference.
    return candidate.nMedianTime > current.nMedianTime ||
           (candidate.nMedianTime == current.nMedianTime &&
            candidate.txid < current.txid);
}
} // namespace

bool DisconnectSyscoinTransaction(const CTransaction& tx, NEVMMintTxSet &setMintTxs) {
 
    if(IsSyscoinMintTx(tx.nVersion)) {
        if(!DisconnectMintAsset(tx, setMintTxs))
            return false;       
    }
    return true;       
}

bool CNEVMDataDB::BlobExistsOnDisk(const std::vector<uint8_t>& key) const
{
    return pnevmdatablobdb->Exists(key);
}

bool CNEVMDataDB::SyncBlobStore() const
{
    return pnevmdatablobdb->Sync();
}

bool CNEVMDataDB::WriteBlobBatch(CDBBatch& batch)
{
    AssertLockHeld(cs_cache);
    if (batch.SizeEstimate() == 0) return true;
    m_unsynced_blobs = true;
    return pnevmdatablobdb->WriteBatch(batch);
}

bool CNEVMDataDB::SyncBlobs()
{
    AssertLockHeld(cs_cache);
    if (!m_unsynced_blobs) return true;
    // A synchronous write alone cannot cover earlier rotated blob logs.
    if (!SyncBlobStore()) return false;
    m_unsynced_blobs = false;
    return true;
}

bool CNEVMDataDB::SyncMetadata()
{
    AssertLockHeld(cs_cache);
    // An earlier periodic flush may have emptied the cache into a now-rotated WAL.
    if (!m_unsynced_metadata) return true;
    if (!SyncMetadataStore()) return false;
    m_unsynced_metadata = false;
    return true;
}

void CNEVMDataDB::FlushDataToCache(const PoDAMAPMemory& mapPoDA, PoDAFlushSource source,
                                   const CBlockIndex* active_tip)
{
    LOCK(cs_cache);
    if (mapPoDA.empty()) return;

    // SYSCOIN: A failed deletion must not let repeated admissions outgrow
    // the pool. Block promotion can still supersede the pending removal.
    if (source == PoDAFlushSource::Mempool && !DrainMempoolRemovals()) {
        throw dbwrapper_error("Failed to reclaim unconfirmed PoDA data");
    }
    PoDAMAPMemory cache_updates;
    decltype(m_mempool_owners) owner_updates;
    NEVMDataVec retained_keys;
    CDBBatch batchblob(*pnevmdatablobdb);
    for (const auto& [key, val] : mapPoDA) {
        const bool have_payload = val.vchNEVMData && !val.vchNEVMData->empty();
        MapPoDAPayloadMeta meta;
        const auto cached = mapCache.find(key);
        bool have_metadata = cached != mapCache.end();
        if (have_metadata) {
            meta = cached->second;
        } else {
            have_metadata = Read(key, meta);
            // An unreadable existing row is not evidence of a new mempool blob.
            if (!have_metadata && Exists(key)) {
                if (source == PoDAFlushSource::VerifiedRepair) throw dbwrapper_error("Unreadable PoDA metadata");
                continue;
            }
        }
        // Optional sidecar omissions still identify retained references, but do
        // not provide a size or enough information to create a new blob record.
        if (!have_metadata && !have_payload) continue;
        if (have_metadata && have_payload && meta.nSize != val.nSize) {
            if (source == PoDAFlushSource::VerifiedRepair) throw dbwrapper_error("Inconsistent PoDA metadata");
            continue;
        }

        // A requested replacement has already passed the commitment checks.
        // Presence alone cannot distinguish a corrupt retained copy.
        const bool have_blob = have_payload && source != PoDAFlushSource::VerifiedRepair && BlobExistsOnDisk(key);
        if (have_payload && !have_blob) {
            batchblob.Write(key, val.vchNEVMData);
        }
        if (have_metadata && source == PoDAFlushSource::Mempool) {
            if (m_mempool_owners.count(key)) owner_updates[key].insert(val.txid);
            continue;
        }

        const auto& preferred_meta = source != PoDAFlushSource::Mempool && have_metadata &&
            !PreferBlockBlobMetadata(val, meta) ? meta : val;
        // Retention follows the maximum observed MTP, even on a losing fork.
        // The receipt must keep a mined txid through duplicate announcements
        // and renewals, and switch when that transaction has been disconnected.
        auto receipt_txid = preferred_meta.txid;
        if (active_tip && have_metadata && meta.txid != val.txid) {
            AssertLockHeld(cs_main);
            uint32_t height;
            if (pblockindexdb && pblockindexdb->ReadBlockHeight(meta.txid, height) &&
                height <= static_cast<uint32_t>(active_tip->nHeight)) {
                receipt_txid = meta.txid;
            } else if (source == PoDAFlushSource::ConnectedBlock) {
                receipt_txid = val.txid;
            }
        }
        cache_updates.try_emplace(key, receipt_txid, have_metadata ? meta.nSize : val.nSize,
                                  preferred_meta.nMedianTime);
        if (source != PoDAFlushSource::Mempool) {
            retained_keys.push_back(key);
        } else if (!have_blob) {
            owner_updates[key].insert(val.txid);
        }
    }
    if (!WriteBlobBatch(batchblob)) throw dbwrapper_error("Failed to write NEVM blob data");
    for (const auto& [key, meta] : cache_updates) {
        const auto cached = mapCache.find(key);
        if (cached != mapCache.end()) cached->second = meta;
    }
    for (const auto& key : retained_keys) m_mempool_owners.erase(key);
    mapCache.merge(cache_updates);
    m_mempool_owners.merge(owner_updates);
    for (auto& [key, owners] : owner_updates) m_mempool_owners.at(key).merge(owners);
}
bool CNEVMDataDB::FlushCacheToDisk(const int64_t nMedianTime, bool fSync,
                                  bool allow_legacy_testnet_expiry)
{
    LOCK(cs_cache);
    if (!DrainMempoolRemovals()) return false;
    const bool prune_on_flush{fTestNet && allow_legacy_testnet_expiry};
    if (mapCache.empty() && !prune_on_flush) return SyncBlobs() && (!fSync || SyncMetadata());

    CDBBatch batch(*this);
    CDBBatch batchblob(*pnevmdatablobdb);
    NEVMDataVec pruned_keys;
    // Only pre-upgrade testnet used the tip clock on an ordinary flush.
    // PQ release data is pruned against canonical finality instead.
    if (prune_on_flush) {
        if (!PruneToBatch(batch, batchblob, nMedianTime, pruned_keys)) {
            LogPrint(BCLog::SYS, "Error: Could not prune nevm blobs\n");
            return false;
        }
    }
    for (const auto& [key, val] : mapCache) {
        if (prune_on_flush && IsNEVMDataExpired(nMedianTime, val.nMedianTime)) continue;
        batch.Write(key, val);
    }
    if (!mapCache.empty()) {
        LogPrint(BCLog::SYS, "Flushing cache to disk, storing %d nevm blobs\n", mapCache.size());
    }
    // Keep metadata indexed until payload deletion succeeds, so interrupted
    // cleanup can be retried without an unindexed payload leak.
    if (!WriteBlobBatch(batchblob) || !SyncBlobs()) return false;
    if (batch.SizeEstimate() != 0) {
        m_unsynced_metadata = true;
        if (!WriteBatch(batch)) return false;
    }
    if (fSync && !SyncMetadata()) return false;
    mapCache.clear();
    for (const auto& key : pruned_keys) m_mempool_owners.erase(key);
    return true;
}
bool CNEVMDataDB::FlushErase(const NEVMDataVec& vecDataKeys)
{
    LOCK(cs_cache);
    if (vecDataKeys.empty()) return true;

    CDBBatch batch(*this);
    for (const auto& key : vecDataKeys) {
        batch.Erase(key);
    }
    if (!pnevmdatablobdb->FlushErase(vecDataKeys)) return false;
    if (!WriteBatch(batch, true)) return false;
    for (const auto& key : vecDataKeys) {
        mapCache.erase(key);
        m_mempool_owners.erase(key);
    }
    LogPrint(BCLog::SYS, "Flushing, erasing %d nevm blob keys\n", vecDataKeys.size());
    return true;
}
// SYSCOIN BEGIN: Last-reference cleanup must survive interrupted database writes.
bool CNEVMDataDB::FlushMempoolErase(const std::vector<uint8_t>& key, const uint256& txid)
{
    LOCK(cs_cache);
    if (!m_mempool_owners.count(key)) return true;
    m_pending_removals.emplace_back(key, txid);
    try {
        return DrainMempoolRemovals();
    } catch (const dbwrapper_error& e) {
        // Mempool indexes are mid-removal. Finish removing the transaction and
        // retry storage cleanup before admitting more PoDA or flushing metadata.
        LogPrintf("%s: %s\n", __func__, e.what());
        return false;
    }
}

bool CNEVMDataDB::DrainMempoolRemovals()
{
    AssertLockHeld(cs_cache);
    while (!m_pending_removals.empty()) {
        const auto& [key, txid] = m_pending_removals.front();
        if (!RemoveMempoolOwner(key, txid)) return false;
        m_pending_removals.pop_front();
    }
    return true;
}

bool CNEVMDataDB::RemoveMempoolOwner(const std::vector<uint8_t>& key, const uint256& txid)
{
    AssertLockHeld(cs_cache);
    const auto owner = m_mempool_owners.find(key);
    if (owner == m_mempool_owners.end() || !owner->second.count(txid)) return true;

    MapPoDAPayloadMeta meta;
    const auto cached = mapCache.find(key);
    if (cached != mapCache.end()) {
        meta = cached->second;
    } else if (!Read(key, meta)) {
        return false;
    }
    auto& references = owner->second;
    if (!references.count(meta.txid)) {
        m_mempool_owners.erase(owner);
        return true;
    }
    if (references.size() > 1) {
        references.erase(txid);
        if (meta.txid == txid) {
            meta.txid = *references.begin();
            mapCache.insert_or_assign(key, meta);
        }
        return true;
    }

    CDBBatch blobs(*pnevmdatablobdb);
    blobs.Erase(key);
    if (!WriteBlobBatch(blobs) || !SyncBlobs()) return false;
    // A cached receipt can shadow a flushed predecessor with the same hash.
    if ((cached == mapCache.end() || Exists(key)) && !Erase(key, true)) return false;
    mapCache.erase(key);
    m_mempool_owners.erase(owner);
    return true;
}

void CNEVMDataDB::ReleaseMempoolOwner(const std::vector<uint8_t>& version_hash, const uint256& txid)
{
    LOCK(cs_cache);
    const auto owner = m_mempool_owners.find(version_hash);
    if (owner != m_mempool_owners.end() && owner->second.count(txid)) m_mempool_owners.erase(owner);
}
// SYSCOIN END: Last-reference cleanup.

bool CNEVMDataBlobDB::FlushErase(const NEVMDataVec &vecDataKeys) {
    CDBBatch batch(*this);    
    for (const auto &key : vecDataKeys) {
        batch.Erase(key);
    }
    return WriteBatch(batch, true);
}
bool CNEVMDataDB::BlobExists(const std::vector<uint8_t>& vchVersionHash) {
    LOCK(cs_cache);
    return (mapCache.find(vchVersionHash) != mapCache.end()) || Exists(vchVersionHash);
}
bool CNEVMDataDB::GetBlobMetaData(const std::vector<uint8_t>& vchVersionHash, MapPoDAPayloadMeta& meta) {
    LOCK(cs_cache);
    auto it = mapCache.find(vchVersionHash);
    if (it != mapCache.end()) {
        meta = it->second;
        return true;
    } 
    return Read(vchVersionHash, meta);
}
const PoDAMAPMemory& CNEVMDataDB::GetCache() const {
    AssertLockHeld(cs_cache);
    return mapCache;
}
bool CNEVMDataDB::PruneToBatch(
    CDBBatch& batch,
    CDBBatch& batchblob,
    const int64_t nMedianTime,
    NEVMDataVec& pruned_keys)
{
    AssertLockHeld(cs_cache);
    int nCount = 0;

    // SYSCOIN: mapCache is the authoritative overlay for duplicate blob
    // inclusions. Scan disk while the complete overlay is intact and ignore
    // every shadowed key so stale metadata cannot retain or delete its bytes.
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->SeekToFirst();
    std::vector<uint8_t> vchVersionHash;
    MapPoDAPayloadMeta meta;
    while (pcursor->Valid()) {
        try {
            if (!pcursor->GetKey(vchVersionHash)) {
                pcursor->Next();
                continue;
            }
            if (mapCache.find(vchVersionHash) != mapCache.end()) {
                pcursor->Next();
                continue;
            }
            if (pcursor->GetValue(meta)) {
                const bool isExpired{
                    IsNEVMDataExpired(nMedianTime, meta.nMedianTime)};
                if (isExpired) {
                    batch.Erase(vchVersionHash);
                    batchblob.Erase(vchVersionHash);
                    pruned_keys.push_back(vchVersionHash);
                    ++nCount;
                }
            }
            pcursor->Next();
        } catch (const std::exception& e) {
            return error("%s() : deserialize error: %s", __func__, e.what());
        }
    }

    for (const auto& [key, meta] : mapCache) {
        if (IsNEVMDataExpired(nMedianTime, meta.nMedianTime)) {
            batch.Erase(key);
            batchblob.Erase(key);
            pruned_keys.push_back(key);
            ++nCount;
        }
    }
    if(nCount > 0)
        LogPrint(BCLog::SYS, "PruneToBatch pruned %d nevm blobs\n", nCount);

    return true;
}

bool CNEVMDataDB::PruneStandalone(const int64_t nMedianTime, bool fSync)
{
    LOCK(cs_cache);
    CDBBatch batch(*this);
    CDBBatch batchblob(*pnevmdatablobdb);
    NEVMDataVec pruned_keys;
    if (!PruneToBatch(batch, batchblob, nMedianTime, pruned_keys)) {
        return false;
    }
    if (pruned_keys.empty()) return true;
    if (!WriteBlobBatch(batchblob) || !SyncBlobs() || !WriteBatch(batch, fSync)) return false;
    for (const auto& key : pruned_keys) {
        mapCache.erase(key);
        m_mempool_owners.erase(key);
    }
    return true;
}
