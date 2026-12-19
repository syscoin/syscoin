// Copyright (c) 2017-2018 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_SERVICES_NEVMCONSENSUS_H
#define SYSCOIN_SERVICES_NEVMCONSENSUS_H
#include <primitives/transaction.h>
#include <dbwrapper.h>
#include <kernel/cs_main.h>
#include <consensus/params.h>
#include <util/hasher.h>
#include <sync.h>

#include <limits>
#include <map>

class TxValidationState;
class CCoinsViewCache;
class CTxUndo;
class CBlock;
class CBlockIndex;
class BlockValidationState;
class CBlockIndexDB;
class CNEVMData;
class CDBBatch;
namespace node {
    struct NodeContext;
} // namespace node

enum class PoDAFlushSource {
    Mempool,
    Block,
    ConnectedBlock,
    VerifiedRepair,
};

[[nodiscard]] constexpr bool IsNEVMDataExpired(
    int64_t active_tip_mtp, int64_t blob_mtp) noexcept
{
    if (blob_mtp > std::numeric_limits<int64_t>::max() -
                       NEVM_DATA_EXPIRE_TIME) {
        return false;
    }
    return active_tip_mtp > blob_mtp + NEVM_DATA_EXPIRE_TIME;
}
    
class CNEVMDataDB : public CDBWrapper {
public:
    mutable Mutex cs_cache; // Mutex to protect cache operations
private:
    PoDAMAPMemory mapCache GUARDED_BY(cs_cache);
    bool m_unsynced_blobs GUARDED_BY(cs_cache){false};
    bool m_unsynced_metadata GUARDED_BY(cs_cache){false};
    // Deletion authority belongs only to this session's exclusively mempool-owned
    // blobs. It survives metadata flushes, but reopened/legacy rows are retained.
    std::map<std::vector<uint8_t>, uint256> m_mempool_owners GUARDED_BY(cs_cache);
    bool WriteBlobBatch(CDBBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
    bool SyncBlobs() EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
    bool SyncMetadata() EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
    bool PruneToBatch(CDBBatch& batch, CDBBatch& batchblob, int64_t nMedianTime, NEVMDataVec& pruned_keys) EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
protected:
    // SYSCOIN: Blob reads can fail even when metadata is already cached.
    virtual bool BlobExistsOnDisk(const std::vector<uint8_t>& key) const;
    virtual bool SyncBlobStore() const;
    virtual bool SyncMetadataStore() { return Sync(); }
public:
    using CDBWrapper::CDBWrapper;
    virtual ~CNEVMDataDB() = default;
    bool FlushErase(const NEVMDataVec &vecDataKeys) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool FlushMempoolErase(const std::vector<uint8_t>& vchVersionHash, const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    void ReleaseMempoolOwner(const std::vector<uint8_t>& version_hash, const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool FlushCacheToDisk(const int64_t nMedianTime, bool fSync = true, bool allow_legacy_testnet_expiry = true) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    void FlushDataToCache(const PoDAMAPMemory& mapPoDA, PoDAFlushSource source,
                          const CBlockIndex* active_tip = nullptr) EXCLUSIVE_LOCKS_REQUIRED(cs_main, !cs_cache);
    bool PruneStandalone(const int64_t nMedianTime, bool fSync = true) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool GetBlobMetaData(const std::vector<uint8_t>& vchVersionhash, MapPoDAPayloadMeta& meta) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool BlobExists(const std::vector<uint8_t>& vchVersionhash) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    const PoDAMAPMemory& GetCache() const EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
};
class CNEVMDataBlobDB : public CDBWrapper {
    public:
        using CDBWrapper::CDBWrapper;
        bool FlushErase(const NEVMDataVec &vecDataKeys);
    };
extern std::unique_ptr<CNEVMDataDB> pnevmdatadb;
extern std::unique_ptr<CNEVMDataBlobDB> pnevmdatablobdb;
bool DisconnectSyscoinTransaction(const CTransaction& tx, NEVMMintTxSet &setMintTxs);
#endif // SYSCOIN_SERVICES_NEVMCONSENSUS_H
