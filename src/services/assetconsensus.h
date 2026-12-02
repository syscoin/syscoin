// Copyright (c) 2017-2018 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_SERVICES_ASSETCONSENSUS_H
#define SYSCOIN_SERVICES_ASSETCONSENSUS_H
#include <primitives/transaction.h>
#include <dbwrapper.h>
#include <consensus/params.h>
#include <util/hasher.h>
#include <sync.h>

#include <cstddef>
#include <optional> // SYSCOIN: Persist unfinished NEVM root revocation.
#include <set>
#include <unordered_map>

namespace nevm_cache_detail {
/** The caller must hold the cache lock; callbacks must not modify the cache. */
template <typename Cache, typename AddToBatch, typename WriteBatch>
bool FlushCache(CDBWrapper& db, Cache& cache, std::size_t chunk_items, bool sync,
                AddToBatch add_to_batch, WriteBatch write_batch)
{
    CDBBatch batch(db);
    auto first = cache.begin();
    while (first != cache.end()) {
        auto last = first;
        std::size_t items{0};
        do {
            add_to_batch(batch, *last);
            ++last;
            ++items;
        } while (last != cache.end() && items != chunk_items);

        // A zero chunk limit preserves the unbounded-batch behavior. Keep the
        // entire pending range visible if writing returns false or throws.
        if (!write_batch(batch, sync)) return false;
        first = cache.erase(first, last);
        batch.Clear();
    }
    return true;
}
} // namespace nevm_cache_detail

class TxValidationState;
class CTxUndo;
class CBlock;
class CBlockIndex;

enum class NEVMSourceEra { PRE_PQ, PQ };

/** Optional mint-proof output. The parent selects the branch on which the payout is checked. */
struct NEVMMintSource {
    const CBlockIndex& parent;
    std::optional<NEVMSourceEra> era{};
};
// The inverse belongs to one immutable Syscoin carrier. The roots themselves
// remain opaque: an absent predecessor differs from a present zero tuple.
struct NEVMRootUndo {
    static constexpr uint8_t VERSION{1};
    uint256 parent;
    uint256 block_hash;
    NEVMTxRoot roots;
    std::optional<NEVMTxRoot> previous;

    SERIALIZE_METHODS(NEVMRootUndo, obj)
    {
        uint8_t version{VERSION};
        READWRITE(version);
        SER_READ(obj, if (version != VERSION) {
            throw std::ios_base::failure("unsupported NEVM root undo version");
        });
        READWRITE(obj.parent, obj.block_hash, obj.roots);
        uint8_t has_previous{static_cast<uint8_t>(obj.previous.has_value())};
        READWRITE(has_previous);
        SER_READ(obj, {
            if (has_previous > 1) throw std::ios_base::failure("invalid NEVM root undo predecessor flag");
            if (has_previous) obj.previous.emplace();
            else obj.previous.reset();
        });
        if (has_previous) READWRITE(*obj.previous);
    }
};
// SYSCOIN BEGIN: Recover root authority against the durable coins branch.
struct NEVMRootDisconnect {
    uint256 carrier;
    uint256 block_hash;
    uint256 tx_root;
    uint256 receipt_root;

    SERIALIZE_METHODS(NEVMRootDisconnect, obj)
    {
        READWRITE(obj.carrier, obj.block_hash, obj.tx_root, obj.receipt_root);
    }

    bool IsValid() const
    {
        // Recover exactly the committed header; do not introduce new NEVM
        // header restrictions while disconnecting previously accepted blocks.
        return !carrier.IsNull();
    }
};
// SYSCOIN END: Recover root authority against the durable coins branch.
// SYSCOIN BEGIN: Retain uncommitted cache deletions until their write succeeds.
class CNEVMTxRootsDB : public CDBWrapper {
    NEVMTxRootMap mapCache;
    mutable Mutex cs_cache; // Mutex to protect cache operations (non-recursive for better performance)
    NEVMMintTxSet m_pending_erases GUARDED_BY(cs_cache);
    // SYSCOIN: A durable disconnect remains masked until coins recovery finishes.
    std::optional<NEVMRootDisconnect> m_pending_disconnect GUARDED_BY(cs_cache);
    // SYSCOIN: Write-ahead branch tip for roots that may have reached disk.
    std::optional<uint256> m_published_tip GUARDED_BY(cs_cache);
    struct PendingUndo {
        NEVMRootUndo undo;
        int32_t height;
    };
    std::unordered_map<uint256, PendingUndo, StaticSaltedHasher> m_root_undo GUARDED_BY(cs_cache);
    std::set<std::pair<uint256, int32_t>> m_source_heights GUARDED_BY(cs_cache);
    void StageRootUndoLocked(const uint256& carrier, int32_t height, const NEVMRootUndo& undo) EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
    bool ReadRootUndoLocked(const uint256& carrier, NEVMRootUndo& undo) EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
    bool ReadTxRootsLocked(const uint256& block_hash, NEVMTxRoot& roots) EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
    bool FlushRootUndoLocked(bool sync) EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
    void StageErase(const std::vector<uint256>& block_hashes) EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
    bool FlushPendingErases() EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
protected:
    // SYSCOIN: Keep disk reads injectable without bypassing cache visibility.
    virtual bool ReadTxRootsFromDisk(const uint256& block_hash, NEVMTxRoot& roots)
    {
        return CDBWrapper::Read(block_hash, roots);
    }
    virtual bool WriteCacheBatch(CDBBatch& batch, bool sync) { return CDBWrapper::WriteBatch(batch, sync); }
public:
    // SYSCOIN BEGIN: Load and resolve the single durable disconnect obligation.
    explicit CNEVMTxRootsDB(const DBParams& params);
    std::optional<NEVMRootDisconnect> GetPendingDisconnect() const EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    std::optional<uint256> GetPublishedTip() const EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    // Call only against the parent ownership view after successful validation.
    // Exact retries reuse the immutable inverse instead of capturing the child.
    void StageConnect(const uint256& carrier, const uint256& parent, int32_t height,
                      const uint256& block_hash, const NEVMTxRoot& roots) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    void StageRollforwardSource(const CBlockIndex& carrier, const uint256& block_hash,
                                const NEVMTxRoot& roots) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    // The latest owner on parent must match both roots. An earlier exact
    // commitment on the same branch supplies its era. Missing evidence yields nullopt.
    std::optional<NEVMSourceEra> ReadSourceEra(const CBlockIndex& parent, const uint256& block_hash,
                                               const NEVMTxRoot& roots, int32_t activation_height) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool ReadRootUndo(const uint256& carrier, NEVMRootUndo& undo) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool FlushRootUndo(bool sync = true) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    std::size_t GetRootUndoMemoryUsage() const EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    // Record the complete source branch before publishing cached root additions.
    bool RecordPublishedTip(const uint256& target) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    // Revoke while the coins rollback is still private to the caller.
    bool BeginDisconnect(const NEVMRootDisconnect& disconnect) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    // Requires synchronized recovered coins, roots and mint cleanup. The optional
    // pending-root value must come from an authenticated canonical carrier.
    bool CompleteRootRecovery(const uint256& recovered_tip,
                              const std::optional<NEVMTxRoot>& pending_root) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    // SYSCOIN END: Load and resolve the single durable disconnect obligation.
    virtual ~CNEVMTxRootsDB() = default;
    void EraseCache(const std::vector<uint256>& block_hashes) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool FlushErase(const std::vector<uint256> &vecBlockHashes) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool ReadTxRoots(const uint256& nBlockHash, NEVMTxRoot& txRoot) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool FlushCacheToDisk(std::size_t CHUNK_ITEMS = 100000, bool fSync = true) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    void FlushDataToCache(const NEVMTxRootMap &mapNEVMTxRoots) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
};

class CNEVMMintedTxDB : public CDBWrapper {
    NEVMMintTxSet mapCache;
    mutable Mutex cs_cache; // Mutex to protect cache operations (non-recursive for better performance)
    NEVMMintTxSet m_pending_erases GUARDED_BY(cs_cache);
    void StageErase(const NEVMMintTxSet& tx_hashes) EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
    bool FlushPendingErases() EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
protected:
    // SYSCOIN: Exercise disk failures after pending erases and cache hits.
    virtual bool ExistsTxOnDisk(const uint256& tx_hash) { return CDBWrapper::Exists(tx_hash); }
    virtual bool WriteCacheBatch(CDBBatch& batch, bool sync) { return CDBWrapper::WriteBatch(batch, sync); }
public:
    using CDBWrapper::CDBWrapper;
    virtual ~CNEVMMintedTxDB() = default;
    void EraseCache(const NEVMMintTxSet& tx_hashes) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool FlushErase(const NEVMMintTxSet &setMintTxs) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool FlushCacheToDisk(std::size_t CHUNK_ITEMS = 256, bool fSync = true) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    void FlushDataToCache(const NEVMMintTxSet &mapNEVMTxRoots) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool ExistsTx(const uint256& nTxHash) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
};
// SYSCOIN END: Retain uncommitted cache deletions until their write succeeds.

extern std::unique_ptr<CNEVMTxRootsDB> pnevmtxrootsdb;
extern std::unique_ptr<CNEVMMintedTxDB> pnevmtxmintdb;
bool DisconnectMintAsset(const CTransaction &tx, NEVMMintTxSet &setMintTxs);
bool CheckSyscoinMint(const CTransaction& tx, 
    const uint256& txHash,
    TxValidationState &tstate,
    const uint32_t& nHeight, 
    const bool &fJustCheck, 
    NEVMMintTxSet &setMintTxs, 
    CAssetsMap &mapAssetIn, 
    CAssetsMap &mapAssetOut,
    NEVMMintSource* source = nullptr);
bool CheckSyscoinMintInternal(const CMintSyscoin &mintSyscoin,
    TxValidationState &state,
    const bool &fJustCheck,
    const bool fBridgeCanonicalActive,
    const uint32_t &nHeight,
    NEVMMintTxSet &setMintTxs,
    uint64_t &nAssetFromLog,
    CAmount &outputAmount,
    std::string &witnessAddress,
    std::optional<uint256>* payment_commitment = nullptr);
bool CheckSyscoinInputs(const Consensus::Params& params, 
    const CTransaction& tx, 
    const uint256& txHash, 
    TxValidationState &tstate, 
    const uint32_t &nHeight, 
    const bool &fJustCheck, 
    NEVMMintTxSet &setMintTxs, 
    CAssetsMap& mapAssetIn, 
    CAssetsMap& mapAssetOut,
    const CBlockIndex* parent = nullptr);
bool CheckAssetAllocationInputs(const CTransaction &tx, 
    const uint256& txHash, 
    TxValidationState &tstate, 
    const uint32_t &nHeight, 
    const bool &fJustCheck, 
    CAssetsMap &mapAssetIn, 
    CAssetsMap &mapAssetOut);
std::string stringFromSyscoinTx(const int &nVersion);
#endif // SYSCOIN_SERVICES_ASSETCONSENSUS_H
