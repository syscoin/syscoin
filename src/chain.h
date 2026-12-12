// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_CHAIN_H
#define SYSCOIN_CHAIN_H

#include <arith_uint256.h>
#include <consensus/params.h>
#include <flatfile.h>
#include <kernel/cs_main.h>
#include <primitives/block.h>
#include <primitives/pureheader.h>
#include <sync.h>
#include <uint256.h>
#include <util/time.h>

// SYSCOIN: Reject unsupported extended block-index record versions.
#include <ios>
#include <vector>
// SYSCOIN: BTCC replay pruning is coordinated through the block manager from
// validation-owned ChainLock state without importing blockstorage internals.
namespace node {
class BlockManager;
}
/**
 * Maximum amount of time that a block timestamp is allowed to exceed the
 * current network-adjusted time before the block will be accepted.
 */

static constexpr int64_t MAX_FUTURE_BLOCK_TIME = 2 * 60 * 60;

/**
 * Timestamp window used as a grace period by code that compares external
 * timestamps (such as timestamps passed to RPCs, or wallet key creation times)
 * to block timestamps. This should be set at least as high as
 * MAX_FUTURE_BLOCK_TIME.
 */
static constexpr int64_t TIMESTAMP_WINDOW = MAX_FUTURE_BLOCK_TIME;

/**
 * Maximum gap between node time and block time used
 * for the "Catching up..." mode in GUI.
 *
 * Ref: https://github.com/syscoin/syscoin/pull/1026
 */
static constexpr int64_t MAX_BLOCK_TIME_GAP = 90 * 60;

class CBlockFileInfo
{
public:
    unsigned int nBlocks{};      //!< number of blocks stored in file
    uint64_t nSize{};            //!< number of used bytes of block file
    uint64_t nUndoSize{};        //!< number of used bytes in the undo file
    unsigned int nHeightFirst{}; //!< lowest height of block in file
    unsigned int nHeightLast{};  //!< highest height of block in file
    uint64_t nTimeFirst{};       //!< earliest time of block in file
    uint64_t nTimeLast{};        //!< latest time of block in file

    SERIALIZE_METHODS(CBlockFileInfo, obj)
    {
        READWRITE(VARINT(obj.nBlocks));
        READWRITE(VARINT(obj.nSize));
        READWRITE(VARINT(obj.nUndoSize));
        READWRITE(VARINT(obj.nHeightFirst));
        READWRITE(VARINT(obj.nHeightLast));
        READWRITE(VARINT(obj.nTimeFirst));
        READWRITE(VARINT(obj.nTimeLast));
    }

    CBlockFileInfo() {}

    std::string ToString() const;

    /** update statistics (does not update nSize) */
    void AddBlock(unsigned int nHeightIn, uint64_t nTimeIn)
    {
        if (nBlocks == 0 || nHeightFirst > nHeightIn)
            nHeightFirst = nHeightIn;
        if (nBlocks == 0 || nTimeFirst > nTimeIn)
            nTimeFirst = nTimeIn;
        nBlocks++;
        if (nHeightIn > nHeightLast)
            nHeightLast = nHeightIn;
        if (nTimeIn > nTimeLast)
            nTimeLast = nTimeIn;
    }
};

enum BlockStatus : uint32_t {
    //! Unused.
    BLOCK_VALID_UNKNOWN      =    0,

    //! Reserved (was BLOCK_VALID_HEADER).
    BLOCK_VALID_RESERVED     =    1,

    //! All parent headers found, difficulty matches, timestamp >= median previous, checkpoint. Implies all parents
    //! are also at least TREE.
    BLOCK_VALID_TREE         =    2,

    /**
     * Only first tx is coinbase, 2 <= coinbase input script length <= 100, transactions valid, no duplicate txids,
     * sigops, size, merkle root. Implies all parents are at least TREE but not necessarily TRANSACTIONS. When all
     * parent blocks also have TRANSACTIONS, CBlockIndex::nChainTx will be set.
     */
    BLOCK_VALID_TRANSACTIONS =    3,

    //! Outputs do not overspend inputs, no double spends, coinbase output ok, no immature coinbase spends, BIP30.
    //! Implies all parents are either at least VALID_CHAIN, or are ASSUMED_VALID
    BLOCK_VALID_CHAIN        =    4,

    //! Scripts & signatures ok. Implies all parents are either at least VALID_SCRIPTS, or are ASSUMED_VALID.
    BLOCK_VALID_SCRIPTS      =    5,

    //! All validity bits.
    BLOCK_VALID_MASK         =   BLOCK_VALID_RESERVED | BLOCK_VALID_TREE | BLOCK_VALID_TRANSACTIONS |
                                 BLOCK_VALID_CHAIN | BLOCK_VALID_SCRIPTS,

    BLOCK_HAVE_DATA          =    8, //!< full block available in blk*.dat
    BLOCK_HAVE_UNDO          =   16, //!< undo data available in rev*.dat
    BLOCK_HAVE_MASK          =   BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO,

    BLOCK_FAILED_VALID       =   32, //!< stage after last reached validness failed
    BLOCK_FAILED_CHILD       =   64, //!< descends from failed block
    BLOCK_FAILED_MASK        =   BLOCK_FAILED_VALID | BLOCK_FAILED_CHILD,

    BLOCK_OPT_WITNESS        =   128, //!< block data in blk*.dat was received with a witness-enforcing client
    /**
     * If ASSUMED_VALID is set, it means that this block has not been validated
     * and has validity status less than VALID_SCRIPTS. Also that it may have
     * descendant blocks with VALID_SCRIPTS set, because they can be validated
     * based on an assumeutxo snapshot.
     *
     * When an assumeutxo snapshot is loaded, the ASSUMED_VALID flag is added to
     * unvalidated blocks at the snapshot height and below. Then, as the background
     * validation progresses, and these blocks are validated, the ASSUMED_VALID
     * flags are removed. See `doc/design/assumeutxo.md` for details.
     *
     * This flag is only used to implement checks in CheckBlockIndex() and
     * should not be used elsewhere.
     */
    BLOCK_ASSUMED_VALID      =   256,
    // SYSCOIN
    BLOCK_CONFLICT_CHAINLOCK =   512, //!< conflicts with chainlock system
    // SYSCOIN: Persist exact governance provenance for PQ finality.
    /**
     * Exact governance validation was performed for this superblock while the
     * required governance data was available. This is persisted so ChainLock
     * signing never relies only on BLOCK_VALID_SCRIPTS, which can be reached
     * through the bounded historical-sync fallback. Reconnecting the same
     * committed block may reuse this payment decision after off-chain votes
     * change, while still enforcing its branch-derived payment bounds.
     */
    BLOCK_GOVERNANCE_VALIDATED = 1024,
    // SYSCOIN: This block's persisted BTCPREV/BTCC accumulator was produced
    // only after full script, special-transaction, and exact governance
    // validation. This predates the full payment-audit accumulator bit below;
    // live finality requires both on its target, while BTCC-only compatibility
    // paths may continue to recognize this narrower provenance.
    BLOCK_PQ_BTCC_INDEX_VALIDATED = 2048,
    /**
     * SYSCOIN:
     * Full scripts and Syscoin special-transaction receipt accumulators were
     * derived locally for this block. This deliberately says nothing about
     * historical off-chain governance; live finality continues to require the
     * stronger BLOCK_PQ_BTCC_INDEX_VALIDATED provenance above.
     */
    BLOCK_PQ_RECEIPT_INDEX_VALIDATED = 4096,

    // SYSCOIN: Persist PoDA provenance separately from script validity. An
    // absent provenance bit on an already connected block is not a check.
    BLOCK_PODA_INDEXED       = 8192,
    BLOCK_PODA_CARRIER       = 16384,
    BLOCK_PODA_UNCHECKED     = 32768,
};

/** The block chain is a tree shaped structure starting with the
 * genesis block at the root, with each block potentially having multiple
 * candidates to be the next block. A blockindex may have multiple pprev pointing
 * to it, but at most one of them can be part of the currently active branch.
 */
class CBlockIndex
{
public:
    //! pointer to the hash of the block, if any. Memory is owned by this CBlockIndex
    const uint256* phashBlock{nullptr};

    //! pointer to the index of the predecessor of this block
    CBlockIndex* pprev{nullptr};

    //! pointer to the index of some further predecessor of this block
    CBlockIndex* pskip{nullptr};

    //! height of the entry in the chain. The genesis block has height 0
    int nHeight{0};

    //! Which # file this block is stored in (blk?????.dat)
    int nFile GUARDED_BY(::cs_main){0};

    //! Byte offset within blk?????.dat where this block's data is stored
    uint64_t nDataPos GUARDED_BY(::cs_main){0};

    //! Byte offset within rev?????.dat where this block's undo data is stored
    uint64_t nUndoPos GUARDED_BY(::cs_main){0};

    //! (memory only) Total amount of work (expected number of hashes) in the chain up to and including this block
    arith_uint256 nChainWork{};

    //! Number of transactions in this block.
    //! Note: in a potential headers-first mode, this number cannot be relied upon
    //! Note: this value is faked during UTXO snapshot load to ensure that
    //! LoadBlockIndex() will load index entries for blocks that we lack data for.
    //! @sa ActivateSnapshot
    unsigned int nTx{0};

    //! (memory only) Number of transactions in the chain up to and including this block.
    //! This value will be non-zero only if and only if transactions for this block and all its parents are available.
    //! Change to 64-bit type before 2024 (assuming worst case of 60 byte transactions).
    //!
    //! Note: this value is faked during use of a UTXO snapshot because we don't
    //! have the underlying block data available during snapshot load.
    //! @sa AssumeutxoData
    //! @sa ActivateSnapshot
    unsigned int nChainTx{0};

    //! Verification status of this block. See enum BlockStatus
    //!
    //! Note: this value is modified to show BLOCK_OPT_WITNESS during UTXO snapshot
    //! load to avoid the block index being spuriously rewound.
    //! @sa NeedsRedownload
    //! @sa ActivateSnapshot
    uint32_t nStatus GUARDED_BY(::cs_main){0};

    // Memory-only branch summaries, reconstructed from nStatus and parents.
    const CBlockIndex* m_last_poda_carrier GUARDED_BY(::cs_main){nullptr};
    const CBlockIndex* m_last_unchecked_poda GUARDED_BY(::cs_main){nullptr};

    void UpdatePoDAHistory(int first_height) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool HasUncoveredPoDA(const CBlockIndex* finalized) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    int LimitPoDACarrierPruning(const CBlockIndex* finalized, int first_height,
                                int last_prune) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! block header
    int32_t nVersion{0};
    uint256 hashMerkleRoot{};
    uint32_t nTime{0};
    uint32_t nBits{0};
    uint32_t nNonce{0};
    // SYSCOIN: BTC prev-block-hash commitment (BTCPREV) extracted from this block's coinbase payload.
    // Persisted in the block index so BTCC cursor validation and lagged NEVM forwarding can
    // deterministically map sysHash -> BTCPREV without reading block data from disk.
    uint256 btcpPrevCommitment{};
    // SYSCOIN: branch-local authenticated BTCC receipt accumulator. The cursor
    // and hashes are canonical-null until a verified non-null receipt is
    // connected; the two heights retain its newest target and carrier.
    int32_t pqBTCCReceiptCursorHeight{-1};
    uint256 pqBTCCReceiptCursorSysHash{};
    uint256 pqBTCCReceiptCursorBTCHash{};
    uint256 pqBTCCReceiptStateHash{};
    int32_t pqBTCCReceiptLatestTargetHeight{-1};
    int32_t pqBTCCReceiptLatestCarrierHeight{-1};
    // Exact logical id physically carried by this block's non-null BTCC
    // receipt. It is null outside carrier blocks and for canonical null
    // receipts. The cumulative state binds this value, while retaining it in
    // the index permits exact receipt reconstruction after block pruning.
    uint256 pqBTCCReceiptLogicalId{};
    // SYSCOIN: Branch-local payment-audit receipt accumulator and the exact
    // hash-addressed probation state used for deterministic payment selection.
    // These fields never affect PoSe validity or quorum membership.
    int32_t pqPaymentAuditReceiptCursorHeight{-1};
    uint32_t pqPaymentAuditReceiptCursorEpoch{0};
    uint256 pqPaymentAuditReceiptCursorSealHash{};
    uint256 pqPaymentAuditReceiptCursorLogicalId{};
    // The logical id names the common audit statement; this id names the
    // exact signer-report witness whose result was applied.
    uint256 pqPaymentAuditReceiptCursorWitnessId{};
    uint256 pqPaymentAuditReceiptStateHash{};
    uint256 pqPaymentProbationStateHash{};
    // A work sample is authoritative only after its exact immutable carrier
    // was connected with full validation; no AuxPoW-wrapper lookup replaces it.
    uint32_t pqRecoveryRefreshGroup{0};
    uint256 pqRecoveryRefreshEntropyBlockHash{};
    uint256 pqRecoveryRefreshParentWorkHash{};
    uint256 pqRecoveryRefreshCommitmentHash{};
    bool pqRecoveryRefreshWorkValidated{false};
    // SYSCOIN: Runtime-only authorization for forwarding this carrier's BTC
    // cursor to NEVM. Receipt bytes and their accumulator remain persistent,
    // but an off-chain non-null receipt certificate must be verified after a
    // restart before its checkpoint is exposed to Geth.
    bool m_pq_btcc_receipt_live_verified{false};
    // SYSCOIN: memory-only cache populated after contextual BTCPREV validation so
    // ConnectBlock can avoid reparsing in the hot path without changing persisted
    // side-chain index semantics.
    bool m_btcp_prev_contextually_validated{false};
    uint256 m_btcp_prev_contextual_commitment{};

    //! (memory only) Sequential id assigned to distinguish order in which blocks are received.
    int32_t nSequenceId{0};

    //! (memory only) Maximum nTime in the chain up to and including this block.
    unsigned int nTimeMax{0};

    explicit CBlockIndex(const CPureBlockHeader& block)
        : nVersion{block.nVersion},
          hashMerkleRoot{block.hashMerkleRoot},
          nTime{block.nTime},
          nBits{block.nBits},
          nNonce{block.nNonce}
    {
    }

    FlatFilePos GetBlockPos() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        FlatFilePos ret;
        if (nStatus & BLOCK_HAVE_DATA) {
            ret.nFile = nFile;
            ret.nPos = nDataPos;
        }
        return ret;
    }

    FlatFilePos GetUndoPos() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        FlatFilePos ret;
        if (nStatus & BLOCK_HAVE_UNDO) {
            ret.nFile = nFile;
            ret.nPos = nUndoPos;
        }
        return ret;
    }
    // SYSCOIN
    CPureBlockHeader GetPureHeader() const
    {
        CPureBlockHeader block;
        block.nVersion = nVersion;
        if (pprev)
            block.hashPrevBlock = pprev->GetBlockHash();
        block.hashMerkleRoot = hashMerkleRoot;
        block.nTime = nTime;
        block.nBits = nBits;
        block.nNonce = nNonce;
        return block;
    }
    // SYSCOIN: Header reconstruction needs block storage only. Keeping the
    // validation manager out of this boundary avoids importing consensus
    // validation back into the chain-index implementation.
    CBlockHeader GetBlockHeader(const node::BlockManager& blockman) const;
    CBlockHeader GetBlockHeader() const;

    uint256 GetBlockHash() const
    {
        assert(phashBlock != nullptr);
        return *phashBlock;
    }

    /**
     * Check whether this block's and all previous blocks' transactions have been
     * downloaded (and stored to disk) at some point.
     *
     * Does not imply the transactions are consensus-valid (ConnectTip might fail)
     * Does not imply the transactions are still stored on disk. (IsBlockPruned might return true)
     *
     * Note that this will be true for the snapshot base block, if one is loaded (and
     * all subsequent assumed-valid blocks) since its nChainTx value will have been set
     * manually based on the related AssumeutxoData entry.
     */
    bool HaveNumChainTxs() const { return nChainTx != 0; }

    NodeSeconds Time() const
    {
        return NodeSeconds{std::chrono::seconds{nTime}};
    }

    int64_t GetBlockTime() const
    {
        return (int64_t)nTime;
    }

    int64_t GetBlockTimeMax() const
    {
        return (int64_t)nTimeMax;
    }

    static constexpr int nMedianTimeSpan = 11;

    int64_t GetMedianTimePast() const
    {
        int64_t pmedian[nMedianTimeSpan];
        int64_t* pbegin = &pmedian[nMedianTimeSpan];
        int64_t* pend = &pmedian[nMedianTimeSpan];

        const CBlockIndex* pindex = this;
        for (int i = 0; i < nMedianTimeSpan && pindex; i++, pindex = pindex->pprev)
            *(--pbegin) = pindex->GetBlockTime();

        std::sort(pbegin, pend);
        return pbegin[(pend - pbegin) / 2];
    }

    std::string ToString() const;

    //! Check whether this block index entry is valid up to the passed validity level.
    bool IsValid(enum BlockStatus nUpTo = BLOCK_VALID_TRANSACTIONS) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        assert(!(nUpTo & ~BLOCK_VALID_MASK)); // Only validity flags allowed.
        if (nStatus & BLOCK_FAILED_MASK)
            return false;
        return ((nStatus & BLOCK_VALID_MASK) >= nUpTo);
    }

    //! @returns true if the block is assumed-valid; this means it is queued to be
    //!   validated by a background chainstate.
    bool IsAssumedValid() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        return nStatus & BLOCK_ASSUMED_VALID;
    }

    //! Raise the validity level of this block index entry.
    //! Returns true if the validity was changed.
    bool RaiseValidity(enum BlockStatus nUpTo) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        assert(!(nUpTo & ~BLOCK_VALID_MASK)); // Only validity flags allowed.
        if (nStatus & BLOCK_FAILED_MASK) return false;

        if ((nStatus & BLOCK_VALID_MASK) < nUpTo) {
            // If this block had been marked assumed-valid and we're raising
            // its validity to a certain point, there is no longer an assumption.
            if (nStatus & BLOCK_ASSUMED_VALID && nUpTo >= BLOCK_VALID_SCRIPTS) {
                nStatus &= ~BLOCK_ASSUMED_VALID;
            }

            nStatus = (nStatus & ~BLOCK_VALID_MASK) | nUpTo;
            return true;
        }
        return false;
    }

    //! Build the skiplist pointer for this entry.
    void BuildSkip();

    //! Efficiently find an ancestor of this block.
    CBlockIndex* GetAncestor(int height);
    const CBlockIndex* GetAncestor(int height) const;

    /* Analyse the block version.  */
    inline int GetBaseVersion() const
    {
        return CPureBlockHeader::GetBaseVersion(nVersion);
    }
    /* Analyse the block version.  */
    inline int GetOldBaseVersion() const
    {
        return CPureBlockHeader::GetOldBaseVersion(nVersion);
    }
    CBlockIndex() = default;
    ~CBlockIndex() = default;

protected:
    //! CBlockIndex should not allow public copy construction because equality
    //! comparison via pointer is very common throughout the codebase, making
    //! use of copy a footgun. Also, use of copies do not have the benefit
    //! of simplifying lifetime considerations due to attributes like pprev and
    //! pskip, which are at risk of becoming dangling pointers in a copied
    //! instance.
    //!
    //! We declare these protected instead of simply deleting them so that
    //! CDiskBlockIndex can reuse copy construction.
    CBlockIndex(const CBlockIndex&) = default;
    CBlockIndex& operator=(const CBlockIndex&) = delete;
    CBlockIndex(CBlockIndex&&) = delete;
    CBlockIndex& operator=(CBlockIndex&&) = delete;
};

arith_uint256 GetBlockProof(const CBlockIndex& block);
/** Return the time it would take to redo the work difference between from and to, assuming the current hashrate corresponds to the difficulty at tip, in seconds. */
int64_t GetBlockProofEquivalentTime(const CBlockIndex& to, const CBlockIndex& from, const CBlockIndex& tip, const Consensus::Params&);
/** Find the forking point between two chain tips. */
const CBlockIndex* LastCommonAncestor(const CBlockIndex* pa, const CBlockIndex* pb);


/** Used to marshal pointers into hashes for db storage. */
class CDiskBlockIndex : public CBlockIndex
{
    /** Historically CBlockLocator's version field has been written to disk
     * streams as the client version, but the value has never been used.
     *
     * Hard-code to the highest client version ever written.
     * SerParams can be used if the field requires any meaning in the future.
     **/
    // SYSCOIN: BTCPREV and the cumulative BTCC receipt state must survive
    // restart and reindex. Version-gating the extended block-index record
    // preserves decoding of databases written before either field existed.
    // NOTE: This is a legacy, historically-unused on-disk version marker for CDiskBlockIndex records.
    // Bumping it allows backwards-compatible extension of the serialized format.
    static constexpr int DUMMY_VERSION = 259900;
    static constexpr int DISK_INDEX_VERSION_BTCPREV = DUMMY_VERSION + 1;
    static constexpr int DISK_INDEX_VERSION_PQ_RECEIPT_STATE =
        DUMMY_VERSION + 2;

public:
    uint256 hashPrev;

    CDiskBlockIndex()
    {
        hashPrev = uint256();
    }

    explicit CDiskBlockIndex(const CBlockIndex* pindex) : CBlockIndex(*pindex)
    {
        hashPrev = (pprev ? pprev->GetBlockHash() : uint256());
    }

    SERIALIZE_METHODS(CDiskBlockIndex, obj)
    {
        LOCK(::cs_main);
        int _nVersion = DUMMY_VERSION;
        // SYSCOIN: BTCPREV predates PQ receipt indexing. All first-release PQ
        // receipt fields share one extension version; there are no supported
        // intermediate PQ block-index layouts.
        SER_WRITE(obj, {
            if (obj.pqPaymentAuditReceiptCursorHeight != -1 ||
                obj.pqPaymentAuditReceiptCursorEpoch != 0 ||
                !obj.pqPaymentAuditReceiptCursorSealHash.IsNull() ||
                !obj.pqPaymentAuditReceiptCursorLogicalId.IsNull() ||
                !obj.pqPaymentAuditReceiptCursorWitnessId.IsNull() ||
                !obj.pqPaymentAuditReceiptStateHash.IsNull() ||
                !obj.pqPaymentProbationStateHash.IsNull() ||
                obj.pqBTCCReceiptCursorHeight != -1 ||
                !obj.pqBTCCReceiptCursorSysHash.IsNull() ||
                !obj.pqBTCCReceiptCursorBTCHash.IsNull() ||
                !obj.pqBTCCReceiptStateHash.IsNull() ||
                obj.pqBTCCReceiptLatestTargetHeight != -1 ||
                obj.pqBTCCReceiptLatestCarrierHeight != -1 ||
                !obj.pqBTCCReceiptLogicalId.IsNull() ||
                obj.pqRecoveryRefreshGroup != 0 ||
                !obj.pqRecoveryRefreshEntropyBlockHash.IsNull() ||
                !obj.pqRecoveryRefreshParentWorkHash.IsNull() ||
                !obj.pqRecoveryRefreshCommitmentHash.IsNull() ||
                obj.pqRecoveryRefreshWorkValidated) {
                _nVersion = DISK_INDEX_VERSION_PQ_RECEIPT_STATE;
            } else if (!obj.btcpPrevCommitment.IsNull()) {
                _nVersion = DISK_INDEX_VERSION_BTCPREV;
            }
        });
        READWRITE(VARINT_MODE(_nVersion, VarIntMode::NONNEGATIVE_SIGNED));
        SER_READ(obj, if (_nVersion > DISK_INDEX_VERSION_PQ_RECEIPT_STATE) {
            throw std::ios_base::failure(
                "unsupported PQ block-index record version");
        });

        READWRITE(VARINT_MODE(obj.nHeight, VarIntMode::NONNEGATIVE_SIGNED));
        READWRITE(VARINT(obj.nStatus));
        READWRITE(VARINT(obj.nTx));
        if (obj.nStatus & (BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO)) READWRITE(VARINT_MODE(obj.nFile, VarIntMode::NONNEGATIVE_SIGNED));
        if (obj.nStatus & BLOCK_HAVE_DATA) READWRITE(VARINT(obj.nDataPos));
        if (obj.nStatus & BLOCK_HAVE_UNDO) READWRITE(VARINT(obj.nUndoPos));

        // block header
        READWRITE(obj.nVersion);
        READWRITE(obj.hashPrev);
        READWRITE(obj.hashMerkleRoot);
        READWRITE(obj.nTime);
        READWRITE(obj.nBits);
        READWRITE(obj.nNonce);
        if (_nVersion >= DISK_INDEX_VERSION_BTCPREV) {
            READWRITE(obj.btcpPrevCommitment);
        }
        // SYSCOIN: The sole PQ extension is exact and indivisible. Historical
        // DUMMY/BTCPREV-only block indexes remain readable.
        if (_nVersion >= DISK_INDEX_VERSION_PQ_RECEIPT_STATE) {
            READWRITE(obj.pqBTCCReceiptCursorHeight,
                      obj.pqBTCCReceiptCursorSysHash,
                      obj.pqBTCCReceiptCursorBTCHash,
                      obj.pqBTCCReceiptStateHash,
                      obj.pqBTCCReceiptLatestTargetHeight,
                      obj.pqBTCCReceiptLatestCarrierHeight,
                      obj.pqBTCCReceiptLogicalId,
                      obj.pqPaymentAuditReceiptCursorHeight,
                      obj.pqPaymentAuditReceiptCursorEpoch,
                      obj.pqPaymentAuditReceiptCursorSealHash,
                      obj.pqPaymentAuditReceiptCursorLogicalId,
                      obj.pqPaymentAuditReceiptCursorWitnessId,
                      obj.pqPaymentAuditReceiptStateHash,
                      obj.pqPaymentProbationStateHash,
                      obj.pqRecoveryRefreshGroup,
                      obj.pqRecoveryRefreshEntropyBlockHash,
                      obj.pqRecoveryRefreshParentWorkHash,
                      obj.pqRecoveryRefreshCommitmentHash,
                      obj.pqRecoveryRefreshWorkValidated);
        }
    }

    uint256 ConstructBlockHash() const
    {
        // SYSCOIN
        CPureBlockHeader block;
        block.nVersion = nVersion;
        block.hashPrevBlock = hashPrev;
        block.hashMerkleRoot = hashMerkleRoot;
        block.nTime = nTime;
        block.nBits = nBits;
        block.nNonce = nNonce;
        return block.GetHash();
    }

    uint256 GetBlockHash() = delete;
    std::string ToString() = delete;
};

/** An in-memory indexed chain of blocks. */
class CChain
{
private:
    std::vector<CBlockIndex*> vChain;

public:
    CChain() = default;
    CChain(const CChain&) = delete;
    CChain& operator=(const CChain&) = delete;

    /** Returns the index entry for the genesis block of this chain, or nullptr if none. */
    CBlockIndex* Genesis() const
    {
        return vChain.size() > 0 ? vChain[0] : nullptr;
    }

    /** Returns the index entry for the tip of this chain, or nullptr if none. */
    CBlockIndex* Tip() const
    {
        return vChain.size() > 0 ? vChain[vChain.size() - 1] : nullptr;
    }

    /** Returns the index entry at a particular height in this chain, or nullptr if no such height exists. */
    CBlockIndex* operator[](int nHeight) const
    {
        if (nHeight < 0 || nHeight >= (int)vChain.size())
            return nullptr;
        return vChain[nHeight];
    }

    /** Efficiently check whether a block is present in this chain. */
    bool Contains(const CBlockIndex* pindex) const
    {
        return (*this)[pindex->nHeight] == pindex;
    }

    /** Find the successor of a block in this chain, or nullptr if the given index is not found or is the tip. */
    CBlockIndex* Next(const CBlockIndex* pindex) const
    {
        if (Contains(pindex))
            return (*this)[pindex->nHeight + 1];
        else
            return nullptr;
    }

    /** Return the maximal height in the chain. Is equal to chain.Tip() ? chain.Tip()->nHeight : -1. */
    int Height() const
    {
        return int(vChain.size()) - 1;
    }

    /** Set/initialize a chain with a given tip. */
    void SetTip(CBlockIndex& block);

    /** Return a CBlockLocator that refers to the tip in of this chain. */
    CBlockLocator GetLocator() const;

    /** Find the last common block between this chain and a block index entry. */
    const CBlockIndex* FindFork(const CBlockIndex* pindex) const;

    /** Find the earliest block with timestamp equal or greater than the given time and height equal or greater than the given height. */
    CBlockIndex* FindEarliestAtLeast(int64_t nTime, int height) const;
};

/** Get a locator for a block index entry. */
CBlockLocator GetLocator(const CBlockIndex* index);

/** Construct a list of hash entries to put in a locator.  */
std::vector<uint256> LocatorEntries(const CBlockIndex* index);

#endif // SYSCOIN_CHAIN_H
