// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/pq_legacy_migration.h>

#include <chain.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/pq_migration_config.h>
#include <consensus/validation.h>
#include <dbwrapper.h>
#include <evo/deterministicmns.h>
#include <flatfile.h>
#include <hash.h>
#include <logging.h>
#include <nevm/nevm.h>
#include <node/blockstorage.h>
#include <node/caches.h>
#include <node/chainstate.h>
#include <node/pq_activation_handoff.h>
#include <node/pq_legacy_database.h>
#include <node/pq_legacy_upgrade.h>
#include <node/utxo_snapshot.h>
#include <script/p2mr.h>
#include <streams.h>
#include <txdb.h>
#include <util/fs.h>
#include <util/translation.h>
#include <validation.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace node {
namespace {
constexpr uint8_t DB_BEST_BLOCK{'B'};
constexpr uint8_t DB_HEAD_BLOCKS{'H'};
constexpr uint8_t DB_BLOCK_INDEX{'b'};
constexpr uint8_t DB_FLAG{'F'};
constexpr std::size_t INSPECTION_CACHE_BYTES{1 << 20};

template <typename Key, typename Value>
std::optional<Value> ReadExact(CDBWrapper& db, const Key& key,
                               std::size_t max_value_size)
{
    std::unique_ptr<CDBIterator> cursor{db.NewIterator()};
    cursor->Seek(key);
    cursor->CheckStatus();
    Key found;
    if (!cursor->Valid() || !cursor->GetKey(found) || found != key) {
        return std::nullopt;
    }
    Value value;
    if (!cursor->GetKeyExact(found) ||
        cursor->GetValueSize() > max_value_size ||
        !cursor->GetValueExact(value)) {
        throw dbwrapper_error("Malformed legacy database record during PQ upgrade");
    }
    return value;
}

bool Fail(bilingual_str& error, const std::string& message)
{
    error = Untranslated(message);
    return false;
}

DBParams InspectionParams(const ChainstateManager& chainman,
                          const fs::path& path)
{
    return {.path = path,
            .cache_bytes = INSPECTION_CACHE_BYTES,
            .options = chainman.m_options.block_tree_db};
}

/** Getters treat malformed markers as absent; validate exact encodings first. */
bool ReadLegacyCoinsTip(const ChainstateManager& chainman, uint256& best,
                        bilingual_str& error)
{
    const fs::path path{chainman.m_options.datadir / "chainstate"};
    if (!fs::exists(path)) return true;
    {
        CDBWrapper raw{InspectionParams(chainman, path)};
        const auto heads{ReadExact<uint8_t, std::vector<uint256>>(
            raw, DB_HEAD_BLOCKS, 1 + 2 * uint256::size())};
        if (heads && !heads->empty()) {
            return Fail(error,
                "Legacy coins have an interrupted flush. Restart the legacy "
                "Syscoin release and shut it down cleanly before the PQ upgrade.");
        }
        const auto stored{ReadExact<uint8_t, uint256>(
            raw, DB_BEST_BLOCK, uint256::size())};
        best = stored.value_or(uint256{});
    }
    CCoinsViewDB coins{InspectionParams(chainman, path),
                       chainman.m_options.coins_view};
    if (coins.NeedsUpgrade() || coins.GetBestBlock() != best ||
        !coins.GetHeadBlocks().empty()) {
        return Fail(error,
            "Legacy coins are not a clean supported chainstate. Restart the "
            "legacy Syscoin release before the PQ upgrade.");
    }
    return true;
}

bool ReadSourceIndex(BlockTreeDB& db, const uint256& hash,
                     CDiskBlockIndex& index, bilingual_str& error)
{
    if (hash.IsNull() ||
        !db.Read(std::make_pair(DB_BLOCK_INDEX, hash), index)) {
        return Fail(error,
            "The legacy block index is missing or unreadable. Restore a "
            "complete legacy datadir before the PQ upgrade.");
    }
    return true;
}

/** Check witness bytes omitted from the transaction Merkle root. */
bool CheckLegacyWitnessCommitment(const CBlock& block, int32_t height,
                                  const Consensus::Params& consensus)
{
    const int commitment{height >= consensus.SegwitHeight
        ? GetWitnessCommitmentIndex(block) : NO_WITNESS_COMMITMENT};
    if (commitment == NO_WITNESS_COMMITMENT) {
        return std::none_of(block.vtx.begin(), block.vtx.end(),
                            [](const auto& tx) { return tx->HasWitness(); });
    }
    // CheckBlock has already established a nonempty coinbase input vector.
    const auto& witness{block.vtx[0]->vin[0].scriptWitness.stack};
    if (witness.size() != 1 || witness[0].size() != 32) return false;
    uint256 root{BlockWitnessMerkleRoot(block)};
    CHash256().Write(root).Write(witness[0]).Finalize(root);
    const auto& script{block.vtx[0]->vout[commitment].scriptPubKey};
    return std::equal(root.begin(), root.end(), script.begin() + 6);
}

/** Authenticate complete disk records before authorizing the coins reset. */
bool InspectLegacyBlock(const ChainstateManager& chainman,
                         const CDiskBlockIndex& index, const uint256& hash,
                         uintmax_t file_size, bilingual_str& error)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    const auto fail = [&](const std::string& reason) {
        return Fail(error, "Legacy block " + hash.ToString() + " at height " +
            std::to_string(index.nHeight) + " is incomplete or corrupt (" + reason +
            "). Restore the complete local block history before upgrading; "
            "no chainstate was erased.");
    };
    try {
        if (index.nDataPos < BLOCK_SERIALIZATION_HEADER_SIZE) {
            return fail("invalid disk position");
        }
        const FlatFilePos framing{index.nFile, index.nDataPos -
            static_cast<unsigned int>(BLOCK_SERIALIZATION_HEADER_SIZE)};
        auto file{chainman.m_blockman.OpenBlockFile(framing, /*fReadOnly=*/true)};
        if (file.IsNull()) return fail("cannot open block file");
        MessageStartChars magic;
        unsigned int size;
        file >> magic >> size;
        // Match the block importer's bound: a disk record can contain 32 MiB
        // of NEVM payload in addition to the Core block, exceeding MAX_SIZE.
        if (magic != chainman.GetParams().MessageStart() || size < 80 ||
            size > MAX_BLOCK_SERIALIZED_SIZE ||
            uint64_t{index.nDataPos} + size > file_size) {
            return fail("invalid or truncated block record");
        }
        std::vector<uint8_t> bytes(size);
        file.read(MakeWritableByteSpan(bytes));
        SpanReader reader{SER_DISK, file.GetVersion(), bytes};
        CBlock block;
        reader >> block;
        if (!reader.empty() || block.GetHash() != hash ||
            index.ConstructBlockHash() != hash ||
            block.hashPrevBlock != index.hashPrev || block.vtx.size() != index.nTx) {
            return fail("block record does not match its index");
        }
        // Check committed Core/NEVM data and the AuxPoW wrapper without loading
        // PoDA sidecars, executing Geth, or applying new contextual PQ rules
        // to the legacy suffix. Those checks belong to the subsequent replay.
        BlockValidationState state;
        if (!CheckBlock(block, state, chainman.GetConsensus())) {
            return fail(state.ToString());
        }
        if (!CheckLegacyWitnessCommitment(block, index.nHeight, chainman.GetConsensus())) {
            return fail("witness commitment mismatch");
        }
        if (block.IsNEVM()) {
            CNEVMHeader commitment;
            if (!GetNEVMData(state, block, commitment)) return fail(state.ToString());
            std::string payload_error;
            if (!CheckNEVMBlockPayloadIntegrity(block.vchNEVMBlockData, commitment, payload_error)) {
                return fail(payload_error);
            }
        }
        return true;
    } catch (const std::exception& exception) {
        return fail(exception.what());
    }
}

ChainstateLoadStatus PreparationFailure(bilingual_str& error, const std::string& message)
{
    Fail(error, message);
    return ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB;
}

ChainstateLoadStatus InspectLegacyHistory(ChainstateManager& chainman,
                          const ChainstateLoadOptions& options,
                          BlockTreeDB& db, const uint256& best,
                          const CDiskBlockIndex& tip,
                          PQLegacyUpgradeRecord& record,
                          bilingual_str& error,
                          bool require_legacy_validity = true)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    const auto& consensus{chainman.GetConsensus()};
    const auto pruned{ReadExact<std::pair<uint8_t, std::string>, uint8_t>(
        db, {DB_FLAG, "prunedblockfiles"}, sizeof(uint8_t))};
    if (pruned && *pruned != uint8_t{'0'} && *pruned != uint8_t{'1'}) {
        return PreparationFailure(error, "Invalid legacy pruning flag; the datadir was not changed.");
    }
    if (pruned && *pruned == uint8_t{'1'}) {
        return PreparationFailure(error,
            "Automatic PQ upgrade requires the complete local block history. "
            "This legacy datadir was pruned; restore an unpruned legacy datadir "
            "before upgrading. No chainstate was erased.");
    }
    if (require_legacy_validity &&
        (!tip.IsValid(BLOCK_VALID_SCRIPTS) || tip.IsAssumedValid())) {
        return PreparationFailure(error,
            "The legacy coins tip is not fully validated. Finish validation "
            "with the legacy Syscoin release before the PQ upgrade.");
    }

    record = {.genesis_hash = consensus.hashGenesisBlock,
              .activation_height = consensus.nPQActivationHeight,
              .legacy_tip_height = tip.nHeight,
              .legacy_tip_hash = best,
              .predecessor_hash = {}};
    const int32_t predecessor_height{record.activation_height - 1};
    std::unordered_map<int, uintmax_t> block_file_sizes;
    int last_file{0};
    uint256 hash{best};
    CDiskBlockIndex cursor{tip};
    LogPrintf("Checking retained legacy blocks before paired PQ replay from "
              "height %d (activation %d)\n", tip.nHeight,
              record.activation_height);
    for (int32_t height{tip.nHeight}; height >= 0; --height) {
        if (options.check_interrupt && options.check_interrupt()) {
            error = Untranslated("PQ upgrade preflight interrupted; no chainstate was erased.");
            return ChainstateLoadStatus::INTERRUPTED;
        }
        if (cursor.nHeight != height ||
            (require_legacy_validity &&
             ((cursor.nStatus & (BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK)) != 0 ||
              cursor.IsAssumedValid() ||
              (height > 0 && !cursor.IsValid(BLOCK_VALID_SCRIPTS))))) {
            return PreparationFailure(error,
                "Legacy history is inconsistent or not fully validated. "
                "Finish validation with the legacy Syscoin release before upgrading.");
        }
        if ((cursor.nStatus & BLOCK_HAVE_DATA) == 0 || cursor.nFile < 0) {
            return PreparationFailure(error,
                "Automatic PQ upgrade requires every local block body. "
                "Legacy history is pruned or incomplete; no chainstate was erased.");
        }
        auto found{block_file_sizes.find(cursor.nFile)};
        if (found == block_file_sizes.end()) {
            const fs::path file{chainman.m_blockman.GetBlockPosFilename(
                FlatFilePos{cursor.nFile, 0})};
            if (!fs::is_regular_file(file)) {
                return PreparationFailure(error,
                    "A legacy block file is missing. Restore the complete "
                    "local block history before upgrading; no chainstate was erased.");
            }
            last_file = std::max(last_file, cursor.nFile);
            found = block_file_sizes.emplace(cursor.nFile, fs::file_size(file)).first;
        }
        if (!InspectLegacyBlock(chainman, cursor, hash, found->second, error)) return ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB;
        if (height == predecessor_height) record.predecessor_hash = hash;
        if (height == 0) {
            if (hash != consensus.hashGenesisBlock || !cursor.hashPrev.IsNull()) {
                return PreparationFailure(error,
                    "Legacy history has the wrong genesis; the datadir was not changed.");
            }
            break;
        }
        hash = cursor.hashPrev;
        if (!ReadSourceIndex(db, hash, cursor, error)) return ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB;
    }
    // SYSCOIN: ImportBlocks scans consecutive files from zero, including
    // intervening files with no active-chain blocks.
    for (int file{0}; file < last_file; ++file) {
        if (options.check_interrupt && options.check_interrupt()) {
            error = Untranslated("PQ upgrade preflight interrupted; no chainstate was erased.");
            return ChainstateLoadStatus::INTERRUPTED;
        }
        if (block_file_sizes.count(file)) continue;
        const FlatFilePos pos{file, 0};
        if (!fs::is_regular_file(chainman.m_blockman.GetBlockPosFilename(pos)) ||
            chainman.m_blockman.OpenBlockFile(pos, /*fReadOnly=*/true).IsNull()) {
            return PreparationFailure(error, "Legacy block files are not contiguous and readable; "
                                      "restore complete local history before upgrading.");
        }
    }
    if (!record.IsValid()) {
        return PreparationFailure(error, "Cannot authenticate the legacy activation predecessor.");
    }
    return ChainstateLoadStatus::SUCCESS;
}

// SYSCOIN: The 5.1.3 index predates both schedule keys. Its cached
// decisions already cover preparation through A-1, including side branches.
// Rebuild from the checked files instead of stamping those decisions as PQ.
bool PlanLegacyIndex(BlockTreeDB& db, const Consensus::Params& consensus,
                     const PQLegacyUpgradeRecord& record, bool prune,
                     bool& reindex, bilingual_str& error)
{
    if (db.HasPQActivationHandoff()) {
        PQActivationHandoffRecord handoff;
        if (!db.ReadPQActivationHandoff(handoff) ||
            !handoff.IsValid(record.activation_height) ||
            handoff.state != PQActivationHandoffState::PINNED ||
            handoff.predecessor_hash != record.predecessor_hash) {
            return Fail(error, "The saved PQ handoff conflicts with the legacy upgrade; "
                        "no chainstate was erased.");
        }
    }
    if (record.phase == PQLegacyUpgradePhase::REBUILD_REQUIRED &&
        p2mr::ShrincsPreparationStart(consensus) <= record.legacy_tip_height &&
        !db.HasShrincsPreparationMarkers()) {
        reindex = true;
    }
    // The index may already be rebound while an interrupted import still
    // needs the original files. A completed migration allows normal pruning.
    if (prune && reindex) {
        bool importing{false};
        db.ReadReindexing(importing);
        if (record.phase == PQLegacyUpgradePhase::REBUILD_REQUIRED || importing) {
            return Fail(error, "Disable pruning until the PQ upgrade finishes importing local blocks.");
        }
    }
    return true;
}

void RequestPairedReplay(ChainstateManager& chainman,
                         ChainstateLoadOptions& options,
                         const PQLegacyUpgradeRecord& record)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    options.reindex_chainstate = true;
    options.fReindexGeth = true;
    fReindexGeth = true;
    chainman.SetPQLegacyUpgrade(record, /*rebuilding=*/true);
}
} // namespace

ChainstateLoadStatus PreparePQLegacyUpgrade(ChainstateManager& chainman,
                            ChainstateLoadOptions& options,
                            const CacheSizes& cache_sizes,
                            bilingual_str& error)
{
    AssertLockHeld(cs_main);
    error = {};
    if (options.block_tree_db_in_memory || options.coins_db_in_memory) return ChainstateLoadStatus::SUCCESS;
    (void)cache_sizes; // Inspection is bounded independently of the live caches.
    try {
        const auto& consensus{chainman.GetConsensus()};
        const fs::path& datadir{chainman.m_options.datadir};
        PQLegacyUpgradeJournal journal{InspectionParams(chainman, datadir / "pq-upgrade")};
        if (!consensus.hashPQLegacyBootstrapBlock.IsNull()) {
            if (Consensus::CheckPQActivationConfiguration(consensus) !=
                    Consensus::PQActivationResult::VALID) {
                return PreparationFailure(error, "The PQ legacy bootstrap checkpoint requires a valid activation height.");
            }
            // Inspect before a requested reindex can erase the block index.
            // A later release may authenticate fresh history, never replace
            // an already established, conflicting local handoff.
            const fs::path index_path{datadir / "blocks" / "index"};
            if (fs::exists(index_path)) {
                BlockTreeDB block_db{InspectionParams(chainman, index_path)};
                if (block_db.HasPQActivationHandoff()) {
                    PQActivationHandoffRecord handoff;
                    if (!block_db.ReadPQActivationHandoff(handoff) ||
                        !handoff.IsValid(consensus.nPQActivationHeight) ||
                        handoff.state == PQActivationHandoffState::FAILED ||
                        (handoff.state == PQActivationHandoffState::PINNED &&
                         handoff.predecessor_hash != consensus.hashPQLegacyBootstrapBlock)) {
                        return PreparationFailure(error, "The saved PQ handoff conflicts with the release bootstrap "
                                           "checkpoint; no chainstate was erased.");
                    }
                }
            }
        }
        if (auto record{journal.ReadUpgrade()}) {
            if (Consensus::CheckPQActivationConfiguration(consensus) !=
                    Consensus::PQActivationResult::VALID ||
                record->genesis_hash != consensus.hashGenesisBlock ||
                record->activation_height != consensus.nPQActivationHeight ||
                (!consensus.hashPQLegacyBootstrapBlock.IsNull() &&
                 record->predecessor_hash != consensus.hashPQLegacyBootstrapBlock)) {
                return PreparationFailure(error,
                    "The saved PQ upgrade disagrees with the network, activation "
                    "height, or legacy bootstrap checkpoint; the datadir was not changed.");
            }
            if (record->phase == PQLegacyUpgradePhase::REBUILD_REQUIRED ||
                options.reindex || options.reindex_chainstate) {
                bool reindex{options.reindex};
                uint256 best;
                if (record->phase == PQLegacyUpgradePhase::REBUILD_REQUIRED &&
                    !ReadLegacyCoinsTip(chainman, best, error)) {
                    return ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB;
                }
                const fs::path index_path{datadir / "blocks" / "index"};
                if (best == record->legacy_tip_hash && !fs::exists(index_path)) {
                    return PreparationFailure(error, "The saved PQ upgrade has no retained block index; "
                                               "no chainstate was erased.");
                }
                BlockTreeDB block_db{InspectionParams(chainman, index_path)};
                if (!PlanLegacyIndex(block_db, consensus, *record, options.prune, reindex, error)) {
                    return ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB;
                }
                if (best == record->legacy_tip_hash) {
                    // An interrupted preparation may still be about to erase
                    // the original coins. Recheck its replay inputs, including
                    // journals captured by an older header-only preflight.
                    // Saved provenance remains authoritative: suffix validity
                    // may already have been lowered before the coins reset.
                    CDiskBlockIndex tip;
                    if (!ReadSourceIndex(block_db, best, tip, error)) return ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB;
                    PQLegacyUpgradeRecord inspected;
                    const auto status{InspectLegacyHistory(chainman, options, block_db, best, tip,
                        inspected, error, /*require_legacy_validity=*/false)};
                    if (status != ChainstateLoadStatus::SUCCESS) return status;
                    if (inspected != *record) {
                        return PreparationFailure(error, "Retained legacy history disagrees with the saved PQ "
                                           "upgrade; no chainstate was erased.");
                    }
                }
                if (!journal.RequireReplayRebuild()) {
                    return PreparationFailure(error, "Cannot persist the paired PQ rebuild request.");
                }
                record->phase = PQLegacyUpgradePhase::REBUILD_REQUIRED;
                options.reindex = reindex;
                RequestPairedReplay(chainman, options, *record);
            } else {
                chainman.SetPQLegacyUpgrade(*record, /*rebuilding=*/false);
            }
            return ChainstateLoadStatus::SUCCESS;
        }
        if (journal.HasBLSFreeHistory()) return ChainstateLoadStatus::SUCCESS;

        NEVMRootSchema roots{NEVMRootSchema::EMPTY};
        const fs::path root_path{datadir / "nevmtxroots"};
        if (fs::exists(root_path)) {
            CDBWrapper root_db{InspectionParams(chainman, root_path)};
            roots = InspectNEVMRootSchema(root_db);
        }
        if (roots == NEVMRootSchema::CORRUPT) {
            return PreparationFailure(error,
                "Cannot identify the NEVM roots database for PQ upgrade. "
                "Restore a valid datadir before upgrading; no chainstate was erased.");
        }
        const bool has_inverse{fs::exists(datadir / "evodb_dmn_inverse")};
        if (has_inverse && roots == NEVMRootSchema::LEGACY) {
            return PreparationFailure(error,
                "Legacy NEVM roots coexist with new inverse-journal state. "
                "The datadir's validation origin is ambiguous; automatic PQ "
                "upgrade cannot capture it and no chainstate was erased.");
        }
        if (roots == NEVMRootSchema::CURRENT || has_inverse) {
            return journal.MarkBLSFreeHistory() ? ChainstateLoadStatus::SUCCESS :
                   PreparationFailure(error, "Cannot persist the BLS-free history origin marker.");
        }

        uint256 best;
        if (!ReadLegacyCoinsTip(chainman, best, error)) return ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB;
        if (best.IsNull()) {
            if (roots == NEVMRootSchema::LEGACY) {
                return PreparationFailure(error,
                    "Legacy NEVM roots have no clean coins endpoint. Restore "
                    "a complete legacy datadir before the PQ upgrade.");
            }
            return journal.MarkBLSFreeHistory() ? ChainstateLoadStatus::SUCCESS :
                   PreparationFailure(error, "Cannot persist the BLS-free history origin marker.");
        }
        const fs::path block_index_path{datadir / "blocks" / "index"};
        if (!fs::exists(block_index_path)) {
            return PreparationFailure(error, "Legacy coins have no block index; the datadir was not changed.");
        }
        BlockTreeDB block_db{InspectionParams(chainman, block_index_path)};
        CDiskBlockIndex tip;
        if (!ReadSourceIndex(block_db, best, tip, error)) return ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB;
        if (roots == NEVMRootSchema::EMPTY &&
            tip.nHeight >= consensus.nNEVMStartBlock) {
            return PreparationFailure(error,
                "The existing chainstate is missing its NEVM roots. It cannot "
                "establish legacy upgrade provenance; no chainstate was erased.");
        }
        if (fs::exists(datadir / fs::u8path(
                "chainstate" + std::string{SNAPSHOT_CHAINSTATE_SUFFIX}))) {
            return PreparationFailure(error,
                "An AssumeUTXO snapshot chainstate is present. Automatic PQ "
                "upgrade requires the fully validated legacy active chainstate; "
                "finish snapshot validation with the legacy release first. "
                "No chainstate was erased.");
        }
        if (Consensus::CheckPQActivationConfiguration(consensus) !=
            Consensus::PQActivationResult::VALID) {
            return PreparationFailure(error,
                "This legacy datadir requires a PQ release with a configured "
                "activation height. The sync-only release cannot upgrade it; "
                "continue using the legacy release. No chainstate was erased.");
        }
        if (tip.nHeight < consensus.nPQActivationHeight - 1) {
            return PreparationFailure(error,
                "The legacy datadir has not reached the block before PQ "
                "activation. Continue syncing with the legacy release through "
                "activation height minus one, shut down cleanly, then upgrade.");
        }
        const fs::path dmn_path{datadir / "evodb_dmn"};
        if (!fs::exists(dmn_path)) {
            return PreparationFailure(error, "The legacy deterministic masternode snapshot is missing.");
        }
        {
            CDBWrapper dmn_db{InspectionParams(chainman, dmn_path)};
            const auto snapshot{ReadExact<uint256, CDeterministicMNList>(
                dmn_db, best,
                CDeterministicMNManager::SNAPSHOT_GC_MAX_RECORD_BYTES)};
            if (!snapshot || snapshot->IsNull() ||
                snapshot->GetBlockHash() != best ||
                snapshot->GetHeight() != tip.nHeight) {
                return PreparationFailure(error,
                    "The exact legacy coins-tip masternode snapshot is missing "
                    "or inconsistent; no chainstate was erased.");
            }
        }

        PQLegacyUpgradeRecord record;
        const auto status{InspectLegacyHistory(chainman, options, block_db, best, tip,
                                               record, error)};
        if (status != ChainstateLoadStatus::SUCCESS) return status;
        if (!consensus.hashPQLegacyBootstrapBlock.IsNull() &&
            record.predecessor_hash != consensus.hashPQLegacyBootstrapBlock) {
            return PreparationFailure(error, "The legacy predecessor conflicts with the release bootstrap "
                               "checkpoint; no chainstate was erased.");
        }
        bool reindex{options.reindex};
        if (!PlanLegacyIndex(block_db, consensus, record, options.prune, reindex, error)) {
            return ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB;
        }
        if (!journal.CaptureLegacyUpgrade(record)) {
            return PreparationFailure(error, "Cannot persist authenticated legacy upgrade provenance.");
        }
        options.reindex = reindex;
        RequestPairedReplay(chainman, options, record);
        LogPrintf("Captured legacy PQ predecessor %s at height %d; rebuilding "
                  "Core chainstate and paired Geth from retained local blocks\n",
                  record.predecessor_hash.ToString(), record.activation_height - 1);
        return ChainstateLoadStatus::SUCCESS;
    } catch (const std::exception& exception) {
        return PreparationFailure(error,
            std::string{"Cannot prepare the direct PQ upgrade: "} + exception.what());
    }
}
} // namespace node
