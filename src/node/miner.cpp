// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/miner.h>

#include <auxpow.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <common/args.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <logging.h>
#include <node/blockstorage.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <pow.h>
#include <primitives/transaction.h>
#include <timedata.h>
#include <util/moneystr.h>
#include <validation.h>

#include <algorithm>
#include <utility>
// SYSCOIN
#include <masternode/masternodepayments.h>
#include <masternode/masternodesync.h>
#include <evo/specialtx.h>
#include <evo/deterministicmns.h>
#include <governance/governance.h>
#include <governance/governanceclasses.h>
#include <llmq/quorums_chainlocks.h>
#include <llmq/pq_btcc.h>
#include <llmq/pq_recovery_refresh.h>
#include <validationinterface.h>
namespace node {
int64_t UpdateTime(CBlockHeader* pblock, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev)
{
    int64_t nOldTime = pblock->nTime;
    int64_t nNewTime{std::max<int64_t>(pindexPrev->GetMedianTimePast() + 1, TicksSinceEpoch<std::chrono::seconds>(GetAdjustedTime()))};

    if (nOldTime < nNewTime) {
        pblock->nTime = nNewTime;
    }

    // Updating time can change work required on testnet:
    if (consensusParams.fPowAllowMinDifficultyBlocks) {
        pblock->nBits = GetNextWorkRequired(pindexPrev, pblock, consensusParams);
    }

    return nNewTime - nOldTime;
}
// SYSCOIN
void RegenerateCommitments(CBlock& block, ChainstateManager& chainman, const std::vector<unsigned char> &vchExtraData)
{
    CMutableTransaction tx{*block.vtx.at(0)};
    tx.vout.erase(tx.vout.begin() + GetWitnessCommitmentIndex(block));
    block.vtx.at(0) = MakeTransactionRef(tx);

    const CBlockIndex* prev_block = WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(block.hashPrevBlock));
    // SYSCOIN
    chainman.GenerateCoinbaseCommitment(block, prev_block, vchExtraData);

    block.hashMerkleRoot = BlockMerkleRoot(block);
}

static BlockAssembler::Options ClampOptions(BlockAssembler::Options options)
{
    // Limit weight to between 4K and DEFAULT_BLOCK_MAX_WEIGHT for sanity:
    options.nBlockMaxWeight = std::clamp<size_t>(options.nBlockMaxWeight, 4000, DEFAULT_BLOCK_MAX_WEIGHT);
    return options;
}

BlockAssembler::BlockAssembler(Chainstate& chainstate, const CTxMemPool* mempool, const Options& options)
    : chainparams{chainstate.m_chainman.GetParams()},
      m_mempool{mempool},
      m_chainstate{chainstate},
      m_options{ClampOptions(options)}
{
}

void ApplyArgsManOptions(const ArgsManager& args, BlockAssembler::Options& options)
{
    // Block resource limits
    options.nBlockMaxWeight = args.GetIntArg("-blockmaxweight", options.nBlockMaxWeight);
    if (const auto blockmintxfee{args.GetArg("-blockmintxfee")}) {
        if (const auto parsed{ParseMoney(*blockmintxfee)}) options.blockMinFeeRate = CFeeRate{*parsed};
    }
}
static BlockAssembler::Options ConfiguredOptions()
{
    BlockAssembler::Options options;
    ApplyArgsManOptions(gArgs, options);
    return options;
}

BlockAssembler::BlockAssembler(Chainstate& chainstate, const CTxMemPool* mempool)
    : BlockAssembler(chainstate, mempool, ConfiguredOptions()) {}

// SYSCOIN BEGIN: One central gate covers GBT and every direct generate RPC.
bool ShouldCreateBlockTemplate(bool pq_participation_allowed) noexcept
{
    return pq_participation_allowed;
}
// SYSCOIN END: Public PQ activation block-production gate.

void BlockAssembler::resetBlock()
{
    inBlock.clear();

    // Reserve space for coinbase tx
    nBlockWeight = 4000;
    nBlockSigOpsCost = 400;

    // These counters do not include coinbase tx
    nBlockTx = 0;
    nFees = 0;
    // SYSCOIN
    nNumNEVMDataTxs = 0;
}

// SYSCOIN: Merge mining may supply the scheduled Bitcoin parent commitment.
std::unique_ptr<CBlockTemplate> BlockAssembler::CreateNewBlock(
    const CScript& scriptPubKeyIn,
    const std::optional<uint256>& auxpow_btc_prev)
{
    const auto time_start{SteadyClock::now()};

    resetBlock();

    pblocktemplate.reset(new CBlockTemplate());

    if (!pblocktemplate.get()) {
        return nullptr;
    }
    CBlock* const pblock = &pblocktemplate->block; // pointer for convenience

    // Add dummy coinbase tx as first transaction
    pblock->vtx.emplace_back();
    pblocktemplate->vTxFees.push_back(-1); // updated at end
    pblocktemplate->vTxSigOpsCost.push_back(-1); // updated at end

    LOCK(::cs_main);
    CBlockIndex* pindexPrev = m_chainstate.m_chain.Tip();
    assert(pindexPrev != nullptr);
    // SYSCOIN BEGIN: Block production requires authenticated handoff
    // participation; historical replay is always sync-only.
    if (!ShouldCreateBlockTemplate(
            m_chainstate.m_chainman.IsPQBlockProductionAllowed())) {
        throw std::runtime_error(
            "PQ activation handoff is in sync-only quarantine");
    }
    // SYSCOIN END: Public PQ activation block-production gate.
    // SYSCOIN: Startup pairing and deferred replay must finish before the
    // engine can supply the next block for this active Core branch.
    if (!m_chainstate.m_chainman.PrepareNEVMBlockProduction()) {
        throw std::runtime_error(
            "NEVM block production is waiting for execution recovery");
    }
    nHeight = pindexPrev->nHeight + 1;
    // SYSCOIN
    const bool btcp_required{llmq::pq::IsBTCPREVCommitmentHeight(
        chainparams.GetConsensus(), nHeight)};
    if (auxpow_btc_prev &&
        (!btcp_required || auxpow_btc_prev->IsNull())) {
        throw std::runtime_error(
            "AuxPoW BTC parent prevhash supplied outside a scheduled BTCPREV height");
    }
    bool fDIP0003Active_context = nHeight >= chainparams.GetConsensus().DIP0003Height;
    bool NEVMActive_context = nHeight >= chainparams.GetConsensus().nNEVMStartBlock;
    if(fDIP0003Active_context) {
        const int32_t nChainId = chainparams.GetConsensus ().nAuxpowChainId;
        const int32_t nVersion = m_chainstate.m_chainman.m_versionbitscache.ComputeBlockVersion(pindexPrev, chainparams.GetConsensus());
        pblock->SetBaseVersion(nVersion, nChainId);
    } else {
        pblock->nVersion = m_chainstate.m_chainman.m_versionbitscache.ComputeBlockVersion(pindexPrev, chainparams.GetConsensus());
    }
    if(NEVMActive_context && (!fRegTest || fNEVMConnection)) {
        pblock->SetNEVMVersion();
    }
    // -regtest only: allow overriding block.nVersion with
    // -blockversion=N to test forking scenarios
    if (chainparams.MineBlocksOnDemand()) {
        pblock->nVersion = gArgs.GetIntArg("-blockversion", pblock->nVersion);
    }
    pblock->nTime = TicksSinceEpoch<std::chrono::seconds>(GetAdjustedTime());
    m_lock_time_cutoff = pindexPrev->GetMedianTimePast();

    const auto btcc_schedule{
        llmq::pq::GetBTCCScheduleConfig(chainparams.GetConsensus())};
    const auto chainlock_schedule{llmq::pq::MakeChainLockScheduleConfig(
        chainparams.GetConsensus().nPQChainLockEpochOrigin)};
    std::vector<uint8_t> recovery_work_extra;
    if (chainlock_schedule) {
        const auto config{llmq::pq::GetRecoveryRefreshConfig(chainparams.GetConsensus())};
        const auto coordinates{llmq::pq::RecoveryRefreshCoordinatesForCarrierHeight(
            *chainlock_schedule, btcc_schedule, config, nHeight)};
        if (coordinates) {
            const auto* entropy{pindexPrev->GetAncestor(coordinates->entropy_height)};
            CBlock entropy_block;
            if (entropy && (entropy->nStatus & BLOCK_HAVE_DATA) &&
                m_chainstate.m_chainman.m_blockman.ReadBlockFromDisk(entropy_block, *entropy) &&
                entropy_block.auxpow) {
                CDataStream proof{SER_NETWORK, PROTOCOL_VERSION};
                proof << *entropy_block.auxpow;
                const auto proof_bytes{MakeUCharSpan(proof)};
                llmq::pq::RecoveryRefreshWorkCommitment commitment;
                commitment.group = coordinates->group;
                commitment.entropy_block_hash = entropy->GetBlockHash();
                commitment.parent_work_hash = entropy_block.auxpow->getParentBlockHash();
                commitment.proof.assign(proof_bytes.begin(), proof_bytes.end());
                // F's local wrapper is only a producer-selected candidate.
                // Authority later comes from these immutable G coinbase bytes.
                CBlockIndex carrier;
                carrier.pprev = pindexPrev;
                carrier.nHeight = nHeight;
                carrier.phashBlock = pindexPrev->phashBlock;
                if (llmq::pq::VerifyRecoveryRefreshWorkCommitment(
                        *chainlock_schedule, btcc_schedule, config, *coordinates,
                        carrier, commitment, chainparams.GetConsensus()) &&
                    llmq::pq::AppendRecoveryRefreshWorkCommitment(recovery_work_extra, commitment)) {
                    const size_t weight{WITNESS_SCALE_FACTOR * (recovery_work_extra.size() + 3)};
                    if (weight <= m_options.nBlockMaxWeight - nBlockWeight) {
                        nBlockWeight += weight;
                    } else {
                        recovery_work_extra.clear();
                    }
                }
            }
        }
    }

    int nPackagesSelected = 0;
    int nDescendantsUpdated = 0;
    if (m_mempool) {
        LOCK(m_mempool->cs);
        addPackageTxs(*m_mempool, nPackagesSelected, nDescendantsUpdated);
    }

    const auto time_1{SteadyClock::now()};

    m_last_block_num_txs = nBlockTx;
    m_last_block_weight = nBlockWeight;

    // Create coinbase transaction.
    CMutableTransaction coinbaseTx;
    coinbaseTx.vin.resize(1);
    coinbaseTx.vin[0].prevout.SetNull();
    coinbaseTx.vout.resize(1);
    coinbaseTx.vout[0].scriptPubKey = scriptPubKeyIn;
    CAmount blockReward = GetBlockSubsidy(nHeight, Params().GetConsensus());

    // Compute regular coinbase transaction.
    coinbaseTx.vout[0].nValue = blockReward + nFees;
    coinbaseTx.vin[0].scriptSig = CScript() << nHeight << OP_0;
    // SYSCOIN
    if (!fRegTest && !fSigNet && !chainparams.MineBlocksOnDemand()) {
        if (!masternodeSync.IsSynced()) {	
            throw std::runtime_error("Masternode information has not synced, please wait until it finishes before mining!");	
        }
    }
    CDataStream dsNEVM(SER_NETWORK, PROTOCOL_VERSION);
    BlockValidationState state;
    if(fDIP0003Active_context) {
        // SYSCOIN: Aborted undo closes governance readiness even when Core
        // keeps this parent. Authenticate it before payment construction;
        // the template cannot reach TestBlockValidity while this gate is shut.
        if (AreSuperblocksEnabled() && CSuperblock::IsValidBlockHeight(nHeight) &&
            (governance == nullptr || !governance->IsValid() ||
             (!governance->IsReadyForTip(pindexPrev) &&
              !governance->RevalidatePQGovernance(*pindexPrev)))) {
            throw std::runtime_error(
                "Payment or governance state is unavailable for block template");
        }
        // Update coinbase transaction with additional info about masternode and governance payments,
        // get some info back to pass to getblocktemplate
        if (!FillBlockPayments(
                m_chainstate.m_chain, coinbaseTx, nHeight, blockReward,
                nFees, pblocktemplate->voutMasternodePayments,
                pblocktemplate->voutSuperblockPayments,
                &pblocktemplate->hashSuperblockPayments)) {
            throw std::runtime_error(
                "Payment or governance state is unavailable for block template");
        }
    }
    if(NEVMActive_context && fNEVMConnection) {
        CNEVMBlock nevmBlock;
        std::string stateStr;
        std::optional<NEVMBlockReject> rejection;
        // SYSCOIN: The first execution block extends Geth genesis. Every later
        // template must extend the execution pair for this exact Core parent.
        const uint64_t parent_number{static_cast<uint64_t>(
            int64_t{nHeight} - chainparams.GetConsensus().nNEVMStartBlock)};
        GetMainSignals().NotifyGetNEVMBlock(nevmBlock, stateStr, parent_number,
            parent_number == 0 ? uint256{} : pindexPrev->GetBlockHash(), &rejection);
        if(!stateStr.empty()) {
            // The request may have partially flushed Geth's buffered prefix.
            // Reconcile outside mining's cs_main/mempool locks before more work.
            m_chainstate.m_chainman.RequestNEVMBlockProductionRecovery(rejection);
            throw std::runtime_error(strprintf("Could not fetch NEVM block %s", stateStr));
        }
        // block data stored in block which is a mutable field that is only sent over network
        pblock->vchNEVMBlockData = std::move(nevmBlock.vchNEVMBlockData);
        dsNEVM << NEVM_MAGIC_BYTES << CNEVMHeader(std::move(nevmBlock));
    }

    pblock->vtx[0] = MakeTransactionRef(coinbaseTx);
    // SYSCOIN: Commit a canonical receipt slot at every scheduled carrier.
    // ADVANCE carries the exact durable PQ certificate reference; the null
    // sentinel preserves deterministic cadence when no BTC cursor advanced.
    const auto bytesVecNEVM = MakeUCharSpan(dsNEVM);
    pblocktemplate->vchCoinbaseCommitmentExtra.insert( pblocktemplate->vchCoinbaseCommitmentExtra.end(), bytesVecNEVM.begin(), bytesVecNEVM.end() );
    pblocktemplate->vchCoinbaseCommitmentExtra.insert(
        pblocktemplate->vchCoinbaseCommitmentExtra.end(),
        recovery_work_extra.begin(), recovery_work_extra.end());
    if (chainlock_schedule) {
        const llmq::pq::PaymentAuditScheduleConfig audit_schedule{
            *chainlock_schedule, btcc_schedule};
        if (llmq::pq::PaymentAuditReceiptSlotEpoch(audit_schedule,
                                                    nHeight)) {
            const llmq::pq::PaymentAuditReceipt receipt{
                llmq::chainLocksHandler
                    ? llmq::chainLocksHandler
                          ->GetPaymentAuditReceiptForCarrier(
                              nHeight, *pindexPrev)
                    : llmq::pq::PaymentAuditReceipt{}};
            CDataStream ds_audit{SER_NETWORK, PROTOCOL_VERSION};
            ds_audit << PAYMENT_AUDIT_RECEIPT_MAGIC_BYTES << receipt;
            const auto audit_bytes{MakeUCharSpan(ds_audit)};
            pblocktemplate->vchCoinbaseCommitmentExtra.insert(
                pblocktemplate->vchCoinbaseCommitmentExtra.end(),
                audit_bytes.begin(), audit_bytes.end());
        }
    }
    // Both receipts share carrier heights. Keep their suffix order fixed so
    // each consensus decoder can reject ambiguous duplicate or interleaved
    // tags while still allowing the optional BTCPREV tail below.
    if (llmq::pq::IsBTCCReceiptCarrierHeight(btcc_schedule, nHeight)) {
        const llmq::pq::BTCCReceipt receipt{
            llmq::chainLocksHandler
                ? llmq::chainLocksHandler->GetBTCCReceiptForCarrier(
                      nHeight, *pindexPrev)
                : llmq::pq::BTCCReceipt{}};
        CDataStream dsReceipt{SER_NETWORK, PROTOCOL_VERSION};
        dsReceipt << BTCC_RECEIPT_MAGIC_BYTES << receipt;
        const auto receipt_bytes{MakeUCharSpan(dsReceipt)};
        pblocktemplate->vchCoinbaseCommitmentExtra.insert(
            pblocktemplate->vchCoinbaseCommitmentExtra.end(),
            receipt_bytes.begin(), receipt_bytes.end());
    }
    if (auxpow_btc_prev) {
        // SYSCOIN: append BTCPREV before the witness/Syscoin coinbase
        // commitment is generated, so template validity covers the exact
        // bytes later authenticated by the submitted Bitcoin parent header.
        CDataStream ds_btcp{SER_NETWORK, PROTOCOL_VERSION};
        ds_btcp << BTCPREV_MAGIC_BYTES << *auxpow_btc_prev;
        const auto btcp_bytes{MakeUCharSpan(ds_btcp)};
        pblocktemplate->vchCoinbaseCommitmentExtra.insert(
            pblocktemplate->vchCoinbaseCommitmentExtra.end(),
            btcp_bytes.begin(), btcp_bytes.end());
    }
    pblocktemplate->vchCoinbaseCommitment = m_chainstate.m_chainman.GenerateCoinbaseCommitment(*pblock, pindexPrev, pblocktemplate->vchCoinbaseCommitmentExtra);
    // add coinbase payload if not witness commitment which would append it after witness data, in this case we can assume no witness commitment
    if(pblocktemplate->vchCoinbaseCommitment.empty() && !pblocktemplate->vchCoinbaseCommitmentExtra.empty()) {
        SetTxPayload(coinbaseTx, pblocktemplate->vchCoinbaseCommitmentExtra);
        pblock->vtx[0] = MakeTransactionRef(std::move(coinbaseTx));
    }
    pblocktemplate->vTxFees[0] = -nFees;
    LogPrintf("CreateNewBlock(): block weight: %u txs: %u fees: %ld sigops %d\n", GetBlockWeight(*pblock), nBlockTx, nFees, nBlockSigOpsCost);

    // Fill in header
    pblock->hashPrevBlock  = pindexPrev->GetBlockHash();    
    UpdateTime(pblock, chainparams.GetConsensus(), pindexPrev);
    pblock->nBits          = GetNextWorkRequired(pindexPrev, pblock, chainparams.GetConsensus());
    pblock->nNonce         = 0;
    pblocktemplate->vTxSigOpsCost[0] = WITNESS_SCALE_FACTOR * GetLegacySigOpCount(*pblock->vtx[0]);

    // SYSCOIN: Validate the template against the exact policy-selected
    // Bitcoin parent before returning merge-mining work.
    if (m_options.test_block_validity) {
        const bool valid{
            auxpow_btc_prev
                ? TestAuxpowBlockTemplateValidity(
                      state, chainparams, m_chainstate, *pblock, pindexPrev,
                      *auxpow_btc_prev, GetAdjustedTime)
                : TestBlockValidity(
                      state, chainparams, m_chainstate, *pblock, pindexPrev,
                      GetAdjustedTime, /*fCheckPOW=*/false,
                      /*fCheckMerkleRoot=*/false)};
        if (!valid) {
            throw std::runtime_error(strprintf(
                "%s: TestBlockValidity failed: %s", __func__,
                state.ToString()));
        }
    }
    const auto time_2{SteadyClock::now()};

    LogPrint(BCLog::BENCHMARK, "CreateNewBlock() packages: %.2fms (%d packages, %d updated descendants), validity: %.2fms (total %.2fms)\n",
             Ticks<MillisecondsDouble>(time_1 - time_start), nPackagesSelected, nDescendantsUpdated,
             Ticks<MillisecondsDouble>(time_2 - time_1),
             Ticks<MillisecondsDouble>(time_2 - time_start));

    return std::move(pblocktemplate);
}

void BlockAssembler::onlyUnconfirmed(CTxMemPool::setEntries& testSet)
{
    for (CTxMemPool::setEntries::iterator iit = testSet.begin(); iit != testSet.end(); ) {
        // Only test txs not already in the block
        if (inBlock.count(*iit)) {
            testSet.erase(iit++);
        } else {
            iit++;
        }
    }
}

bool BlockAssembler::TestPackage(uint64_t packageSize, int64_t packageSigOpsCost) const
{
    // TODO: switch to weight-based accounting for packages instead of vsize-based accounting.
    if (nBlockWeight + WITNESS_SCALE_FACTOR * packageSize >= m_options.nBlockMaxWeight) {
        return false;
    }
    if (nBlockSigOpsCost + packageSigOpsCost >= MAX_BLOCK_SIGOPS_COST) {
        return false;
    }
    return true;
}

// Perform transaction-level checks before adding to block:
// - transaction finality (locktime)
bool BlockAssembler::TestPackageTransactions(const CTxMemPool& mempool, const CTxMemPool::setEntries& package) const
{
    // SYSCOIN
    AssertLockHeld(mempool.cs);
    int nCountAncestorNEVMDataTxs = 0;
    for (CTxMemPool::txiter it : package) {
        if (!IsFinalTx(it->GetTx(), nHeight, m_lock_time_cutoff)) {
            return false;
        }
        // SYSCOIN
        if(it->GetTx().IsNEVMData()) {
            nCountAncestorNEVMDataTxs++;
            // >= MAX_DATA_BLOBS is checked already and so we should add in tx even if it matches threshold of MAX_DATA_BLOBS as the last one possible
            if((nNumNEVMDataTxs+nCountAncestorNEVMDataTxs) > MAX_DATA_BLOBS) {
                return false;
            }
        }
  
        // If conflicting syscoin related dbl-spent input in this tx, skip it if its newer (prefer first tx based on time)
        if(!mempool.isSyscoinConflictIsFirstSeen(it->GetTx())) {
            return false;
        } 

    }
    return true;
}

void BlockAssembler::AddToBlock(CTxMemPool::txiter iter)
{
    pblocktemplate->block.vtx.emplace_back(iter->GetSharedTx());
    pblocktemplate->vTxFees.push_back(iter->GetFee());
    pblocktemplate->vTxSigOpsCost.push_back(iter->GetSigOpCost());
    nBlockWeight += iter->GetTxWeight();
    ++nBlockTx;
    nBlockSigOpsCost += iter->GetSigOpCost();
    nFees += iter->GetFee();
    inBlock.insert(iter);
    // SYSCOIN
    if(iter->GetTx().IsNEVMData()) {
        nNumNEVMDataTxs++;
    }
    bool fPrintPriority = gArgs.GetBoolArg("-printpriority", DEFAULT_PRINTPRIORITY);
    if (fPrintPriority) {
        LogPrintf("fee rate %s txid %s\n",
                  CFeeRate(iter->GetModifiedFee(), iter->GetTxSize()).ToString(),
                  iter->GetTx().GetHash().ToString());
    }
}

/** Add descendants of given transactions to mapModifiedTx with ancestor
 * state updated assuming given transactions are inBlock. Returns number
 * of updated descendants. */
static int UpdatePackagesForAdded(const CTxMemPool& mempool,
                                  const CTxMemPool::setEntries& alreadyAdded,
                                  indexed_modified_transaction_set& mapModifiedTx) EXCLUSIVE_LOCKS_REQUIRED(mempool.cs)
{
    AssertLockHeld(mempool.cs);

    int nDescendantsUpdated = 0;
    for (CTxMemPool::txiter it : alreadyAdded) {
        CTxMemPool::setEntries descendants;
        mempool.CalculateDescendants(it, descendants);
        // Insert all descendants (not yet in block) into the modified set
        for (CTxMemPool::txiter desc : descendants) {
            if (alreadyAdded.count(desc)) {
                continue;
            }
            ++nDescendantsUpdated;
            modtxiter mit = mapModifiedTx.find(desc);
            if (mit == mapModifiedTx.end()) {
                CTxMemPoolModifiedEntry modEntry(desc);
                mit = mapModifiedTx.insert(modEntry).first;
            }
            mapModifiedTx.modify(mit, update_for_parent_inclusion(it));
        }
    }
    return nDescendantsUpdated;
}

void BlockAssembler::SortForBlock(const CTxMemPool::setEntries& package, std::vector<CTxMemPool::txiter>& sortedEntries)
{
    // Sort package by ancestor count
    // If a transaction A depends on transaction B, then A's ancestor count
    // must be greater than B's.  So this is sufficient to validly order the
    // transactions for block inclusion.
    sortedEntries.clear();
    sortedEntries.insert(sortedEntries.begin(), package.begin(), package.end());
    std::sort(sortedEntries.begin(), sortedEntries.end(), CompareTxIterByAncestorCount());
}

// This transaction selection algorithm orders the mempool based
// on feerate of a transaction including all unconfirmed ancestors.
// Since we don't remove transactions from the mempool as we select them
// for block inclusion, we need an alternate method of updating the feerate
// of a transaction with its not-yet-selected ancestors as we go.
// This is accomplished by walking the in-mempool descendants of selected
// transactions and storing a temporary modified state in mapModifiedTxs.
// Each time through the loop, we compare the best transaction in
// mapModifiedTxs with the next transaction in the mempool to decide what
// transaction package to work on next.
void BlockAssembler::addPackageTxs(const CTxMemPool& mempool, int& nPackagesSelected, int& nDescendantsUpdated)
{
    AssertLockHeld(mempool.cs);

    // mapModifiedTx will store sorted packages after they are modified
    // because some of their txs are already in the block
    indexed_modified_transaction_set mapModifiedTx;
    // Keep track of entries that failed inclusion, to avoid duplicate work
    CTxMemPool::setEntries failedTx;

    CTxMemPool::indexed_transaction_set::index<ancestor_score>::type::iterator mi = mempool.mapTx.get<ancestor_score>().begin();
    CTxMemPool::txiter iter;

    // Limit the number of attempts to add transactions to the block when it is
    // close to full; this is just a simple heuristic to finish quickly if the
    // mempool has a lot of entries.
    const int64_t MAX_CONSECUTIVE_FAILURES = 1000;
    int64_t nConsecutiveFailed = 0;

    while (mi != mempool.mapTx.get<ancestor_score>().end() || !mapModifiedTx.empty()) {
        // First try to find a new transaction in mapTx to evaluate.
        //
        // Skip entries in mapTx that are already in a block or are present
        // in mapModifiedTx (which implies that the mapTx ancestor state is
        // stale due to ancestor inclusion in the block)
        // Also skip transactions that we've already failed to add. This can happen if
        // we consider a transaction in mapModifiedTx and it fails: we can then
        // potentially consider it again while walking mapTx.  It's currently
        // guaranteed to fail again, but as a belt-and-suspenders check we put it in
        // failedTx and avoid re-evaluation, since the re-evaluation would be using
        // cached size/sigops/fee values that are not actually correct.
        /** Return true if given transaction from mapTx has already been evaluated,
         * or if the transaction's cached data in mapTx is incorrect. */
        if (mi != mempool.mapTx.get<ancestor_score>().end()) {
            auto it = mempool.mapTx.project<0>(mi);
            assert(it != mempool.mapTx.end());
            if (mapModifiedTx.count(it) || inBlock.count(it) || failedTx.count(it)) {
                ++mi;
                continue;
            }
        }

        // Now that mi is not stale, determine which transaction to evaluate:
        // the next entry from mapTx, or the best from mapModifiedTx?
        bool fUsingModified = false;

        modtxscoreiter modit = mapModifiedTx.get<ancestor_score>().begin();
        if (mi == mempool.mapTx.get<ancestor_score>().end()) {
            // We're out of entries in mapTx; use the entry from mapModifiedTx
            iter = modit->iter;
            fUsingModified = true;
        } else {
            // Try to compare the mapTx entry to the mapModifiedTx entry
            iter = mempool.mapTx.project<0>(mi);
            if (modit != mapModifiedTx.get<ancestor_score>().end() &&
                    CompareTxMemPoolEntryByAncestorFee()(*modit, CTxMemPoolModifiedEntry(iter))) {
                // The best entry in mapModifiedTx has higher score
                // than the one from mapTx.
                // Switch which transaction (package) to consider
                iter = modit->iter;
                fUsingModified = true;
            } else {
                // Either no entry in mapModifiedTx, or it's worse than mapTx.
                // Increment mi for the next loop iteration.
                ++mi;
            }
        }
        // SYSCOIN
        if(nNumNEVMDataTxs >= MAX_DATA_BLOBS && iter->GetTx().IsNEVMData()) {
            if (fUsingModified) {
                // Since we always look at the best entry in mapModifiedTx,
                // we must erase failed entries so that we can consider the
                // next best entry on the next loop iteration
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }
            continue;
        }

        // We skip mapTx entries that are inBlock, and mapModifiedTx shouldn't
        // contain anything that is inBlock.
        assert(!inBlock.count(iter));

        uint64_t packageSize = iter->GetSizeWithAncestors();
        CAmount packageFees = iter->GetModFeesWithAncestors();
        int64_t packageSigOpsCost = iter->GetSigOpCostWithAncestors();
        if (fUsingModified) {
            packageSize = modit->nSizeWithAncestors;
            packageFees = modit->nModFeesWithAncestors;
            packageSigOpsCost = modit->nSigOpCostWithAncestors;
        }

        if (packageFees < m_options.blockMinFeeRate.GetFee(packageSize)) {
            // Everything else we might consider has a lower fee rate
            return;
        }

        if (!TestPackage(packageSize, packageSigOpsCost)) {
            if (fUsingModified) {
                // Since we always look at the best entry in mapModifiedTx,
                // we must erase failed entries so that we can consider the
                // next best entry on the next loop iteration
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }

            ++nConsecutiveFailed;

            if (nConsecutiveFailed > MAX_CONSECUTIVE_FAILURES && nBlockWeight >
                    m_options.nBlockMaxWeight - 4000) {
                // Give up if we're close to full and haven't succeeded in a while
                break;
            }
            continue;
        }

        auto ancestors{mempool.AssumeCalculateMemPoolAncestors(__func__, *iter, CTxMemPool::Limits::NoLimits(), /*fSearchForParents=*/false)};

        onlyUnconfirmed(ancestors);
        ancestors.insert(iter);

        // SYSCOIN Test if all tx's are Final
        if (!TestPackageTransactions(mempool, ancestors)) {
            if (fUsingModified) {
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }
            continue;
        }

        // This transaction will make it in; reset the failed counter.
        nConsecutiveFailed = 0;

        // Package can be added. Sort the entries in a valid order.
        std::vector<CTxMemPool::txiter> sortedEntries;
        SortForBlock(ancestors, sortedEntries);

        for (size_t i = 0; i < sortedEntries.size(); ++i) {
            AddToBlock(sortedEntries[i]);
            // Erase from the modified set, if present
            mapModifiedTx.erase(sortedEntries[i]);
        }

        ++nPackagesSelected;

        // Update transactions that depend on each of these
        nDescendantsUpdated += UpdatePackagesForAdded(mempool, ancestors, mapModifiedTx);
    }
}

void IncrementExtraNonce(CBlock* pblock, const CBlockIndex* pindexPrev, unsigned int& nExtraNonce)
{
    // Update nExtraNonce
    static uint256 hashPrevBlock;
    if (hashPrevBlock != pblock->hashPrevBlock) {
        nExtraNonce = 0;
        hashPrevBlock = pblock->hashPrevBlock;
    }
    ++nExtraNonce;
    unsigned int nHeight = pindexPrev->nHeight + 1; // Height first in coinbase required for block.version=2
    CMutableTransaction txCoinbase(*pblock->vtx[0]);
    txCoinbase.vin[0].scriptSig = (CScript() << nHeight << CScriptNum(nExtraNonce));
    assert(txCoinbase.vin[0].scriptSig.size() <= 100);

    pblock->vtx[0] = MakeTransactionRef(std::move(txCoinbase));
    pblock->hashMerkleRoot = BlockMerkleRoot(*pblock);
}
} // namespace node
