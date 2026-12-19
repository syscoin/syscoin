// Copyright (c) 2015-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <zmq/zmqnotificationinterface.h>

#include <common/args.h>
#include <kernel/chain.h>
#include <logging.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <validationinterface.h>
#include <zmq/zmqabstractnotifier.h>
#include <zmq/zmqpublishnotifier.h>
#include <zmq/zmqutil.h>

#include <zmq.h>

#include <cassert>
#include <limits>
#include <map>
#include <string>
#include <utility>
#include <vector>
// SYSCOIN
std::string fNEVMSub;
CZMQNotificationInterface::CZMQNotificationInterface()
{
}

CZMQNotificationInterface::~CZMQNotificationInterface()
{
    Shutdown();
}

std::list<const CZMQAbstractNotifier*> CZMQNotificationInterface::GetActiveNotifiers() const
{
    std::list<const CZMQAbstractNotifier*> result;
    for (const auto& n : notifiers) {
        if (n->IsActive()) result.push_back(n.get());
    }
    return result;
}

bool CZMQNotificationInterface::ResetNEVMConnection()
{
    std::vector<CZMQAbstractPublishNotifier*> nevm_notifiers;
    for (const auto& notifier : notifiers) {
        if (notifier->GetAddressSub().empty()) continue;
        auto* nevm = dynamic_cast<CZMQAbstractPublishNotifier*>(notifier.get());
        if (!nevm) return false;
        nevm_notifiers.push_back(nevm);
    }
    return CZMQAbstractPublishNotifier::ResetNEVMConnection(pcontextsub, nevm_notifiers);
}

std::unique_ptr<CZMQNotificationInterface> CZMQNotificationInterface::Create(
    std::function<bool(CBlock&, const CBlockIndex&)> get_block_by_index)
{
    std::map<std::string, CZMQNotifierFactory> factories;
    factories["pubhashblock"] = CZMQAbstractNotifier::Create<CZMQPublishHashBlockNotifier>;
    factories["pubhashtx"] = CZMQAbstractNotifier::Create<CZMQPublishHashTransactionNotifier>;
    factories["pubrawblock"] = [&get_block_by_index]() -> std::unique_ptr<CZMQAbstractNotifier> {
        return std::make_unique<CZMQPublishRawBlockNotifier>(get_block_by_index);
    };
    factories["pubrawtx"] = CZMQAbstractNotifier::Create<CZMQPublishRawTransactionNotifier>;
    // SYSCOIN BEGIN: Add fork mempool and governance publication factories.
    factories["pubrawmempooltx"] = CZMQAbstractNotifier::Create<CZMQPublishRawMempoolTransactionNotifier>;
    factories["pubhashgovernancevote"] = CZMQAbstractNotifier::Create<CZMQPublishHashGovernanceVoteNotifier>;
    factories["pubhashgovernanceobject"] = CZMQAbstractNotifier::Create<CZMQPublishHashGovernanceObjectNotifier>;
    // SYSCOIN END: Add fork mempool and governance publication factories.
    factories["pubsequence"] = CZMQAbstractNotifier::Create<CZMQPublishSequenceNotifier>;
    std::list<std::unique_ptr<CZMQAbstractNotifier>> notifiers;
    // SYSCOIN BEGIN: Create NEVM request notifiers for the configured subscriber endpoint.
    if(!fNEVMSub.empty()) {
        std::string pubCmd = "pubnevmblockinfo";
        CZMQNotifierFactory factory0 = CZMQAbstractNotifier::Create<CZMQPublishNEVMBlockInfoNotifier>;
        std::string arg("-zmq" + pubCmd);
        std::unique_ptr<CZMQAbstractNotifier> notifier0 = factory0();
        notifier0->SetAddressSub(fNEVMSub);
        notifier0->SetType(pubCmd);
        notifier0->SetAddress(fNEVMSub);
        notifier0->SetOutboundMessageHighWaterMark(static_cast<int>(gArgs.GetIntArg(arg + "hwm", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM)));
        notifiers.push_back(std::move(notifier0));

        pubCmd = "pubnevmblock";
        CZMQNotifierFactory factory = CZMQAbstractNotifier::Create<CZMQPublishNEVMBlockNotifier>;
        arg = std::string("-zmq" + pubCmd);
        std::unique_ptr<CZMQAbstractNotifier> notifier = factory();
        notifier->SetAddressSub(fNEVMSub);
        notifier->SetType(pubCmd);
        notifier->SetAddress(fNEVMSub);
        notifier->SetOutboundMessageHighWaterMark(static_cast<int>(gArgs.GetIntArg(arg + "hwm", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM)));
        notifiers.push_back(std::move(notifier));

        pubCmd = "pubnevmconnect";
        CZMQNotifierFactory factory1 = CZMQAbstractNotifier::Create<CZMQPublishNEVMBlockConnectNotifier>;
        arg = std::string("-zmq" + pubCmd);
        std::unique_ptr<CZMQAbstractNotifier> notifier1 = factory1();
        notifier1->SetAddressSub(fNEVMSub);
        notifier1->SetType(pubCmd);
        notifier1->SetAddress(fNEVMSub);
        notifier1->SetOutboundMessageHighWaterMark(static_cast<int>(gArgs.GetIntArg(arg + "hwm", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM)));
        notifiers.push_back(std::move(notifier1));

        pubCmd = "pubnevmdisconnect";
        CZMQNotifierFactory factory2 = CZMQAbstractNotifier::Create<CZMQPublishNEVMBlockDisconnectNotifier>;
        arg = std::string("-zmq" + pubCmd);
        std::unique_ptr<CZMQAbstractNotifier> notifier2 = factory2();
        notifier2->SetAddressSub(fNEVMSub);
        notifier2->SetType(pubCmd);
        notifier2->SetAddress(fNEVMSub);
        notifier2->SetOutboundMessageHighWaterMark(static_cast<int>(gArgs.GetIntArg(arg + "hwm", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM)));
        notifiers.push_back(std::move(notifier2));

        pubCmd = "pubnevmcomms";
        CZMQNotifierFactory factory3 = CZMQAbstractNotifier::Create<CZMQPublishNEVMCommsNotifier>;
        arg = std::string("-zmq" + pubCmd);
        std::unique_ptr<CZMQAbstractNotifier> notifier3 = factory3();
        notifier3->SetAddressSub(fNEVMSub);
        notifier3->SetType(pubCmd);
        notifier3->SetAddress(fNEVMSub);
        notifier3->SetOutboundMessageHighWaterMark(static_cast<int>(gArgs.GetIntArg(arg + "hwm", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM)));
        notifiers.push_back(std::move(notifier3));

    }
    // SYSCOIN END: Create NEVM request notifiers for the configured subscriber endpoint.
    
    
    for (const auto& entry : factories)
    {
        std::string arg("-zmq" + entry.first);
        const auto& factory = entry.second;
        for (const std::string& address : gArgs.GetArgs(arg)) {
            std::unique_ptr<CZMQAbstractNotifier> notifier = factory();
            notifier->SetType(entry.first);
            notifier->SetAddress(address);
            notifier->SetOutboundMessageHighWaterMark(static_cast<int>(gArgs.GetIntArg(arg + "hwm", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM)));
            notifiers.push_back(std::move(notifier));
        }
    }

    if (!notifiers.empty())
    {
        std::unique_ptr<CZMQNotificationInterface> notificationInterface(new CZMQNotificationInterface());
        notificationInterface->notifiers = std::move(notifiers);

        if (notificationInterface->Initialize()) {
            return notificationInterface;
        }
    }

    return nullptr;
}

// Called at startup to conditionally set up ZMQ socket(s)
bool CZMQNotificationInterface::Initialize()
{
    int major = 0, minor = 0, patch = 0;
    zmq_version(&major, &minor, &patch);
    LogPrint(BCLog::ZMQ, "version %d.%d.%d\n", major, minor, patch);

    LogPrint(BCLog::ZMQ, "Initialize notification interface\n");
    // SYSCOIN: Validate both Bitcoin publication and NEVM request contexts.
    assert(!pcontext && !pcontextsub);

    pcontext = zmq_ctx_new();
    // SYSCOIN: Allocate a separate context for NEVM request sockets.
    pcontextsub = zmq_ctx_new();

    // SYSCOIN: Treat failure of either required ZMQ context as initialization failure.
    if (!pcontext || !pcontextsub)
    {
        zmqError("Unable to initialize context");
        return false;
    }

    for (auto& notifier : notifiers) {
        // SYSCOIN BEGIN: Pass the NEVM context through Bitcoin notifier initialization.
        if (notifier->Initialize(pcontext, pcontextsub)) {
            LogPrint(BCLog::ZMQ, "Notifier %s ready (address = %s, subscriber address = %s)\n", notifier->GetType(), notifier->GetAddress(), notifier->GetAddressSub());
        } else {
            LogPrint(BCLog::ZMQ, "Notifier %s failed (address = %s, subscriber address = %s)\n", notifier->GetType(), notifier->GetAddress(), notifier->GetAddressSub());
            return false;
        }
        // SYSCOIN END: Pass the NEVM context through Bitcoin notifier initialization.
    }

    return true;
}

// Called during shutdown sequence
void CZMQNotificationInterface::Shutdown()
{
    LogPrint(BCLog::ZMQ, "Shutdown notification interface\n");
    if (pcontext)
    {
        for (auto& notifier : notifiers) {
            if (!notifier->IsActive()) continue;
            notifier->Deactivate();
            // SYSCOIN: Include the NEVM subscriber endpoint in shutdown diagnostics.
            LogPrint(BCLog::ZMQ, "Shutdown notifier %s at %s, subscriber: %s\n", notifier->GetType(), notifier->GetAddress(), notifier->GetAddressSub());
            notifier->Shutdown();
        }
        zmq_ctx_term(pcontext);

        pcontext = nullptr;
    }
    // SYSCOIN BEGIN: Release the separate NEVM request context.
    LogPrint(BCLog::ZMQ, "zmq: Shutdown subscription interface\n");
    if (pcontextsub)
    {
        zmq_ctx_term(pcontextsub);
        pcontextsub = nullptr;
    }
    // SYSCOIN END: Release the separate NEVM request context.
}

namespace {

template <typename Function>
void TryForEachAndRetireFailed(const std::list<std::unique_ptr<CZMQAbstractNotifier>>& notifiers, const Function& func)
{
    for (const auto& entry : notifiers) {
        CZMQAbstractNotifier* notifier = entry.get();
        if (notifier->IsActive() && !func(notifier)) {
            notifier->Deactivate();
            notifier->Shutdown();
        }
    }
}
// SYSCOIN
template <typename Function>
void TryForEach(const std::list<std::unique_ptr<CZMQAbstractNotifier>>& notifiers, const Function& func)
{
    for (const auto& entry : notifiers) {
        CZMQAbstractNotifier* notifier = entry.get();
        if (notifier->IsActive() && !func(notifier)) {
            break;
        }
    }
}
} // anonymous namespace
// SYSCOIN
void CZMQNotificationInterface::NotifyNEVMComms(const std::string& commMessage, bool &bResponse, std::optional<NEVMBlockReject>* rejection, bool* invalid_reply)
{
    TryForEach(notifiers, [&commMessage, &bResponse, rejection, invalid_reply](CZMQAbstractNotifier* notifier) {
        return notifier->NotifyNEVMComms(commMessage, bResponse, rejection, invalid_reply);
    });
}
void CZMQNotificationInterface::NotifyNEVMBlockConnect(const CNEVMHeader &evmBlock, const CBlock& block, std::string &state, const uint256& nBlockHash, NEVMDataVec &NEVMDataVecOut, const uint32_t& nHeight, bool bSkipValidation, const uint256& btcPrevHashForNEVM, const CDeterministicMNListNEVMAddressDiff &diff, std::optional<NEVMBlockReject>* rejection)
{
    TryForEach(notifiers, [&evmBlock, &block, &nBlockHash, &state, &NEVMDataVecOut, &nHeight, &bSkipValidation, &btcPrevHashForNEVM, &diff, rejection](CZMQAbstractNotifier* notifier) {
        return notifier->NotifyNEVMBlockConnect(evmBlock, block, state, nBlockHash, NEVMDataVecOut, nHeight, bSkipValidation, btcPrevHashForNEVM, diff, rejection);
    });
}
void CZMQNotificationInterface::NotifyNEVMBlockDisconnect(std::string &state, const uint256& nBlockHash, const CDeterministicMNListNEVMAddressDiff &diff)
{
    TryForEach(notifiers, [&nBlockHash, &state, &diff](CZMQAbstractNotifier* notifier) {
        return notifier->NotifyNEVMBlockDisconnect(state, nBlockHash, diff);
    });
}
void CZMQNotificationInterface::NotifyNEVMPayloadCheck(const CNEVMHeader& evmBlock, const CBlock& block, const uint256& syscoin_hash, bool& valid, std::string& error, std::optional<NEVMBlockReject>* rejection)
{
    valid = false;
    error = "nevm-payload-check-unavailable";
    if (rejection) rejection->reset();
    // A repair failure must not remove the ordinary block-connect notifier.
    TryForEach(notifiers, [&](CZMQAbstractNotifier* notifier) {
        return notifier->NotifyNEVMPayloadCheck(evmBlock, block, syscoin_hash, valid, error, rejection);
    });
}
void CZMQNotificationInterface::NotifyGetNEVMBlockInfo(uint64_t &nHeight, uint256& nSYSBlockHash, std::string &state)
{
    // SYSCOIN: Preserve the atomic count/hash pair from one notifier response.
    TryForEach(notifiers, [&nHeight, &nSYSBlockHash, &state](CZMQAbstractNotifier* notifier) {
        return notifier->NotifyGetNEVMBlockInfo(nHeight, nSYSBlockHash, state);
    });
}

void CZMQNotificationInterface::NotifyGetNEVMBlock(CNEVMBlock &evmBlock, std::string &state, uint64_t parent_number, const uint256& parent_hash, std::optional<NEVMBlockReject>* rejection)
{
    CNEVMBlock candidate;
    TryForEach(notifiers, [&candidate, &state, rejection](CZMQAbstractNotifier* notifier) {
        return notifier->NotifyGetNEVMBlock(candidate, state, rejection);
    });
    if (!state.empty()) return;

    // SYSCOIN: Geth flushes buffered execution during template creation.
    // Check the applied pair before exposing this template to the miner.
    uint64_t applied_number{std::numeric_limits<uint64_t>::max()};
    uint256 applied_hash;
    NotifyGetNEVMBlockInfo(applied_number, applied_hash, state);
    if (!state.empty()) return;
    if (applied_number != parent_number || applied_hash != parent_hash) {
        state = "nevm-template-applied-parent-mismatch";
        return;
    }
    evmBlock.nBlockHash = candidate.nBlockHash;
    evmBlock.nTxRoot = candidate.nTxRoot;
    evmBlock.nReceiptRoot = candidate.nReceiptRoot;
    evmBlock.vchNEVMBlockData = std::move(candidate.vchNEVMBlockData);
}
void CZMQNotificationInterface::UpdatedBlockTip(const CBlockIndex *pindexNew, const CBlockIndex *pindexFork, ChainstateManager& chainman, bool fInitialDownload)
{
    if (fInitialDownload || pindexNew == pindexFork) // In IBD or blocks were disconnected without any new ones
        return;
    TryForEachAndRetireFailed(notifiers, [pindexNew](CZMQAbstractNotifier* notifier) {
        return notifier->NotifyBlock(pindexNew);
    });
}

void CZMQNotificationInterface::TransactionAddedToMempool(const CTransactionRef& ptx, uint64_t mempool_sequence)
{
    const CTransaction& tx = *ptx;

    TryForEachAndRetireFailed(notifiers, [&tx, mempool_sequence](CZMQAbstractNotifier* notifier) {
        // SYSCOIN
        return notifier->NotifyTransaction(tx) && notifier->NotifyTransactionAcceptance(tx, mempool_sequence) && (mempool_sequence > 0 || notifier->NotifyTransactionMempool(tx));
    });
}

void CZMQNotificationInterface::TransactionRemovedFromMempool(const CTransactionRef& ptx, MemPoolRemovalReason reason, uint64_t mempool_sequence)
{
    // Called for all non-block inclusion reasons
    const CTransaction& tx = *ptx;

    TryForEachAndRetireFailed(notifiers, [&tx, mempool_sequence](CZMQAbstractNotifier* notifier) {
        return notifier->NotifyTransactionRemoval(tx, mempool_sequence);
    });
}

void CZMQNotificationInterface::BlockConnected(ChainstateRole role, const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexConnected)
{
    if (role == ChainstateRole::BACKGROUND) {
        return;
    }
    for (const CTransactionRef& ptx : pblock->vtx) {
        const CTransaction& tx = *ptx;
        TryForEachAndRetireFailed(notifiers, [&tx](CZMQAbstractNotifier* notifier) {
            return notifier->NotifyTransaction(tx);
        });
    }

    // Next we notify BlockConnect listeners for *all* blocks
    TryForEachAndRetireFailed(notifiers, [pindexConnected](CZMQAbstractNotifier* notifier) {
        return notifier->NotifyBlockConnect(pindexConnected);
    });
}

void CZMQNotificationInterface::BlockDisconnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexDisconnected)
{
    for (const CTransactionRef& ptx : pblock->vtx) {
        const CTransaction& tx = *ptx;
        TryForEachAndRetireFailed(notifiers, [&tx](CZMQAbstractNotifier* notifier) {
            return notifier->NotifyTransaction(tx);
        });
    }

    // Next we notify BlockDisconnect listeners for *all* blocks
    TryForEachAndRetireFailed(notifiers, [pindexDisconnected](CZMQAbstractNotifier* notifier) {
        return notifier->NotifyBlockDisconnect(pindexDisconnected);
    });
}
// SYSCOIN
void CZMQNotificationInterface::NotifyGovernanceVoteAsync(const uint256 &vote)
{
    TryForEachAndRetireFailed(notifiers, [&vote](CZMQAbstractNotifier* notifier) {
        return notifier->NotifyGovernanceVote(vote);
    });
}

void CZMQNotificationInterface::NotifyGovernanceObjectAsync(const uint256 &object)
{
    TryForEachAndRetireFailed(notifiers, [&object](CZMQAbstractNotifier* notifier) {
        return notifier->NotifyGovernanceObject(object);
    });
}
std::unique_ptr<CZMQNotificationInterface> g_zmq_notification_interface;
