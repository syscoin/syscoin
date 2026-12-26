// Copyright (c) 2014-2019 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <masternode/activemasternode.h>
#include <masternode/masternodepayments.h>
#include <rpc/server.h>
#include <rpc/blockchain.h>
#include <node/context.h>
#include <governance/governanceclasses.h>
#include <node/blockstorage.h>
#include <evo/deterministicmns.h>
#include <evo/pq_registry.h>
#include <net.h>
#include <validation.h>
#include <undo.h>
#include <rpc/server_util.h>
#include <llmq/quorums_chainlocks.h>
#include <llmq/quorums_utils.h>

#include <limits>
#include <vector>

RPCHelpMan masternodelist();

static RPCHelpMan masternode_list()
{
    return RPCHelpMan{"masternode_list",
        "\nGet a list of masternodes in different modes. This call is identical to 'masternode list' call\n",
        {
            {"mode", RPCArg::Type::STR, RPCArg::Default{"json"}, "The mode to run list in.\n"
            "\nAvailable modes:\n"
            "  addr           - Print ip address associated with a masternode (can be additionally filtered, partial match)\n"
            "  full           - Print info in format 'status payee lastpaidtime lastpaidblock IP'\n"
            "                   (can be additionally filtered, partial match)\n"
            "  info           - Print info in format 'status payee IP'\n"
            "                   (can be additionally filtered, partial match)\n"
            "  json           - Print info in JSON format (can be additionally filtered, partial match).\n"
            "                   pqpubkeyoperator is the active SHRINCS key, when registered.\n"
            "  lastpaidblock  - Print the last block height a node was paid on the network\n"
            "  lastpaidtime   - Print the last time a node was paid on the network\n"
            "  owneraddress   - Print the masternode owner Syscoin address\n"
            "  nevmaddress    - Print the masternode registered Syscoin NEVM address\n"
            "  payee          - Print the masternode payout Syscoin address (can be additionally filtered,\n"
            "                   partial match)\n"
            "  pubKeyOperator - Print the legacy BLS key before activation, then the active SHRINCS key\n"
            "                   (empty if absent or revoked). Accepts partial key or outpoint matches.\n"
            "  status         - Print masternode status: ENABLED / POSE_BANNED\n"
            "                   (can be additionally filtered, partial match)\n"
            "  votingaddress  - Print the masternode voting Syscoin address\n"},     
            {"filter", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Filter results. Partial match by outpoint by default in all modes,\n"
                            "additional matches in some modes are also available.\n"},           
        },
        RPCResult{RPCResult::Type::ANY, "", ""},
        RPCExamples{
                HelpExampleCli("masternode_list", "")
            + HelpExampleRpc("masternode_list", "")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    node::JSONRPCRequest newRequest = request;
    newRequest.params.setArray();
    for (unsigned int i = 0; i < request.params.size(); i++) {
        newRequest.params.push_back(request.params[i]);
    }
    return masternodelist().HandleRequest(newRequest);
},
    };
} 

static RPCHelpMan masternode_connect()
{
    return RPCHelpMan{"masternode_connect",
        "\nConnect to given masternode\n",
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The address of the masternode to connect."},                
        },
        RPCResult{RPCResult::Type::ANY, "", ""},
        RPCExamples{
                HelpExampleCli("masternode_connect", "")
            + HelpExampleRpc("masternode_connect", "")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    std::string strAddress = request.params[0].get_str();
    std::optional<CService> addr = Lookup(strAddress.c_str(), 0, false).value();
    if (!addr.has_value())
        throw JSONRPCError(RPC_INTERNAL_ERROR, strprintf("Incorrect masternode address %s", strAddress));
  node::NodeContext& node = EnsureAnyNodeContext(request.context);
  if(!node.connman)
      throw JSONRPCError(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
    const auto connection_status{
        node.connman->GetMasternodeConnectionStatus(*addr)};
    if (connection_status ==
        CConnman::MasternodeConnectionStatus::ORDINARY) {
        throw JSONRPCError(
            RPC_INTERNAL_ERROR,
            strprintf("Existing ordinary connection to masternode %s; disconnect it and retry",
                      strAddress));
    }
    if (connection_status ==
        CConnman::MasternodeConnectionStatus::DISCONNECTING) {
        throw JSONRPCError(
            RPC_INTERNAL_ERROR,
            strprintf("Connection to masternode %s is disconnecting; retry",
                      strAddress));
    }
    if (!node.connman->OpenMasternodeConnection(
            CAddress(addr.value(), NODE_NETWORK),
            CConnman::MasternodeProbeConn::Is_Not_Connection)) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, strprintf("Couldn't connect to masternode %s", strAddress));
    }
    return "successfully connected";
},
    };
} 

static RPCHelpMan masternode_count()
{
    return RPCHelpMan{"masternode_count",
        "\nGet information about number of masternodes\n",
        {              
        },
        RPCResult{RPCResult::Type::ANY, "", ""},
        RPCExamples{
                HelpExampleCli("masternode_count", "")
            + HelpExampleRpc("masternode_count", "")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    auto mnList = deterministicMNManager->GetListAtChainTip();
    int total = mnList.GetAllMNsCount();
    int enabled = mnList.GetValidMNsCount();

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("total", total);
    obj.pushKV("enabled", enabled);
    return obj;
},
    };
} 

UniValue GetNextMasternodeForPayment(const node::NodeContext& node,
                                     size_t heightShift)
{
    // SYSCOIN: Current selection must use the exact consensus path, while a
    // future result is exposed only while its frozen eligibility set is known.
    CDeterministicMNCPtr payee;
    int target_height{-1};
    {
        LOCK(cs_main);
        const CBlockIndex* tip{node.chainman->ActiveTip()};
        if (tip == nullptr || heightShift == 0 ||
            heightShift > static_cast<size_t>(std::numeric_limits<int>::max()) ||
            tip->nHeight > std::numeric_limits<int>::max() -
                               static_cast<int>(heightShift)) {
            return "unknown";
        }
        target_height = tip->nHeight + static_cast<int>(heightShift);
        if (heightShift == 1) {
            if (!deterministicMNManager->GetMNPayeeForBlock(tip, payee)) {
                throw JSONRPCError(
                    RPC_INTERNAL_ERROR,
                    "payment eligibility state is unavailable at the active tip");
            }
        } else {
            std::vector<CDeterministicMNCPtr> projection;
            if (!deterministicMNManager->GetProjectedMNPayeesForBlock(
                    tip, static_cast<int>(heightShift), projection)) {
                throw JSONRPCError(
                    RPC_INTERNAL_ERROR,
                    "payment projection state is unavailable at the active tip");
            }
            if (projection.size() < heightShift) return "unknown";
            payee = projection.back();
        }
        if (!payee) return "unknown";
    }
    CScript payeeScript = payee->pdmnState->scriptPayout;

    CTxDestination payeeDest;
    ExtractDestination(payeeScript, payeeDest);

    UniValue obj(UniValue::VOBJ);

    obj.pushKV("height",        target_height);
    obj.pushKV("IP:port",       payee->pdmnState->addr.ToStringAddrPort());
    obj.pushKV("proTxHash",     payee->proTxHash.ToString());
    obj.pushKV("outpoint",      payee->collateralOutpoint.ToStringShort());
    obj.pushKV("payee",         IsValidDestination(payeeDest) ? EncodeDestination(payeeDest) : "UNKNOWN");
    return obj;
}

static RPCHelpMan masternode_winner()
{
    return RPCHelpMan{"masternode_winner",
        "\nPrint info on next masternode winner to vote for\n",
        {              
        },
        RPCResult{RPCResult::Type::ANY, "", ""},
        RPCExamples{
                HelpExampleCli("masternode_winner", "")
            + HelpExampleRpc("masternode_winner", "")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    return GetNextMasternodeForPayment(
        EnsureAnyNodeContext(request.context), 10);
},
    };
} 

static RPCHelpMan masternode_current()
{
    return RPCHelpMan{"masternode_current",
        "\nPrint info on current masternode winner to be paid the next block (calculated locally)\n",
        {              
        },
        RPCResult{RPCResult::Type::ANY, "", ""},
        RPCExamples{
                HelpExampleCli("masternode_current", "")
            + HelpExampleRpc("masternode_current", "")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    return GetNextMasternodeForPayment(
        EnsureAnyNodeContext(request.context), 1);
},
    };
} 

// SYSCOIN: The operator reserves the range off host before the setter runs.
// The getter only describes this process and cannot reconstruct a lost ceiling.
static RPCHelpMan getpqsignerreservation()
{
    return RPCHelpMan{"getpqsignerreservation",
        "Show this managed Sentry's local signing interval. Equal bounds mean no heights are authorized.\n"
        "Use the provider's durable off-host ceiling for the next grant, even on a fresh installation.",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "session", "Current journal session. Changes on restart."},
            {RPCResult::Type::STR_HEX, "genesis", "Network genesis hash"},
            {RPCResult::Type::STR_HEX, "protxhash", "Active Sentry registration"},
            {RPCResult::Type::NUM, "skipThroughHeight", "Do not sign at or below this height"},
            {RPCResult::Type::NUM, "reservedThroughHeight", "Last height authorized locally"},
        }},
        RPCExamples{HelpExampleCli("getpqsignerreservation", "")},
        [](const RPCHelpMan&, const node::JSONRPCRequest&) -> UniValue {
            const auto grant{llmq::chainLocksHandler
                ? llmq::chainLocksHandler->GetSignerReservation() : std::nullopt};
            if (!grant) {
                throw JSONRPCError(RPC_MISC_ERROR, "An active Sentry with -pqsignerreservations=1 and a healthy matching journal is required");
            }
            UniValue result{UniValue::VOBJ};
            result.pushKV("session", grant->session.ToString());
            result.pushKV("genesis", grant->genesis_hash.ToString());
            result.pushKV("protxhash", grant->pro_tx_hash.ToString());
            result.pushKV("skipThroughHeight", grant->skip_through);
            result.pushKV("reservedThroughHeight", grant->reserved_through);
            return result;
        },
    };
}

static RPCHelpMan setpqsignerreservation()
{
    return RPCHelpMan{"setpqsignerreservation",
        "Authorize scheduled signing only after durably reserving the entire interval off host.\n"
        "Fence all previous instances. Never lower or roll back the provider ceiling.\n"
        "A new session skips all prior grants. Extending a session requires its exact current ceiling.",
        {
            {"session", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Session from getpqsignerreservation"},
            {"genesis", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Expected genesis hash"},
            {"protxhash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Expected Sentry registration"},
            {"previous", RPCArg::Type::NUM, RPCArg::Optional::NO, "Previous durable off-host ceiling (zero only for a never-used signing key)"},
            {"through", RPCArg::Type::NUM, RPCArg::Optional::NO, "New durable off-host ceiling (inclusive)"},
        },
        RPCResult{RPCResult::Type::BOOL, "", "The grant is active in this session"},
        RPCExamples{HelpExampleCli("setpqsignerreservation", "\"session\" \"genesis\" \"protxhash\" 3000000 3000030")},
        [](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            const llmq::PQSigningReservation grant{
                ParseHashV(request.params[0], "session"),
                ParseHashV(request.params[1], "genesis"),
                ParseHashV(request.params[2], "protxhash"),
                request.params[3].getInt<int>(),
                request.params[4].getInt<int>()};
            if (!llmq::chainLocksHandler || !llmq::chainLocksHandler->AdvanceSignerReservation(grant)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Signing reservation refused. Check session, identity, journal and previous ceiling. Never roll back the off-host reservation.");
            }
            return true;
        },
    };
}

static RPCHelpMan masternode_status()
{
    return RPCHelpMan{"masternode_status",
        "\nPrint masternode status outputs\n",
        {              
        },
        RPCResult{RPCResult::Type::ANY, "", ""},
        RPCExamples{
                HelpExampleCli("masternode_status", "")
            + HelpExampleRpc("masternode_status", "")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    if (!fMasternodeMode)
        throw JSONRPCError(RPC_INTERNAL_ERROR, "This is not a masternode");

    UniValue mnObj(UniValue::VOBJ);

    CDeterministicMNCPtr dmn;
    {
        LOCK(activeMasternodeInfoCs);

        // keep compatibility with legacy status for now (might get deprecated/removed later)
        mnObj.pushKV("outpoint", activeMasternodeInfo.outpoint.ToStringShort());
        mnObj.pushKV("service", activeMasternodeInfo.service.ToStringAddrPort());
        auto mnList = deterministicMNManager->GetListAtChainTip();
        auto dmn = mnList.GetMN(activeMasternodeInfo.proTxHash);
        if (dmn) {
            mnObj.pushKV("proTxHash", dmn->proTxHash.ToString());
            mnObj.pushKV("collateralHash", dmn->collateralOutpoint.hash.ToString());
            mnObj.pushKV("collateralIndex", (int)dmn->collateralOutpoint.n);
            UniValue stateObj;
            dmn->pdmnState->ToJson(stateObj);
            mnObj.pushKV("dmnState", stateObj);
        }
    }
    mnObj.pushKV("state", activeMasternodeManager->GetStateString());
    mnObj.pushKV("status", activeMasternodeManager->GetStatus());
    if (llmq::chainLocksHandler && llmq::chainLocksHandler->ManagedSigner()) {
        const auto grant{llmq::chainLocksHandler->GetSignerReservation()};
        mnObj.pushKV("signingReservation", llmq::chainLocksHandler->SignerJournalFailed() ? "JOURNAL_FAILED" :
                     !grant ? "UNAVAILABLE" : grant->skip_through == grant->reserved_through ? "AWAITING_GRANT" : "GRANTED");
    }

    return mnObj;
},
    };
} 
std::string GetRequiredPaymentsString(int nBlockHeight, const CDeterministicMNCPtr &payee)
{
    std::string strPayments = "Unknown";
    if (payee) {
        CTxDestination dest;
        if (!ExtractDestination(payee->pdmnState->scriptPayout, dest)) {
            CHECK_NONFATAL(false);
        }
        strPayments = EncodeDestination(dest);
        if (payee->nOperatorReward != 0 && payee->pdmnState->scriptOperatorPayout != CScript()) {
            if (!ExtractDestination(payee->pdmnState->scriptOperatorPayout, dest)) {
                CHECK_NONFATAL(false);
            }
            strPayments += ", " + EncodeDestination(dest);
        }
    }
    const auto trigger_state{
        CSuperblockManager::GetSuperblockTriggerState(nBlockHeight)};
    if (trigger_state == SuperblockTriggerState::UNAVAILABLE) {
        return strPayments + ", governance unavailable";
    }
    if (trigger_state == SuperblockTriggerState::TRIGGERED) {
        std::vector<CTxOut> voutSuperblock;
        if (!CSuperblockManager::GetSuperblockPayments(nBlockHeight, voutSuperblock)) {
            return strPayments + ", error";
        }
        std::string strSBPayees = "Unknown";
        for (const auto& txout : voutSuperblock) {
            CTxDestination dest;
            ExtractDestination(txout.scriptPubKey, dest);
            if (strSBPayees != "Unknown") {
                strSBPayees += ", " + EncodeDestination(dest);
            } else {
                strSBPayees = EncodeDestination(dest);
            }
        }
        strPayments += ", " + strSBPayees;
    }
    return strPayments;
}


static RPCHelpMan getevodbstats()
{
    return RPCHelpMan{"getevodbstats",
        "\nReturns statistics about the deterministic masternode list database (DMN EvoDB).\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "approx_persisted_entries", "Approximate number of list entries stored persistently on disk."},
                {RPCResult::Type::NUM, "estimated_disk_size_bytes", "Estimated total disk size occupied by the database files."},
                {RPCResult::Type::NUM, "cache_entries", "Number of list entries currently held in the in-memory write cache."},
                {RPCResult::Type::NUM, "erase_cache_entries", "Number of list entries currently marked for deletion in the in-memory erase cache."},
                {RPCResult::Type::STR, "db_path", "Filesystem path to the database directory."},
            }
        },
        RPCExamples{
                HelpExampleCli("getevodbstats", "")
            + HelpExampleRpc("getevodbstats", "")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    if (!deterministicMNManager) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Deterministic MN manager not initialized");
    }

    CDeterministicMNManager::EvoDBStats stats;
    if (!deterministicMNManager->GetEvoDBStats(stats)) {
         throw JSONRPCError(RPC_INTERNAL_ERROR, "Failed to retrieve EvoDB statistics");
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("approx_persisted_entries", stats.approxPersistedEntries);
    result.pushKV("estimated_disk_size_bytes", stats.estimatedDiskSizeBytes);
    result.pushKV("cache_entries", (uint64_t)stats.cacheEntries);
    result.pushKV("erase_cache_entries", (uint64_t)stats.eraseCacheEntries);
    result.pushKV("db_path", stats.dbPath);

    return result;
},
    };
} 

static RPCHelpMan masternode_winners()
{
    return RPCHelpMan{"masternode_winners",
        "\nPrint list of masternode winners\n",
        {         
            {"count", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Number of last winners to return."}, 
            {"filter", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Filter for returned winners."},
        },
        RPCResult{RPCResult::Type::ANY, "", ""},
        RPCExamples{
                HelpExampleCli("masternode_winners", "")
            + HelpExampleRpc("masternode_winners", "")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    const node::NodeContext& node = EnsureAnyNodeContext(request.context);
    const CBlockIndex* pindexTip{nullptr};
    {
        LOCK(cs_main);
        pindexTip = node.chainman->ActiveTip();
        if (!pindexTip) return NullUniValue;
    }

    int nCount = 10;
    std::string strFilter;

    if (!request.params[0].isNull()) {
        nCount = request.params[0].getInt<int>();
    }

    if (!request.params[1].isNull()) {
        strFilter = request.params[1].get_str();
    }

    UniValue obj(UniValue::VOBJ);
    int nChainTipHeight = pindexTip->nHeight;
    int nStartHeight = std::max(nChainTipHeight - nCount, 1);

    for (int h = nStartHeight; h <= nChainTipHeight; h++) {
        CDeterministicMNCPtr payee;
        if (!deterministicMNManager->GetMNPayeeForBlock(
                pindexTip->GetAncestor(h - 1), payee)) {
            throw JSONRPCError(
                RPC_INTERNAL_ERROR,
                "payment audit state is unavailable at requested height");
        }
        std::string strPayments = GetRequiredPaymentsString(h, payee);
        if (strFilter != "" && strPayments.find(strFilter) == std::string::npos) continue;
        obj.pushKV(strprintf("%d", h), strPayments);
    }
    // SYSCOIN: Do not manufacture future winners across a frozen-set boundary.
    std::vector<CDeterministicMNCPtr> projection;
    {
        LOCK(cs_main);
        if (!deterministicMNManager->GetProjectedMNPayeesForBlock(
                pindexTip, 20, projection)) {
            throw JSONRPCError(
                RPC_INTERNAL_ERROR,
                "payment projection state is unavailable at the active tip");
        }
    }
    for (size_t i = 0; i < projection.size(); i++) {
        int h = nChainTipHeight + 1 + i;
        std::string strPayments = GetRequiredPaymentsString(h, projection[i]);
        if (strFilter != "" && strPayments.find(strFilter) == std::string::npos) continue;
        obj.pushKV(strprintf("%d", h), strPayments);
    }
    return obj;
},
    };
} 

// SYSCOIN: Undo entries follow non-coinbase transaction and input order.
// A spent output is usually in an earlier block. A lookup constrained to the
// spending block silently drops its value, even on a node with a txindex.
static CAmount GetMasternodeBlockFees(const CBlock& block, const CBlockUndo& undo)
{
    if (block.vtx.size() != undo.vtxundo.size() + 1) {
        throw JSONRPCError(RPC_MISC_ERROR, "Incomplete undo data for masternode payments");
    }

    CAmount fees{0};
    for (size_t i = 1; i < block.vtx.size(); ++i) {
        const auto& tx{*block.vtx[i]};
        const auto& inputs{undo.vtxundo[i - 1].vprevout};
        if (inputs.size() != tx.vin.size()) {
            throw JSONRPCError(RPC_MISC_ERROR, "Incomplete input data for masternode payments");
        }
        CAmount input_value{0};
        for (const auto& coin : inputs) {
            if (!MoneyRange(coin.out.nValue) || !MoneyRange(input_value + coin.out.nValue)) {
                throw JSONRPCError(RPC_MISC_ERROR, "Invalid input amount for masternode payments");
            }
            input_value += coin.out.nValue;
        }
        // As in CheckTxInputs, a SYSX conversion does not fund output zero
        // from the transaction's native inputs.
        const CAmount fee{input_value - tx.GetValueOut()};
        if (!MoneyRange(fee) || !MoneyRange(fees + fee)) {
            throw JSONRPCError(RPC_MISC_ERROR, "Invalid fees for masternode payments");
        }
        fees += fee;
    }
    return fees;
}

RPCHelpMan masternode_payments()
{
    return RPCHelpMan{"masternode_payments",
        "\nReturns an array of deterministic masternodes and their payments for the specified block\n",
        {         
            {"blockhash", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "The hash of the starting block on the active chain."},
            {"count", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "The number of blocks to return.\n"
                                                                    "Will return <count> previous blocks if <count> is negative.\n"
                                                                    "Both 1 and -1 correspond to the chain tip."},    
        },
        RPCResult{RPCResult::Type::ANY, "", ""},
        RPCExamples{
                HelpExampleCli("masternode_payments", "")
            + HelpExampleRpc("masternode_payments", "")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    CBlockIndex* pindex{nullptr};
    const node::NodeContext& node = EnsureAnyNodeContext(request.context);
    if (request.params[0].isNull()) {
        LOCK(cs_main);
        pindex = node.chainman->ActiveTip();
    } else {
        LOCK(cs_main);
        uint256 blockHash = ParseHashV(request.params[0], "blockhash");
        pindex = node.chainman->m_blockman.LookupBlockIndex(blockHash);
        if (pindex == nullptr) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        }
    }

    int64_t nCount = request.params.size() > 1 ? request.params[1].getInt<int64_t>() : 1;

    // A temporary vector which is used to sort results properly (there is no "reverse" in/for UniValue)
    std::vector<UniValue> vecPayments;

    for (int64_t remaining = nCount; remaining != 0 && pindex; remaining += remaining > 0 ? -1 : 1) {
        auto& chainman = *node.chainman;
        const auto block{GetBlockChecked(chainman.m_blockman, pindex)};
        const CAmount fees{block.vtx.size() > 1
            ? GetMasternodeBlockFees(block, GetUndoChecked(chainman.m_blockman, pindex))
            : 0};
        const CAmount subsidy{GetBlockSubsidy(pindex->nHeight, chainman.GetParams().GetConsensus())};
        std::vector<CTxOut> voutMasternodePayments;
        CDeterministicMNCPtr dmnPayee;
        {
            // The payee resolver looks up the parent by active height. Never
            // pair a stale block's undo data with another branch's payee.
            LOCK(cs_main);
            auto& chain = chainman.ActiveChain();
            if (!chain.Contains(pindex)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Block is not in the active chain");
            }
            if (pindex->pprev) {
                if (!deterministicMNManager ||
                    !deterministicMNManager->GetMNPayeeForBlock(pindex->pprev, dmnPayee)) {
                    throw JSONRPCError(RPC_INTERNAL_ERROR, "Payment state unavailable at requested height");
                }
                // Only the Sentry output calculation is historical. Building a
                // full mining template would also consult current governance.
                const auto status{CMasternodePayments::GetMasternodeTxOuts(
                    chain, pindex->nHeight, subsidy, voutMasternodePayments, fees / 2)};
                if (status == MasternodePaymentStatus::UNAVAILABLE ||
                    (status == MasternodePaymentStatus::PAYEE) != bool(dmnPayee)) {
                    throw JSONRPCError(RPC_INTERNAL_ERROR, "Payment state unavailable at requested height");
                }
            }
        }

        UniValue blockObj(UniValue::VOBJ);
        CAmount payedPerBlock{0};

        UniValue masternodeArr(UniValue::VARR);
        UniValue protxObj(UniValue::VOBJ);
        UniValue payeesArr(UniValue::VARR);
        CAmount payedPerMasternode{0};

        for (const auto& txout : voutMasternodePayments) {
            UniValue obj(UniValue::VOBJ);
            CTxDestination dest;
            ExtractDestination(txout.scriptPubKey, dest);
            obj.pushKV("address", EncodeDestination(dest));
            obj.pushKV("script", HexStr(txout.scriptPubKey));
            obj.pushKV("amount", txout.nValue);
            payedPerMasternode += txout.nValue;
            payeesArr.push_back(obj);
        }

        protxObj.pushKV("proTxHash", dmnPayee == nullptr ? "" : dmnPayee->proTxHash.ToString());
        protxObj.pushKV("amount", payedPerMasternode);
        protxObj.pushKV("payees", payeesArr);
        payedPerBlock += payedPerMasternode;
        masternodeArr.push_back(protxObj);

        blockObj.pushKV("height", pindex->nHeight);
        blockObj.pushKV("blockhash", pindex->GetBlockHash().ToString());
        blockObj.pushKV("amount", payedPerBlock);
        blockObj.pushKV("masternodes", masternodeArr);
        vecPayments.push_back(blockObj);

        if (nCount > 0) {
            LOCK(cs_main);
            pindex = node.chainman->ActiveChain().Next(pindex);
        } else {
            pindex = pindex->pprev;
        }
    }

    if (nCount < 0) {
        std::reverse(vecPayments.begin(), vecPayments.end());
    }

    UniValue paymentsArr(UniValue::VARR);
    for (const auto& payment : vecPayments) {
        paymentsArr.push_back(payment);
    }

    return paymentsArr;
},
    };
} 


RPCHelpMan masternodelist()
{
    return RPCHelpMan{"masternodelist",
        "\nPrint list of masternode list\n",
        {         
            {"mode", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Mode."},
            {"filter", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "filter."},    
        },
        RPCResult{RPCResult::Type::ANY, "", ""},
        RPCExamples{
                HelpExampleCli("masternodelist", "")
            + HelpExampleRpc("masternodelist", "")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    const node::NodeContext& node = EnsureAnyNodeContext(request.context);
    std::string strMode = "json";
    std::string strFilter;

    if (!request.params[0].isNull()) strMode = request.params[0].get_str();
    if (!request.params[1].isNull()) strFilter = request.params[1].get_str();
    strMode = ToLower(strMode);

    if (strMode != "addr" && strMode != "full" && strMode != "info" && strMode != "json" &&
                strMode != "owneraddress" && strMode != "nevmaddress" && strMode != "votingaddress" &&
                strMode != "lastpaidtime" && strMode != "lastpaidblock" &&
                strMode != "payee" && strMode != "pubkeyoperator" &&
                strMode != "status")
    {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid mode");
    }

    UniValue obj(UniValue::VOBJ);
    CDeterministicMNList mnList;
    llmq::pq::PQRegistryReadView registry;
    bool pq_activated{false};
    const CBlockIndex* tip;
    {
        LOCK(cs_main);
        tip = node.chainman->ActiveTip();
        if (!tip) return obj;
        mnList = deterministicMNManager->GetListForBlock(tip);
        if (strMode == "json" || strMode == "pubkeyoperator") {
            llmq::pq::PQRegistryConfig config;
            const auto deployment{llmq::pq::GetPQRegistryConfig(node.chainman->GetParams().GetConsensus(), config)};
            if (deployment == llmq::pq::PQRegistryDeploymentResult::INVALID_CONFIGURATION)
                throw JSONRPCError(RPC_INTERNAL_ERROR, "Invalid PQ registry configuration");
            if (deployment == llmq::pq::PQRegistryDeploymentResult::VALID && tip->nHeight >= config.preparation_height) {
                pq_activated = tip->nHeight >= config.activation_height;
                std::string error;
                if (!deterministicMNManager->GetPQRegistryReadView(tip, registry, error))
                    throw JSONRPCError(RPC_INTERNAL_ERROR, strprintf("Unable to read PQ registry snapshot: %s", error));
            }
        }
    }
    auto dmnToStatus = [&](auto& dmn) {
        if (mnList.IsMNValid(dmn)) {
            return "ENABLED";
        }
        if (mnList.IsMNPoSeBanned(dmn)) {
            return "POSE_BANNED";
        }
        return "UNKNOWN";
    };
    auto dmnToLastPaidTime = [&](auto& dmn) {
        if (dmn.pdmnState->nLastPaidHeight == 0) {
            return (int)0;
        }

        const CBlockIndex* pindex{tip->GetAncestor(dmn.pdmnState->nLastPaidHeight)};
        return pindex ? static_cast<int>(pindex->nTime) : 0;
    };

    mnList.ForEachMN(false, [&](auto& dmn) {
        std::string strOutpoint = dmn.collateralOutpoint.ToStringShort();
        std::string collateralAddressStr = "UNKNOWN";
        std::map<COutPoint, Coin> coins;
        coins[dmn.collateralOutpoint]; 
        node.chain->findCoins(coins);
        const Coin &coin = coins.at(dmn.collateralOutpoint);
        if (!coin.IsSpent()) {
            CTxDestination collateralDest;
            if (ExtractDestination(coin.out.scriptPubKey, collateralDest)) {
                collateralAddressStr = EncodeDestination(collateralDest);
            }
        }

        CScript payeeScript = dmn.pdmnState->scriptPayout;
        CTxDestination payeeDest;
        std::string payeeStr = "UNKNOWN";
        if (ExtractDestination(payeeScript, payeeDest)) {
            payeeStr = EncodeDestination(payeeDest);
        }

        if (strMode == "addr") {
            std::string strAddress = dmn.pdmnState->addr.ToStringAddrPort();
            if (strFilter !="" && strAddress.find(strFilter) == std::string::npos &&
                strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKV(strOutpoint, strAddress);
        } else if (strMode == "full") {
            std::ostringstream streamFull;
            streamFull << std::setw(18) <<
                           dmnToStatus(dmn) << " " <<
                           payeeStr << " " << std::setw(10) <<
                           dmnToLastPaidTime(dmn) << " "  << std::setw(6) <<
                           dmn.pdmnState->nLastPaidHeight << " " <<
                           dmn.pdmnState->addr.ToStringAddrPort();
            std::string strFull = streamFull.str();
            if (strFilter !="" && strFull.find(strFilter) == std::string::npos &&
                strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKV(strOutpoint, strFull);
        } else if (strMode == "info") {
            std::ostringstream streamInfo;
            streamInfo << std::setw(18) <<
                           dmnToStatus(dmn) << " " <<
                           payeeStr << " " <<
                           dmn.pdmnState->addr.ToStringAddrPort();
            std::string strInfo = streamInfo.str();
            if (strFilter !="" && strInfo.find(strFilter) == std::string::npos &&
                strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKV(strOutpoint, strInfo);
        } else if (strMode == "json" || strMode == "pubkeyoperator") {
            const auto* op{registry.FindOperator(dmn.proTxHash)};
            const std::string pq_key{op && op->HasActiveGlobalKey() ? HexStr(op->global_key.public_key) : ""};
            const std::string operator_key{pq_activated ? pq_key : dmn.pdmnState->pubKeyOperator.ToString()};
            if (strMode == "pubkeyoperator") {
                if (operator_key.find(strFilter) != std::string::npos || strOutpoint.find(strFilter) != std::string::npos)
                    obj.pushKV(strOutpoint, operator_key);
                return;
            }
            std::ostringstream streamInfo;
            streamInfo <<  dmn.proTxHash.ToString() << " " <<
                           dmn.pdmnState->addr.ToStringAddrPort() << " " <<
                           payeeStr << " " <<
                           dmnToStatus(dmn) << " " <<
                           dmnToLastPaidTime(dmn) << " " <<
                           dmn.pdmnState->nLastPaidHeight << " " <<
                           dmn.pdmnState->GetOwnerAddress() << " " <<
                           dmn.pdmnState->GetVotingAddress() << " " <<
                           collateralAddressStr << " " <<
                           operator_key << " " << pq_key;
            std::string strInfo = streamInfo.str();
            if (strFilter !="" && strInfo.find(strFilter) == std::string::npos &&
                strOutpoint.find(strFilter) == std::string::npos) return;
            UniValue objMN(UniValue::VOBJ);
            objMN.pushKV("proTxHash", dmn.proTxHash.ToString());
            objMN.pushKV("address", dmn.pdmnState->addr.ToStringAddrPort());
            objMN.pushKV("payee", payeeStr);
            objMN.pushKV("status", dmnToStatus(dmn));
            objMN.pushKV("collateralheight", dmn.pdmnState->nCollateralHeight);
            objMN.pushKV("registeredheight", dmn.pdmnState->nRegisteredHeight);
            objMN.pushKV("lastpaidtime", dmnToLastPaidTime(dmn));
            objMN.pushKV("lastpaidblock", dmn.pdmnState->nLastPaidHeight);
            objMN.pushKV("owneraddress", dmn.pdmnState->GetOwnerAddress());
            objMN.pushKV("votingaddress", dmn.pdmnState->GetVotingAddress());
            objMN.pushKV("nevmaddress", dmn.pdmnState->vchNEVMAddress.empty()? "" : "0x" + HexStr(dmn.pdmnState->vchNEVMAddress));
            objMN.pushKV("collateraladdress", collateralAddressStr);
            objMN.pushKV("pubkeyoperator", operator_key);
            if (!pq_key.empty()) objMN.pushKV("pqpubkeyoperator", pq_key);
            obj.pushKV(strOutpoint, objMN);
        } else if (strMode == "lastpaidblock") {
            if (strFilter !="" && strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKV(strOutpoint, dmn.pdmnState->nLastPaidHeight);
        } else if (strMode == "lastpaidtime") {
            if (strFilter !="" && strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKV(strOutpoint, dmnToLastPaidTime(dmn));
        } else if (strMode == "payee") {
            if (strFilter !="" && payeeStr.find(strFilter) == std::string::npos &&
                strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKV(strOutpoint, payeeStr);
        } else if (strMode == "owneraddress") {
            if (strFilter !="" && strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKV(strOutpoint, dmn.pdmnState->GetOwnerAddress());
        } else if (strMode == "status") {
            std::string strStatus = dmnToStatus(dmn);
            if (strFilter !="" && strStatus.find(strFilter) == std::string::npos &&
                strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKV(strOutpoint, strStatus);
        } else if (strMode == "votingaddress") {
            if (strFilter !="" && strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKV(strOutpoint, dmn.pdmnState->GetVotingAddress());
        } else if (strMode == "nevmaddress") {
            if (strFilter !="" && strOutpoint.find(strFilter) == std::string::npos) return;
            obj.pushKV(strOutpoint, dmn.pdmnState->vchNEVMAddress.empty()? "": "0x" + HexStr(dmn.pdmnState->vchNEVMAddress));
        }
    });

    return obj;
},
    };
} 

void RegisterMasternodeRPCCommands(CRPCTable &t)
{
    static const CRPCCommand commands[]{
        {"masternode", &masternode_connect},
        {"masternode", &masternode_list},
        {"masternode", &masternode_winners},
        {"masternode", &getevodbstats},
        {"masternode", &masternode_payments},
        {"masternode", &masternode_count},
        {"masternode", &masternode_winner},
        {"masternode", &masternode_status},
        {"masternode", &getpqsignerreservation},
        {"masternode", &setpqsignerreservation},
        {"masternode", &masternode_current},
    };
    for (const auto& c : commands) {
        t.appendCommand(c.name, &c);
    }
}
