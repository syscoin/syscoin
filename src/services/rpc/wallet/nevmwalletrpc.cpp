// Copyright (c) 2013-2019 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <rpc/util.h>
#include <core_io.h>
#include <interfaces/chain.h>
#include <util/translation.h>
#include <wallet/receive.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>
#include <wallet/rpc/util.h>
#include <wallet/rpc/wallet.h>
#include <consensus/validation.h>
#include <txmempool.h>
#include <validation.h>
#include <services/nevmconsensus.h>
#include <rpc/auxpow_miner.h>
#include <wallet/rpc/spend.h>
#include <rpc/server.h>
#include <wallet/coincontrol.h>
#include <nevm/sha3.h>
#include <native/proof.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <algorithm>
#include <map>
#include <optional>

using namespace wallet;

static std::vector<uint8_t> PublicationData(const UniValue& value)
{
    auto data = ParseHexV(value, "data");
    if (data.empty() || data.size() > MAX_NEVM_DATA_BLOB) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid PoDA blob size");
    }
    return data;
}

static bool CheckPublicationReceipt(const std::vector<uint8_t>& data, const std::vector<uint8_t>& digest)
{
    const auto result = CheckNativeReceipt(data, digest);
    if (result == NativeProofResult::UNAVAILABLE) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Native proof verifier unavailable");
    }
    return result == NativeProofResult::VALID;
}

static CScript PublicationScript(const std::vector<uint8_t>& digest)
{
    CNEVMData blob;
    blob.nVersionHashType = digest.size() == NEVM_DATA_VERSIONED_HASH_SIZE
        ? NEVM_DATA_NATIVE_PROOF_VERSION_BYTE : NEVM_DATA_BLAKE2S_VERSION_BYTE;
    blob.vchVersionHash = digest;
    std::vector<unsigned char> encoded;
    blob.SerializeData(encoded);
    return CScript() << OP_RETURN << encoded;
}

static RPCHelpMan syscoinpreparenevmblob()
{
    return RPCHelpMan{"syscoinpreparenevmblob",
        "Prepare a signed BLAKE2s blob or native proof transaction without committing or broadcasting it.",
        {
            {"data", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Blob bytes"},
            {"recover_only", RPCArg::Type::BOOL, RPCArg::Optional::NO, "Only return an existing wallet publication"},
            {"native_receipt", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Expected 02-prefixed native proof receipt"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "versionhash", "BLAKE2s digest or typed proof receipt"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction ID"},
            {RPCResult::Type::STR_HEX, "hex", "Signed transaction without the sidecar"},
        }},
        RPCExamples{HelpExampleCli("syscoinpreparenevmblob", "\"abcd\" false")},
        [&](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return NullUniValue;
            wallet->BlockUntilSyncedToCurrentChain();
            const auto data = PublicationData(request.params[0]);
            const bool native = !request.params[2].isNull();
            const auto digest = native ? ParseHexV(request.params[2], "native_receipt")
                                       : dev::blake2s(dev::bytesConstRef(&data)).asBytes();
            if (native && !CheckPublicationReceipt(data, digest)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Native proof does not match receipt");
            }
            const auto script = PublicationScript(digest);
            CTransactionRef tx;
            LOCK(wallet->cs_wallet);
            // SYSCOIN: A legacy publisher may have lost its reply after wallet commit. Recover
            // only a signed outgoing transaction whose actual output commits to these bytes.
            if (request.params[1].get_bool()) {
                for (const auto& [hash, wtx] : wallet->mapWallet) {
                    if (!IsSyscoinNEVMDataTx(wtx.tx->nVersion)) continue;
                    const int index = GetSyscoinDataOutput(*wtx.tx);
                    if (index < 0 || wtx.tx->vout[index].scriptPubKey != script || wtx.tx->vout[index].nValue != 0) continue;
                    // Transactions learned from relay callbacks may have no wallet commit flag.
                    if (!wtx.fFromMe && (wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS) ||
                        !AllInputsMine(*wallet, *wtx.tx, ISMINE_SPENDABLE))) continue;
                    if (tx) throw JSONRPCError(RPC_WALLET_ERROR, "Multiple wallet transactions match the PoDA blob");
                    tx = wtx.tx;
                }
                if (!tx) throw JSONRPCError(RPC_WALLET_ERROR, "Legacy PoDA claim has no matching transaction in this wallet");
            } else {
                EnsureWalletIsUnlocked(*wallet);
                if (wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "Private keys are disabled for this wallet");
                }
                CCoinControl control;
                control.m_version = SYSCOIN_TX_VERSION_NEVM_DATA_SHA3;
                control.m_nevmdata = data;
                CTxDestination dest;
                ExtractDestination(script, dest);
                auto created = CreateTransaction(*wallet, {CRecipient{dest, 0, false}}, -1, control, true);
                if (!created) throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, util::ErrorString(created).original);
                tx = created->tx;
            }
            UniValue result(UniValue::VOBJ);
            result.pushKV("versionhash", HexStr(digest));
            result.pushKV("txid", tx->GetHash().GetHex());
            result.pushKV("hex", EncodeHexTx(*tx));
            return result;
        }};
}

static bool IsMinedPublication(CWallet& wallet, const CTransaction& tx)
{
    const uint256& txid = tx.GetHash();
    uint256 wallet_tip;
    uint256 confirmed_block;
    {
        LOCK(wallet.cs_wallet);
        wallet_tip = wallet.GetLastBlockHash();
        if (const auto* wtx = wallet.GetWalletTx(txid)) {
            if (const auto* confirmed = wtx->state<TxStateConfirmed>()) {
                confirmed_block = confirmed->confirmed_block_hash;
            }
        }
    }
    bool active{false};
    if (!confirmed_block.IsNull() && wallet.chain().findBlock(confirmed_block, interfaces::FoundBlock().inActiveChain(active)) && active) return true;

    // SYSCOIN: A relay wallet may not own the inputs. Check an unspent mined
    // output or the exact transaction in the active block when its change was spent.
    std::map<COutPoint, Coin> outputs;
    for (uint32_t i = 0; i < tx.vout.size(); ++i) {
        if (!tx.vout[i].scriptPubKey.IsUnspendable()) outputs.try_emplace(COutPoint{txid, i});
    }
    wallet.chain().findCoins(outputs);
    for (const auto& [outpoint, coin] : outputs) {
        if (!coin.IsSpent() && coin.nHeight != MEMPOOL_HEIGHT) return true;
    }
    uint32_t height;
    {
        LOCK(cs_main);
        if (!pblockindexdb || !pblockindexdb->ReadBlockHeight(txid, height)) return false;
    }
    CBlock block;
    return wallet.chain().findAncestorByHeight(wallet_tip, height, interfaces::FoundBlock().inActiveChain(active).data(block)) &&
        active && std::any_of(block.vtx.begin(), block.vtx.end(), [&](const auto& entry) { return entry->GetHash() == txid; });
}

static RPCHelpMan syscoinrelaynevmblob()
{
    return RPCHelpMan{"syscoinrelaynevmblob",
        "Validate and relay a prepared signed blob transaction with its original sidecar.",
        {
            {"hex", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Signed transaction"},
            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Expected transaction ID"},
            {"data", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Blob bytes"},
        },
        RPCResult{RPCResult::Type::STR_HEX, "", "Transaction ID"},
        RPCExamples{HelpExampleCli("syscoinrelaynevmblob", "\"hex\" \"txid\" \"data\"")},
        [&](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return NullUniValue;
            auto data = PublicationData(request.params[2]);
            CMutableTransaction tx;
            if (!DecodeHexTx(tx, request.params[0].get_str()) || !IsSyscoinNEVMDataTx(tx.nVersion)
                || tx.GetHash() != ParseHashV(request.params[1], "txid")) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid prepared PoDA transaction identity");
            }
            const int index = GetSyscoinDataOutput(tx);
            if (index < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Missing PoDA commitment");
            const auto& output = tx.vout[index];
            const CNEVMData claim(output.scriptPubKey);
            const bool native = claim.nVersionHashType == NEVM_DATA_NATIVE_PROOF_VERSION_BYTE;
            const auto digest = native ? claim.vchVersionHash : dev::blake2s(dev::bytesConstRef(&data)).asBytes();
            if (output.nValue != 0 || output.scriptPubKey != PublicationScript(digest) ||
                (native && !CheckPublicationReceipt(data, digest))) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Signed PoDA output does not commit to the supplied bytes");
            }
            // SYSCOIN: RPC hex excludes out-of-band PoDA bytes. Reattach only after checking
            // the signed commitment; the wallet's original inputs, fees and signatures survive.
            tx.vout[index].vchNEVMData = std::move(data);
            const auto signed_tx = MakeTransactionRef(std::move(tx));
            if (!wallet->GetBroadcastTransactions()) throw JSONRPCError(RPC_WALLET_ERROR, "Wallet broadcast disabled");
            std::string error;
            const bool relayed = wallet->chain().broadcastTransaction(signed_tx, wallet->m_default_max_tx_fee, true, error);
            // SYSCOIN: The next prepare can immediately select new inputs. Drain notifications
            // even when the chain tip did not change so its wallet sees this mempool spend.
            wallet->chain().waitForNotificationsIfTipChanged({});
            if (!relayed && !IsMinedPublication(*wallet, *signed_tx)) {
                throw JSONRPCError(RPC_TRANSACTION_ERROR, "Cannot relay PoDA transaction " + signed_tx->GetHash().GetHex() + ": " + error);
            }
            return signed_tx->GetHash().GetHex();
        }};
}

static RPCHelpMan syscoincreaterawnevmblob()
{
    return RPCHelpMan{"syscoincreaterawnevmblob",
        "\nCreate NEVM blob data used by rollups via a custom raw parameters\n",
        {
            {"versionhash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Version hash of the blob"},
            {"data", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "data in hex"},
            {"hash_type", RPCArg::Type::STR, RPCArg::Default{"keccak"}, "\"blake2s\" or \"keccak\" when versionhash is 32-byte digest; optional/ignored for 33-byte versioned hash"},
        },
        RPCResult{RPCResult::Type::ANY, "", ""},
        RPCExamples{
            HelpExampleCli("syscoincreaterawnevmblob", "\"versionhash\" \"data\" \"blake2s\"")
            + HelpExampleRpc("syscoincreaterawnevmblob", "\"versionhash\" \"data\" \"blake2s\"")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{ 
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return NullUniValue;
    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    EnsureWalletIsUnlocked(*pwallet);
    CNEVMData nevmData;
    std::vector<uint8_t> vchData = ParseHex(request.params[1].get_str());
    if(vchData.empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMS, "Empty input, are you sure you passed in hex?");  
    }
    bool hashTypeProvided = false;
    std::string hashType = "keccak";
    if (request.params.size() > 2 && !request.params[2].isNull()) {
        if (request.params[2].isStr()) {
            const std::string candidate = ToLower(request.params[2].get_str());
            if (candidate == "blake2s" || candidate == "keccak") {
                hashTypeProvided = true;
                hashType = candidate;
            } else {
                throw JSONRPCError(RPC_INVALID_PARAMS, "hash_type must be either 'blake2s' or 'keccak'");
            }
        }
    }
    const std::vector<uint8_t> vchVersionHash = ParseHex(request.params[0].get_str());
    uint8_t decodedType{NEVM_DATA_LEGACY_VERSION_BYTE};
    std::vector<uint8_t> decodedDigest;
    if (!DecodeNEVMVersionHash(vchVersionHash, decodedType, decodedDigest)) {
        throw JSONRPCError(RPC_INVALID_PARAMS, "Invalid version hash length");
    }
    // For 32-byte hashes, infer type from explicit hash_type argument.
    if (vchVersionHash.size() == NEVM_DATA_LEGACY_VERSIONHASH_SIZE) {
        nevmData.nVersionHashType = (hashType == "blake2s") ? NEVM_DATA_BLAKE2S_VERSION_BYTE : NEVM_DATA_LEGACY_VERSION_BYTE;
    } else {
        nevmData.nVersionHashType = decodedType;
        // For 33-byte hashes, ensure optional hash_type does not conflict.
        if (hashTypeProvided &&
            ((hashType == "blake2s" && nevmData.nVersionHashType != NEVM_DATA_BLAKE2S_VERSION_BYTE) ||
             (hashType == "keccak" && nevmData.nVersionHashType != NEVM_DATA_LEGACY_VERSION_BYTE))) {
            throw JSONRPCError(RPC_INVALID_PARAMS, "hash_type does not match versioned hash prefix");
        }
    }
    if (decodedType == NEVM_DATA_NATIVE_PROOF_VERSION_BYTE && !CheckPublicationReceipt(vchData, decodedDigest)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Native proof does not match receipt");
    }
    nevmData.vchVersionHash = decodedDigest;
    std::vector<unsigned char> data;
    nevmData.SerializeData(data);

    CScript scriptData;
    scriptData << OP_RETURN << data;
    CCoinControl coin_control;
    coin_control.m_version = SYSCOIN_TX_VERSION_NEVM_DATA_SHA3;
    coin_control.m_nevmdata = vchData;
    CTxDestination dest;
    ExtractDestination(scriptData, dest);
    std::vector<CRecipient> recipient{CRecipient{dest, 0, false}};
    mapValue_t mapValue;
    return SendMoney(*pwallet, coin_control, recipient, mapValue, true);
},
    };
}

static RPCHelpMan syscoincreatenevmblob()
{
    return RPCHelpMan{"syscoincreatenevmblob",
        "\nCreate NEVM blob data used by rollups\n",
        {
            {"data", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "blob in hex"},
            {"overwrite_existing", RPCArg::Type::BOOL, RPCArg::Default{false}, "When false, return only versionhash for known data. When true, create a new publication transaction."},
            {"hash_type", RPCArg::Type::STR, RPCArg::Default{"keccak"}, "\"blake2s\" for versioned 33-byte hash (0x01 || blake2s), \"keccak\" for legacy 32-byte hash"},
        },
        RPCResult{RPCResult::Type::ANY, "", ""},
        RPCExamples{
            HelpExampleCli("syscoincreatenevmblob", "\"data\" true \"blake2s\"")
            + HelpExampleRpc("syscoincreatenevmblob", "\"data\" true \"blake2s\"")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{ 
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return NullUniValue;
    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    EnsureWalletIsUnlocked(*pwallet);
    const std::vector<uint8_t> vchData = ParseHex(request.params[0].get_str());
    if(vchData.empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMS, "Empty input, are you sure you passed in hex?");  
    }
    bool bOverwrite{false};
    if(request.params.size() > 1) {
        bOverwrite = request.params[1].get_bool();
    }
    std::string hashType = "keccak";
    if (request.params.size() > 2 && !request.params[2].isNull()) {
        if (request.params[2].isStr()) {
            const std::string candidate = ToLower(request.params[2].get_str());
            if (candidate == "blake2s" || candidate == "keccak") {
                hashType = candidate;
            } else {
                throw JSONRPCError(RPC_INVALID_PARAMS, "hash_type must be either 'blake2s' or 'keccak'");
            }
        }
    }
    // process new vector in batch checking the blobs
    BlockValidationState state;
    std::vector<uint8_t> vchVersionHashDigest;
    uint8_t versionHashType = NEVM_DATA_LEGACY_VERSION_BYTE;
    if (hashType == "keccak") {
        vchVersionHashDigest = dev::sha3(vchData).asBytes();
    } else {
        versionHashType = NEVM_DATA_BLAKE2S_VERSION_BYTE;
        vchVersionHashDigest = dev::blake2s(dev::bytesConstRef(&vchData)).asBytes();
    }
    const std::vector<uint8_t> vchVersionHash = EncodeNEVMVersionHash(vchVersionHashDigest, versionHashType);
    if (vchVersionHash.empty()) {
        throw JSONRPCError(RPC_MISC_ERROR, "Could not encode version hash");
    }
    if(pnevmdatadb->BlobExists(vchVersionHashDigest) && !bOverwrite) {
        UniValue resObj(UniValue::VOBJ);
        resObj.pushKVEnd("versionhash", HexStr(vchVersionHashDigest));
        return resObj;
    }

    UniValue paramsSend(UniValue::VARR);
    paramsSend.push_back(HexStr(vchVersionHash));
    paramsSend.push_back(HexStr(vchData));
    paramsSend.push_back(hashType);
    node::JSONRPCRequest requestSend;
    requestSend.context = request.context;
    requestSend.params = paramsSend;
    requestSend.URI = request.URI;
    UniValue resObj = syscoincreaterawnevmblob().HandleRequest(requestSend);
    if(!resObj.isNull()) {
        if(!resObj.find_value("txid").isNull()) {
            UniValue resRet(UniValue::VOBJ);
            resObj.pushKVEnd("versionhash", HexStr(vchVersionHashDigest));
            resObj.pushKVEnd("datasize", vchData.size());
            return resObj;
        } else {
            throw JSONRPCError(RPC_DATABASE_ERROR, "Transaction not complete or could not find txid");   
        }  
    }
    throw JSONRPCError(RPC_DATABASE_ERROR, "Transaction not complete or invalid");
},
    };
}

namespace
{

/**
 * Helper class that keeps track of reserved keys that are used for mining
 * coinbases.  We also keep track of the block hash(es) that have been
 * constructed based on the key, so that we can mark it as keep and get a
 * fresh one when one of those blocks is submitted.
 */
class ReservedKeysForMining
{

private:

  /**
   * The per-wallet data that we store.
   */
  struct PerWallet
  {

    /**
     * The current coinbase script.  This has been taken out of the wallet
     * already (and marked as "keep"), but is reused until a block actually
     * using it is submitted successfully.
     */
    CScript coinbaseScript;

    /** All block hashes (in hex) that are based on the current script.  */
    std::set<std::string> blockHashes;

    explicit PerWallet (const CScript& scr)
      : coinbaseScript(scr)
    {}

    PerWallet (PerWallet&&) = default;

  };

  /**
   * Data for each wallet that we have.  This is keyed by CWallet::GetName,
   * which is not perfect; but it will likely work in most cases, and even
   * when two different wallets are loaded with the same name (after each
   * other), the worst that can happen is that we mine to an address from
   * the other wallet.
   */
  std::map<std::string, PerWallet> data;


public:
  /** Lock for this instance.  */
  mutable RecursiveMutex cs;
  ReservedKeysForMining () = default;

  /**
   * Retrieves the key to use for mining at the moment.
   */
  CScript
  GetCoinbaseScript (CWallet* pwallet) EXCLUSIVE_LOCKS_REQUIRED(cs)
  {
    LOCK (pwallet->cs_wallet);

    const auto mit = data.find (pwallet->GetName ());
    if (mit != data.end ())
      return mit->second.coinbaseScript;

    ReserveDestination rdest(pwallet, pwallet->m_default_address_type);
    CTxDestination dest;
    auto op_dest = rdest.GetReservedDestination(false);
    rdest.KeepDestination ();
    if (!op_dest) {
         throw JSONRPCError (RPC_WALLET_KEYPOOL_RAN_OUT,
                          "Error: Keypool ran out,"
                          " please call keypoolrefill first");
    } else {
        dest = *op_dest;
        CScript res = GetScriptForDestination (dest);
        data.emplace (pwallet->GetName (), PerWallet (res));
        return res;
    }
  }

  /**
   * Adds the block hash (given as hex string) of a newly constructed block
   * to the set of blocks for the current key.
   */
  void
  AddBlockHash (const CWallet* pwallet, const std::string& hashHex)  EXCLUSIVE_LOCKS_REQUIRED(cs)
  {
    const auto mit = data.find (pwallet->GetName ());
    assert (mit != data.end ());
    mit->second.blockHashes.insert (hashHex);
  }

  /**
   * Marks a block as submitted, releasing the key for it (if any).
   */
  void
  MarkBlockSubmitted (const CWallet* pwallet, const std::string& hashHex)  EXCLUSIVE_LOCKS_REQUIRED(cs)
  {
    const auto mit = data.find (pwallet->GetName ());
    if (mit == data.end ())
      return;

    if (mit->second.blockHashes.count (hashHex) > 0)
      data.erase (mit);
  }

};

ReservedKeysForMining g_mining_keys;

} // anonymous namespace

static RPCHelpMan getauxblock()
{
    return RPCHelpMan{"getauxblock",
                "\nCreates or submits a merge-mined block.\n"
                "\nWith zero arguments, creates a block and auto-selects BTCPREV from\n"
                "-btcheadercmd when required and policy is enabled. With one argument,\n"
                "creates a PQ BTCC candidate bound to that policy-checked Bitcoin\n"
                "parent-prev hash. With two arguments, submits a solved auxpow for a\n"
                "previously returned block.\n",
                {
                    {"hash", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Bitcoin parent-prev hash in one-argument create mode, or Syscoin block hash in two-argument submit mode"},
                    {"auxpow", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Serialised auxpow found"},
                },
                {
                    RPCResult{"with zero or one argument",
                        RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::STR_HEX, "hash", "hash of the created block"},
                            {RPCResult::Type::NUM, "chainid", "chain ID for this block"},
                            {RPCResult::Type::STR_HEX, "previousblockhash", "hash of the previous block"},
                            {RPCResult::Type::NUM, "coinbasevalue", "value of the block's coinbase"},
                            {RPCResult::Type::STR_HEX, "coinbasescript", "The full scriptPubKey of the parent coinbase output for Syscoin AuxPoW tag commitment"},
                            {RPCResult::Type::STR, "bits", "compressed target of the block"},
                            {RPCResult::Type::NUM, "height", "height of the block"},
                            {RPCResult::Type::STR_HEX, "_target", "target in reversed byte order, deprecated"},
                            {RPCResult::Type::STR_HEX, "_btcprevhash", /*optional=*/true, "BTCPREV committed into the template at PQ BTCC candidate heights"},
                        },
                    },
                    RPCResult{"with arguments",
                        RPCResult::Type::BOOL, "", "whether the submitted block was correct"
                    },
                },
                RPCExamples{
                    HelpExampleCli("getauxblock", "")
                    + HelpExampleCli("getauxblock", "\"bitcoin parent-prev hash\"")
                    + HelpExampleCli("getauxblock", "\"hash\" \"serialised auxpow\"")
                    + HelpExampleRpc("getauxblock", "")
                },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    /* RPCHelpMan::Check is not applicable here since we have custom
       create (0/1 args) and submit (2 args) modes. */
    std::shared_ptr<CWallet> const wallet = GetWalletForJSONRPCRequest(request);
    if (!wallet) return NullUniValue;
    CWallet* const pwallet = wallet.get();
    if (pwallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: Private keys are disabled for this wallet");
    }
    LOCK(g_mining_keys.cs);
    const size_t param_count = request.params.size();
    /* Create a new block. */
    if (param_count <= 1) {
        std::optional<uint256> btc_prev_hash;
        if (param_count == 1) {
            if (request.params[0].isNull()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "getauxblock create mode requires a non-null btcprevhash");
            }
            btc_prev_hash = ParseHashV(request.params[0], "btcprevhash");
        }
        const CScript coinbaseScript = g_mining_keys.GetCoinbaseScript(pwallet);
        UniValue res = AuxpowMiner::get().createAuxBlock(
            request, coinbaseScript, btc_prev_hash);
        g_mining_keys.AddBlockHash(pwallet, res["hash"].get_str ());
        return res;
    }

    /* Submit a block instead.  */
    if (param_count != 2) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "getauxblock expects 0, 1, or 2 arguments");
    }
    if (request.params[0].isNull() || request.params[1].isNull()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "getauxblock submit mode requires non-null hash and auxpow");
    }
    const size_t hash_index = 0;
    const size_t auxpow_index = 1;
    const std::string& hash = request.params[hash_index].get_str();

    const bool fAccepted
        = AuxpowMiner::get().submitAuxBlock(request, hash, request.params[auxpow_index].get_str());
    if (fAccepted)
        g_mining_keys.MarkBlockSubmitted(pwallet, hash);

    return fAccepted;
},
    };
}

Span<const CRPCCommand> wallet::GetNEVMWalletRPCCommands()
{
    static const CRPCCommand commands[]{ 
        {"syscoinwallet", &syscoincreatenevmblob},
        {"syscoinwallet", &syscoinpreparenevmblob},
        {"syscoinwallet", &syscoinrelaynevmblob},
        {"syscoinwallet", &syscoincreaterawnevmblob},
        /** Auxpow wallet functions */
        {"syscoinwallet", &getauxblock},
    };
// clang-format on
    return commands;
}
