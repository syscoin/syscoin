// Copyright (c) 2013-2019 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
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
#include <core_io.h>
#include <memusage.h>
#include <node/pq_legacy_database.h>
#include <script/p2mr.h>

#include <algorithm>
#include <limits>
#include <unordered_set>

std::unique_ptr<CNEVMTxRootsDB> pnevmtxrootsdb;
std::unique_ptr<CNEVMMintedTxDB> pnevmtxmintdb;
const arith_uint256 nMax = arith_uint256(MAX_MONEY);

static bool GetCanonicalSyscoinData(const CScript& script, std::vector<unsigned char>& data)
{
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    if (!script.GetOp(pc, opcode) || opcode != OP_RETURN ||
        !script.GetOp(pc, opcode, data) || opcode > OP_PUSHDATA4) {
        return false;
    }
    if (data.size() >= 36 && data[0] == 0xaa && data[1] == 0x21 &&
        data[2] == 0xa9 && data[3] == 0xed) {
        if (!script.GetOp(pc, opcode, data) || opcode > OP_PUSHDATA4) {
            return false;
        }
    }
    return pc == script.end();
}

static bool CheckAssetAllocationCanonical(
    const CTransaction& tx,
    TxValidationState& state,
    const bool& fJustCheck,
    const bool& fRequireSingleAsset
) {
    CAssetAllocation allocation(tx);
    if (allocation.IsNull()) {
        return FormatSyscoinErrorMessage(state, "assetallocation-unserialize-failed", fJustCheck);
    }
    if (fRequireSingleAsset && allocation.voutAssets.size() != 1) {
        return FormatSyscoinErrorMessage(state, "assetallocation-single-asset", fJustCheck);
    }

    const bool requireCanonicalBurn =
        tx.nVersion == SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_NEVM;
    std::vector<unsigned char> raw_data;
    if (requireCanonicalBurn) {
        int data_output;
        if (!GetSyscoinData(tx, raw_data, data_output) || data_output < 0) {
            return FormatSyscoinErrorMessage(state, "assetallocation-unserialize-failed", fJustCheck);
        }
        if (!GetCanonicalSyscoinData(tx.vout[data_output].scriptPubKey, raw_data)) {
            return FormatSyscoinErrorMessage(state, "assetallocation-noncanonical-script", fJustCheck);
        }
    }

    std::unordered_set<uint64_t> setAssets;
    std::unordered_set<uint32_t> setOutputs;
    for (const auto& asset : allocation.voutAssets) {
        if (asset.key == 0) {
            return FormatSyscoinErrorMessage(state, "assetallocation-null-asset", fJustCheck);
        }
        if (asset.values.empty()) {
            return FormatSyscoinErrorMessage(state, "assetallocation-empty-values", fJustCheck);
        }
        if (!setAssets.insert(asset.key).second) {
            return FormatSyscoinErrorMessage(state, "assetallocation-duplicate-asset", fJustCheck);
        }
        for (const auto& output : asset.values) {
            if (!MoneyRange(output.nValue)) {
                return FormatSyscoinErrorMessage(state, "assetallocation-noncanonical-encoding", fJustCheck);
            }
            if (!setOutputs.insert(output.n).second) {
                return FormatSyscoinErrorMessage(state, "assetallocation-duplicate-output", fJustCheck);
            }
        }
    }
    if (requireCanonicalBurn) {
        CBurnSyscoin burn(tx);
        if (burn.IsNull() || burn.vchNEVMAddress.size() != 20) {
            return FormatSyscoinErrorMessage(state, "assetallocation-invalid-nevm-destination", fJustCheck);
        }
        if (std::all_of(burn.vchNEVMAddress.begin(), burn.vchNEVMAddress.end(),
                        [](const unsigned char byte) { return byte == 0; })) {
            return FormatSyscoinErrorMessage(state, "assetallocation-null-nevm-destination", fJustCheck);
        }
        std::vector<unsigned char> canonical_burn_data;
        burn.SerializeData(canonical_burn_data);
        if (raw_data != canonical_burn_data) {
            return FormatSyscoinErrorMessage(state, "assetallocation-noncanonical-encoding", fJustCheck);
        }
    }
    return true;
}

static bool ReadABIUint64(
    const dev::bytes& data,
    const uint64_t offset,
    const bool require_canonical,
    uint64_t& value)
{
    if (offset > data.size()) {
        return false;
    }
    const size_t word_offset = static_cast<size_t>(offset);
    if (data.size() - word_offset < 32 ||
        (require_canonical &&
         !std::all_of(data.begin() + word_offset, data.begin() + word_offset + 24,
                      [](const unsigned char byte) { return byte == 0; }))) {
        return false;
    }
    value = ReadBE64(data.data() + word_offset + 24);
    return true;
}

// The existing replay key identifies the first vault deposit. Later payments
// in the same receipt use their zero-based receipt-local log index.
static uint256 IndexedPaymentMintId(const uint256& transaction_hash, uint32_t log_index)
{
    constexpr std::string_view domain{"SYS_P2MR_MINT_LOG_V1"};
    constexpr size_t log_index_offset{domain.size() + uint256::size()};
    std::array<unsigned char, log_index_offset + sizeof(log_index)> input;
    std::copy(domain.begin(), domain.end(), input.begin());
    std::copy(transaction_hash.begin(), transaction_hash.end(), input.begin() + domain.size());
    WriteBE32(input.data() + log_index_offset, log_index);
    return uint256{dev::sha3(dev::bytesConstRef(input.data(), input.size())).asBytes()};
}

bool CheckSyscoinMintInternal(
    const CMintSyscoin &mintSyscoin,
    TxValidationState &state,
    const bool &fJustCheck,
    const bool fBridgeCanonicalActive,
    const uint32_t &nHeight,
    NEVMMintTxSet &setMintTxs,
    uint64_t &nAssetFromLog,
    CAmount &outputAmount,
    std::string &witnessAddress,
    std::optional<uint256>* payment_commitment) {
    if (payment_commitment) payment_commitment->reset();
    NEVMTxRoot txRootDB;
    if (!pnevmtxrootsdb || !pnevmtxrootsdb->ReadTxRoots(mintSyscoin.nBlockHash, txRootDB)) {
        return FormatSyscoinErrorMessage(state, "mint-txroot-missing", fJustCheck);
    }
    if (mintSyscoin.nTxRoot != txRootDB.nTxRoot) {
        return FormatSyscoinErrorMessage(state, "mint-mismatching-txroot", fJustCheck);
    }
    if (mintSyscoin.nReceiptRoot != txRootDB.nReceiptRoot) {
        return FormatSyscoinErrorMessage(state, "mint-mismatching-receiptroot", fJustCheck);
    }
    if (mintSyscoin.posTx >= mintSyscoin.vchTxParentNodes.size()) {
        return FormatSyscoinErrorMessage(state, "mint-invalid-tx-position", fJustCheck);
    }
    if (mintSyscoin.posReceipt >= mintSyscoin.vchReceiptParentNodes.size()) {
        return FormatSyscoinErrorMessage(state, "mint-invalid-receipt-position", fJustCheck);
    }

    dev::RLPStream sTxRoot, sReceiptRoot;
    sTxRoot.append(dev::bytesConstRef(mintSyscoin.nTxRoot.data(), mintSyscoin.nTxRoot.size()));
    sReceiptRoot.append(dev::bytesConstRef(mintSyscoin.nReceiptRoot.data(), mintSyscoin.nReceiptRoot.size()));
    const dev::RLP rlpTxRoot(sTxRoot.out());
    const dev::RLP rlpReceiptRoot(sReceiptRoot.out());
    const dev::RLP rlpTxParentNodes(&mintSyscoin.vchTxParentNodes);
    const dev::RLP rlpReceiptParentNodes(&mintSyscoin.vchReceiptParentNodes);
    const dev::bytesConstRef vchTxValueRef(
        mintSyscoin.vchTxParentNodes.data() + mintSyscoin.posTx,
        mintSyscoin.vchTxParentNodes.size() - mintSyscoin.posTx
    );
    const dev::RLP rlpReceiptValue(
        dev::bytesConstRef(
            mintSyscoin.vchReceiptParentNodes.data() + mintSyscoin.posReceipt,
            mintSyscoin.vchReceiptParentNodes.size() - mintSyscoin.posReceipt
        )
    );
    const dev::RLP rlpTxValue(vchTxValueRef);
    const dev::bytesConstRef vchTxPathRef(mintSyscoin.vchTxPath.data(), mintSyscoin.vchTxPath.size());

    const auto& consensus = Params().GetConsensus();
    const bool payment_active{p2mr::IsActive(consensus.nPQActivationHeight, nHeight)};
    const uint256 transaction_hash{dev::sha3(vchTxValueRef).asBytes()};
    const bool first_deposit{transaction_hash == mintSyscoin.nTxHash};
    if (!first_deposit && !payment_active) {
        return FormatSyscoinErrorMessage(state, "mint-verify-tx-hash", fJustCheck);
    }
    // A positive replay lookup can reject before the expensive MPT proofs. A
    // negative lookup never authorizes the mint.
    if (pnevmtxmintdb->ExistsTx(mintSyscoin.nTxHash)) {
        return FormatSyscoinErrorMessage(state, "mint-exists", fJustCheck);
    }

    std::optional<uint8_t> receiptEnvelopeType;
    std::optional<uint8_t> txEnvelopeType;
    if (!VerifyProof(vchTxPathRef, rlpReceiptValue, rlpReceiptParentNodes,
                     rlpReceiptRoot, &receiptEnvelopeType)) {
        return FormatSyscoinErrorMessage(state, "mint-verify-receipt-proof", fJustCheck);
    }
    if (!VerifyProof(vchTxPathRef, rlpTxValue, rlpTxParentNodes,
                     rlpTxRoot, &txEnvelopeType)) {
        return FormatSyscoinErrorMessage(state, "mint-verify-tx-proof", fJustCheck);
    }
    // Before activation, type 0x7f failed proof matching under the historical
    // exclusive-bound parser. Preserve that rejection while using the correct
    // inclusive EIP-2718 decoder.
    if (!fBridgeCanonicalActive &&
        ((receiptEnvelopeType.has_value() && *receiptEnvelopeType == 0x7f) ||
         (txEnvelopeType.has_value() && *txEnvelopeType == 0x7f))) {
        return FormatSyscoinErrorMessage(state, "mint-unsupported-tx-format", fJustCheck);
    }
    if (fBridgeCanonicalActive && receiptEnvelopeType != txEnvelopeType) {
        return FormatSyscoinErrorMessage(state, "mint-envelope-type-mismatch", fJustCheck);
    }

    if (!rlpReceiptValue.isList() || rlpReceiptValue.itemCount() != 4) {
        return FormatSyscoinErrorMessage(state, "mint-invalid-receipt-structure", fJustCheck);
    }

    const uint64_t nStatus = rlpReceiptValue[0].toInt<uint64_t>(dev::RLP::VeryStrict);
    if (nStatus != 1) {
        return FormatSyscoinErrorMessage(state, "mint-receipt-status-failed", fJustCheck);
    }
    const dev::RLP rlpLogs(rlpReceiptValue[3]);
    const size_t itemCount = rlpLogs.itemCount();
    if (!rlpLogs.isList() || itemCount < 1 || (!payment_active && itemCount > 10) || itemCount > UINT32_MAX) {
        return FormatSyscoinErrorMessage(state, "mint-invalid-receipt-logs-count", fJustCheck);
    }
    // Inclusive cutover: below H prove legacy vault; at/above H prove V2 vault.
    // Uses nBridgeV2StartBlock (not nCLReceiptStartBlock) so canonical receipt
    // hardening can remain active while V2 is still undeployed.
    const std::vector<unsigned char>& vchManagerAddress =
        nHeight < (uint32_t)consensus.nBridgeV2StartBlock
            ? consensus.vchSyscoinVaultManagerLegacy
            : consensus.vchSyscoinVaultManager;
    const std::vector<unsigned char>& vchFreezeTopic = consensus.vchTokenFreezeMethod;

    // keccak256("TokenFreezeP2MR(uint64,address,uint256,bytes32)").
    static const dev::bytes payment_topic{ParseHex("790f91d89f22b48ca9aba89e835563a1103758239443bbd46a57d746ad87dbe6")};
    nAssetFromLog = 0;
    outputAmount = 0;
    witnessAddress.clear();
    bool saw_deposit{false};
    for (size_t i = 0; i < itemCount; ++i) {
        const dev::RLP& rlpLog = rlpLogs[i];
        if (!rlpLog.isList() || rlpLog.itemCount() < 3) {
            continue;
        }
        const dev::Address addressLog = rlpLog[0].toHash<dev::Address>(dev::RLP::VeryStrict);
        if (addressLog.asBytes() != vchManagerAddress) {
            continue;
        }

        const dev::RLP& rlpLogTopics = rlpLog[1];
        if (!rlpLogTopics.isList() || rlpLogTopics.itemCount() == 0) {
            continue;
        }
        const auto topic{rlpLogTopics[0].toBytes(dev::RLP::VeryStrict)};
        const bool payment{payment_active && topic == payment_topic};
        if (!payment && topic != vchFreezeTopic) {
            continue;
        }
        const bool is_first = !saw_deposit;
        saw_deposit = true;
        if (is_first != first_deposit ||
            (!is_first && (!payment || IndexedPaymentMintId(transaction_hash, static_cast<uint32_t>(i)) != mintSyscoin.nTxHash))) {
            continue;
        }
        if (!payment && itemCount > 10) {
            return FormatSyscoinErrorMessage(state, "mint-invalid-receipt-logs-count", fJustCheck);
        }
        const bool canonical_log{fBridgeCanonicalActive || payment};
        if (canonical_log && rlpLog.itemCount() != 3) {
            return FormatSyscoinErrorMessage(state, "mint-log-invalid-field-count", fJustCheck);
        }
        // Both vault deposit events have exactly two indexed arguments.
        if ((canonical_log && rlpLogTopics.itemCount() != 3) ||
            (!canonical_log && rlpLogTopics.itemCount() < 3)) {
            return FormatSyscoinErrorMessage(state, "mint-log-invalid-topics-count", fJustCheck);
        }

        // Parse indexed asset guid from topics:
        dev::bytes vchAssetGuid = rlpLogTopics[1].toBytes(dev::RLP::VeryStrict);
        if (vchAssetGuid.size() != 32 ||
            (canonical_log &&
             !std::all_of(vchAssetGuid.begin(), vchAssetGuid.begin() + 24,
                          [](const unsigned char byte) { return byte == 0; }))) {
            return FormatSyscoinErrorMessage(state, "mint-log-invalid-asset-guid-topic-size", fJustCheck);
        }
        nAssetFromLog = ReadBE64(vchAssetGuid.data() + 24);
        if (nAssetFromLog == 0) {
            return FormatSyscoinErrorMessage(state, "mint-log-null-asset-guid", fJustCheck);
        }

        if (canonical_log) {
            const dev::bytes vchFreezer = rlpLogTopics[2].toBytes(dev::RLP::VeryStrict);
            if (vchFreezer.size() != 32 ||
                !std::all_of(vchFreezer.begin(), vchFreezer.begin() + 12,
                             [](const unsigned char byte) { return byte == 0; })) {
                return FormatSyscoinErrorMessage(state, "mint-log-invalid-freezer-topic", fJustCheck);
            }
        }

        // Now parse non-indexed parameters from data:
        dev::bytes dataValue = rlpLog[2].toBytes(dev::RLP::VeryStrict);
        if (payment && dataValue.size() != 64) {
            return FormatSyscoinErrorMessage(state, "mint-log-invalid-payment-size", fJustCheck);
        }
        if (!payment && dataValue.size() < 96) {
            return FormatSyscoinErrorMessage(state, "mint-log-data-too-small", fJustCheck);
        }

        // satoshiValue (big-endian)
        std::vector<unsigned char> vchValue(dataValue.data(), dataValue.data() + 32);
        std::reverse(vchValue.begin(), vchValue.end());
        const arith_uint256 valueArith = UintToArith256(uint256(vchValue));
        if (valueArith > nMax) {
            return FormatSyscoinErrorMessage(state, "mint-value-overflow", fJustCheck);
        }
        outputAmount = static_cast<CAmount>(valueArith.GetLow64());
        if (!MoneyRange(outputAmount)) {
            return FormatSyscoinErrorMessage(state, "mint-value-out-of-range", fJustCheck);
        }

        if (payment) {
            uint256 commitment;
            std::copy(dataValue.begin() + 32, dataValue.end(), commitment.begin());
            if (commitment.IsNull() || !payment_commitment)
                return FormatSyscoinErrorMessage(state, "mint-log-invalid-payment-commitment", fJustCheck);
            *payment_commitment = commitment;
            break;
        }

        uint64_t offsetToString;
        if (!ReadABIUint64(dataValue, 32, fBridgeCanonicalActive, offsetToString) ||
            (fBridgeCanonicalActive && (offsetToString != 64 || offsetToString % 32 != 0))) {
            return FormatSyscoinErrorMessage(state, "mint-log-invalid-string-offset", fJustCheck);
        }

        uint64_t lenString;
        if (!ReadABIUint64(dataValue, offsetToString, fBridgeCanonicalActive, lenString)) {
            return FormatSyscoinErrorMessage(state, "mint-log-invalid-string-length", fJustCheck);
        }

        const uint64_t MAX_WITNESS_ADDRESS_LENGTH = 1024; // Reasonable maximum
        if (lenString > MAX_WITNESS_ADDRESS_LENGTH) {
            return FormatSyscoinErrorMessage(state, "mint-witness-address-too-long", fJustCheck);
        }
        const size_t payloadStart = static_cast<size_t>(offsetToString) + 32;
        if (lenString > dataValue.size() - payloadStart) {
            return FormatSyscoinErrorMessage(state, "mint-log-invalid-string-length", fJustCheck);
        }
        const size_t paddedLength = (static_cast<size_t>(lenString) + 31) & ~size_t{31};
        if (fBridgeCanonicalActive &&
            (paddedLength > dataValue.size() - payloadStart ||
             payloadStart + paddedLength != dataValue.size() ||
             !std::all_of(dataValue.begin() + payloadStart + lenString, dataValue.end(),
                          [](const unsigned char byte) { return byte == 0; }))) {
            return FormatSyscoinErrorMessage(state, "mint-log-noncanonical-string", fJustCheck);
        }

        witnessAddress = std::string(
            reinterpret_cast<const char*>(dataValue.data() + payloadStart),
            lenString
        );
        break;
    }

    if (!first_deposit && !(payment_commitment && *payment_commitment)) {
        return FormatSyscoinErrorMessage(state, "mint-verify-tx-hash", fJustCheck);
    }
    if (nAssetFromLog == 0 || outputAmount == 0 || (witnessAddress.empty() && !(payment_commitment && *payment_commitment))) {
        return FormatSyscoinErrorMessage(state, "mint-missing-freeze-log", fJustCheck);
    }
    if (setMintTxs.count(mintSyscoin.nTxHash)) {
        return state.Invalid(TxValidationResult::TX_MINT_DUPLICATE, "mint-duplicate-transfer");
    }
    
    if (!rlpTxValue.isList()) {
        return FormatSyscoinErrorMessage(state, "mint-tx-rlp-list", fJustCheck);
    }
    const size_t txItemCount = rlpTxValue.itemCount();
    if (txItemCount < 8) {
        return FormatSyscoinErrorMessage(state, "mint-tx-itemcount", fJustCheck);
    }

    dev::u256 nChainID = 0;
    size_t toFieldIndex;
    if (fBridgeCanonicalActive) {
        if (!txEnvelopeType.has_value()) {
            if (txItemCount != 9) {
                return FormatSyscoinErrorMessage(state, "mint-invalid-legacy-tx-format", fJustCheck);
            }
            const dev::u256 v = rlpTxValue[6].toInt<dev::u256>(dev::RLP::VeryStrict);
            if (v >= 35) {
                nChainID = (v - 35) / 2;
            }
            toFieldIndex = 3;
        } else if (*txEnvelopeType == 1 && txItemCount == 11) {
            nChainID = rlpTxValue[0].toInt<dev::u256>(dev::RLP::VeryStrict);
            toFieldIndex = 4;
        } else if (*txEnvelopeType == 2 && txItemCount == 12) {
            nChainID = rlpTxValue[0].toInt<dev::u256>(dev::RLP::VeryStrict);
            toFieldIndex = 5;
        } else {
            return FormatSyscoinErrorMessage(state, "mint-unsupported-tx-format", fJustCheck);
        }
    } else if (txItemCount == 9) {
        const dev::u256 v = rlpTxValue[6].toInt<dev::u256>(dev::RLP::VeryStrict);
        if (v >= 35) {
            nChainID = (v - 35) / 2;
        }
        toFieldIndex = 3;
    } else if (txItemCount >= 12) {
        nChainID = rlpTxValue[0].toInt<dev::u256>(dev::RLP::VeryStrict);
        toFieldIndex = 5;
    } else {
        return FormatSyscoinErrorMessage(state, "mint-unsupported-tx-format", fJustCheck);
    }
    
    // Compare extracted chain ID with Syscoin's expected Chain ID
    if(nChainID != (dev::u256(Params().GetConsensus().nNEVMChainID))) {
        return FormatSyscoinErrorMessage(state, "mint-invalid-chainid", fJustCheck);
    }
    dev::bytes vchAddress = rlpTxValue[toFieldIndex].toBytes(dev::RLP::VeryStrict);
    if (vchAddress.size() != 20) {
        return FormatSyscoinErrorMessage(state, "mint-invalid-address-length", fJustCheck);
    }
    const dev::Address address160(vchAddress);
    // Smart accounts can call the vault through an EntryPoint. The authenticated
    // payment event identifies the emitting vault and fixes the entire payout.
    if (!(payment_commitment && *payment_commitment) && vchManagerAddress != address160.asBytes()) {
        return FormatSyscoinErrorMessage(state, "mint-invalid-contract-manager", fJustCheck);
    }
    
    return true;
}
bool CheckSyscoinMint(
    const CTransaction &tx,
    const uint256 &txHash,
    TxValidationState &state,
    const uint32_t &nHeight,
    const bool &fJustCheck,
    NEVMMintTxSet &setMintTxs,
    CAssetsMap &mapAssetIn,
    CAssetsMap &mapAssetOut,
    NEVMMintSource* source
) {
    if (source) source->era.reset();
    LogPrint(BCLog::SYS,"*** ASSET MINT blockHeight=%d tx=%s %s\n",
            nHeight, txHash.ToString(), fJustCheck ? "JUSTCHECK" : "BLOCK");
    const CMintSyscoin mintSyscoin(tx);
    if (mintSyscoin.IsNull()) {
        return FormatSyscoinErrorMessage(state, "mint-unserialize-failed", fJustCheck);
    }
    std::string witnessAddress;
    std::optional<uint256> payment_commitment;
    uint64_t nAssetFromLog;
    CAmount outputAmount;
    const bool fBridgeCanonicalActive =
        nHeight >= (uint32_t)Params().GetConsensus().nCLReceiptStartBlock;
    if(!CheckSyscoinMintInternal(mintSyscoin, state, fJustCheck, fBridgeCanonicalActive,
                                nHeight, setMintTxs, nAssetFromLog, outputAmount, witnessAddress, &payment_commitment)) {
        return false; // state filled in by CheckSyscoinMintInternal
    }
    // Both roots have matched the accepted commitment and their proofs. Only
    // the caller knows the parent of its payout view (including private views).
    const auto source_era{source ? pnevmtxrootsdb->ReadSourceEra(
        source->parent, mintSyscoin.nBlockHash, {mintSyscoin.nTxRoot, mintSyscoin.nReceiptRoot},
        Params().GetConsensus().nPQActivationHeight) : std::nullopt};
    const auto& consensus{Params().GetConsensus()};
    if (p2mr::IsActive(consensus.nPQActivationHeight, nHeight)) {
        if (!source_era) return state.Error("Cannot determine the source block for this bridge payout");
        if ((*source_era == NEVMSourceEra::PQ) != payment_commitment.has_value())
            return FormatSyscoinErrorMessage(state, "mint-source-deposit-format", fJustCheck);
    }
    const CScript payment_script{payment_commitment ?
        p2mr::AuthorityScript(consensus.hashGenesisBlock, *payment_commitment, p2mr::Role::PAYMENT) : CScript{}};
    bool bFoundDest = false;
    for (const auto &vout : tx.vout) {
        if (vout.scriptPubKey.IsUnspendable()) {
            continue;
        }
        bool matches;
        if (payment_commitment) {
            matches = vout.scriptPubKey == payment_script;
        } else {
            CTxDestination dest;
            if (!ExtractDestination(vout.scriptPubKey, dest))
                return FormatSyscoinErrorMessage(state, "mint-extract-destination", fJustCheck);
            matches = EncodeDestination(dest) == witnessAddress;
        }
        if (matches && vout.assetInfo.nAsset == nAssetFromLog && vout.assetInfo.nValue == outputAmount) {
            bFoundDest = true;
            break;
        }
    }
    if (!bFoundDest) {
        return FormatSyscoinErrorMessage(state, "mint-mismatch-destination", fJustCheck);
    }
    if (fBridgeCanonicalActive) {
        // Enforce that that it consumes no asset inputs.
        if (mapAssetOut.size() != 1) {
            return FormatSyscoinErrorMessage(state, "mint-single-asset", fJustCheck);
        }
        if (!mapAssetIn.empty()) {
            return FormatSyscoinErrorMessage(state, "mint-no-asset-inputs", fJustCheck);
        }
    }
    // check that there is an output from the asset in the log
    auto itOut = mapAssetOut.find(nAssetFromLog);
    if (itOut == mapAssetOut.end()) {
        return FormatSyscoinErrorMessage(state, "mint-asset-output-notfound", fJustCheck);
    }

    CAmount nTotalMinted;
    if (fBridgeCanonicalActive) {
        // simply the asset's total output.
        nTotalMinted = itOut->second;
    } else {
        // net minted amount by subtracting matching inputs.
        auto itIn = mapAssetIn.find(nAssetFromLog);
        if (itIn != mapAssetIn.end()) {
            nTotalMinted = itOut->second - itIn->second;
            mapAssetIn.erase(itIn);
        } else {
            nTotalMinted = itOut->second;
        }
    }
    // Remove the minted asset from the output map so the caller's in==out equality check holds.
    mapAssetOut.erase(itOut);

    // Must match the bridging "outputAmount"
    if (outputAmount != nTotalMinted) {
        return FormatSyscoinErrorMessage(state, "mint-output-mismatch", fJustCheck);
    }
    // The caller owns this block/package-local set, including for check-only validation.
    // Do not reserve a mint before its proof and outputs have both passed validation.
    setMintTxs.insert(mintSyscoin.nTxHash);
    if (source) source->era = source_era;
    if (!fJustCheck) {
        if (nHeight > 0) {
            LogPrint(BCLog::SYS,"CONNECTED ASSET MINT: asset=%llu tx=%s height=%d fJustCheck=%s\n",
                nAssetFromLog,
                txHash.ToString(),
                nHeight,
                fJustCheck ? "JUSTCHECK" : "BLOCK"
            );
        }
    }

    return true;
}

bool DisconnectMintAsset(const CTransaction &tx, NEVMMintTxSet &setMintTxs){
    CMintSyscoin mintSyscoin(tx);
    if(mintSyscoin.IsNull()) {
        LogPrint(BCLog::SYS,"DisconnectMintAsset: Cannot unserialize data inside of this transaction relating to an assetallocationmint\n");
        return false;
    }
    setMintTxs.insert(mintSyscoin.nTxHash);
    return true;
}

bool CheckSyscoinInputs(const Consensus::Params& params, const CTransaction& tx, const uint256& txHash, TxValidationState& state, const uint32_t &nHeight, const bool &fJustCheck, NEVMMintTxSet &setMintTxs, CAssetsMap& mapAssetIn, CAssetsMap& mapAssetOut, const CBlockIndex* parent) {
    bool good = true;
    if(nHeight < (uint32_t)params.nNexusStartBlock)
        return !tx.HasAssets();
    if(tx.nVersion == SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_SYSCOIN_LEGACY || tx.nVersion == SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_SYSCOIN_LEGACY1)
        return false;
    try{
        if (nHeight >= (uint32_t)params.nCLReceiptStartBlock && tx.HasAssets()) {
            const bool fRequireSingleAsset =
                IsSyscoinMintTx(tx.nVersion) ||
                tx.nVersion == SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_NEVM;
            if (!CheckAssetAllocationCanonical(tx, state, fJustCheck,
                                               fRequireSingleAsset)) {
                return false;
            }
        }
        if(IsSyscoinMintTx(tx.nVersion)) {
            std::optional<NEVMMintSource> source;
            if (parent && p2mr::IsActive(params.nPQActivationHeight, nHeight)) source.emplace(*parent);
            good = CheckSyscoinMint(tx, txHash, state, nHeight, fJustCheck, setMintTxs, mapAssetIn, mapAssetOut,
                                    source ? &*source : nullptr);
        }
        else if (IsAssetAllocationTx(tx.nVersion)) {
            good = CheckAssetAllocationInputs(tx, txHash, state, nHeight, fJustCheck, mapAssetIn, mapAssetOut);
        }
        if (good && tx.HasAssets() && mapAssetIn != mapAssetOut) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-asset-io-mismatch");
        }
    } catch (const dbwrapper_error& e) {
        // SYSCOIN: A local database failure says nothing about mint validity.
        return state.Error(e.what());
    } catch (const std::exception& e) {
        return FormatSyscoinErrorMessage(state, e.what(), fJustCheck);
    } catch (...) {
        return FormatSyscoinErrorMessage(state, "checksyscoininputs-exception", fJustCheck);
    }
    return good;
}

bool CheckAssetAllocationInputs(const CTransaction &tx, const uint256& txHash, TxValidationState &state,
    const uint32_t &nHeight, const bool &fJustCheck, CAssetsMap &mapAssetIn, CAssetsMap &mapAssetOut) {
    LogPrint(BCLog::SYS,"*** ASSET ALLOCATION %d %s %s\n", nHeight,
            txHash.ToString().c_str(),
            fJustCheck ? "JUSTCHECK" : "BLOCK");
        
    const int nOut = GetSyscoinDataOutput(tx);
    if(nOut < 0) {
        return FormatSyscoinErrorMessage(state, "assetallocation-missing-burn-output", fJustCheck);
    }
    switch (tx.nVersion) {
        case SYSCOIN_TX_VERSION_ALLOCATION_SEND:
        break;
        case SYSCOIN_TX_VERSION_SYSCOIN_BURN_TO_ALLOCATION:
        {   
            const uint64_t &nAsset = Params().GetConsensus().nSYSXAsset;
            const CAmount &nBurnAmount = tx.vout[nOut].nValue;
            if(nBurnAmount <= 0) {
                return FormatSyscoinErrorMessage(state, "syscoin-burn-invalid-amount", fJustCheck);
            }
            auto itOut = mapAssetOut.find(nAsset);
            if(itOut == mapAssetOut.end()) {
                return FormatSyscoinErrorMessage(state, "syscoin-burn-asset-output-notfound", fJustCheck);             
            }
            // if input for this asset exists, must also include it as change in output, so output-input should be the new amount created
            auto itIn = mapAssetIn.find(nAsset);
            CAmount nTotal;
            if(itIn != mapAssetIn.end()) {
                nTotal = itOut->second - itIn->second;
                mapAssetIn.erase(itIn);
            } else {
                nTotal = itOut->second;
            }
            mapAssetOut.erase(itOut);
            // erase in / out of this asset as equality is checked for the rest after CheckSyscoinInputs()
            // the burn amount in opreturn (SYS) should match total output for SYSX
            if(nTotal != nBurnAmount) {
                return FormatSyscoinErrorMessage(state, "syscoin-burn-mismatch-amount", fJustCheck);
            }
        }
        break;
        case SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_NEVM:
        case SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_SYSCOIN:
        {
            const CAmount &nBurnAmount = tx.vout[nOut].assetInfo.nValue;
            if (nBurnAmount <= 0) {
                return FormatSyscoinErrorMessage(state, "assetallocation-invalid-burn-amount", fJustCheck);
            }
            if(tx.nVersion == SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_NEVM && nHeight >= (uint32_t)Params().GetConsensus().nCLReceiptStartBlock) {
                // Structural bounds.
                if (tx.vin.size() >= 100) {
                    return FormatSyscoinErrorMessage(state, "assetallocation-nevm-too-many-inputs", fJustCheck);
                }
                if (tx.vout.size() >= 10) {
                    return FormatSyscoinErrorMessage(state, "assetallocation-nevm-too-many-outputs", fJustCheck);
                }
            }
            if(tx.nVersion == SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_SYSCOIN) {
                if(nOut == 0) {
                    return FormatSyscoinErrorMessage(state, "assetallocation-invalid-burn-index", fJustCheck);
                }
                // the burn of asset in opreturn should match the output value of index 0 (sys)
                if(nBurnAmount != tx.vout[0].nValue) {
                    return FormatSyscoinErrorMessage(state, "assetallocation-mismatch-burn-amount", fJustCheck);
                }  
                if(tx.vout[nOut].assetInfo.nAsset != Params().GetConsensus().nSYSXAsset) {
                    return FormatSyscoinErrorMessage(state, "assetallocation-invalid-sysx-asset", fJustCheck);
                }  
            }
        } 
        break;
        default:
            return FormatSyscoinErrorMessage(state, "assetallocation-invalid-op", fJustCheck);
    }

    if(!fJustCheck){
        if(nHeight > 0) {  
            LogPrint(BCLog::SYS,"CONNECTED ASSET ALLOCATION: op=%s hash=%s height=%d fJustCheck=%s\n",
                stringFromSyscoinTx(tx.nVersion).c_str(),
                txHash.ToString().c_str(),
                nHeight,
                "BLOCK");      
        }             
    }  
    return true;
}
// SYSCOIN BEGIN: Revoke roots and retain recovery intent in one durable batch.
namespace {
// Legacy root keys serialize to 32 bytes, so this one-byte key cannot collide.
constexpr uint8_t DB_NEVM_ROOT_DISCONNECT{'D'};
constexpr uint8_t DB_NEVM_ROOT_PUBLISHED_TIP{'T'};
constexpr uint8_t DB_NEVM_ROOT_SCHEMA{'V'};
constexpr uint8_t DB_NEVM_ROOT_UNDO{'U'};
// Schema 2 adds only this 37-byte key. The live root row, journal, and
// version-1 undo (including the nested predecessor) retain their exact bytes.
constexpr uint8_t DB_NEVM_SOURCE_HEIGHT{'H'};
struct SourceHeightKey {
    uint256 block_hash;
    uint32_t descending_height;
    SERIALIZE_METHODS(SourceHeightKey, obj)
    {
        READWRITE(obj.block_hash, Using<BigEndianFormatter<4>>(obj.descending_height));
    }
};

auto SourceHeightDBKey(const uint256& hash, int32_t height)
{
    return std::pair{DB_NEVM_SOURCE_HEIGHT, SourceHeightKey{hash, ~static_cast<uint32_t>(height)}};
}

bool SameNEVMRoots(const NEVMTxRoot& left, const NEVMTxRoot& right)
{
    return left.nTxRoot == right.nTxRoot && left.nReceiptRoot == right.nReceiptRoot;
}

bool SameNEVMRoots(const std::optional<NEVMTxRoot>& left,
                   const std::optional<NEVMTxRoot>& right)
{
    return left.has_value() == right.has_value() &&
           (!left || SameNEVMRoots(*left, *right));
}

bool DecodeRootUndo(CDBIterator& it, const uint256& carrier, NEVMRootUndo& undo)
{
    constexpr size_t without_previous{2 + 4 * uint256::size()};
    constexpr size_t with_previous{without_previous + 2 * uint256::size()};
    const auto size{it.GetValueSize()};
    return (size == without_previous || size == with_previous) && it.GetValueExact(undo) &&
           !carrier.IsNull() && !undo.parent.IsNull() && undo.parent != carrier;
}
}

CNEVMTxRootsDB::CNEVMTxRootsDB(const DBParams& params) : CDBWrapper(params)
{
    const auto read_record = [this](uint8_t record_key, auto& value,
                                    std::size_t expected_size, const char* message) {
        std::unique_ptr<CDBIterator> it{NewIterator()};
        it->Seek(record_key);
        it->CheckStatus();
        uint8_t key;
        if (!it->Valid() || !it->GetKeyExact(key) || key != record_key) return false;
        if (it->GetValueSize() != expected_size || !it->GetValueExact(value)) {
            throw dbwrapper_error(message);
        }
        return true;
    };
    LOCK(cs_cache);
    uint32_t schema{0};
    if (read_record(DB_NEVM_ROOT_SCHEMA, schema, sizeof(schema),
                    "Invalid NEVM root schema; restart with -reindex")) {
        if (schema != node::NEVM_ROOT_SCHEMA_VERSION) {
            throw dbwrapper_error("Unsupported NEVM root schema; restart with -reindex");
        }
    } else {
        // A legacy root table cannot establish whether a missing inverse means
        // no previous owner. Initialize only an empty database; CDBWrapper may
        // already have created its own obfuscation metadata.
        std::unique_ptr<CDBIterator> it{NewIterator()};
        it->SeekToFirst();
        if (it->Valid()) {
            std::string key;
            if (it->GetKeyExact(key) && key == std::string("\000obfuscate_key", 14)) it->Next();
        }
        it->CheckStatus();
        if (it->Valid()) {
            throw dbwrapper_error("Legacy NEVM roots lack ownership undo; restart with -reindex to rebuild");
        }
        if (!CDBWrapper::Write(DB_NEVM_ROOT_SCHEMA, node::NEVM_ROOT_SCHEMA_VERSION, /*fSync=*/true)) {
            throw dbwrapper_error("Failed to initialize NEVM root schema");
        }
    }
    NEVMRootDisconnect disconnect;
    if (read_record(DB_NEVM_ROOT_DISCONNECT, disconnect, 4 * uint256::size(),
                    "Invalid pending NEVM root disconnect record")) {
        if (!disconnect.IsValid()) {
            throw dbwrapper_error("Invalid pending NEVM root disconnect record");
        }
        m_pending_disconnect = disconnect;
    }
    uint256 published_tip;
    if (read_record(DB_NEVM_ROOT_PUBLISHED_TIP, published_tip, uint256::size(),
                    "Invalid published NEVM root tip record")) {
        if (published_tip.IsNull()) {
            throw dbwrapper_error("Invalid published NEVM root tip record");
        }
        m_published_tip = published_tip;
    }
}

std::optional<NEVMRootDisconnect> CNEVMTxRootsDB::GetPendingDisconnect() const
{
    LOCK(cs_cache);
    return m_pending_disconnect;
}

std::optional<uint256> CNEVMTxRootsDB::GetPublishedTip() const
{
    LOCK(cs_cache);
    return m_published_tip;
}

bool CNEVMTxRootsDB::ReadRootUndoLocked(const uint256& carrier, NEVMRootUndo& undo)
{
    AssertLockHeld(cs_cache);
    if (const auto cached{m_root_undo.find(carrier)}; cached != m_root_undo.end()) {
        undo = cached->second.undo;
        return true;
    }
    const auto key{std::make_pair(DB_NEVM_ROOT_UNDO, carrier)};
    std::unique_ptr<CDBIterator> it{NewIterator()};
    it->Seek(key);
    it->CheckStatus();
    std::pair<uint8_t, uint256> stored_key;
    if (!it->Valid() || !it->GetKeyExact(stored_key) || stored_key != key) return false;
    NEVMRootUndo stored;
    if (!DecodeRootUndo(*it, carrier, stored)) {
        throw dbwrapper_error("Malformed NEVM root undo; restart with -reindex");
    }
    undo = std::move(stored);
    return true;
}

bool CNEVMTxRootsDB::ReadRootUndo(const uint256& carrier, NEVMRootUndo& undo)
{
    LOCK(cs_cache);
    return ReadRootUndoLocked(carrier, undo);
}

std::optional<NEVMSourceEra> CNEVMTxRootsDB::ReadSourceEra(
    const CBlockIndex& parent, const uint256& block_hash, const NEVMTxRoot& roots, int32_t activation_height)
{
    LOCK(cs_cache);
    if (m_pending_erases.contains(block_hash) ||
        (m_pending_disconnect && m_pending_disconnect->block_hash == block_hash)) return std::nullopt;
    // A private or background parent without published ownership history
    // cannot borrow the active tip's source era.
    NEVMRootUndo undo;
    if (!parent.pprev || !ReadRootUndoLocked(parent.GetBlockHash(), undo)) return std::nullopt;
    if (undo.parent != parent.pprev->GetBlockHash()) throw dbwrapper_error("NEVM source parent mismatch");

    // Seek directly to the newest possible carrier in each era. Even a long
    // suffix reannouncing the same header needs only its newest owner and a
    // pre-activation match. Unrelated NEVM hashes never enter either search.
    const auto find_owner = [&](int32_t ceiling, bool require_exact) EXCLUSIVE_LOCKS_REQUIRED(cs_cache) {
        int32_t best{-1};
        bool matches{false};
        const auto consider = [&](int32_t height) EXCLUSIVE_LOCKS_REQUIRED(cs_cache) {
            const auto* index{parent.GetAncestor(height)};
            if (!index || !index->pprev || !ReadRootUndoLocked(index->GetBlockHash(), undo) ||
                undo.parent != index->pprev->GetBlockHash()) {
                throw dbwrapper_error("Missing or inconsistent NEVM source carrier undo");
            }
            if (undo.block_hash != block_hash) return false; // Another branch indexed this height.
            const bool exact{SameNEVMRoots(undo.roots, roots)};
            if (require_exact && !exact) return false;
            best = height;
            matches = exact;
            return true;
        };
        auto cached{m_source_heights.upper_bound({block_hash, ceiling})};
        while (cached != m_source_heights.begin()) {
            --cached;
            if (cached->first != block_hash || consider(cached->second)) break;
        }
        const std::pair prefix{DB_NEVM_SOURCE_HEIGHT, block_hash};
        std::unique_ptr<CDBIterator> it{NewIterator()};
        it->Seek(SourceHeightDBKey(block_hash, ceiling));
        for (; it->Valid(); it->Next()) {
            std::pair<uint8_t, uint256> found;
            if (!it->GetKey(found) || found != prefix) break;
            std::pair<uint8_t, SourceHeightKey> key;
            uint8_t present;
            if (!it->GetKeyExact(key) || ~key.second.descending_height > uint32_t(std::numeric_limits<int32_t>::max()) ||
                it->GetValueSize() != sizeof(present) || !it->GetValueExact(present) || present != 1) {
                throw dbwrapper_error("Malformed NEVM source height index");
            }
            const int32_t height{static_cast<int32_t>(~key.second.descending_height)};
            if (height <= best || consider(height)) break;
        }
        it->CheckStatus();
        return std::pair{best, matches};
    };
    const auto [height, matches]{find_owner(parent.nHeight, /*require_exact=*/false)};
    if (!matches) return std::nullopt;
    if (activation_height == std::numeric_limits<int32_t>::max() || height < activation_height ||
        (activation_height > 0 && find_owner(activation_height - 1, /*require_exact=*/true).second)) {
        return NEVMSourceEra::PRE_PQ;
    }
    return NEVMSourceEra::PQ;
}

void CNEVMTxRootsDB::StageConnect(const uint256& carrier, const uint256& parent, int32_t height,
                                const uint256& block_hash, const NEVMTxRoot& roots)
{
    LOCK(cs_cache);
    if (height < 0 || carrier.IsNull() || parent.IsNull() || carrier == parent || m_pending_disconnect) {
        throw dbwrapper_error("Cannot stage NEVM root ownership against an unresolved parent");
    }
    std::optional<NEVMTxRoot> previous;
    NEVMTxRoot current;
    if (ReadTxRootsLocked(block_hash, current)) {
        previous = current;
    } else if (!m_pending_erases.contains(block_hash) && CDBWrapper::Exists(block_hash)) {
        throw dbwrapper_error("Malformed previous NEVM roots; restart with -reindex");
    }
    NEVMRootUndo undo;
    if (ReadRootUndoLocked(carrier, undo)) {
        if (undo.parent != parent || undo.block_hash != block_hash ||
            !SameNEVMRoots(undo.roots, roots) ||
            (!SameNEVMRoots(undo.previous, previous) &&
             (!previous || !SameNEVMRoots(*previous, roots)))) {
            throw dbwrapper_error("NEVM root undo conflicts with its carrier or parent ownership");
        }
    } else {
        undo = NEVMRootUndo{parent, block_hash, roots, previous};
    }
    StageRootUndoLocked(carrier, height, undo);
    mapCache.insert_or_assign(block_hash, roots);
    m_pending_erases.erase(block_hash);
}

void CNEVMTxRootsDB::StageRootUndoLocked(const uint256& carrier, int32_t height, const NEVMRootUndo& undo)
{
    AssertLockHeld(cs_cache);
    // The height is a lookup hint. Only the immutable undo at that exact
    // ancestor can authenticate the hash and both roots on a caller's branch.
    const auto [it, inserted]{m_root_undo.try_emplace(carrier, PendingUndo{undo, height})};
    if (!inserted) {
        if (it->second.height != height) throw dbwrapper_error("NEVM root carrier height mismatch");
        return;
    }
    try {
        m_source_heights.emplace(undo.block_hash, height);
    } catch (...) {
        m_root_undo.erase(it);
        throw;
    }
}

void CNEVMTxRootsDB::StageRollforwardSource(const CBlockIndex& carrier, const uint256& block_hash,
                                           const NEVMTxRoot& roots)
{
    LOCK(cs_cache);
    NEVMRootUndo undo;
    if (!carrier.pprev || !ReadRootUndoLocked(carrier.GetBlockHash(), undo) ||
        undo.parent != carrier.pprev->GetBlockHash() || undo.block_hash != block_hash ||
        !SameNEVMRoots(undo.roots, roots)) {
        throw dbwrapper_error("NEVM rollforward roots disagree with the carrier undo");
    }
    if (m_source_heights.contains({block_hash, carrier.nHeight}) ||
        CDBWrapper::Exists(SourceHeightDBKey(block_hash, carrier.nHeight))) return;
    StageRootUndoLocked(carrier.GetBlockHash(), carrier.nHeight, undo);
}

bool CNEVMTxRootsDB::FlushRootUndoLocked(bool sync)
{
    AssertLockHeld(cs_cache);
    if (!nevm_cache_detail::FlushCache(
        *this, m_root_undo, /*chunk_items=*/4096, sync,
        [](CDBBatch& batch, const auto& entry) {
            batch.Write(std::make_pair(DB_NEVM_ROOT_UNDO, entry.first), entry.second.undo);
            batch.Write(SourceHeightDBKey(entry.second.undo.block_hash, entry.second.height), uint8_t{1});
        },
        [this](CDBBatch& batch, bool flush_sync) { return WriteCacheBatch(batch, flush_sync); })) return false;
    m_source_heights.clear();
    return true;
}

bool CNEVMTxRootsDB::FlushRootUndo(bool sync)
{
    LOCK(cs_cache);
    return FlushRootUndoLocked(sync);
}

std::size_t CNEVMTxRootsDB::GetRootUndoMemoryUsage() const
{
    LOCK(cs_cache);
    return memusage::DynamicUsage(m_root_undo) + memusage::DynamicUsage(m_source_heights);
}

bool CNEVMTxRootsDB::RecordPublishedTip(const uint256& target)
{
    LOCK(cs_cache);
    if (target.IsNull()) return false;
    // The source cursor must never survive without every inverse needed to
    // undo its suffix, including roots still waiting in the put cache.
    if (!FlushRootUndoLocked(/*sync=*/true)) return false;
    if (m_published_tip == target) return true;
    CDBBatch batch(*this);
    batch.Write(DB_NEVM_ROOT_PUBLISHED_TIP, target);
    if (!WriteCacheBatch(batch, /*sync=*/true)) return false;
    m_published_tip = target;
    return true;
}

bool CNEVMTxRootsDB::BeginDisconnect(const NEVMRootDisconnect& disconnect)
{
    LOCK(cs_cache);
    if (m_pending_disconnect || !disconnect.IsValid()) return false;
    // A just-connected child can still have a cached-only inverse. The
    // durable revocation must not outlive the record needed to resolve it.
    if (!FlushRootUndoLocked(/*sync=*/true)) return false;
    CDBBatch batch(*this);
    batch.Write(DB_NEVM_ROOT_DISCONNECT, disconnect);
    batch.Erase(disconnect.block_hash);
    if (!WriteCacheBatch(batch, /*sync=*/true)) return false;
    m_pending_disconnect = disconnect;
    mapCache.erase(disconnect.block_hash);
    m_pending_erases.erase(disconnect.block_hash);
    return true;
}

bool CNEVMTxRootsDB::CompleteRootRecovery(
    const uint256& recovered_tip, const std::optional<NEVMTxRoot>& pending_root)
{
    LOCK(cs_cache);
    if (recovered_tip.IsNull()) return false;
    CDBBatch batch(*this);
    if (m_pending_disconnect) {
        const auto& block_hash = m_pending_disconnect->block_hash;
        if (pending_root) {
            batch.Write(block_hash, *pending_root);
        } else {
            batch.Erase(block_hash);
        }
    }
    batch.Erase(DB_NEVM_ROOT_DISCONNECT);
    batch.Write(DB_NEVM_ROOT_PUBLISHED_TIP, recovered_tip);
    if (!WriteCacheBatch(batch, /*sync=*/true)) return false;
    if (m_pending_disconnect) {
        mapCache.erase(m_pending_disconnect->block_hash);
        m_pending_erases.erase(m_pending_disconnect->block_hash);
    }
    m_pending_disconnect.reset();
    m_published_tip = recovered_tip;
    return true;
}
// SYSCOIN END: Revoke roots and retain recovery intent in one durable batch.

// SYSCOIN BEGIN: Retry failed erases without changing ordinary put batching.
void CNEVMTxRootsDB::FlushDataToCache(const NEVMTxRootMap &mapNEVMTxRoots) {
    LOCK(cs_cache);
    for (const auto& entry : mapNEVMTxRoots) {
        // SYSCOIN: Only explicit coins recovery can restore a revoked root.
        if (m_pending_disconnect && m_pending_disconnect->block_hash == entry.first) continue;
        m_pending_erases.erase(entry.first);
        auto result = mapCache.emplace(entry.first, entry.second);
        if (!result.second) {
            result.first->second = entry.second;
        }
    }
}
bool CNEVMTxRootsDB::FlushCacheToDisk(std::size_t CHUNK_ITEMS, bool fSync)
{
    LOCK(cs_cache);
    if (!FlushRootUndoLocked(fSync)) return false;
    if (!FlushPendingErases()) return false;
    if (mapCache.empty()) return true;

    const std::size_t count = mapCache.size();
    if (!nevm_cache_detail::FlushCache(
            *this, mapCache, CHUNK_ITEMS, fSync,
            [](CDBBatch& batch, const auto& entry) { batch.Write(entry.first, entry.second); },
            [this](CDBBatch& batch, bool sync) { return WriteCacheBatch(batch, sync); })) return false;

    LogPrint(BCLog::SYS,
             "Flushed NEVM-tx-roots cache, %zu items written in %zu-entry chunks\n",
             count, CHUNK_ITEMS);
    return true;
}

bool CNEVMTxRootsDB::ReadTxRoots(const uint256& nBlockHash, NEVMTxRoot& txRoot) {
    LOCK(cs_cache);
    return ReadTxRootsLocked(nBlockHash, txRoot);
}
bool CNEVMTxRootsDB::ReadTxRootsLocked(const uint256& nBlockHash, NEVMTxRoot& txRoot) {
    AssertLockHeld(cs_cache);
    // SYSCOIN: Reopening the database must preserve the durable revocation.
    if (m_pending_disconnect && m_pending_disconnect->block_hash == nBlockHash) return false;
    if (m_pending_erases.contains(nBlockHash)) return false;
    auto it = mapCache.find(nBlockHash);
    if (it != mapCache.end()) {
        txRoot = it->second;
        return true;
    }
    return ReadTxRootsFromDisk(nBlockHash, txRoot);
}
void CNEVMTxRootsDB::StageErase(const std::vector<uint256>& block_hashes)
{
    AssertLockHeld(cs_cache);
    for (const auto& hash : block_hashes) {
        m_pending_erases.insert(hash);
        mapCache.erase(hash);
    }
}
void CNEVMTxRootsDB::EraseCache(const std::vector<uint256>& block_hashes)
{
    LOCK(cs_cache);
    StageErase(block_hashes);
}
bool CNEVMTxRootsDB::FlushErase(const std::vector<uint256> &vecBlockHashes) {
    LOCK(cs_cache);
    if(vecBlockHashes.empty())
        return true;
    StageErase(vecBlockHashes);
    if(vecBlockHashes.size() > 0)
        LogPrint(BCLog::SYS, "Flushing, erasing %d nevm tx roots\n", vecBlockHashes.size());
    return FlushPendingErases();
}
bool CNEVMTxRootsDB::FlushPendingErases()
{
    AssertLockHeld(cs_cache);
    if (m_pending_erases.empty()) return true;
    CDBBatch batch(*this);
    for (const auto& hash : m_pending_erases) batch.Erase(hash);
    // Preserve the synchronous durability requested by the original erase.
    if (!WriteCacheBatch(batch, true)) return false;
    m_pending_erases.clear();
    return true;
}
void CNEVMMintedTxDB::FlushDataToCache(const NEVMMintTxSet &mapNEVMTxRoots) {
    LOCK(cs_cache);
    for (auto const& key : mapNEVMTxRoots) {
        m_pending_erases.erase(key);
        mapCache.insert(key);
    }
}
bool CNEVMMintedTxDB::FlushCacheToDisk(std::size_t CHUNK_ITEMS, bool fSync)
{
    LOCK(cs_cache);
    if (!FlushPendingErases()) return false;
    if (mapCache.empty()) return true;

    const std::size_t count = mapCache.size();
    if (!nevm_cache_detail::FlushCache(
            *this, mapCache, CHUNK_ITEMS, fSync,
            [](CDBBatch& batch, const uint256& key) { batch.Write(key, true); },
            [this](CDBBatch& batch, bool sync) { return WriteCacheBatch(batch, sync); })) return false;

    LogPrint(BCLog::SYS,
             "Flushed NEVM-minted-tx cache, %zu items written in %zu-entry chunks\n",
             count, CHUNK_ITEMS);
    return true;
}

void CNEVMMintedTxDB::StageErase(const NEVMMintTxSet& tx_hashes)
{
    AssertLockHeld(cs_cache);
    for (const auto& key : tx_hashes) {
        m_pending_erases.insert(key);
        mapCache.erase(key);
    }
}
void CNEVMMintedTxDB::EraseCache(const NEVMMintTxSet& tx_hashes)
{
    LOCK(cs_cache);
    StageErase(tx_hashes);
}
bool CNEVMMintedTxDB::FlushErase(const NEVMMintTxSet &mapNEVMTxRoots) {
    LOCK(cs_cache);
    if(mapNEVMTxRoots.empty())
        return true;
    StageErase(mapNEVMTxRoots);
    if(mapNEVMTxRoots.size() > 0)
        LogPrint(BCLog::SYS, "Flushing, erasing %d nevm tx mints\n", mapNEVMTxRoots.size());
    return FlushPendingErases();
}
bool CNEVMMintedTxDB::FlushPendingErases()
{
    AssertLockHeld(cs_cache);
    if (m_pending_erases.empty()) return true;
    CDBBatch batch(*this);
    for (const auto& key : m_pending_erases) batch.Erase(key);
    // Preserve the synchronous durability requested by the original erase.
    if (!WriteCacheBatch(batch, true)) return false;
    m_pending_erases.clear();
    return true;
}
bool CNEVMMintedTxDB::ExistsTx(const uint256& nTxHash) {
    LOCK(cs_cache);
    if (m_pending_erases.contains(nTxHash)) return false;
    return (mapCache.find(nTxHash) != mapCache.end()) || ExistsTxOnDisk(nTxHash);
}
// SYSCOIN END: Retry failed erases without changing ordinary put batching.
std::string stringFromSyscoinTx(const int &nVersion) {
    switch (nVersion) {
	case SYSCOIN_TX_VERSION_ALLOCATION_SEND:
		return "assetallocationsend";
	case SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_NEVM:
		return "assetallocationburntonevm"; 
	case SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_SYSCOIN:
		return "assetallocationburntosyscoin";
	case SYSCOIN_TX_VERSION_SYSCOIN_BURN_TO_ALLOCATION:
		return "syscoinburntoassetallocation";            
    case SYSCOIN_TX_VERSION_ALLOCATION_MINT:
        return "assetallocationmint";   
    default:
        return "<unknown assetallocation op>";
    }
}
