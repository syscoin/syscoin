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

namespace {
constexpr uint8_t NEVM_FRAME_TYPE{6};

// keccak256("TokenFreezeP2MR(uint64,address,uint256,bytes32)").
const dev::bytes& PaymentTopic()
{
    static const dev::bytes topic{ParseHex("790f91d89f22b48ca9aba89e835563a1103758239443bbd46a57d746ad87dbe6")};
    return topic;
}

bool FrameUint(const dev::RLP& field, size_t width)
{
    return field.isInt() && field.size() <= width;
}

bool FramePair(const dev::RLP& pair, size_t width)
{
    return pair.itemCount() == 2 && FrameUint(pair[0], width) && FrameUint(pair[1], width);
}

dev::h256 TypedFrameHash(const dev::RLPStream& stream)
{
    dev::bytes bytes{NEVM_FRAME_TYPE};
    bytes.insert(bytes.end(), stream.out().begin(), stream.out().end());
    return dev::sha3(bytes);
}

struct FrameDeposit {
    uint256 id;
    uint256 commitment;
    uint64_t asset{0};
    CAmount amount{0};
};

// The two proven leaves share an index. The receipt payer need not be the
// sender, and unrelated frames can log or fail independently of this call.
bool MatchFrameDeposit(const dev::RLP& call, const dev::RLP& event, const dev::bytes& sender,
                       uint64_t sysx, FrameDeposit& deposit)
{
    // freezeBurnP2MR(uint256,address,uint256,bytes32).
    static const dev::bytes selector{ParseHex("bb456cb8")};
    const auto data{call[5].toBytesConstRef()};
    const auto topics{event[1]};
    if (data.size() != 132 || !std::equal(selector.begin(), selector.end(), data.begin()) ||
        !std::all_of(data.begin() + 36, data.begin() + 48, [](uint8_t c) { return c == 0; }) ||
        topics.itemCount() != 3 || event[2].size() != 64 || topics[2].size() != 32) return false;

    const auto args{event[2].toBytes()};
    uint64_t guid{0}, sats{0};
    const auto freezer{topics[2].toBytes()};
    if (!ReadABIUint64(topics[1].toBytes(), 0, true, guid) || guid == 0 ||
        !std::all_of(freezer.begin(), freezer.begin() + 12, [](uint8_t c) { return c == 0; }) ||
        !std::equal(sender.begin(), sender.end(), freezer.begin() + 12) ||
        !ReadABIUint64(args, 0, true, sats) || sats == 0 || sats > MAX_MONEY) return false;

    if (!std::equal(args.begin() + 32, args.end(), data.begin() + 100)) return false;
    const auto units{dev::fromBigEndian<dev::u256>(data.cropped(4, 32))};
    const auto value{call[4].toInt<dev::u256>()};
    const bool native{std::all_of(data.begin() + 48, data.begin() + 68, [](uint8_t c) { return c == 0; })};
    const bool indexed{std::any_of(data.begin() + 68, data.begin() + 100, [](uint8_t c) { return c != 0; })};
    if (native) {
        if (guid != sysx || indexed || value != units || units != dev::u256{sats} * 10000000000ULL) return false;
    } else {
        // SYSCOIN: the authenticated V2 vault event supplies the registered
        // asset and scaled ERC-20 amount. The high word is a registry index,
        // not the raw 256-bit token ID. ERC-721/1155 quantities are unscaled.
        const auto asset_id{static_cast<uint32_t>(guid)};
        if (asset_id == 0 || asset_id == sysx || value != 0 || units == 0 ||
            indexed != ((guid >> 32) != 0) || (indexed && units != sats)) return false;
    }
    deposit.asset = guid;
    std::copy(args.begin() + 32, args.end(), deposit.commitment.begin());
    deposit.amount = static_cast<CAmount>(sats);
    return !deposit.commitment.IsNull();
}

// A single replay key covers the whole transaction. Scan every frame even
// after finding the vault event to reject ambiguous deposits.
bool CheckFrameEvents(const Consensus::Params& params, const dev::RLP& logs, const dev::RLP& frame,
                      const dev::bytes& sender, bool vault_call, FrameDeposit& deposit)
{
    const auto log_count{logs.itemCount()};
    for (size_t j{0}; j < log_count; ++j) {
        const auto log{logs[j]};
        if (log.itemCount() != 3 || log[0].size() != 20 || !log[1].isList() || !log[2].isData()) return false;
        const auto topics{log[1]};
        const auto topic_count{topics.itemCount()};
        if (topic_count > 4) return false;
        for (size_t k{0}; k < topic_count; ++k) {
            if (topics[k].size() != 32) return false;
        }
        if (log[0].toBytes() != params.vchSyscoinVaultManager || topic_count == 0) continue;
        const auto topic{topics[0].toBytes()};
        if (topic == params.vchTokenFreezeMethod) return false;
        if (topic != PaymentTopic()) continue;
        if (!vault_call || deposit.amount != 0 ||
            !MatchFrameDeposit(frame, log, sender, params.nSYSXAsset, deposit)) return false;
    }
    return true;
}

// SYSCOIN: The Frame ID commits to the signing preimage and the ordered
// witness digests. Reuse authenticated RLP except for PROOF data, which
// signs [claim, witnessLength]. Execution authorization comes from NEVM.
bool DecodeFrameDeposit(const Consensus::Params& params, const dev::RLP& tx,
                        const dev::RLP& receipt, FrameDeposit& deposit)
{
    constexpr unsigned VERIFY{1}, SENDER{2}, PROOF{3};
    constexpr unsigned APPROVE_PAYMENT{1}, APPROVE_EXECUTION{2}, ATOMIC{4};
    constexpr unsigned FAILED{0}, SUCCESS{1}, SKIPPED{2};
    const auto& vault{params.vchSyscoinVaultManager};
    if (vault.size() != 20 || vault == dev::bytes(20) ||
        tx.itemCount() != 7 || !FrameUint(tx[0], 4) || tx[0].toInt<unsigned>() != params.nNEVMChainID ||
        !tx[1].isList() || tx[1].itemCount() != 0 || !FrameUint(tx[2], 8) ||
        tx[2].toInt<uint64_t>() == UINT64_MAX || tx[3].size() != 20 ||
        !FramePair(tx[5], 32) || !tx[6].isList() || tx[6].itemCount() != 0 ||
        receipt.itemCount() != 3 || !FrameUint(receipt[0], 8) || receipt[1].size() != 20) return false;

    const auto sender{tx[3].toBytes()};
    const auto frames{tx[4]}, results{receipt[2]};
    const auto count{frames.itemCount()};
    if (sender == dev::bytes(20) || count == 0 || count > 64 || results.itemCount() != count) return false;

    dev::RLPStream signing{7};
    for (size_t i{0}; i < 4; ++i) signing.append(tx[i]);
    signing.appendList(count);
    dev::bytes digests;
    bool seen_call{false}, proof_prefix{true};
    bool atomic{false}, skipped{false}, retained{false};
    for (size_t i{0}; i < count; ++i) {
        const auto frame{frames[i]}, result{results[i]};
        if (frame.itemCount() != 6 || !FrameUint(frame[0], 1) || !FrameUint(frame[1], 1) ||
            !frame[2].isData() || (frame[2].size() != 0 && frame[2].size() != 20) ||
            !FramePair(frame[3], 8) || !FrameUint(frame[4], 32) || !frame[5].isData() ||
            result.itemCount() != 3 || !FrameUint(result[0], 1) ||
            !FramePair(result[1], 8) || !result[2].isList()) return false;

        const unsigned mode{frame[0].toInt()}, flags{frame[1].toInt()}, status{result[0].toInt()};
        const auto target{frame[2].size() == 0 ? sender : frame[2].toBytes()};
        const auto gas{frame[3]}, used{result[1]}, logs{result[2]};
        const bool has_logs{logs.itemCount() != 0};
        if (mode > PROOF || flags > 7 || (mode != SENDER && frame[4].size() != 0) ||
            ((flags & APPROVE_EXECUTION) && target != sender) || ((flags & ATOMIC) && i + 1 == count) ||
            ((atomic || (flags & ATOMIC)) &&
             (mode == VERIFY || (flags & (APPROVE_PAYMENT | APPROVE_EXECUTION)))) ||
            status > SKIPPED || (status == SKIPPED) != skipped || (skipped && used[0].size() != 0) ||
            used[0].toInt<uint64_t>() > gas[0].toInt<uint64_t>() ||
            used[1].toInt<uint64_t>() > gas[1].toInt<uint64_t>() ||
            (status != SUCCESS && (mode == VERIFY || mode == PROOF || has_logs || used[1].size()))) {
            return false;
        }

        // A later failure in an atomic group rolls back earlier effects too.
        if (status == FAILED && retained) return false;
        atomic = flags & ATOMIC;
        skipped = atomic && status != SUCCESS;
        retained = atomic && (retained || has_logs || used[1].size());

        if (mode == PROOF) {
            const auto data{frame[5].toBytesConstRef()};
            if (!proof_prefix || flags || gas[1].size() || data.size() < 64 ||
                std::all_of(data.begin(), data.begin() + 32, [](uint8_t c) { return c == 0; }) ||
                used[0].toInt<uint64_t>() != gas[0].toInt<uint64_t>() || has_logs) return false;
            signing.appendList(6);
            for (size_t j{0}; j < 5; ++j) signing.append(frame[j]);
            signing.appendList(2).append(data.cropped(0, 64)).append(dev::u256{data.size() - 64});
            const auto digest{dev::sha3(data.cropped(64)).asBytes()};
            digests.insert(digests.end(), digest.begin(), digest.end());
        } else {
            proof_prefix = false;
            signing.append(frame);
        }

        const bool vault_call{target == vault};
        if (vault_call) {
            if (seen_call || mode != SENDER || status != SUCCESS) return false;
            seen_call = true;
        }
        if (!CheckFrameEvents(params, logs, frame, sender, vault_call, deposit)) return false;
    }
    if (!seen_call || deposit.amount == 0) return false;
    signing.append(tx[5]).append(tx[6]);
    dev::RLPStream identity{2};
    identity.append(TypedFrameHash(signing)).append(dev::sha3(digests));
    deposit.id = uint256{TypedFrameHash(identity).asBytes()};
    return true;
}
} // namespace

static bool CheckSyscoinMintInternal(
    const Consensus::Params& consensus,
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

    // SYSCOIN: the same height gates P2MR outputs and the Frame that authorizes
    // the vault deposit. There is no intervening EOA-to-P2MR deposit format.
    const bool frame_active{p2mr::IsActive(consensus.nPQActivationHeight, nHeight)};
    if (!frame_active && uint256{dev::sha3(vchTxValueRef).asBytes()} != mintSyscoin.nTxHash) {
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
    if (frame_active) {
        // After cutover there is no legacy fallback. Both type bytes are
        // authenticated by the MPT proofs at the same canonical RLP index.
        if (!payment_commitment || !fBridgeCanonicalActive ||
            !p2mr::IsActive(consensus.nBridgeV2StartBlock, nHeight) ||
            txEnvelopeType != NEVM_FRAME_TYPE || receiptEnvelopeType != NEVM_FRAME_TYPE ||
            !FrameUint(dev::RLP{vchTxPathRef}, 8)) {
            return FormatSyscoinErrorMessage(state, "mint-frame-proof-required", fJustCheck);
        }
        FrameDeposit deposit;
        if (!DecodeFrameDeposit(consensus, rlpTxValue, rlpReceiptValue, deposit)) {
            return FormatSyscoinErrorMessage(state, "mint-invalid-frame-deposit", fJustCheck);
        }
        if (deposit.id != mintSyscoin.nTxHash) {
            return FormatSyscoinErrorMessage(state, "mint-verify-tx-hash", fJustCheck);
        }
        if (setMintTxs.count(deposit.id)) {
            return state.Invalid(TxValidationResult::TX_MINT_DUPLICATE, "mint-duplicate-transfer");
        }
        nAssetFromLog = deposit.asset;
        outputAmount = deposit.amount;
        witnessAddress.clear();
        *payment_commitment = deposit.commitment;
        return true;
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
    if (!rlpLogs.isList() || itemCount < 1 || itemCount > 10) {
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

    nAssetFromLog = 0;
    outputAmount = 0;
    witnessAddress.clear();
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
        if (rlpLogTopics[0].toBytes(dev::RLP::VeryStrict) != vchFreezeTopic) {
            continue;
        }
        if (fBridgeCanonicalActive && rlpLog.itemCount() != 3) {
            return FormatSyscoinErrorMessage(state, "mint-log-invalid-field-count", fJustCheck);
        }
        // The historical vault event has two indexed arguments.
        if ((fBridgeCanonicalActive && rlpLogTopics.itemCount() != 3) ||
            (!fBridgeCanonicalActive && rlpLogTopics.itemCount() < 3)) {
            return FormatSyscoinErrorMessage(state, "mint-log-invalid-topics-count", fJustCheck);
        }

        // Parse indexed asset guid from topics:
        dev::bytes vchAssetGuid = rlpLogTopics[1].toBytes(dev::RLP::VeryStrict);
        if (vchAssetGuid.size() != 32 ||
            (fBridgeCanonicalActive &&
             !std::all_of(vchAssetGuid.begin(), vchAssetGuid.begin() + 24,
                          [](const unsigned char byte) { return byte == 0; }))) {
            return FormatSyscoinErrorMessage(state, "mint-log-invalid-asset-guid-topic-size", fJustCheck);
        }
        nAssetFromLog = ReadBE64(vchAssetGuid.data() + 24);
        if (nAssetFromLog == 0) {
            return FormatSyscoinErrorMessage(state, "mint-log-null-asset-guid", fJustCheck);
        }

        if (fBridgeCanonicalActive) {
            const dev::bytes vchFreezer = rlpLogTopics[2].toBytes(dev::RLP::VeryStrict);
            if (vchFreezer.size() != 32 ||
                !std::all_of(vchFreezer.begin(), vchFreezer.begin() + 12,
                             [](const unsigned char byte) { return byte == 0; })) {
                return FormatSyscoinErrorMessage(state, "mint-log-invalid-freezer-topic", fJustCheck);
            }
        }

        // Now parse non-indexed parameters from data:
        dev::bytes dataValue = rlpLog[2].toBytes(dev::RLP::VeryStrict);
        if (dataValue.size() < 96) {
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

    if (nAssetFromLog == 0 || outputAmount == 0 || witnessAddress.empty()) {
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
    const dev::bytes vchAddress = rlpTxValue[toFieldIndex].toBytes(dev::RLP::VeryStrict);
    if (vchAddress.size() != 20) {
        return FormatSyscoinErrorMessage(state, "mint-invalid-address-length", fJustCheck);
    }
    if (vchManagerAddress != vchAddress) {
        return FormatSyscoinErrorMessage(state, "mint-invalid-contract-manager", fJustCheck);
    }
    
    return true;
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
    return CheckSyscoinMintInternal(Params().GetConsensus(), mintSyscoin, state, fJustCheck,
                                    fBridgeCanonicalActive, nHeight, setMintTxs, nAssetFromLog,
                                    outputAmount, witnessAddress, payment_commitment);
}

static bool CheckSyscoinMint(
    const Consensus::Params& consensus,
    const CTransaction &tx,
    const uint256 &txHash,
    TxValidationState &state,
    const uint32_t &nHeight,
    const bool &fJustCheck,
    NEVMMintTxSet &setMintTxs,
    CAssetsMap &mapAssetIn,
    CAssetsMap &mapAssetOut
) {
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
        nHeight >= (uint32_t)consensus.nCLReceiptStartBlock;
    if(!CheckSyscoinMintInternal(consensus, mintSyscoin, state, fJustCheck, fBridgeCanonicalActive,
                                nHeight, setMintTxs, nAssetFromLog, outputAmount, witnessAddress, &payment_commitment)) {
        return false; // state filled in by CheckSyscoinMintInternal
    }
    if (p2mr::IsActive(consensus.nPQActivationHeight, nHeight) && !payment_commitment) {
        return FormatSyscoinErrorMessage(state, "mint-payment-commitment-required", fJustCheck);
    }
    const CScript payment_script{payment_commitment ?
        CScript{} << OP_2 << ToByteVector(p2mr::ShrincsPaymentRootFromCommitment(consensus.hashGenesisBlock, *payment_commitment)) : CScript{}};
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

bool CheckSyscoinMint(
    const CTransaction &tx,
    const uint256 &txHash,
    TxValidationState &state,
    const uint32_t &nHeight,
    const bool &fJustCheck,
    NEVMMintTxSet &setMintTxs,
    CAssetsMap &mapAssetIn,
    CAssetsMap &mapAssetOut
) {
    return CheckSyscoinMint(Params().GetConsensus(), tx, txHash, state, nHeight, fJustCheck,
                            setMintTxs, mapAssetIn, mapAssetOut);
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

bool CheckSyscoinInputs(const Consensus::Params& params, const CTransaction& tx, const uint256& txHash, TxValidationState& state, const uint32_t &nHeight, const bool &fJustCheck, NEVMMintTxSet &setMintTxs, CAssetsMap& mapAssetIn, CAssetsMap& mapAssetOut) {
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
            good = CheckSyscoinMint(params, tx, txHash, state, nHeight, fJustCheck, setMintTxs, mapAssetIn, mapAssetOut);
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
        undo = cached->second;
        return true;
    }
    const auto key{std::make_pair(DB_NEVM_ROOT_UNDO, carrier)};
    std::unique_ptr<CDBIterator> it{NewIterator()};
    it->Seek(key);
    it->CheckStatus();
    std::pair<uint8_t, uint256> stored_key;
    if (!it->Valid() || !it->GetKeyExact(stored_key) || stored_key != key) return false;
    NEVMRootUndo stored;
    constexpr size_t without_previous{2 + 4 * uint256::size()};
    constexpr size_t with_previous{without_previous + 2 * uint256::size()};
    const auto size{it->GetValueSize()};
    if ((size != without_previous && size != with_previous) || !it->GetValueExact(stored) || carrier.IsNull() ||
        stored.parent.IsNull() || stored.parent == carrier) {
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

void CNEVMTxRootsDB::StageConnect(const uint256& carrier, const uint256& parent,
                                const uint256& block_hash, const NEVMTxRoot& roots)
{
    LOCK(cs_cache);
    if (carrier.IsNull() || parent.IsNull() || carrier == parent || m_pending_disconnect) {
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
        // Stage the inverse first. A failed allocation can leave extra inverse
        // metadata, but must never publish a root without its recovery record.
        m_root_undo.emplace(carrier, NEVMRootUndo{parent, block_hash, roots, previous});
    }
    mapCache.insert_or_assign(block_hash, roots);
    m_pending_erases.erase(block_hash);
}

bool CNEVMTxRootsDB::FlushRootUndoLocked(bool sync)
{
    AssertLockHeld(cs_cache);
    return nevm_cache_detail::FlushCache(
        *this, m_root_undo, /*chunk_items=*/4096, sync,
        [](CDBBatch& batch, const auto& entry) {
            batch.Write(std::make_pair(DB_NEVM_ROOT_UNDO, entry.first), entry.second);
        },
        [this](CDBBatch& batch, bool flush_sync) { return WriteCacheBatch(batch, flush_sync); });
}

bool CNEVMTxRootsDB::FlushRootUndo(bool sync)
{
    LOCK(cs_cache);
    return FlushRootUndoLocked(sync);
}

std::size_t CNEVMTxRootsDB::GetRootUndoMemoryUsage() const
{
    LOCK(cs_cache);
    return memusage::DynamicUsage(m_root_undo);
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
