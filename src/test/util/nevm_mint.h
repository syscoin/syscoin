// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_TEST_UTIL_NEVM_MINT_H
#define SYSCOIN_TEST_UTIL_NEVM_MINT_H

#include <addresstype.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <crypto/common.h>
#include <key_io.h>
#include <nevm/nevm.h>
#include <nevm/rlp.h>
#include <nevm/sha3.h>
#include <primitives/transaction.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <string>
#include <optional>
#include <vector>

struct ValidNEVMMintFixture {
    CMintSyscoin mint;
    CMutableTransaction tx;
};

struct NEVMMintReceiptLayout {
    std::optional<dev::bytes> outer_recipient;
    size_t unrelated_logs{0};
};

/** A complete canonical mint proof; callers supply transaction funding. */
inline ValidNEVMMintFixture MakeValidNEVMMintFixture(
    const Consensus::Params& params, uint32_t height,
    const CTxDestination& destination, const uint256& source_block_hash,
    std::optional<uint256> payment_commitment = std::nullopt,
    const NEVMMintReceiptLayout& layout = {})
{
    const dev::bytes manager{height < static_cast<uint32_t>(params.nBridgeV2StartBlock)
        ? params.vchSyscoinVaultManagerLegacy : params.vchSyscoinVaultManager};
    const std::string address{EncodeDestination(destination)};
    dev::bytes guid(32, 0), freezer(32, 0);
    guid.back() = 1;
    freezer.back() = 1;
    dev::RLPStream topics(3);
    if (payment_commitment) {
        const std::string signature{"TokenFreezeP2MR(uint64,address,uint256,bytes32)"};
        topics.append(dev::sha3(dev::bytesConstRef(reinterpret_cast<const unsigned char*>(signature.data()), signature.size())).asBytes());
    } else {
        topics.append(params.vchTokenFreezeMethod);
    }
    topics.append(guid);
    topics.append(freezer);

    dev::bytes event_data(96 + ((address.size() + 31) & ~size_t{31}), 0);
    event_data[31] = 1;
    if (payment_commitment) {
        event_data.resize(64);
        std::copy(payment_commitment->begin(), payment_commitment->end(), event_data.begin() + 32);
    } else {
        event_data[63] = 64;
        event_data[95] = address.size();
        std::copy(address.begin(), address.end(), event_data.begin() + 96);
    }
    dev::RLPStream log(3);
    log.append(manager);
    log.appendRaw(topics.out());
    log.append(event_data);
    dev::RLPStream logs(layout.unrelated_logs + 1);
    dev::RLPStream other_log(3);
    other_log.append(dev::bytes(20, 0x99));
    other_log.appendRaw(topics.out());
    other_log.append(event_data);
    for (size_t i = 0; i < layout.unrelated_logs; ++i) logs.appendRaw(other_log.out());
    logs.appendRaw(log.out());
    dev::RLPStream receipt(4);
    receipt.append(1U);
    receipt.append(0U);
    receipt.append(dev::bytes(256, 0));
    receipt.appendRaw(logs.out());

    dev::RLPStream eth_tx(9);
    eth_tx.append(0U);
    eth_tx.append(0U);
    eth_tx.append(0U);
    eth_tx.append(layout.outer_recipient.value_or(manager));
    eth_tx.append(0U);
    eth_tx.append(dev::bytes{});
    eth_tx.append(static_cast<uint64_t>(params.nNEVMChainID) * 2 + 35);
    eth_tx.append(0U);
    eth_tx.append(0U);
    const dev::bytes tx_value{eth_tx.out()};

    const auto make_proof = [](const dev::bytes& value,
                               uint16_t& value_pos, uint256& root) {
        dev::RLPStream leaf(2);
        leaf.append(dev::bytes{0x20});
        leaf.append(value);
        const dev::bytes leaf_data{leaf.out()};
        dev::RLPStream parents(1);
        parents.appendRaw(leaf_data);
        const dev::bytes parent_data{parents.out()};
        const auto value_it{std::search(parent_data.begin(), parent_data.end(),
                                       value.begin(), value.end())};
        assert(value_it != parent_data.end());
        value_pos = static_cast<uint16_t>(std::distance(parent_data.begin(), value_it));
        const auto root_bytes{dev::sha3(
            dev::bytesConstRef(leaf_data.data(), leaf_data.size())).asBytes()};
        std::copy(root_bytes.begin(), root_bytes.end(), root.begin());
        return std::vector<unsigned char>{parent_data.begin(), parent_data.end()};
    };

    ValidNEVMMintFixture fixture;
    fixture.mint.nBlockHash = source_block_hash;
    fixture.mint.vchReceiptParentNodes = make_proof(
        receipt.out(), fixture.mint.posReceipt, fixture.mint.nReceiptRoot);
    fixture.mint.vchTxParentNodes = make_proof(
        tx_value, fixture.mint.posTx, fixture.mint.nTxRoot);
    const auto tx_hash{dev::sha3(dev::bytesConstRef(tx_value.data(), tx_value.size())).asBytes()};
    std::copy(tx_hash.begin(), tx_hash.end(), fixture.mint.nTxHash.begin());
    fixture.mint.voutAssets.emplace_back(1, std::vector<CAssetOutValue>{{0, 1}});
    std::vector<unsigned char> payload;
    fixture.mint.SerializeData(payload);
    fixture.tx.nVersion = SYSCOIN_TX_VERSION_ALLOCATION_MINT;
    fixture.tx.vout.emplace_back(10000, GetScriptForDestination(destination));
    fixture.tx.vout.emplace_back(0, CScript{} << OP_RETURN << payload);
    fixture.tx.LoadAssets();
    return fixture;
}

// Construct both tries independently. Changing a field here rebuilds the
// authenticated root, so each negative reaches the intended consensus check.
struct FrameMintWire {
    dev::bytes vault = dev::bytes(20, 0x11);
    dev::bytes sender = dev::bytes(20, 0x22);
    dev::bytes commitment = dev::bytes(32, 0x33);
    dev::bytes call_data = ParseHex("bb456cb8");
    dev::bytes guid = dev::bytes(32);
    dev::bytes freezer = dev::bytes(32);
    dev::bytes event_data = dev::bytes(64);
    dev::bytes emitter{vault};
    dev::bytes path{0x80};
    uint8_t tx_type{6}, receipt_type{6};
    unsigned chain{5700}, mode{2}, status{1};
    dev::u256 value{1000000000000000000ULL};
    bool proofs{true}, duplicate_call{false}, duplicate_log{false}, misplaced{false}, omit_result{false};
    bool failed_roll{false}, reverted_group{false}, no_event{false};
    uint8_t witness_end{0xef};
    size_t unrelated_log_bytes{2};

    FrameMintWire()
    {
        call_data.resize(100);
        WriteBE64(call_data.data() + 28, 1000000000000000000ULL);
        call_data.insert(call_data.end(), commitment.begin(), commitment.end());
        WriteBE64(guid.data() + 24, 123456);
        std::copy(sender.begin(), sender.end(), freezer.begin() + 12);
        WriteBE64(event_data.data() + 24, COIN);
        std::copy(commitment.begin(), commitment.end(), event_data.begin() + 32);
    }

    uint256 ExpectedID() const
    {
        // Independently computed with Pali's frameTransactionId on these
        // exact fields. Cover the empty digest list and two distinct proofs.
        if (chain == 57) {
            return uint256{ParseHex(proofs ? "89a9f4af75398af18302326cf561c2647ee9fe63e90db5ae1ba5c3dffd607601"
                                          : "c62c98bbeb374c0d365b204bddc49ab62324754b76e993c69acf7732f89c0a84")};
        }
        return uint256{ParseHex(proofs ? "03b2a75e0911e81771aadb7226607dab9a59c8a2728c7396bc2e0c26991c83bd"
                                      : "09641dbc0078a8c4583fb1976ecff647f3b8ca730f67ccc72a0e1fa8c618d278")};
    }

    CMintSyscoin Make(uint256 block) const
    {
        dev::RLPStream event{3};
        event.append(emitter).appendList(3).append(dev::sha3(std::string{"TokenFreezeP2MR(uint64,address,uint256,bytes32)"}))
            .append(guid).append(freezer).append(event_data);
        const size_t count{(proofs ? 6U : 4U) + duplicate_call + reverted_group};
        dev::RLPStream tx{7}, receipt{3};
        tx.append(chain).appendList(0).append(7U).append(sender).appendList(count);
        // Sponsored payment, so the payer must not be used as the freezer.
        receipt.append(380000U).append(dev::bytes(20, 0x77)).appendList(count - omit_result);
        if (proofs) {
            dev::bytes first(64, 0x44), second(64, 0x55);
            first.insert(first.end(), {0xde, 0xad, 0xbe, witness_end});
            second.resize(196, 0xab);
            for (const auto* proof : {&first, &second}) {
                tx.appendList(6).append(3U).append(0U).append(dev::bytes{}).appendList(2)
                    .append(100000U).append(0U).append(0U).append(*proof);
                receipt.appendList(3).append(1U).appendList(2).append(100000U).append(0U).appendList(0);
            }
        }
        tx.appendList(6).append(1U).append(2U).append(dev::bytes{}).appendList(2)
            .append(100000U).append(10000U).append(0U).append(dev::bytes{0x12, 0x34});
        receipt.appendList(3).append(1U).appendList(2).append(20000U).append(0U).appendList(0);
        tx.appendList(6).append(1U).append(1U).append(dev::bytes(20, 0x77)).appendList(2)
            .append(100000U).append(10000U).append(0U).append(dev::bytes{0x56, 0x78});
        receipt.appendList(3).append(1U).appendList(2).append(20000U).append(0U).appendList(0);
        tx.appendList(6).append(2U).append(0U).append(dev::bytes{}).appendList(2)
            .append(100000U).append(10000U).append(0U).append(dev::bytes{0x34, 0x56});
        receipt.appendList(3).append(failed_roll ? 0U : 1U).appendList(2).append(20000U).append(0U)
            .appendList(failed_roll ? 0 : 1);
        if (misplaced) {
            receipt.appendRaw(event.out());
        } else if (!failed_roll) {
            dev::bytes unrelated_log{0x12, 0x34};
            unrelated_log.resize(unrelated_log_bytes, 0x12);
            receipt.appendList(3).append(sender).appendList(0).append(unrelated_log);
        }
        for (unsigned i{0}; i < (duplicate_call ? 2U : 1U); ++i) {
            tx.appendList(6).append(mode).append(reverted_group ? 4U : 0U).append(vault).appendList(2)
                .append(100000U).append(10000U).append(value).append(call_data);
            if (omit_result) continue;
            const bool emit{!misplaced && !no_event && i == 0};
            receipt.appendList(3).append(status).appendList(2).append(20000U).append(0U)
                .appendList(emit ? 1 + duplicate_log : 0);
            if (emit) receipt.appendRaw(event.out());
            if (duplicate_log) receipt.appendRaw(event.out());
        }
        if (reverted_group) {
            tx.appendList(6).append(2U).append(0U).append(dev::bytes{}).appendList(2)
                .append(100000U).append(10000U).append(0U).append(dev::bytes{});
            receipt.appendList(3).append(0U).appendList(2).append(20000U).append(0U).appendList(0);
        }
        tx.appendList(2).append(1000000U).append(1U).appendList(0);
        const auto proof = [&](uint8_t type, const dev::bytes& inner, uint16_t& pos, uint256& root) {
            dev::bytes compact{0x20}, typed{type};
            compact.insert(compact.end(), path.begin(), path.end());
            typed.insert(typed.end(), inner.begin(), inner.end());
            dev::RLPStream leaf{2}, parents{1};
            leaf.append(compact).append(typed);
            parents.appendRaw(leaf.out());
            root = uint256{dev::sha3(leaf.out()).asBytes()};
            pos = parents.out().size() - inner.size();
            return dev::bytes{parents.out()};
        };
        CMintSyscoin mint;
        mint.nBlockHash = block;
        mint.nTxHash = ExpectedID();
        mint.vchTxPath = path;
        mint.vchTxParentNodes = proof(tx_type, tx.out(), mint.posTx, mint.nTxRoot);
        mint.vchReceiptParentNodes = proof(receipt_type, receipt.out(), mint.posReceipt, mint.nReceiptRoot);
        mint.voutAssets.emplace_back(123456, std::vector<CAssetOutValue>{{0, COIN}});
        return mint;
    }
};

#endif // SYSCOIN_TEST_UTIL_NEVM_MINT_H
