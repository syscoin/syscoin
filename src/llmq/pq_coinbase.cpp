// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_coinbase.h>

#include <crypto/common.h>
#include <llmq/pq_btcc.h>
#include <llmq/pq_payment_audit.h>
#include <llmq/pq_recovery_refresh.h>
#include <validation.h>

namespace llmq::pq {
namespace {

bool ConsumeTag(Span<const uint8_t>& data, Span<const uint8_t> tag)
{
    if (data.size() < tag.size() || data.first(tag.size()) != tag) return false;
    data = data.subspan(tag.size());
    return true;
}

Span<const uint8_t> AfterNEVMHeader(Span<const uint8_t> data)
{
    auto body{data};
    if (!ConsumeTag(body, NEVM_MAGIC_BYTES)) return data;
    const auto size{GetSerializeSize(CNEVMHeader{}, PROTOCOL_VERSION)};
    return body.size() < size ? data : body.subspan(size);
}

std::optional<Span<const uint8_t>> ReadFixedFrame(
    Span<const uint8_t>& data, Span<const uint8_t> tag, size_t size)
{
    if (!ConsumeTag(data, tag)) return std::nullopt;
    if (data.size() < size) return data.first(0);
    const auto payload{data.first(size)};
    data = data.subspan(size);
    return payload;
}

} // namespace

bool CanAppendRecoveryFrame(Span<const uint8_t> extra)
{
    return AfterNEVMHeader(extra).empty();
}

CoinbaseFrames ReadCoinbaseFrames(Span<const uint8_t> data)
{
    CoinbaseFrames frames;
    data = AfterNEVMHeader(data);
    if (ConsumeTag(data, RECOVERY_WORK_MAGIC)) {
        frames.recovery = data.first(0);
        if (data.size() < sizeof(uint32_t)) return frames;
        const uint32_t size{ReadLE32(data.data())};
        data = data.subspan(sizeof(uint32_t));
        if (size == 0 || size > RECOVERY_REFRESH_MAX_COMMITMENT_BYTES || size > data.size()) return frames;
        frames.recovery = data.first(size);
        data = data.subspan(size);
    }

    frames.payment_audit = ReadFixedFrame(data, PAYMENT_AUDIT_RECEIPT_MAGIC_BYTES, PaymentAuditReceipt::WIRE_SIZE);
    if (frames.payment_audit && frames.payment_audit->empty()) return frames;
    frames.btcc = ReadFixedFrame(data, BTCC_RECEIPT_MAGIC_BYTES, BTCCReceipt::WIRE_SIZE);
    if (frames.btcc && frames.btcc->empty()) return frames;
    const auto btcprev{ReadFixedFrame(data, BTCPREV_MAGIC_BYTES, uint256::size())};
    if (btcprev && btcprev->empty()) return frames;
    frames.receipt_tail_complete = data.empty();
    // A second recovery frame at a field boundary is ambiguous. The contents
    // of a proof, a hash, or an unknown trailing field are opaque.
    if (ConsumeTag(data, RECOVERY_WORK_MAGIC)) frames.recovery = data.first(0);
    return frames;
}

} // namespace llmq::pq
