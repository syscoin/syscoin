// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_LLMQ_PQ_COINBASE_H
#define SYSCOIN_LLMQ_PQ_COINBASE_H

#include <span.h>

#include <cstdint>
#include <optional>

namespace llmq::pq {

inline constexpr uint8_t RECOVERY_WORK_MAGIC[]{'p', 'q', 'r', 'w'};

struct CoinbaseFrames {
    // An engaged empty span denotes a tagged frame with an invalid length.
    std::optional<Span<const uint8_t>> recovery;
    std::optional<Span<const uint8_t>> payment_audit;
    std::optional<Span<const uint8_t>> btcc;
    bool receipt_tail_complete{false};
};

/** Read the optional NEVM, recovery, audit, BTCC and BTCPREV frames in miner order. */
[[nodiscard]] CoinbaseFrames ReadCoinbaseFrames(Span<const uint8_t> data);
[[nodiscard]] bool CanAppendRecoveryFrame(Span<const uint8_t> extra);

} // namespace llmq::pq

#endif // SYSCOIN_LLMQ_PQ_COINBASE_H
