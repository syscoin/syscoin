// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see COPYING.

#ifndef SYSCOIN_EVO_PQ_ROLE_TYPES_H
#define SYSCOIN_EVO_PQ_ROLE_TYPES_H

#include <array>
#include <cstddef>
#include <cstdint>

namespace llmq::pq {

inline constexpr std::size_t ROLE_COMMITMENT_SIZE{32};
using RoleCommitment = std::array<uint8_t, ROLE_COMMITMENT_SIZE>;

} // namespace llmq::pq

#endif // SYSCOIN_EVO_PQ_ROLE_TYPES_H
