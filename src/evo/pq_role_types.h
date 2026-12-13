// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see COPYING.

#ifndef SYSCOIN_EVO_PQ_ROLE_TYPES_H
#define SYSCOIN_EVO_PQ_ROLE_TYPES_H

#include <array>
#include <cstddef>
#include <cstdint>

namespace llmq::pq {

// These role formats are not sized by the operator profile. The aliases keep
// today's existing wire encoding and legacy key-reuse comparisons unchanged.
inline constexpr std::size_t ROLE_COMMITMENT_SIZE{32};
inline constexpr std::size_t LEGACY_ROLE_OPENING_SIZE{32};
inline constexpr std::size_t LEGACY_ROLE_PROOF_SIZE{7856};
using RoleCommitment = std::array<uint8_t, ROLE_COMMITMENT_SIZE>;
using LegacyRoleOpening = std::array<uint8_t, LEGACY_ROLE_OPENING_SIZE>;
using LegacyRoleProof = std::array<uint8_t, LEGACY_ROLE_PROOF_SIZE>;

} // namespace llmq::pq

#endif // SYSCOIN_EVO_PQ_ROLE_TYPES_H
