// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_LLMQ_PQ_SCHEDULED_SHARE_H
#define SYSCOIN_LLMQ_PQ_SCHEDULED_SHARE_H

#include <llmq/pq_child_key_tree.h>
#include <llmq/pq_payment_audit.h>

#include <array>
#include <cstdint>
#include <optional>

namespace llmq::pq { struct FrozenQuorumRoster; }
namespace llmq::pq::scheduled_share {

/** Supplied by the authenticated roster, after checking member eligibility and
 * the authorization mask. */
struct FrozenAuthority {
    ChildKeyTreeConfig tree;
    uint256 outer_root;
    uint256 operator_id;
    uint32_t epoch{0};
    uint256 quorum_base_hash;
    uint16_t member_index{0};
    uint16_t profile{0}; // Frozen registration profile, independent of the statement.

    /** Extract exactly this member from a previously authenticated roster. */
    [[nodiscard]] static std::optional<FrozenAuthority> FromRoster(const uint256& genesis,
        const FrozenQuorumRoster& roster, std::size_t member_index);
};

class ShareBinding final {
public:
    [[nodiscard]] const FrozenAuthority& Authority() const noexcept { return m_authority; }
    [[nodiscard]] uint8_t Slot() const noexcept { return m_slot; }
    [[nodiscard]] const uint256& Message() const noexcept { return m_message; }

private:
    ShareBinding(const FrozenAuthority&, uint8_t, const uint256&);
    FrozenAuthority m_authority;
    uint8_t m_slot;
    uint256 m_message;
    friend std::optional<ShareBinding> MakeBinding(const FrozenAuthority&,
        const ChainLockScheduleConfig&, const ChainLockShareTranscript&);
    friend std::optional<ShareBinding> MakeBinding(const FrozenAuthority&,
        const PaymentAuditScheduleConfig&, const PaymentAuditShareTranscript&);
};

/** Both roles bind the frozen authority and their full application transcript.
 * Only the consensus schedule can assign the physical slot. */
[[nodiscard]] std::optional<ShareBinding> MakeBinding(const FrozenAuthority& authority,
    const ChainLockScheduleConfig& schedule, const ChainLockShareTranscript& transcript);
[[nodiscard]] std::optional<ShareBinding> MakeBinding(const FrozenAuthority& authority,
    const PaymentAuditScheduleConfig& schedule, const PaymentAuditShareTranscript& transcript);

[[nodiscard]] bool VerifyEpochKey(const FrozenAuthority& authority, const ChildKeyProof& proof);
[[nodiscard]] bool VerifyFull(const ShareBinding& binding, const AuthenticatedChildSignature& proof);
} // namespace llmq::pq::scheduled_share
#endif // SYSCOIN_LLMQ_PQ_SCHEDULED_SHARE_H
