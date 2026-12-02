// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_LLMQ_PQ_HIDDEN_SLOT_PROOF_H
#define SYSCOIN_LLMQ_PQ_HIDDEN_SLOT_PROOF_H

#include <crypto/scheduled_wots/hidden_slots.h>
#include <llmq/pq_child_key_tree.h>
#include <llmq/pq_payment_audit.h>

#include <array>
#include <cstdint>
#include <optional>

namespace llmq::pq { struct FrozenQuorumRoster; }
namespace llmq::pq::hidden_slot {
namespace crypto = scheduled_wots::hidden;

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
    [[nodiscard]] const crypto::Context& SigningContext() const noexcept { return m_context; }
    [[nodiscard]] crypto::Hash OuterRoot() const noexcept;
    [[nodiscard]] uint8_t Slot() const noexcept { return m_slot; }
    [[nodiscard]] const crypto::Hash& Message() const noexcept { return m_message; }

private:
    ShareBinding(const FrozenAuthority&, uint8_t, const uint256&);
    FrozenAuthority m_authority;
    crypto::Context m_context;
    uint8_t m_slot;
    crypto::Hash m_message;
    friend std::optional<ShareBinding> MakeBinding(const FrozenAuthority&,
        const ChainLockScheduleConfig&, const ChainLockShareTranscript&);
    friend std::optional<ShareBinding> MakeBinding(const FrozenAuthority&,
        const PaymentAuditScheduleConfig&, const PaymentAuditShareTranscript&);
};

/** The complete existing application transcript, with the hidden profile
 * selected, determines the message. Its schedule determines the physical slot. */
[[nodiscard]] std::optional<ShareBinding> MakeBinding(const FrozenAuthority& authority,
    const ChainLockScheduleConfig& schedule, const ChainLockShareTranscript& transcript);
[[nodiscard]] std::optional<ShareBinding> MakeBinding(const FrozenAuthority& authority,
    const PaymentAuditScheduleConfig& schedule, const PaymentAuditShareTranscript& transcript);

using OuterPath = std::array<uint256, CHILD_KEY_TREE_DEPTH>;

/** The canonical cold witness never contains an explicitly supplied epoch root. */
using FullProof = AuthenticatedChildSignature;

struct PairDescriptor {
    crypto::PairRoots pairs{};
    OuterPath outer{};
    SERIALIZE_METHODS(PairDescriptor, obj)
    {
        for (auto& root : obj.pairs) READWRITE(root);
        for (auto& sibling : obj.outer) READWRITE(sibling);
    }
};

[[nodiscard]] bool VerifyFull(const ShareBinding& binding, const FullProof& proof, crypto::Hash* recovered_leaf = nullptr);

/** One receiver's authenticated descriptor and expansions for one frozen member.
 * Callers synchronize access and retain this context for the duration of a request. */
class PairCache final {
public:
    [[nodiscard]] static std::optional<PairCache> Build(const FrozenAuthority&,
                                                       const PairDescriptor&);
    [[nodiscard]] bool NeedsSibling(uint32_t slot) const noexcept;
    /** Assemble the body and path for collector verification. Only the verifier
     * can admit this candidate or publish its pair in the relay cache. */
    [[nodiscard]] std::optional<FullProof> AssembleCandidate(uint32_t slot, const crypto::Body& body,
        const std::optional<crypto::Hash>& sibling) const;
    /** Authenticate both child commitments against this frozen descriptor before caching them. */
    [[nodiscard]] std::optional<crypto::Hash> RememberPair(const ShareBinding& binding,
        const crypto::Hash& leaf, const std::optional<crypto::Hash>& sibling);
    /** Returns the exact cold witness only after checking the signed slot. An
     * unsuccessful check never warms the cache. Slot 234's sibling is canonical. */
    [[nodiscard]] std::optional<FullProof> Expand(const ShareBinding& binding,
        const crypto::Body& body, const std::optional<crypto::Hash>& sibling);

private:
    PairCache(const FrozenAuthority&, const OuterPath&, crypto::PairTree);
    FrozenAuthority m_authority;
    OuterPath m_outer;
    crypto::PairTree m_tree;
    std::array<std::optional<std::array<crypto::Hash, 2>>, crypto::PAIR_COUNT> m_expansions{};
};
} // namespace llmq::pq::hidden_slot
#endif // SYSCOIN_LLMQ_PQ_HIDDEN_SLOT_PROOF_H
