// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_LLMQ_PQ_HIDDEN_SLOT_CERTIFICATE_H
#define SYSCOIN_LLMQ_PQ_HIDDEN_SLOT_CERTIFICATE_H

#include <llmq/pq_chainlock_verify.h>
#include <llmq/pq_hidden_slot_proof.h>

#include <span>
#include <vector>

namespace llmq::pq::hidden_slot {
struct FullCertificate {
    static constexpr std::size_t HEADER_SIZE{ChainLockStatement::WIRE_SIZE + 1 +
                                              ACTIVE_QUORUMS * BITMAP_SIZE + sizeof(uint16_t)};
    static constexpr std::size_t WIRE_SIZE{HEADER_SIZE + FINAL_SIGNATURE_COUNT * sizeof(FullProof)};
    ChainLockStatement statement;
    uint8_t selected_quorum_mask{};
    ChainLockSignerBitmaps signer_bitmaps{};
    std::vector<FullProof> signatures;
    [[nodiscard]] bool IsStructurallyValid() const;
    SERIALIZE_METHODS(FullCertificate, obj)
    {
        SerializeFinalChainLock(obj, s, ser_action, crypto::PROFILE_ID);
    }
    friend bool operator==(const FullCertificate&, const FullCertificate&) = default;
};
static_assert(FullCertificate::WIRE_SIZE == 1'091'284);

/** Pinned by the requester until completion; the response never selects its own layout. */
struct CompactRequest {
    ChainLockAnnouncement offer;
    ChainLockSignerBitmaps needed_siblings{};
    [[nodiscard]] bool IsStructurallyValid() const;
    [[nodiscard]] std::size_t ResponseSize() const;
    SERIALIZE_METHODS(CompactRequest, obj)
    {
        READWRITE(obj.offer);
        for (auto& bits : obj.needed_siblings) READWRITE(bits);
        SER_READ(obj, if (!obj.IsStructurallyValid()) {
            throw std::ios_base::failure("invalid hidden-slot compact request");
        });
    }
};

[[nodiscard]] std::optional<ChainLockAnnouncement> Announce(const uint256& genesis,
                                                             const FullCertificate& full);
[[nodiscard]] std::optional<std::vector<uint8_t>> EncodeFull(const FullCertificate& full);
[[nodiscard]] std::optional<std::vector<uint8_t>> EncodeAdaptive(const uint256& genesis,
    const FullCertificate& full, const CompactRequest& request);

/** Rosters and authorization mask come from the already validated application
 * context. Both decoders verify all 801 signatures and the exact witness ID.
 * They do not establish roster provenance or validate the block being locked. */
[[nodiscard]] std::optional<FullCertificate> DecodeFull(const uint256& genesis,
    const ChainLockScheduleConfig& schedule, const FrozenQuorumRosters& rosters,
    uint8_t authorization_mask, const ChainLockAnnouncement& offer, std::span<const uint8_t> bytes);
[[nodiscard]] std::optional<FullCertificate> DecodeAdaptive(const uint256& genesis,
    const ChainLockScheduleConfig& schedule, const FrozenQuorumRosters& rosters,
    uint8_t authorization_mask, const CompactRequest& request, std::span<PairCache* const> caches,
    std::span<const uint8_t> bytes);
} // namespace llmq::pq::hidden_slot
#endif // SYSCOIN_LLMQ_PQ_HIDDEN_SLOT_CERTIFICATE_H
