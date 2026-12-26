// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#ifndef SYSCOIN_CRYPTO_SHRINCS_DEV_H
#define SYSCOIN_CRYPTO_SHRINCS_DEV_H
#include <span.h>
#include <array>
#include <cstdint>
#include <optional>
namespace shrincs_dev {
using PublicKey = std::array<unsigned char, 48>;
inline constexpr size_t STATELESS_SIGNATURE_BYTES{5777};
inline constexpr uint8_t OWNER_SUITE{0xc6};
bool VerifyOwner(Span<const unsigned char> key, Span<const unsigned char> digest, Span<const unsigned char> signature);
bool VerifyOwnerSpend(Span<const unsigned char> key, Span<const unsigned char> digest, Span<const unsigned char> signature);
bool VerifyFundingVote(Span<const unsigned char> key, Span<const unsigned char> digest, Span<const unsigned char> signature);
bool VerifyColdCollateralSpend(Span<const unsigned char> key, Span<const unsigned char> digest, Span<const unsigned char> signature);
bool VerifyVotingSpend(Span<const unsigned char> key, Span<const unsigned char> digest, Span<const unsigned char> signature);
bool HasStatelessSignatureEncoding(Span<const unsigned char> signature);
/** SHRINCS implementation pinned to SHRINCS/shrincs-bip 0dc3bf328c2e20527e726a8b09f76b4613740c7e. */
size_t SignatureSize(uint8_t header);
bool HasValidSignatureSize(Span<const unsigned char> signature);
bool VerifyPayment(Span<const unsigned char> key, Span<const unsigned char> digest, Span<const unsigned char> signature);
/** Operator-only signature primitive. The 32-byte digest must already bind the
 * operation purpose, network and authority context. No stateful encoding is valid. */
bool VerifyStatelessOperator(Span<const unsigned char> key, Span<const unsigned char> digest, Span<const unsigned char> signature);
inline constexpr uint8_t SCHEDULED_SHARE_DEPTH{8};
inline constexpr uint8_t SCHEDULED_SHARE_LEAF_HEIGHT{255 - SCHEDULED_SHARE_DEPTH};
inline constexpr uint16_t SCHEDULED_SHARE_SLOTS{235};
inline constexpr size_t SCHEDULED_SHARE_BYTES{1 + 16 + 1 + 514 + SCHEDULED_SHARE_DEPTH * 16};
/** Decode the compact header only. Consensus derives the required slot independently. */
inline std::optional<uint8_t> ScheduledShareSlot(Span<const unsigned char> signature) noexcept
{
    if (signature.size() != SCHEDULED_SHARE_BYTES || signature[0] != SCHEDULED_SHARE_LEAF_HEIGHT ||
        signature[17] >= SCHEDULED_SHARE_SLOTS) return std::nullopt;
    return signature[17];
}
/** Balanced depth 8, exactly the protocol-assigned slot.
 * The caller must authenticate the epoch key and derive the expected slot
 * and digest from the frozen consensus context; no fallback is accepted. */
bool VerifyScheduledShare(Span<const unsigned char> key, Span<const unsigned char> digest,
                          Span<const unsigned char> signature, uint16_t expected_slot);
} // namespace shrincs_dev
#endif
