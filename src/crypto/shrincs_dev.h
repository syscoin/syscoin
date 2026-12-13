// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#ifndef SYSCOIN_CRYPTO_SHRINCS_DEV_H
#define SYSCOIN_CRYPTO_SHRINCS_DEV_H
#include <span.h>
#include <array>
#include <cstdint>
namespace shrincs_dev {
using PublicKey = std::array<unsigned char, 48>;
inline constexpr uint8_t OWNER_SUITE{0xc6};
bool VerifyOwner(Span<const unsigned char> key, Span<const unsigned char> digest, Span<const unsigned char> signature);
bool VerifyOwnerSpend(Span<const unsigned char> key, Span<const unsigned char> digest, Span<const unsigned char> signature);
bool VerifyColdCollateralSpend(Span<const unsigned char> key, Span<const unsigned char> digest, Span<const unsigned char> signature);
bool HasStatelessSignatureEncoding(Span<const unsigned char> signature);
/** SHRINCS implementation pinned to SHRINCS/shrincs-bip 0dc3bf328c2e20527e726a8b09f76b4613740c7e. */
bool HasValidSignatureSize(Span<const unsigned char> signature);
bool VerifyPayment(Span<const unsigned char> key, Span<const unsigned char> digest, Span<const unsigned char> signature);
/** Operator-only signature primitive. The 32-byte digest must already bind the
 * operation purpose, network and authority context. No stateful encoding is valid. */
bool VerifyStatelessOperator(Span<const unsigned char> key, Span<const unsigned char> digest, Span<const unsigned char> signature);
} // namespace shrincs_dev
#endif
