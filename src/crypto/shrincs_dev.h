// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#ifndef SYSCOIN_CRYPTO_SHRINCS_DEV_H
#define SYSCOIN_CRYPTO_SHRINCS_DEV_H
#include <span.h>
namespace shrincs_dev {
/** Verification-only regtest experiment pinned to SHRINCS/shrincs-bip 0dc3bf328c2e20527e726a8b09f76b4613740c7e. */
bool HasValidSignatureSize(Span<const unsigned char> signature);
bool VerifyPayment(Span<const unsigned char> key, Span<const unsigned char> digest, Span<const unsigned char> signature);
} // namespace shrincs_dev
#endif
