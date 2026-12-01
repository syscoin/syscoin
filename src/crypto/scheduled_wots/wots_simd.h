// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_CRYPTO_SCHEDULED_WOTS_WOTS_SIMD_H
#define SYSCOIN_CRYPTO_SCHEDULED_WOTS_WOTS_SIMD_H

#include <crypto/slhdsa/vendor/slh_wots_internal.h>

namespace scheduled_wots {

enum class ChainBackend { Auto, AVX2, AVX512 };

/** Null selects the scalar verifier. Explicit backends are gated too, so
 * differential tests can exercise every supported backend on the same host. */
syscoin_wots_complete_chains GetChainFunction(ChainBackend backend) noexcept;

} // namespace scheduled_wots
#endif
