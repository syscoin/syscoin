// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/scheduled_wots/wots_simd.h>

#if defined(HAVE_CONFIG_H)
#include <config/syscoin-config.h>
#endif

#if defined(HAVE_WOTS_X86_SIMD)
#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <numeric>

namespace {
static_assert(std::endian::native == std::endian::little);
static_assert(SYSCOIN_SLH_WOTS_N == 16 && SYSCOIN_SLH_WOTS_LEN == 35 && SYSCOIN_SLH_WOTS_TREE_LEAVES == 256);

uint64_t LoadWord(const uint8_t* bytes) noexcept
{
    uint64_t word;
    std::memcpy(&word, bytes, sizeof(word));
    return word;
}

namespace avx2 {
using Word = uint64_t __attribute__((vector_size(32)));
#define WOTS_TARGET __attribute__((target("avx2")))
#include "wots_simd_impl.inc"
#undef WOTS_TARGET
} // namespace avx2

namespace avx512 {
using Word = uint64_t __attribute__((vector_size(64)));
#define WOTS_TARGET __attribute__((target("avx512f")))
#include "wots_simd_impl.inc"
#undef WOTS_TARGET
} // namespace avx512
} // namespace
#endif

namespace scheduled_wots {
syscoin_wots_complete_chains GetChainFunction(ChainBackend backend) noexcept
{
#if defined(HAVE_WOTS_X86_SIMD)
    // Compiler runtime detection includes OS support for the vector registers.
    static const auto four{__builtin_cpu_supports("avx2") ? avx2::CompleteChains : nullptr};
    static const auto eight{__builtin_cpu_supports("avx512f") ? avx512::CompleteChains : nullptr};
    switch (backend) {
    case ChainBackend::Auto:   return eight ? eight : four;
    case ChainBackend::AVX2:   return four;
    case ChainBackend::AVX512: return eight;
    }
#else
    (void)backend;
#endif
    return nullptr;
}
} // namespace scheduled_wots
