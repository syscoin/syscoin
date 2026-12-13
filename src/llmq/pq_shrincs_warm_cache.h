// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see COPYING.
#ifndef SYSCOIN_LLMQ_PQ_SHRINCS_WARM_CACHE_H
#define SYSCOIN_LLMQ_PQ_SHRINCS_WARM_CACHE_H

#include <crypto/shrincs_dev.h>
#include <span.h>
#include <algorithm>
#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <utility>

namespace llmq::pq::compact_shrincs {

using Byte = uint8_t;
using Digest = std::array<Byte, 32>;
using PublicKey = std::array<Byte, 48>;
inline constexpr size_t FULL_BYTES{shrincs_dev::SCHEDULED_SHARE_BYTES};
inline constexpr size_t BODY_BYTES{530};
inline constexpr size_t PATH_BYTES{128};
inline constexpr uint16_t AUTHORIZED_SLOTS{shrincs_dev::SCHEDULED_SHARE_SLOTS};
inline constexpr Byte EPOCH_LEAF_HEIGHT{shrincs_dev::SCHEDULED_SHARE_LEAF_HEIGHT};

using FullProof = std::array<Byte, FULL_BYTES>;
using WarmBody = std::array<Byte, BODY_BYTES>;
using Path = std::array<Byte, PATH_BYTES>;

/** Populate only from an independently authenticated frozen roster/registry
 * entry, never from fields claimed by the peer that supplies the proof.
 * An epoch key obtained from this cache does not establish any authority:
 * callers must resolve the exact frozen view again before admission. */
struct EpochScope {
    Digest genesis{};
    uint16_t profile{};
    Digest registration{};
    Digest tree_id{};
    uint32_t generation{};
    Digest outer_root{};
    uint32_t epoch{};
    PublicKey key{};

    auto operator<=>(const EpochScope&) const = default;
};

enum class ColdResult {
    VERIFIED_CACHED,
    VERIFIED_FULL_ONLY,
    INVALID,
};
struct ColdObservation {
    ColdResult result;
    std::optional<WarmBody> body;
};

enum class WarmResult {
    VERIFIED,
    NEED_FULL_PROOF,
    INVALID,
};

struct Expansion {
    WarmResult result;
    std::optional<FullProof> proof;
};

/**
 * Receiver-side public compression cache; no signing state and no success
 * cache. A hit supplies only siblings; every successful expansion performs
 * the same full cryptographic check as a cold proof. This draft has no
 * production callers or wire admission. The caller owns the frozen scope,
 * message, slot, retry budget, and final consensus/admission check.
 */
class WarmPathCache {
public:
    static constexpr size_t MAX_ENTRIES{4096};
    explicit WarmPathCache(size_t limit) : m_limit{std::min(limit, MAX_ENTRIES)} {}

    /** Verifies the cold proof before allowing any insertion or promotion. */
    ColdObservation ObserveFull(const EpochScope& scope, uint16_t slot,
                                       Span<const Byte> digest, Span<const Byte> full);

    /** An invalid hit never retries as a miss and never promotes the cache. */
    Expansion Expand(const EpochScope& scope, uint16_t slot,
                     Span<const Byte> digest, Span<const Byte> body);

    size_t Size() const;
    /** Eviction, not revocation; verify current frozen view at admission.
     * In-flight calls may still return a checked proof or insert a path. */
    void Clear();

private:
    struct CacheKey {
        EpochScope scope;
        uint16_t slot;
        auto operator<=>(const CacheKey&) const = default;
    };
    struct Entry {
        Path path;
        std::list<CacheKey>::iterator recency;
    };

    const size_t m_limit;
    mutable std::mutex m_mutex;
    // Separate LRU and ordered index bound memory and avoid peer-selected
    // collisions in a weak hash function. No unverified item enters either.
    std::list<CacheKey> m_recency;
    std::map<CacheKey, Entry> m_entries;
};

} // namespace llmq::pq::compact_shrincs
#endif // SYSCOIN_LLMQ_PQ_SHRINCS_WARM_CACHE_H
