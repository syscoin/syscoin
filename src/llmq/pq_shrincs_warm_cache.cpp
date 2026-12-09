// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see COPYING.
#include <llmq/pq_shrincs_warm_cache.h>

#include <crypto/shrincs_dev.h>

namespace llmq::pq::compact_shrincs {
namespace {
constexpr size_t RANDOMIZER_BYTES{16};
constexpr size_t COUNTER_OFFSET{1 + RANDOMIZER_BYTES};
constexpr size_t WOTS_OFFSET{COUNTER_OFFSET + 1};
constexpr size_t WOTS_BYTES{514};
constexpr size_t PATH_OFFSET{WOTS_OFFSET + WOTS_BYTES};
static_assert(PATH_OFFSET + PATH_BYTES == FULL_BYTES);
static_assert(RANDOMIZER_BYTES + WOTS_BYTES == BODY_BYTES);

/** The cache cannot authorize selection of the profile. Require a typed
 * nonempty scope even for discovery; caller binds the exact scheduled suite. */
bool NonEmpty(const EpochScope& scope)
{
    const auto nonzero = [](const auto& a) {
        return std::any_of(a.begin(), a.end(), [](Byte b) { return b != 0; });
    };
    return scope.profile != 0 && nonzero(scope.genesis) &&
        nonzero(scope.registration) && nonzero(scope.tree_id) &&
        nonzero(scope.outer_root) && nonzero(scope.key);
}
} // namespace

ColdObservation WarmPathCache::ObserveFull(
    const EpochScope& scope, uint16_t slot, Span<const Byte> digest, Span<const Byte> full)
{
    if (!NonEmpty(scope) ||
        !shrincs_dev::VerifyScheduledShare(scope.key, digest, full, slot)) return {ColdResult::INVALID, {}};

    WarmBody body;
    std::copy_n(full.begin() + 1, RANDOMIZER_BYTES, body.begin());
    std::copy_n(full.begin() + WOTS_OFFSET, WOTS_BYTES, body.begin() + RANDOMIZER_BYTES);
    if (m_limit == 0) return {ColdResult::VERIFIED_FULL_ONLY, {}};

    Path path;
    std::copy_n(full.begin() + PATH_OFFSET, PATH_BYTES, path.begin());
    const CacheKey cache_key{scope, slot};

    const std::lock_guard lock{m_mutex};
    const auto found{m_entries.find(cache_key)};
    if (found != m_entries.end()) {
        // A second valid cold proof with different authenticated path bytes is
        // not a safe warm substitute. Preserve the prior cache and require full
        // relay; callers cannot assume one warm path implies the other.
        if (path != found->second.path) return {ColdResult::VERIFIED_FULL_ONLY, {}};
        m_recency.splice(m_recency.begin(), m_recency, found->second.recency);
        return {ColdResult::VERIFIED_CACHED, body};
    }
    m_recency.push_front(cache_key);
    try {
        m_entries.emplace(cache_key, Entry{path, m_recency.begin()});
    } catch (...) {
        m_recency.pop_front();
        throw;
    }
    if (m_entries.size() > m_limit) {
        m_entries.erase(m_recency.back());
        m_recency.pop_back();
    }
    return {ColdResult::VERIFIED_CACHED, body};
}

Expansion WarmPathCache::Expand(const EpochScope& scope, uint16_t slot,
                                Span<const Byte> digest, Span<const Byte> body)
{
    if (!NonEmpty(scope) || slot >= AUTHORIZED_SLOTS || digest.size() != 32 || body.size() != BODY_BYTES) {
        return {WarmResult::INVALID, {}};
    }
    const CacheKey cache_key{scope, slot};
    Path path;
    {
        const std::lock_guard lock{m_mutex};
        const auto found{m_entries.find(cache_key)};
        if (found == m_entries.end()) return {WarmResult::NEED_FULL_PROOF, {}};
        path = found->second.path;
    }
    FullProof full;
    full[0] = EPOCH_LEAF_HEIGHT;
    full[COUNTER_OFFSET] = static_cast<Byte>(slot);
    std::copy_n(body.begin(), RANDOMIZER_BYTES, full.begin() + 1);
    std::copy_n(body.begin() + RANDOMIZER_BYTES, WOTS_BYTES, full.begin() + WOTS_OFFSET);
    std::copy(path.begin(), path.end(), full.begin() + PATH_OFFSET);

    if (!shrincs_dev::VerifyScheduledShare(scope.key, digest, full, slot)) {
        return {WarmResult::INVALID, {}};
    }
    {
        const std::lock_guard lock{m_mutex};
        const auto found{m_entries.find(cache_key)};
        if (found != m_entries.end() && path == found->second.path) {
            m_recency.splice(m_recency.begin(), m_recency, found->second.recency);
        }
    }
    return {WarmResult::VERIFIED, std::move(full)};
}

size_t WarmPathCache::Size() const
{
    const std::lock_guard lock{m_mutex};
    return m_entries.size();
}

void WarmPathCache::Clear()
{
    const std::lock_guard lock{m_mutex};
    m_entries.clear();
    m_recency.clear();
}

} // namespace llmq::pq::compact_shrincs
