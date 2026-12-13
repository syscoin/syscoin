// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see COPYING.
#include <llmq/pq_shrincs_warm_cache.h>
#include <test/data/shrincs_scheduled_share_vector.h>

#include <atomic>
#include <cassert>
#include <string_view>
#include <thread>
#include <vector>
#include <boost/test/unit_test.hpp>

namespace {
namespace warm = llmq::pq::compact_shrincs;
namespace vec = shrincs_scheduled_share_vector;

template <size_t N>
std::array<warm::Byte, N> Bytes(std::string_view hex)
{
    assert(hex.size() == 2 * N);
    const auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    std::array<warm::Byte, N> x;
    for (size_t i = 0; i < N; ++i) x[i] = digit(hex[2 * i]) * 16 + digit(hex[2 * i + 1]);
    return x;
}

const auto KEY{Bytes<48>(vec::KEY)};
const auto DIGEST{Bytes<32>(vec::DIGEST)};
const auto FULL{Bytes<warm::FULL_BYTES>(vec::COMPACT)};

const warm::EpochScope SCOPE{{1}, 0x8004, {2}, {3}, 1, {4}, 860, KEY};
constexpr uint16_t SLOT{234};
} // namespace

BOOST_AUTO_TEST_SUITE(shrincs_warm_cache_tests)

BOOST_AUTO_TEST_CASE(exact_round_trip_and_every_scope_field)
{
    warm::WarmPathCache cache{8};
    const auto body = cache.ObserveFull(SCOPE, SLOT, DIGEST, FULL).body;
    BOOST_REQUIRE(body);
    const auto rebuilt = cache.Expand(SCOPE, SLOT, DIGEST, *body);
    BOOST_CHECK(rebuilt.result == warm::WarmResult::VERIFIED);
    BOOST_REQUIRE(rebuilt.proof);
    BOOST_CHECK(*rebuilt.proof == FULL);

    std::array<warm::EpochScope, 8> change;
    change.fill(SCOPE);
    ++change[0].genesis[0];
    ++change[1].profile;
    ++change[2].registration[0];
    ++change[3].tree_id[0];
    ++change[4].generation;
    ++change[5].outer_root[0];
    ++change[6].epoch;
    ++change[7].key[16]; // Full hybrid key, not just its public seed or compact root.
    for (const auto& wrong : change) {
        const auto result = cache.Expand(wrong, SLOT, DIGEST, *body);
        BOOST_CHECK(result.result == warm::WarmResult::NEED_FULL_PROOF);
        BOOST_CHECK(!result.proof);
    }
    BOOST_CHECK(cache.Expand(SCOPE, SLOT - 1, DIGEST, *body).result == warm::WarmResult::NEED_FULL_PROOF);
    BOOST_CHECK(cache.Expand(SCOPE, SLOT + 1, DIGEST, *body).result == warm::WarmResult::INVALID);
    BOOST_CHECK_EQUAL(cache.Size(), size_t{1});
}

BOOST_AUTO_TEST_CASE(tampering_cannot_fill_or_promote_cache)
{
    warm::WarmPathCache cache{2};
    for (size_t i = 0; i < FULL.size(); ++i) {
        auto bad = FULL;
        bad[i] ^= 1;
        BOOST_CHECK(cache.ObserveFull(SCOPE, SLOT, DIGEST, bad).result == warm::ColdResult::INVALID);
    }
    BOOST_REQUIRE_EQUAL(cache.Size(), size_t{0});
    const auto body = cache.ObserveFull(SCOPE, SLOT, DIGEST, FULL).body;
    BOOST_REQUIRE(body);
    auto second = SCOPE;
    ++second.outer_root[0];
    BOOST_REQUIRE(cache.ObserveFull(second, SLOT, DIGEST, FULL).body);

    auto bad_digest = DIGEST;
    bad_digest[0] ^= 1;
    BOOST_CHECK(cache.Expand(SCOPE, SLOT, bad_digest, *body).result == warm::WarmResult::INVALID);
    for (size_t i = 0; i < body->size(); ++i) {
        auto bad = *body;
        bad[i] ^= 1;
        BOOST_CHECK(cache.Expand(SCOPE, SLOT, DIGEST, bad).result == warm::WarmResult::INVALID);
    }
    BOOST_CHECK(cache.Expand(SCOPE, SLOT, DIGEST, Span{*body}.first(1)).result == warm::WarmResult::INVALID);
    BOOST_CHECK(cache.Expand(SCOPE, SLOT, Span{DIGEST}.first(31), *body).result == warm::WarmResult::INVALID);
    auto third = SCOPE;
    ++third.epoch;
    // This tests cache scoping using deliberately synthetic externally supplied
    // scope. In production the signed statement and authenticated epoch key
    // are supplied by the frozen roster, not constructed from peer metadata.
    BOOST_REQUIRE(cache.ObserveFull(third, SLOT, DIGEST, FULL).body);
    BOOST_CHECK_EQUAL(cache.Size(), size_t{2});
    BOOST_CHECK(cache.Expand(SCOPE, SLOT, DIGEST, *body).result == warm::WarmResult::NEED_FULL_PROOF);
    BOOST_CHECK(cache.Expand(second, SLOT, DIGEST, *body).result == warm::WarmResult::VERIFIED);
    cache.Clear();
    BOOST_CHECK_EQUAL(cache.Size(), size_t{0});
    BOOST_CHECK(cache.Expand(second, SLOT, DIGEST, *body).result == warm::WarmResult::NEED_FULL_PROOF);
}

BOOST_AUTO_TEST_CASE(concurrent_clear_eviction_and_exact_proof)
{
    warm::WarmPathCache cache{1};
    const auto body = cache.ObserveFull(SCOPE, SLOT, DIGEST, FULL).body;
    BOOST_REQUIRE(body);
    std::atomic_bool ok{true};
    const auto reload = [&] {
        for (size_t i = 0; i < 128; ++i) {
            cache.Clear();
            auto other = SCOPE;
            other.tree_id[0] += 1 + (i & 1);
            if (!cache.ObserveFull(other, SLOT, DIGEST, FULL).body) ok = false;
            if (!cache.ObserveFull(SCOPE, SLOT, DIGEST, FULL).body) ok = false;
            if (cache.Size() > size_t{1}) ok = false;
        }
    };
    const auto verify = [&] {
        for (size_t i = 0; i < 128; ++i) {
            const auto result = cache.Expand(SCOPE, SLOT, DIGEST, *body);
            if (result.result == warm::WarmResult::VERIFIED) {
                if (result.proof != FULL) ok = false;
            } else if (result.result != warm::WarmResult::NEED_FULL_PROOF ||
                       result.proof) {
                ok = false;
            }
        }
    };
    std::thread t1{reload}, t2{verify}, t3{verify};
    t1.join(); t2.join(); t3.join();
    BOOST_CHECK(ok.load());

    warm::WarmPathCache disabled{0};
    const auto cold = disabled.ObserveFull(SCOPE, SLOT, DIGEST, FULL);
    BOOST_CHECK(cold.result == warm::ColdResult::VERIFIED_FULL_ONLY);
    BOOST_CHECK(!cold.body);
    BOOST_CHECK_EQUAL(disabled.Size(), size_t{0});
    BOOST_CHECK(disabled.Expand(SCOPE, SLOT, DIGEST, *body).result == warm::WarmResult::NEED_FULL_PROOF);
}
BOOST_AUTO_TEST_CASE(valid_hits_promote_and_capacity_is_clamped)
{
    warm::WarmPathCache cache{2};
    auto second = SCOPE;
    ++second.generation;
    auto third = SCOPE;
    ++third.epoch;
    BOOST_REQUIRE(cache.ObserveFull(second, SLOT, DIGEST, FULL).body);
    const auto body = cache.ObserveFull(SCOPE, SLOT, DIGEST, FULL).body;
    BOOST_REQUIRE(body);
    BOOST_CHECK(cache.Expand(second, SLOT, DIGEST, *body).result == warm::WarmResult::VERIFIED);
    BOOST_REQUIRE(cache.ObserveFull(third, SLOT, DIGEST, FULL).body);
    BOOST_CHECK(cache.Expand(SCOPE, SLOT, DIGEST, *body).result == warm::WarmResult::NEED_FULL_PROOF);
    BOOST_CHECK(cache.Expand(second, SLOT, DIGEST, *body).result == warm::WarmResult::VERIFIED);

    warm::WarmPathCache bounded{warm::WarmPathCache::MAX_ENTRIES + 100};
    auto item = SCOPE;
    for (size_t i = 0; i <= warm::WarmPathCache::MAX_ENTRIES; ++i) {
        item.epoch = SCOPE.epoch + i;
        BOOST_REQUIRE(bounded.ObserveFull(item, SLOT, DIGEST, FULL).body);
    }
    BOOST_CHECK_EQUAL(bounded.Size(), warm::WarmPathCache::MAX_ENTRIES);
    BOOST_CHECK(bounded.Expand(SCOPE, SLOT, DIGEST, *body).result == warm::WarmResult::NEED_FULL_PROOF);
    BOOST_CHECK(bounded.Expand(item, SLOT, DIGEST, *body).result == warm::WarmResult::VERIFIED);
    BOOST_CHECK(bounded.Expand({}, SLOT, DIGEST, *body).result == warm::WarmResult::INVALID);
}
BOOST_AUTO_TEST_SUITE_END()
