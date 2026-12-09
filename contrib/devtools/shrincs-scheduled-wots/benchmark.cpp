// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see COPYING.
#include <crypto/scheduled_wots/hidden_slots.h>
#include <crypto/scheduled_wots/hidden_slots_sha256.h>
#include <crypto/scheduled_wots/wots_simd.h>
#include <crypto/sha256.h>
#include <llmq/pq_child_key_tree.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>

namespace old = scheduled_wots::hidden;
namespace candidate = scheduled_wots::hidden_sha256;
namespace wire = llmq::pq;
using Digest32 = old::Hash;
using Clock = std::chrono::steady_clock;
using OuterPath = std::array<uint256, wire::CHILD_KEY_TREE_DEPTH>;
constexpr uint32_t FIRST_EPOCH{576};
constexpr uint32_t EPOCH{860};

Digest32 Filled(uint8_t value)
{
    Digest32 out;
    out.fill(value);
    return out;
}

std::string Hex(const Digest32& hash)
{
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (const uint8_t byte : hash) out << std::setw(2) << static_cast<unsigned>(byte);
    return out.str();
}

Digest32 HashBytes(const uint256& value)
{
    Digest32 bytes;
    std::copy(value.begin(), value.end(), bytes.begin());
    return bytes;
}

OuterPath SyntheticSiblings()
{
    OuterPath path;
    for (uint8_t i{0}; i < path.size(); ++i) {
        const Digest32 sibling{Filled(0x70 + i)};
        path[i] = uint256{Span{sibling}};
    }
    return path;
}

template <typename Context>
wire::ChildKeyTreeConfig Config(const Context& context, uint16_t profile)
{
    return {uint256{Span{context.genesis}}, uint256{Span{context.tree_id}},
            context.generation, FIRST_EPOCH, wire::CHILD_KEY_TREE_DEPTH, profile};
}

// Use the same consensus outer hash functions and metadata serialization for
// both paths. The prototype's profile is intentionally not admitted by the
// chain's ChildKeyTreeConfig::IsValid()/VerifyChildKeyTreePath() dispatch.
uint256 OuterRoot(const wire::ChildKeyTreeConfig& config, const Digest32& leaf,
                  const OuterPath& path)
{
    auto value{wire::GetChildKeyTreeLeafHash(config, EPOCH, leaf)};
    uint32_t offset{EPOCH - config.first_epoch};
    for (uint16_t i{0}; i < path.size(); ++i, offset >>= 1) {
        value = offset & 1U ? wire::GetChildKeyTreeNodeHash(config, i + 1, path[i], value)
                            : wire::GetChildKeyTreeNodeHash(config, i + 1, value, path[i]);
    }
    return value;
}

template <typename Fn>
double Sample(Fn fn, unsigned repetitions)
{
    const auto start{Clock::now()};
    for (unsigned i{0}; i < repetitions; ++i) fn();
    return std::chrono::duration<double, std::micro>{Clock::now() - start}.count() / repetitions;
}

template <typename A, typename B, typename C>
void Compare(const char* label, unsigned repeats, A a, B b, C c)
{
    std::array<std::array<double, 9>, 3> samples;
    for (size_t i{0}; i < 9; ++i) {
        for (size_t j{0}; j < 3; ++j) {
            const auto mode{(i + j) % 3};
            if (mode == 0) samples[0][i] = Sample(a, repeats);
            if (mode == 1) samples[1][i] = Sample(b, repeats);
            if (mode == 2) samples[2][i] = Sample(c, repeats);
        }
    }
    std::cout << label;
    for (auto& measurements : samples) {
        std::sort(measurements.begin(), measurements.end());
        std::cout << " " << std::fixed << std::setprecision(2) << measurements[4];
    }
    std::cout << " us (SHAKE auto / SHA256 scalar / SHA256 auto)\n";
}

int main(int argc, char** argv)
{
    const bool disable_sha = argc == 2 && std::string{argv[1]} == "--no-shani";
    const auto impl{SHA256AutoDetect(disable_sha ? sha256_implementation::STANDARD
                                                : sha256_implementation::USE_ALL)};
    const auto baseline{scheduled_wots::GetChainFunction(scheduled_wots::ChainBackend::Auto)};
    const char* shake = !baseline ? "scalar" :
        baseline == scheduled_wots::GetChainFunction(scheduled_wots::ChainBackend::AVX512) ? "AVX512" : "AVX2";
    std::cout << "SHA256 backend: " << impl << "; SHAKE WOTS cold-verifier backend: " << shake << "\n";

    const auto master{Filled(0x11)}, msg{Filled(0x66)};
    const old::Context orig{Filled(0x22), Filled(0x33), Filled(0x44), 7, EPOCH};
    const candidate::Context next{orig.genesis, orig.operator_id, orig.tree_id, orig.generation, orig.epoch};
    const auto config_old{Config(orig, old::PROFILE_ID)};
    const auto config_next{Config(next, candidate::PROFILE_ID)};
    assert(config_old.IsValid() && !config_next.IsValid());
    const auto old_tree{old::EpochTree::Build(master, orig)};
    const auto new_tree{candidate::EpochTree::Build(master, next)};
    const auto slow_tree{candidate::EpochTree::Build(master, next, candidate::Backend::Scalar)};
    assert(old_tree && new_tree && slow_tree && new_tree->Pairs() == slow_tree->Pairs());
    assert(new_tree->Root() == slow_tree->Root());
    assert(old_tree->Root() != new_tree->Root());
    assert(Hex(new_tree->Root()) == "4a92720fd6e4d52b91b2b28341dd137a37fc0d343e0086b734e50b62f424fa20");
    assert(Hex(*candidate::PublicLeaf(master, next, 234)) ==
           "ab8e0f58d8e58300b5f279fc2fec7b0bfb0cbe4f5857b13a7c78befd1941ca08");
    auto vector{candidate::Sign(master, next, 233, Filled(0x55), msg)};
    Digest32 vector_hash;
    CSHA256().Write(vector->data(), vector->size()).Finalize(vector_hash.data());
    assert(Hex(vector_hash) == "c4746ce59d77ef4828836801e5f9dff47b581f840a93c82133592c350e7bcf2b");

    // Isolated reconstruction only, not production cache or roster admission.
    const auto descriptor{new_tree->Pairs()};
    const auto pair_tree{candidate::PairTree::Build(next, descriptor)};
    assert(pair_tree.Root() == new_tree->Root());
    for (size_t i{0}; i < descriptor.size(); ++i) {
        auto bad_descriptor{descriptor};
        bad_descriptor[i][0] ^= 1;
        assert(candidate::PairTree::Build(next, bad_descriptor).Root() != new_tree->Root());
        assert(pair_tree.Pair(i) == descriptor[i]);
    }
    assert(!pair_tree.Pair(candidate::PAIR_COUNT));
    auto wrong_epoch{next};
    ++wrong_epoch.epoch;
    assert(candidate::PairTree::Build(wrong_epoch, descriptor).Root() != new_tree->Root());
    assert(candidate::PairTree::Build(next, old_tree->Pairs()).Root() != new_tree->Root());

    const auto siblings{SyntheticSiblings()};
    const auto old_outer{OuterRoot(config_old, old_tree->Root(), siblings)};
    const auto new_outer{OuterRoot(config_next, new_tree->Root(), siblings)};
    assert(old_outer != new_outer);
    constexpr std::array<uint32_t, 8> slots{0, 1, 42, 112, 216, 230, 231, 234};
    std::array<old::Body, slots.size()> old_bodies;
    std::array<candidate::Body, slots.size()> new_bodies;
    std::array<old::InnerPath, slots.size()> old_paths;
    std::array<candidate::InnerPath, slots.size()> new_paths;
    for (size_t i{0}; i < slots.size(); ++i) {
        const uint32_t slot{slots[i]};
        old_bodies[i] = *old::Sign(master, orig, slot, HashBytes(old_outer), msg);
        new_bodies[i] = *candidate::Sign(master, next, slot, HashBytes(new_outer), msg);
        old_paths[i] = *old_tree->Path(slot);
        new_paths[i] = *new_tree->Path(slot);
        const auto recovered{candidate::RecoverLeaf(next, slot, HashBytes(new_outer), msg, new_bodies[i])};
        assert(recovered && recovered == candidate::PublicLeaf(master, next, slot));
        assert(recovered == candidate::RecoverLeaf(next, slot, HashBytes(new_outer), msg,
             new_bodies[i], candidate::Backend::Scalar));
        assert(candidate::RootFromPath(next, slot, *recovered, new_paths[i]) == new_tree->Root());
        const auto sibling{new_paths[i].front()};
        const auto pair_index{slot / 2};
        const auto left{slot % 2 == 0 ? *recovered : sibling};
        const auto right{slot % 2 == 0 ? sibling : *recovered};
        assert(candidate::PairRoot(next, pair_index, left, right) == pair_tree.Pair(pair_index));
        assert(candidate::PairRoot(next, pair_index, right, left) != pair_tree.Pair(pair_index));
        auto bad_sibling{sibling};
        bad_sibling[0] ^= 1;
        assert(candidate::PairRoot(next, pair_index, slot % 2 == 0 ? *recovered : bad_sibling,
                                   slot % 2 == 0 ? bad_sibling : *recovered) != pair_tree.Pair(pair_index));
        if (slot == 234) assert(sibling == candidate::PaddingLeaf(next, 235));
        const auto upper{pair_tree.Path(pair_index)};
        assert(upper && std::equal(upper->begin(), upper->end(), new_paths[i].begin() + 1));
        assert(!wire::VerifyChildKeyTreePath(config_next, new_outer, EPOCH, new_tree->Root(), siblings));
        candidate::Body old_bytes;
        std::copy(old_bodies[i].begin(), old_bodies[i].end(), old_bytes.begin());
        assert(candidate::RecoverLeaf(next, slot, HashBytes(new_outer), msg, old_bytes) != recovered);
        assert(candidate::RecoverLeaf(next, slot, HashBytes(new_outer), Filled(0x67), new_bodies[i]) != recovered);
    }
    auto bad_path{new_paths.back()};
    bad_path.front()[0] ^= 1;
    assert(!candidate::RootFromPath(next, slots.back(), *candidate::PublicLeaf(master, next, slots.back()), bad_path));
    assert(!candidate::Sign(master, next, 235, HashBytes(new_outer), msg));

    Compare("cold cryptographic shares (8, including inner+16 outer)", 125,
        [&] {
            for (size_t i{0}; i < slots.size(); ++i) {
                const auto leaf{old::RecoverLeaf(orig, slots[i], HashBytes(old_outer), msg, old_bodies[i])};
                const auto root{old::RootFromPath(orig, slots[i], *leaf, old_paths[i])};
                assert(root && wire::VerifyChildKeyTreePath(config_old, old_outer, EPOCH, *root, siblings));
            }
        },
        [&] {
            for (size_t i{0}; i < slots.size(); ++i) {
                const auto leaf{candidate::RecoverLeaf(next, slots[i], HashBytes(new_outer), msg,
                                                       new_bodies[i], candidate::Backend::Scalar)};
                const auto root{candidate::RootFromPath(next, slots[i], *leaf, new_paths[i])};
                assert(root && OuterRoot(config_next, *root, siblings) == new_outer);
            }
        },
        [&] {
            for (size_t i{0}; i < slots.size(); ++i) {
                const auto leaf{candidate::RecoverLeaf(next, slots[i], HashBytes(new_outer), msg, new_bodies[i])};
                const auto root{candidate::RootFromPath(next, slots[i], *leaf, new_paths[i])};
                assert(root && OuterRoot(config_next, *root, siblings) == new_outer);
            }
        });
    Compare("provision one committed epoch tree (235 WOTS slots, 256 leaves)", 1,
            [&] { assert(old::EpochTree::Build(master, orig)->Root() == old_tree->Root()); },
            [&] { assert(candidate::EpochTree::Build(master, next, candidate::Backend::Scalar)->Root() == new_tree->Root()); },
            [&] { assert(candidate::EpochTree::Build(master, next)->Root() == new_tree->Root()); });
}
