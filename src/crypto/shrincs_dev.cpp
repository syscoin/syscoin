// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#include <crypto/shrincs_dev.h>

#include <crypto/common.h>
#include <crypto/sha256.h>
#include <crypto/sha256_wots.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <numeric>

namespace shrincs_dev {
namespace {
using Byte = unsigned char;
using Bytes = Span<const Byte>;
using Node = std::array<Byte, 16>;
using Digest = std::array<Byte, 32>;
using sha256_wots::Addr;
using sha256_wots::Address;

constexpr unsigned WOTS_C_HASH{16}, WOTS_C_PK{17}, FXMSS_TREE{18}, WOTS_C_GRIND{22};
constexpr unsigned WOTS_HASH{0}, WOTS_PK{1}, XMSS_TREE{2}, FORS_TREE{3}, FORS_ROOTS{4};

Digest Hash(CSHA256 hash, std::initializer_list<Bytes> inputs)
{
    Digest result;
    for (const auto part : inputs)
        hash.Write(part.data(), part.size());
    hash.Finalize(result.data());
    return result;
}

Node Truncate(const Digest& digest)
{
    Node node;
    std::copy_n(digest.begin(), node.size(), node.begin());
    return node;
}

Node Parent(const CSHA256& seed, const Address& addr, const Node& node, Bytes sibling, bool right)
{
    if (right) return Truncate(Hash(seed, {addr, sibling, node}));
    return Truncate(Hash(seed, {addr, node, sibling}));
}

Node RecoverWots(const CSHA256& seed, const Bytes sig, Byte layer, uint64_t tree, uint32_t key,
                 Bytes digits, Byte chain_type, Byte public_type)
{
    sha256_wots::Chains chains;
    assert(digits.size() <= chains.size() && sig.size() == digits.size() * Node{}.size());
    for (size_t i = 0; i < digits.size(); ++i) {
        std::copy_n(sig.begin() + i * Node{}.size(), Node{}.size(), chains[i].begin());
    }
    sha256_wots::RunChains<sha256_wots::Operation::VERIFY>(seed, chains, layer, tree, chain_type, key, digits);
    return sha256_wots::Compress(seed, Addr(layer, tree, public_type, key), std::span{chains}.first(digits.size()));
}

std::array<Byte, 32> Digits(const Node& node)
{
    std::array<Byte, 32> digits;
    for (size_t i = 0; i < 16; ++i) {
        digits[2 * i] = node[i] >> 4;
        digits[2 * i + 1] = node[i] & 15;
    }
    return digits;
}

bool Stateful(Bytes pk, Bytes sig, const CSHA256& seed, Bytes message)
{
    const Byte height{sig[0]};
    const unsigned depth{255U - height};
    const unsigned index_bytes{(std::min(depth, 64U) + 7) / 8};

    uint64_t index{0};
    for (Byte byte : sig.subspan(17, index_bytes))
        index = (index << 8) | byte;
    if (depth < 64 && index >= (uint64_t{1} << depth)) return false;
    const auto addr{Addr(height, index, WOTS_C_GRIND)};
    const Bytes leaf{Bytes{addr}.first(9)}, randomizer{sig.subspan(1, 16)}, pk_seed{pk.first(16)};
    const auto inner{Hash({}, {randomizer, pk_seed, pk.last(16), leaf, message})};
    const auto digest{Hash({}, {randomizer, pk_seed, inner, leaf})};
    const auto wots{sig.subspan(17 + index_bytes, 514)};
    const std::array<Byte, 8> pad{};
    const auto digits{Digits(Truncate(Hash(seed, {Bytes{addr}.first(10), digest, pad, wots.first(2)})))};
    if (std::accumulate(digits.begin(), digits.end(), 0) != 240) return false;
    auto node{RecoverWots(seed, wots.subspan(2), height, index, 0, digits, WOTS_C_HASH, WOTS_C_PK)};
    const auto auth{sig.last(depth * 16)};
    for (unsigned level = 0; level < depth; ++level) {
        node = Parent(seed, Addr(height + level + 1, index >> 1, FXMSS_TREE), node, auth.subspan(level * 16, 16), index & 1);
        index >>= 1;
    }
    return std::equal(node.begin(), node.end(), pk.begin() + 32);
}

bool Stateless(Bytes pk, Bytes sig, const CSHA256& seed, Bytes message)
{
    const auto randomizer{sig.subspan(1, 16)}, pk_seed{pk.first(16)}, sl_root{pk.subspan(16, 16)};
    const auto inner{Hash({}, {randomizer, pk_seed, sl_root, message})};
    const std::array<Byte, 4> pad{};
    const auto digest{Hash({}, {randomizer, pk_seed, inner, pad})};
    // The first 130 bits encode ten FORS indices. The hypertree fields
    // begin at the next byte, with independent 36-bit and 9-bit masks.
    uint64_t tree{uint64_t{digest[17] & 15U} << 32 | ReadBE32(digest.data() + 18)};
    unsigned key{ReadBE16(digest.data() + 22) & 511U};
    auto remaining{sig.subspan(17)};
    CSHA256 roots{seed};
    const auto root_addr{Addr(0, tree, FORS_ROOTS, key)};
    roots.Write(root_addr.data(), root_addr.size());
    for (unsigned i = 0; i < 10; ++i) {
        unsigned index{i};
        for (unsigned bit = 13 * i; bit < 13 * (i + 1); ++bit)
            index = (index << 1) | ((digest[bit / 8] >> (7 - bit % 8)) & 1);
        auto node{Truncate(Hash(seed, {Addr(0, tree, FORS_TREE, key, 0, index), remaining.first(16)}))};
        remaining = remaining.subspan(16);
        for (unsigned level = 1; level <= 13; ++level) {
            node = Parent(seed, Addr(0, tree, FORS_TREE, key, level, index >> 1), node, remaining.first(16), index & 1);
            remaining = remaining.subspan(16);
            index >>= 1;
        }
        roots.Write(node.data(), node.size());
    }
    auto node{Truncate(Hash(roots, {}))};
    for (unsigned layer = 0; layer < 5; ++layer) {
        const auto digits{sha256_wots::CheckedDigits(node)};
        node = RecoverWots(seed, remaining.first(560), layer, tree, key, digits, WOTS_HASH, WOTS_PK);
        remaining = remaining.subspan(560);
        for (unsigned level = 1; level <= 9; ++level) {
            node = Parent(seed, Addr(layer, tree, XMSS_TREE, 0, level, key >> 1), node, remaining.first(16), key & 1);
            key >>= 1;
            remaining = remaining.subspan(16);
        }
        key = tree & 511;
        tree >>= 9;
    }
    return std::equal(node.begin(), node.end(), sl_root.begin());
}
} // namespace

bool HasStatelessSignatureEncoding(Bytes signature)
{
    return signature.size() == 5777 && signature.front() == 255;
}

bool HasValidSignatureSize(Bytes signature)
{
    if (signature.empty()) return false;
    if (signature.front() == 255) return HasStatelessSignatureEncoding(signature);
    const unsigned depth{255U - signature.front()};
    return signature.size() == 17 + (std::min(depth, 64U) + 7) / 8 + 514 + 16 * depth;
}

template <size_t N>
static bool Verify(const char (&context)[N], Bytes key, Bytes digest, Bytes signature)
{
    if (key.size() != 48 || digest.size() != 32 || !HasValidSignatureSize(signature)) return false;
    constexpr size_t context_size{N - 1};
    std::array<Byte, 2 + context_size + 16 + 32> message{};
    message[1] = context_size;
    std::copy_n(context, context_size, message.begin() + 2);
    const bool stateless{signature[0] == 255};
    // Each component binds the other component's root.
    std::copy_n(key.begin() + (stateless ? 32 : 16), 16, message.begin() + 2 + context_size);
    std::copy(digest.begin(), digest.end(), message.end() - 32);
    CSHA256 seed;
    const std::array<Byte, 48> padding{};
    seed.Write(key.data(), 16).Write(padding.data(), 48);
    return stateless ? Stateless(key, signature, seed, message) : Stateful(key, signature, seed, message);
}
bool VerifyPayment(Bytes key, Bytes digest, Bytes signature)
{
    return Verify("SYS_P2MR_SHRINCS_DEV", key, digest, signature);
}
bool VerifyOwner(Bytes key, Bytes digest, Bytes signature)
{
    return Verify("SYS_SENTRY_SHRINCS_OWNER_V1", key, digest, signature);
}
bool VerifyOwnerSpend(Bytes key, Bytes digest, Bytes signature)
{
    return Verify("SYS_P2MR_SHRINCS_OWNER_DEV", key, digest, signature);
}

bool VerifyStatelessOperator(Bytes key, Bytes digest, Bytes signature)
{
    return HasStatelessSignatureEncoding(signature) && Verify("SYS_SENTRY_SHRINCS_OPERATOR_V1", key, digest, signature);
}

bool VerifyColdCollateralSpend(Bytes key, Bytes digest, Bytes signature)
{
    return HasStatelessSignatureEncoding(signature) && Verify("SYS_P2MR_SHRINCS_COLD_COLLATERAL_V1", key, digest, signature);
}
bool VerifyScheduledShare(Bytes key, Bytes digest, Bytes signature, uint16_t expected_slot)
{
    if (expected_slot >= SCHEDULED_SHARE_SLOTS || signature.size() != SCHEDULED_SHARE_BYTES ||
        signature[0] != SCHEDULED_SHARE_LEAF_HEIGHT || signature[17] != expected_slot) return false;
    return Verify("SYS_SENTRY_SHRINCS_SCHEDULED_V1", key, digest, signature);
}
} // namespace shrincs_dev
