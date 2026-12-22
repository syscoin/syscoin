// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#include <crypto/shrincs_dev.h>

#include <crypto/common.h>
#include <crypto/sha256.h>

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
using Address = std::array<Byte, 22>;

constexpr unsigned WOTS_C_HASH{16}, WOTS_C_PK{17}, FXMSS_TREE{18}, WOTS_C_GRIND{22};
constexpr unsigned WOTS_HASH{0}, WOTS_PK{1}, XMSS_TREE{2}, FORS_TREE{3}, FORS_ROOTS{4};

Address Addr(Byte layer, uint64_t tree, Byte type, uint32_t key = 0, uint32_t height = 0, uint32_t index = 0)
{
    Address out{};
    out[0] = layer;
    WriteBE64(out.data() + 1, tree);
    out[9] = type;
    WriteBE32(out.data() + 10, key);
    WriteBE32(out.data() + 14, height);
    WriteBE32(out.data() + 18, index);
    return out;
}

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
    constexpr size_t block_size{64};
    constexpr size_t node_offset{std::tuple_size_v<Address>};
    constexpr size_t suffix_size{node_offset + std::tuple_size_v<Node>};
    static_assert(suffix_size < 56);
    constexpr unsigned chain_end{15};
    constexpr size_t no_chain{35};
    assert(digits.size() <= no_chain);

    CSHA256 tips{seed};
    const auto pk_addr{Addr(layer, tree, public_type, key)};
    tips.Write(pk_addr.data(), pk_addr.size());
    std::array<Node, no_chain> recovered;
    std::array<Byte, 2 * block_size> blocks{};
    const auto init_padding = [&](size_t lane) {
        auto* block = blocks.data() + lane * block_size;
        block[suffix_size] = 0x80;
        WriteBE64(block + 56, (block_size + suffix_size) * 8);
    };
    init_padding(0);
    init_padding(1);
    struct Lane {
        size_t chain{no_chain};
        unsigned step{chain_end};
    } lanes[2];
    size_t next{0};
    const auto fill = [&](size_t lane) {
        auto* block = blocks.data() + lane * block_size;
        while (next < digits.size()) {
            const size_t i = next++;
            if (digits[i] == chain_end) {
                std::copy_n(sig.begin() + 16 * i, 16, recovered[i].begin());
                continue;
            }
            const auto address = Addr(layer, tree, chain_type, key, i, digits[i]);
            std::copy(address.begin(), address.end(), block);
            std::copy_n(sig.begin() + 16 * i, 16, block + node_offset);
            lanes[lane] = {i, digits[i]};
            return;
        }
        lanes[lane].chain = no_chain;
        lanes[lane].step = chain_end;
    };
    const auto advance = [&](size_t lane, const Byte* digest) {
        auto* block = blocks.data() + lane * block_size;
        auto& item = lanes[lane];
        if (++item.step == chain_end) {
            std::copy_n(digest, 16, recovered[item.chain].begin());
            fill(lane);
        } else {
            block[node_offset - 1] = item.step; // Low byte of the WOTS hash step.
            std::copy_n(digest, 16, block + node_offset);
        }
    };
    fill(0);
    if (CSHA256::HasPaddedBlocks2Acceleration()) {
        fill(1);
        while (lanes[0].chain != no_chain && lanes[1].chain != no_chain) {
            std::array<Byte, 2 * CSHA256::OUTPUT_SIZE> digests;
            seed.FinalizePaddedBlocks2(digests.data(), blocks.data());
            advance(0, digests.data());
            advance(1, digests.data() + CSHA256::OUTPUT_SIZE);
        }
    }
    for (size_t lane = 0; lane != 2; ++lane) {
        while (lanes[lane].chain != no_chain) {
            Digest digest;
            seed.FinalizePaddedBlock(digest.data(), blocks.data() + lane * block_size);
            advance(lane, digest.data());
        }
    }
    // Lane completion order is unrelated to the WOTS public-key order.
    for (size_t i = 0; i < digits.size(); ++i) tips.Write(recovered[i].data(), recovered[i].size());
    return Truncate(Hash(tips, {}));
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
        const auto msg_digits{Digits(node)};
        const unsigned checksum{480U - std::accumulate(msg_digits.begin(), msg_digits.end(), 0U)};
        std::array<Byte, 35> digits;
        std::copy(msg_digits.begin(), msg_digits.end(), digits.begin());
        digits[32] = checksum >> 8;
        digits[33] = (checksum >> 4) & 15;
        digits[34] = checksum & 15;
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
    return signature.size() == STATELESS_SIGNATURE_BYTES && signature.front() == 255;
}

size_t SignatureSize(uint8_t header)
{
    if (header == 255) return STATELESS_SIGNATURE_BYTES;
    const unsigned depth{255U - header};
    return 17 + (std::min(depth, 64U) + 7) / 8 + 514 + 16 * depth;
}

bool HasValidSignatureSize(Bytes signature)
{
    return !signature.empty() && signature.size() == SignatureSize(signature.front());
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
    return Verify("SYS_P2MR_SHRINCS_PAYMENT_SPEND_V1", key, digest, signature);
}
bool VerifyOwner(Bytes key, Bytes digest, Bytes signature)
{
    return Verify("SYS_SENTRY_SHRINCS_OWNER_V1", key, digest, signature);
}
bool VerifyOwnerSpend(Bytes key, Bytes digest, Bytes signature)
{
    return Verify("SYS_P2MR_SHRINCS_OWNER_SPEND_V1", key, digest, signature);
}

bool VerifyStatelessOperator(Bytes key, Bytes digest, Bytes signature)
{
    return HasStatelessSignatureEncoding(signature) && Verify("SYS_SENTRY_SHRINCS_OPERATOR_V1", key, digest, signature);
}

bool VerifyFundingVote(Bytes key, Bytes digest, Bytes signature)
{
    return HasStatelessSignatureEncoding(signature) && Verify("SYS_SENTRY_SHRINCS_FUNDING_VOTE_V1", key, digest, signature);
}

bool VerifyVotingSpend(Bytes key, Bytes digest, Bytes signature)
{
    return HasStatelessSignatureEncoding(signature) && Verify("SYS_P2MR_SHRINCS_VOTING_SPEND_V1", key, digest, signature);
}

bool VerifyColdCollateralSpend(Bytes key, Bytes digest, Bytes signature)
{
    return HasStatelessSignatureEncoding(signature) && Verify("SYS_P2MR_SHRINCS_COLD_COLLATERAL_V1", key, digest, signature);
}
bool VerifyScheduledShare(Bytes key, Bytes digest, Bytes signature, uint16_t expected_slot)
{
    return ScheduledShareSlot(signature) == expected_slot &&
           Verify("SYS_SENTRY_SHRINCS_SCHEDULED_V1", key, digest, signature);
}
} // namespace shrincs_dev
