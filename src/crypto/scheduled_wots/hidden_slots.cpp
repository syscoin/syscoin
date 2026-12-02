// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/scheduled_wots/hidden_slots.h>
#include <crypto/scheduled_wots/wots_simd.h>
#include <crypto/slhdsa/secure.h>
#include <crypto/slhdsa/vendor/sha3_api.h>
#include <crypto/slhdsa/vendor/slh_wots_internal.h>

#include <algorithm>
#include <span>

namespace scheduled_wots::hidden {
namespace {

using Short = std::array<uint8_t, SYSCOIN_SLH_WOTS_N>;
constexpr std::size_t WOTS_OFFSET{SYSCOIN_SLH_WOTS_N};
constexpr std::size_t PUBLIC_SEED_OFFSET{WOTS_OFFSET + SYSCOIN_SLH_WOTS_SIGNATURE_SIZE};
constexpr uint32_t PAIR_LEAVES{TREE_LEAVES / 2};
static_assert(PUBLIC_SEED_OFFSET + SYSCOIN_SLH_WOTS_N == Body{}.size());
static_assert(TREE_LEAVES == SYSCOIN_SLH_WOTS_TREE_LEAVES);
static_assert(PAIR_COUNT == 118);

// Each operation starts with the fixed profile string (no NUL) and one tag.
// All integers below are encoded as four-byte little endian words, except
// purpose, which is one byte. All other fields have fixed widths.
enum class Tag : uint8_t {
    SECRET_SEED = 1, PUBLIC_SEED = 2, RANDOMIZER_KEY = 3,
    RANDOMIZER = 4, DIGEST = 5, SLOT = 6, PADDING = 7, PAIR = 8, NODE = 9,
};

class Xof final {
public:
    explicit Xof(Tag tag) noexcept
    {
        shake256_init(&m_state);
        shake_update(&m_state, PROFILE, sizeof(PROFILE) - 1);
        Byte(static_cast<uint8_t>(tag));
    }
    ~Xof() { syscoin_slhdsa_secure_zero(&m_state, sizeof(m_state)); }
    Xof(const Xof&) = delete;
    Xof& operator=(const Xof&) = delete;

    void Bytes(std::span<const uint8_t> bytes) noexcept
    {
        shake_update(&m_state, bytes.data(), bytes.size());
    }
    void Byte(uint8_t value) noexcept { shake_update(&m_state, &value, 1); }
    void Word(uint32_t value) noexcept
    {
        const std::array<uint8_t, 4> bytes{
            uint8_t(value), uint8_t(value >> 8), uint8_t(value >> 16), uint8_t(value >> 24)};
        Bytes(bytes);
    }
    void Epoch(const Context& context) noexcept
    {
        Bytes(context.genesis);
        Bytes(context.operator_id);
        Bytes(context.tree_id);
        Word(context.generation);
        Word(context.epoch);
    }
    void Slot(const Context& context, uint32_t slot) noexcept
    {
        Epoch(context);
        Word(slot);
        // The pair spanning slots 230 and 231 carries two different purposes.
        Byte(slot < CHAINLOCK_SLOTS ? 1 : (slot < AUTHORIZED_SLOTS ? 2 : 3));
    }
    void Finish(std::span<uint8_t> result) noexcept { shake_out(&m_state, result.data(), result.size()); }
    Hash FinishHash() noexcept
    {
        Hash result;
        Finish(result);
        return result;
    }

private:
    sha3_var_t m_state{};
};

struct SlotSeeds final {
    Short secret, pub, randomizer_key;
    ~SlotSeeds() { syscoin_slhdsa_secure_zero(this, sizeof(*this)); }
};

void DeriveSeed(Tag tag, const Hash& master, const Context& context, uint32_t slot, Short& out) noexcept
{
    Xof kdf{tag};
    kdf.Bytes(master);
    kdf.Slot(context, slot);
    kdf.Finish(out);
}

Hash Commitment(const Context& context, uint32_t slot, std::span<const uint8_t, 16> pub,
                const Short& verification_value) noexcept
{
    Xof leaf{Tag::SLOT};
    leaf.Slot(context, slot);
    leaf.Bytes(pub);
    leaf.Bytes(verification_value);
    return leaf.FinishHash();
}

Short MessageDigest(const Context& context, uint32_t slot, const Hash& root,
                    std::span<const uint8_t, 16> pub, std::span<const uint8_t, 16> randomizer,
                    const Hash& message) noexcept
{
    Xof transcript{Tag::DIGEST};
    transcript.Bytes(root);
    transcript.Slot(context, slot);
    transcript.Bytes(pub);
    transcript.Bytes(randomizer);
    transcript.Bytes(message);
    Short digest;
    transcript.Finish(digest);
    return digest;
}

Hash Parent(const Context& context, uint32_t height, uint32_t index,
            const Hash& left, const Hash& right) noexcept
{
    if (height == 1) return PairRoot(context, index, left, right);
    Xof node{Tag::NODE};
    node.Epoch(context);
    node.Word(height);
    node.Word(index);
    node.Bytes(left);
    node.Bytes(right);
    return node.FinishHash();
}

Hash PaddingSubtree(const Context& context, uint32_t height, uint32_t index) noexcept
{
    if (height == 0) return PaddingLeaf(context, index);
    return Parent(context, height, index, PaddingSubtree(context, height - 1, 2 * index),
                  PaddingSubtree(context, height - 1, 2 * index + 1));
}

} // namespace

Hash PaddingLeaf(const Context& context, uint32_t slot) noexcept
{
    Xof leaf{Tag::PADDING};
    leaf.Slot(context, slot);
    return leaf.FinishHash();
}

Hash PairRoot(const Context& context, uint32_t pair_index, const Hash& left, const Hash& right) noexcept
{
    Xof pair{Tag::PAIR};
    pair.Epoch(context);
    pair.Word(pair_index);
    pair.Bytes(left);
    pair.Bytes(right);
    return pair.FinishHash();
}

std::optional<Hash> PublicLeaf(const Hash& master, const Context& context, uint32_t slot) noexcept
{
    if (slot >= AUTHORIZED_SLOTS) return std::nullopt;
    SlotSeeds seeds{};
    DeriveSeed(Tag::SECRET_SEED, master, context, slot, seeds.secret);
    DeriveSeed(Tag::PUBLIC_SEED, master, context, slot, seeds.pub);
    Short verification_value{};
    const bool valid{syscoin_slhdsa_vendor_wots_128s_pkgen(
        verification_value.data(), seeds.secret.data(), seeds.pub.data(), slot) == 1};
    std::optional<Hash> leaf;
    if (valid) leaf = Commitment(context, slot, seeds.pub, verification_value);
    syscoin_slhdsa_secure_zero(verification_value.data(), verification_value.size());
    return leaf;
}

PairTree PairTree::Build(const Context& context, const PairRoots& pairs) noexcept
{
    PairTree result;
    auto leaves{std::span{result.m_nodes}.last<PAIR_LEAVES>()};
    std::copy(pairs.begin(), pairs.end(), leaves.begin());
    for (uint32_t pair{PAIR_COUNT}; pair < PAIR_LEAVES; ++pair) {
        leaves[pair] = PairRoot(context, pair, PaddingLeaf(context, 2 * pair),
                                PaddingLeaf(context, 2 * pair + 1));
    }
    // Heap layout: each level starts at (width - 1).
    for (uint32_t height{2}; height <= TREE_HEIGHT; ++height) {
        const uint32_t width{static_cast<uint32_t>(TREE_LEAVES) >> height};
        for (uint32_t index{0}; index < width; ++index) {
            const uint32_t parent{width - 1 + index};
            result.m_nodes[parent] = Parent(context, height, index,
                result.m_nodes[parent * 2 + 1], result.m_nodes[parent * 2 + 2]);
        }
    }
    return result;
}

std::optional<Hash> PairTree::Pair(uint32_t pair_index) const noexcept
{
    if (pair_index >= PAIR_COUNT) return std::nullopt;
    return m_nodes[PAIR_LEAVES - 1 + pair_index];
}

std::optional<UpperPath> PairTree::Path(uint32_t pair_index) const noexcept
{
    if (pair_index >= PAIR_COUNT) return std::nullopt;
    UpperPath path;
    uint32_t width{PAIR_LEAVES};
    for (Hash& sibling : path) {
        sibling = m_nodes[width - 1 + (pair_index ^ 1U)];
        pair_index >>= 1;
        width >>= 1;
    }
    return path;
}

std::optional<EpochTree> EpochTree::Build(const Hash& master, const Context& context) noexcept
{
    EpochTree result;
    for (uint32_t slot{0}; slot < AUTHORIZED_SLOTS; ++slot) {
        const auto leaf{PublicLeaf(master, context, slot)};
        if (!leaf) return std::nullopt;
        result.m_leaves[slot] = *leaf;
    }
    PairRoots pairs;
    // Only the last real slot needs a padding sibling in an exported path.
    result.m_leaves[AUTHORIZED_SLOTS] = PaddingLeaf(context, AUTHORIZED_SLOTS);
    for (uint32_t pair{0}; pair < PAIR_COUNT; ++pair) {
        pairs[pair] = PairRoot(context, pair, result.m_leaves[pair * 2], result.m_leaves[pair * 2 + 1]);
    }
    result.m_pairs = PairTree::Build(context, pairs);
    return result;
}

PairRoots EpochTree::Pairs() const noexcept
{
    PairRoots result;
    std::copy_n(m_pairs.m_nodes.begin() + PAIR_LEAVES - 1, PAIR_COUNT, result.begin());
    return result;
}

std::optional<InnerPath> EpochTree::Path(uint32_t slot) const noexcept
{
    if (slot >= AUTHORIZED_SLOTS) return std::nullopt;
    const auto upper{m_pairs.Path(slot / 2)};
    InnerPath path;
    path.front() = m_leaves[slot ^ 1U];
    std::copy(upper->begin(), upper->end(), path.begin() + 1);
    return path;
}

std::optional<Body> Sign(const Hash& master, const Context& context, uint32_t slot,
                         const Hash& outer_root, const Hash& message) noexcept
{
    if (slot >= AUTHORIZED_SLOTS) return std::nullopt;
    SlotSeeds seeds{};
    DeriveSeed(Tag::SECRET_SEED, master, context, slot, seeds.secret);
    DeriveSeed(Tag::RANDOMIZER_KEY, master, context, slot, seeds.randomizer_key);
    DeriveSeed(Tag::PUBLIC_SEED, master, context, slot, seeds.pub);
    Body signature;
    const auto randomizer{std::span{signature}.first<16>()};
    Xof prf{Tag::RANDOMIZER};
    prf.Bytes(seeds.randomizer_key);
    prf.Bytes(outer_root);
    prf.Slot(context, slot);
    prf.Bytes(seeds.pub);
    prf.Bytes(message);
    prf.Finish(randomizer);
    const Short digest{MessageDigest(context, slot, outer_root, seeds.pub, randomizer, message)};
    if (syscoin_slhdsa_vendor_wots_128s_sign(signature.data() + WOTS_OFFSET, digest.data(),
                                             seeds.secret.data(), seeds.pub.data(), slot) != 1) {
        syscoin_slhdsa_secure_zero(signature.data(), signature.size());
        return std::nullopt;
    }
    std::copy(seeds.pub.begin(), seeds.pub.end(), signature.begin() + PUBLIC_SEED_OFFSET);
    return signature;
}

std::optional<Hash> RecoverLeaf(const Context& context, uint32_t slot, const Hash& outer_root,
                                const Hash& message, const Body& signature) noexcept
{
    if (slot >= AUTHORIZED_SLOTS) return std::nullopt;
    const auto body{std::span{signature}};
    const auto pub{body.last<16>()};
    const Short digest{MessageDigest(context, slot, outer_root, pub, body.first<16>(), message)};
    Short verification_value;
    if (syscoin_slhdsa_vendor_wots_128s_pk_from_sig(verification_value.data(),
            body.data() + WOTS_OFFSET, digest.data(), pub.data(), slot, GetChainFunction(ChainBackend::Auto)) != 1) {
        return std::nullopt;
    }
    return Commitment(context, slot, pub, verification_value);
}

std::optional<Hash> RootFromPath(const Context& context, uint32_t slot,
                                 const Hash& leaf, const InnerPath& path) noexcept
{
    if (slot >= AUTHORIZED_SLOTS) return std::nullopt;
    Hash current{leaf};
    uint32_t index{slot};
    for (uint32_t height{1}; height <= TREE_HEIGHT; ++height) {
        const Hash& sibling{path[height - 1]};
        const uint32_t sibling_index{index ^ 1U};
        if ((sibling_index << (height - 1)) >= AUTHORIZED_SLOTS &&
            sibling != PaddingSubtree(context, height - 1, sibling_index)) return std::nullopt;
        const bool right{(index & 1U) != 0};
        index >>= 1;
        current = Parent(context, height, index, right ? sibling : current, right ? current : sibling);
    }
    return current;
}

} // namespace scheduled_wots::hidden
