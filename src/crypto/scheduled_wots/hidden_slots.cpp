// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/scheduled_wots/hidden_slots.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <crypto/sha256_wots.h>
#include <crypto/slhdsa/secure.h>

#include <algorithm>
#include <span>

namespace scheduled_wots::hidden {
namespace {

using Short = sha256_wots::Node;
using sha256_wots::Chains;
using sha256_wots::Operation;
using sha256_wots::RunChains;
constexpr std::size_t WOTS_OFFSET{Short{}.size()};
constexpr std::size_t PUBLIC_SEED_OFFSET{WOTS_OFFSET + sizeof(Chains)};
constexpr uint32_t PAIR_LEAVES{TREE_LEAVES / 2};
static_assert(PUBLIC_SEED_OFFSET + Short{}.size() == Body{}.size());
static_assert(TREE_LEAVES == 256);
static_assert(PAIR_COUNT == 118);

// Each operation starts with the fixed profile string (no NUL) and one tag.
// All integers below are encoded as four-byte little endian words, except
// purpose, which is one byte. All other fields have fixed widths.
enum class Tag : uint8_t {
    SECRET_SEED = 1, PUBLIC_SEED = 2, RANDOMIZER_KEY = 3,
    RANDOMIZER = 4, DIGEST = 5, SLOT = 6, PADDING = 7, PAIR = 8, NODE = 9,
};

class Transcript final {
public:
    explicit Transcript(Tag tag) noexcept { Begin(tag); }

    template <std::size_t N>
    Transcript(Tag tag, const std::array<uint8_t, N>& key) noexcept
    {
        static_assert(N == 16 || N == 32);
        std::array<uint8_t, 64> pad{};
        std::copy(key.begin(), key.end(), pad.begin());
        for (uint8_t& byte : pad) byte ^= 0x36;
        m_state.Write(pad.data(), pad.size());
        for (uint8_t& byte : pad) byte ^= 0x36 ^ 0x5c;
        m_outer.Write(pad.data(), pad.size());
        syscoin_slhdsa_secure_zero(pad.data(), pad.size());
        m_hmac = true;
        Begin(tag);
    }
    ~Transcript()
    {
        syscoin_slhdsa_secure_zero(&m_state, sizeof(m_state));
        syscoin_slhdsa_secure_zero(&m_outer, sizeof(m_outer));
    }
    Transcript(const Transcript&) = delete;
    Transcript& operator=(const Transcript&) = delete;

    void Bytes(std::span<const uint8_t> bytes) noexcept
    {
        m_state.Write(bytes.data(), bytes.size());
    }
    void Byte(uint8_t value) noexcept { m_state.Write(&value, 1); }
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
    void Finish(std::span<uint8_t> result) noexcept
    {
        Hash digest;
        m_state.Finalize(digest.data());
        if (m_hmac) m_outer.Write(digest.data(), digest.size()).Finalize(digest.data());
        std::copy_n(digest.begin(), result.size(), result.begin());
        syscoin_slhdsa_secure_zero(digest.data(), digest.size());
    }
    Hash FinishHash() noexcept
    {
        Hash result;
        Finish(result);
        return result;
    }

private:
    void Begin(Tag tag) noexcept
    {
        Bytes(std::span{reinterpret_cast<const uint8_t*>(PROFILE), sizeof(PROFILE) - 1});
        Byte(static_cast<uint8_t>(tag));
    }

    CSHA256 m_state, m_outer;
    bool m_hmac{false};
};

struct SlotSeeds final {
    Short secret, pub, randomizer_key;
    ~SlotSeeds() { syscoin_slhdsa_secure_zero(this, sizeof(*this)); }
};

void DeriveSeed(Tag tag, const Hash& master, const Context& context, uint32_t slot, Short& out) noexcept
{
    Transcript kdf{tag, master};
    kdf.Slot(context, slot);
    kdf.Finish(out);
}

struct ChainSecrets final {
    Chains chains;
    ~ChainSecrets() { syscoin_slhdsa_secure_zero(chains.data(), sizeof(chains)); }
};

// Fixed layer and tree address are zero: seed derivation binds the full epoch,
// and keypair binds the slot. FIPS 205 compressed ADRS types for WOTS are
// 0 (chain), 1 (endpoint compression) and 5 (initial secret derivation).
CSHA256 SeedPrefix(std::span<const uint8_t, 16> seed) noexcept
{
    const std::array<uint8_t, 48> zeroes{};
    CSHA256 prefix;
    prefix.Write(seed.data(), seed.size()).Write(zeroes.data(), zeroes.size());
    return prefix;
}

void DeriveWotsSecrets(Chains& values, const Short& secret, const Short& pub, uint32_t slot) noexcept
{
    const CSHA256 prefix{SeedPrefix(pub)};
    for (std::size_t i{0}; i < values.size(); ++i) {
        const auto addr{sha256_wots::Addr(0, 0, 5, slot, i)};
        auto hash{prefix};
        Hash digest;
        hash.Write(addr.data(), addr.size()).Write(secret.data(), secret.size()).Finalize(digest.data());
        std::copy_n(digest.begin(), values[i].size(), values[i].begin());
        syscoin_slhdsa_secure_zero(&hash, sizeof(hash));
        syscoin_slhdsa_secure_zero(digest.data(), digest.size());
    }
}

Short CompressEndpoints(std::span<const uint8_t, 16> pub, uint32_t slot, const Chains& chains) noexcept
{
    return sha256_wots::Compress(SeedPrefix(pub), sha256_wots::Addr(0, 0, 1, slot), chains);
}

Short RecoverPublicKey(const Short& secret, const Short& pub, uint32_t slot) noexcept
{
    ChainSecrets values;
    DeriveWotsSecrets(values.chains, secret, pub, slot);
    sha256_wots::DigitsArray digits;
    digits.fill(sha256_wots::CHAIN_END);
    RunChains<Operation::SIGN>(SeedPrefix(pub), values.chains, 0, 0, 0, slot, digits);
    return CompressEndpoints(pub, slot, values.chains);
}

Hash Commitment(const Context& context, uint32_t slot, std::span<const uint8_t, 16> pub,
                const Short& verification_value) noexcept
{
    Transcript leaf{Tag::SLOT};
    leaf.Slot(context, slot);
    leaf.Bytes(pub);
    leaf.Bytes(verification_value);
    return leaf.FinishHash();
}

Short MessageDigest(const Context& context, uint32_t slot, const Hash& root,
                    std::span<const uint8_t, 16> pub, std::span<const uint8_t, 16> randomizer,
                    const Hash& message) noexcept
{
    Transcript transcript{Tag::DIGEST};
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
    Transcript node{Tag::NODE};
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
    Transcript leaf{Tag::PADDING};
    leaf.Slot(context, slot);
    return leaf.FinishHash();
}

Hash PairRoot(const Context& context, uint32_t pair_index, const Hash& left, const Hash& right) noexcept
{
    Transcript pair{Tag::PAIR};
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
    const Short verification_value{RecoverPublicKey(seeds.secret, seeds.pub, slot)};
    return Commitment(context, slot, seeds.pub, verification_value);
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
    Transcript prf{Tag::RANDOMIZER, seeds.randomizer_key};
    prf.Bytes(outer_root);
    prf.Slot(context, slot);
    prf.Bytes(seeds.pub);
    prf.Bytes(message);
    prf.Finish(randomizer);
    const Short digest{MessageDigest(context, slot, outer_root, seeds.pub, randomizer, message)};
    ChainSecrets values;
    DeriveWotsSecrets(values.chains, seeds.secret, seeds.pub, slot);
    RunChains<Operation::SIGN>(SeedPrefix(seeds.pub), values.chains, 0, 0, 0, slot, sha256_wots::CheckedDigits(digest));
    for (std::size_t i{0}; i < values.chains.size(); ++i) {
        std::copy(values.chains[i].begin(), values.chains[i].end(),
                  signature.begin() + WOTS_OFFSET + 16 * i);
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
    Chains chains;
    for (std::size_t i{0}; i < chains.size(); ++i) {
        std::copy_n(body.begin() + WOTS_OFFSET + 16 * i, 16, chains[i].begin());
    }
    RunChains<Operation::VERIFY>(SeedPrefix(pub), chains, 0, 0, 0, slot, sha256_wots::CheckedDigits(digest));
    return Commitment(context, slot, pub, CompressEndpoints(pub, slot, chains));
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
