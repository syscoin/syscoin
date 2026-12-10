// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_CRYPTO_SCHEDULED_WOTS_HIDDEN_SLOTS_SHA256_H
#define SYSCOIN_CRYPTO_SCHEDULED_WOTS_HIDDEN_SLOTS_SHA256_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace scheduled_wots::hidden_sha256 {

inline constexpr char PROFILE[]{"SYS-HIDDEN-SLOT-WOTS-SHA256-OUTER-V1"};
inline constexpr uint16_t PROFILE_ID{0x8003}; // Prototype-only, not an accepted on-chain or wire profile.

enum class Backend { Auto, Scalar };
inline constexpr std::size_t CHAINLOCK_SLOTS{231};
inline constexpr std::size_t AUTHORIZED_SLOTS{235};
inline constexpr std::size_t TREE_HEIGHT{8};
inline constexpr std::size_t TREE_LEAVES{1U << TREE_HEIGHT};
inline constexpr std::size_t PAIR_COUNT{(AUTHORIZED_SLOTS + 1) / 2};

using Hash = std::array<uint8_t, 32>;
struct Body final : std::array<uint8_t, 592> {
    // R[16] || WOTS[560] || slot public seed[16]. This type alone is not
    // a wire parser, and the candidate has no production verifier dispatch.
};
static_assert(sizeof(Body) == 592);
using InnerPath = std::array<Hash, TREE_HEIGHT>;
using UpperPath = std::array<Hash, TREE_HEIGHT - 1>;
using PairRoots = std::array<Hash, PAIR_COUNT>;

/** tree_id identifies this precomputed schedule independently of its outer root. */
struct Context {
    Hash genesis;
    Hash operator_id;
    Hash tree_id;
    uint32_t generation;
    uint32_t epoch;
    friend bool operator==(const Context&, const Context&) = default;
};

[[nodiscard]] Hash PaddingLeaf(const Context& context, uint32_t slot) noexcept;
[[nodiscard]] Hash PairRoot(const Context& context, uint32_t pair_index,
                            const Hash& left, const Hash& right) noexcept;
/** Derive the public slot commitment for checking the intended frozen tree
 * before reserving the slot. Neither the public seed nor the verification
 * value is returned before signing. */
[[nodiscard]] std::optional<Hash> PublicLeaf(const Hash& master, const Context& context,
                                             uint32_t slot, Backend backend = Backend::Auto) noexcept;

/** Public descriptor reconstruction. The caller must authenticate Root() under
 * the frozen outer root before using any supplied pair commitments. */
class PairTree final {
public:
    [[nodiscard]] static PairTree Build(const Context& context, const PairRoots& pairs) noexcept;
    [[nodiscard]] const Hash& Root() const noexcept { return m_nodes.front(); }
    [[nodiscard]] std::optional<Hash> Pair(uint32_t pair_index) const noexcept;
    [[nodiscard]] std::optional<UpperPath> Path(uint32_t pair_index) const noexcept;

private:
    friend class EpochTree;
    PairTree() = default;
    std::array<Hash, TREE_LEAVES - 1> m_nodes{};
};

/** Epoch commitment and authentication paths. No signing material is retained. */
class EpochTree final {
public:
    [[nodiscard]] static std::optional<EpochTree> Build(const Hash& master, const Context& context,
                                                         Backend backend = Backend::Auto) noexcept;
    [[nodiscard]] const Hash& Root() const noexcept { return m_pairs.Root(); }
    [[nodiscard]] PairRoots Pairs() const noexcept;
    [[nodiscard]] std::optional<InnerPath> Path(uint32_t slot) const noexcept;

private:
    EpochTree() = default;
    PairTree m_pairs;
    std::array<Hash, TREE_LEAVES> m_leaves{};
};

/** Low-level signing primitive: the caller must have reserved this physical
 * one-time slot for this exact signing context and complete application message. */
[[nodiscard]] std::optional<Body> Sign(const Hash& master, const Context& context,
                                      uint32_t slot, const Hash& outer_root, const Hash& message) noexcept;

/** Recover the candidate leaf for a supplied signature. Authentication is
 * completed by checking its path or ordered pair against the frozen commitment. */
[[nodiscard]] std::optional<Hash> RecoverLeaf(const Context& context, uint32_t slot,
                                              const Hash& outer_root, const Hash& message,
                                              const Body& signature, Backend backend = Backend::Auto) noexcept;
[[nodiscard]] std::optional<Hash> RootFromPath(const Context& context, uint32_t slot,
                                               const Hash& leaf, const InnerPath& path) noexcept;

} // namespace scheduled_wots::hidden_sha256

#endif // SYSCOIN_CRYPTO_SCHEDULED_WOTS_HIDDEN_SLOTS_SHA256_H
