// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#ifndef SYSCOIN_CRYPTO_SHA256_WOTS_H
#define SYSCOIN_CRYPTO_SHA256_WOTS_H

#include <crypto/common.h>
#include <crypto/sha256.h>
#include <crypto/slhdsa/secure.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <span>

namespace sha256_wots {
using Byte = unsigned char;
using Node = std::array<Byte, 16>;
using Address = std::array<Byte, 22>;
using Chains = std::array<Node, 35>;
using DigitsArray = std::array<Byte, 35>;
constexpr Byte CHAIN_END{15};

inline Address Addr(Byte layer, uint64_t tree, Byte type, uint32_t key = 0, uint32_t height = 0, uint32_t index = 0) noexcept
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

inline DigitsArray CheckedDigits(const Node& digest) noexcept
{
    DigitsArray digits;
    unsigned checksum{0};
    for (std::size_t i{0}; i < digest.size(); ++i) {
        digits[2 * i] = digest[i] >> 4;
        digits[2 * i + 1] = digest[i] & 15;
        checksum += 2 * CHAIN_END - digits[2 * i] - digits[2 * i + 1];
    }
    digits[32] = checksum >> 8;
    digits[33] = (checksum >> 4) & 15;
    digits[34] = checksum & 15;
    return digits;
}

// Signing walks [0, digit). Verification continues [digit, 15). Only the
// independent chains run in parallel. Their endpoints stay in address order.
enum class Operation { SIGN, VERIFY };
template <Operation operation>
void RunChains(const CSHA256& prefix, Chains& chains, Byte layer, uint64_t tree, Byte type,
               uint32_t key, std::span<const Byte> digits) noexcept
{
    constexpr bool signing{operation == Operation::SIGN};
    assert(digits.size() <= chains.size());
    constexpr auto ADDRESS_WIDTH{Address{}.size()};
    constexpr auto CHAIN_COUNT{Chains{}.size()};
    const auto end = [&](std::size_t i) { return signing ? digits[i] : CHAIN_END; };
    constexpr std::size_t SUFFIX{ADDRESS_WIDTH + Node{}.size()};
    static_assert(SUFFIX < 56);
    std::array<uint8_t, 128> blocks{};
    std::array<uint8_t, 2 * CSHA256::OUTPUT_SIZE> digests{};
    for (std::size_t i{0}; i != 2; ++i) {
        blocks[64 * i + SUFFIX] = 0x80;
        WriteBE64(blocks.data() + 64 * i + 56, (64 + SUFFIX) * 8);
    }
    struct Lane {
        std::size_t chain{CHAIN_COUNT};
        uint8_t step{0};
    } lanes[2];
    std::size_t next{0};
    auto fill = [&](std::size_t lane) {
        auto* block = blocks.data() + 64 * lane;
        while (next < digits.size()) {
            const std::size_t i{next++};
            const Byte begin{signing ? Byte{0} : digits[i]};
            assert(digits[i] <= CHAIN_END);
            if (begin == end(i)) continue;
            const auto addr{Addr(layer, tree, type, key, i, begin)};
            std::copy(addr.begin(), addr.end(), block);
            std::copy(chains[i].begin(), chains[i].end(), block + ADDRESS_WIDTH);
            lanes[lane] = {i, begin};
            return;
        }
        lanes[lane] = Lane{};
    };
    auto advance = [&](std::size_t lane, const uint8_t* output) {
        auto& item = lanes[lane];
        auto* block = blocks.data() + 64 * lane;
        if (++item.step == end(item.chain)) {
            std::copy_n(output, chains[item.chain].size(), chains[item.chain].begin());
            fill(lane);
        } else {
            block[ADDRESS_WIDTH - 1] = item.step;
            std::copy_n(output, Node{}.size(), block + ADDRESS_WIDTH);
        }
    };
    fill(0);
    if (CSHA256::HasPaddedBlocks2Acceleration()) {
        fill(1);
        while (lanes[0].chain != CHAIN_COUNT && lanes[1].chain != CHAIN_COUNT) {
            prefix.FinalizePaddedBlocks2(digests.data(), blocks.data());
            advance(0, digests.data());
            advance(1, digests.data() + CSHA256::OUTPUT_SIZE);
        }
    }
    for (std::size_t lane{0}; lane != 2; ++lane) {
        while (lanes[lane].chain != CHAIN_COUNT) {
            prefix.FinalizePaddedBlock(digests.data(), blocks.data() + 64 * lane);
            advance(lane, digests.data());
        }
    }
    if constexpr (signing) {
        syscoin_slhdsa_secure_zero(blocks.data(), blocks.size());
        syscoin_slhdsa_secure_zero(digests.data(), digests.size());
    }
}

inline Node Compress(const CSHA256& prefix, const Address& address, std::span<const Node> chains) noexcept
{
    CSHA256 hash{prefix};
    hash.Write(address.data(), address.size());
    for (const auto& node : chains) hash.Write(node.data(), node.size());
    std::array<Byte, CSHA256::OUTPUT_SIZE> digest;
    hash.Finalize(digest.data());
    Node endpoint;
    std::copy_n(digest.begin(), endpoint.size(), endpoint.begin());
    return endpoint;
}
} // namespace sha256_wots
#endif // SYSCOIN_CRYPTO_SHA256_WOTS_H
