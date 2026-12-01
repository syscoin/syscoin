// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Instantiated for each x86 instruction set inside its own namespace.
// Each uint64_t lane of Word carries the same state word of a different chain.
static constexpr size_t LANES{sizeof(Word) / sizeof(uint64_t)};

WOTS_TARGET static inline Word RotateLeft(Word words, unsigned int shift) noexcept
{
    return (words << shift) | (words >> (64 - shift));
}

// FIPS 202 Keccak-f[1600]. The rho and pi tables follow the cycle through
// the 24 non-origin positions, starting at (1, 0).
WOTS_TARGET static void Permute(Word (&state)[25]) noexcept
{
    static constexpr uint64_t ROUND_CONSTANTS[]{
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008};
    static constexpr unsigned int DESTINATION[]{10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
                                                 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
    static constexpr unsigned int ROTATION[]{1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
                                              27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
    for (uint64_t constant : ROUND_CONSTANTS) {
        Word parity[5];
#pragma GCC unroll 5
        for (unsigned int x = 0; x < 5; ++x) {
            parity[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
#pragma GCC unroll 5
        for (unsigned int x = 0; x < 5; ++x) {
            const Word change{parity[(x + 4) % 5] ^ RotateLeft(parity[(x + 1) % 5], 1)};
#pragma GCC unroll 5
            for (unsigned int row = 0; row < 25; row += 5) state[row + x] ^= change;
        }

        Word carry{state[1]};
#pragma GCC unroll 24
        for (unsigned int i = 0; i < 24; ++i) {
            const Word next{state[DESTINATION[i]]};
            state[DESTINATION[i]] = RotateLeft(carry, ROTATION[i]);
            carry = next;
        }
#pragma GCC unroll 5
        for (unsigned int row = 0; row < 25; row += 5) {
            const Word first{state[row]}, second{state[row + 1]};
            state[row]     ^= ~second & state[row + 2];
            state[row + 1] ^= ~state[row + 2] & state[row + 3];
            state[row + 2] ^= ~state[row + 3] & state[row + 4];
            state[row + 3] ^= ~state[row + 4] & first;
            state[row + 4] ^= ~first & second;
        }
        state[0] ^= constant;
    }
}

WOTS_TARGET static void CompleteChains(uint8_t* endpoints, const uint8_t* signature,
                                       const uint32_t* digits, const uint8_t* pk_seed,
                                       uint32_t leaf)
{
    // Group chains with similar starting digits to avoid hashing idle lanes.
    // All inputs to verification, including these digits, are public.
    std::array<unsigned int, SYSCOIN_SLH_WOTS_LEN> order;
    std::iota(order.begin(), order.end(), 0U);
    std::sort(order.begin(), order.end(), [digits](unsigned int a, unsigned int b) {
        return digits[a] < digits[b];
    });

    const uint64_t seed_lo{LoadWord(pk_seed)}, seed_hi{LoadWord(pk_seed + 8)};
    for (size_t base = 0; base < order.size(); base += LANES) {
        const size_t count{std::min(LANES, order.size() - base)};
        Word node_lo{}, node_hi{}, chain_address{}, first_step{};
        for (size_t lane = 0; lane < count; ++lane) {
            const unsigned int chain{order[base + lane]};
            node_lo[lane] = LoadWord(signature + 16 * chain);
            node_hi[lane] = LoadWord(signature + 16 * chain + 8);
            chain_address[lane] = uint64_t{chain} << 24;
            first_step[lane] = digits[chain];
        }

        for (uint64_t step = digits[order[base]]; step < 15; ++step) {
            // SHAKE256(PK.seed || ADRS || node), one 136-byte rate block.
            // Layer/tree/type are zero. Leaf, chain and step are big-endian
            // 32-bit ADRS fields that each fit within a byte in this profile.
            Word state[25]{};
            state[0] = Word{} + seed_lo;
            state[1] = Word{} + seed_hi;
            state[4] = Word{} + (uint64_t{leaf} << 56);
            state[5] = chain_address | (step << 56);
            state[6] = node_lo;
            state[7] = node_hi;
            state[8] = Word{} + uint64_t{0x1f};
            state[16] = Word{} + (uint64_t{1} << 63);
            Permute(state);

            const Word active{static_cast<Word>(first_step <= step)};
            node_lo = (active & state[0]) | (~active & node_lo);
            node_hi = (active & state[1]) | (~active & node_hi);
        }
        for (size_t lane = 0; lane < count; ++lane) {
            const unsigned int chain{order[base + lane]};
            const uint64_t lo{node_lo[lane]}, hi{node_hi[lane]};
            std::memcpy(endpoints + 16 * chain, &lo, sizeof(lo));
            std::memcpy(endpoints + 16 * chain + 8, &hi, sizeof(hi));
        }
    }
}
