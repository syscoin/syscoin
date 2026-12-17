// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef SYSCOIN_NATIVE_PROOF_H
#define SYSCOIN_NATIVE_PROOF_H

#include <nevm/sha3.h>
#include <primitives/transaction.h>

#include <algorithm>
#include <array>

// SYSCOIN: Matches the #[repr(u8)] result in native/src/lib.rs.
enum class NativeProofResult : uint8_t { INVALID = 0, VALID = 1, UNAVAILABLE = 2 };
extern "C" NativeProofResult sysnat_verify_status(const uint8_t* data, size_t size, uint8_t* output);

[[nodiscard]] inline NativeProofResult CheckNativeReceipt(const std::vector<uint8_t>& proof, const std::vector<uint8_t>& receipt)
{
    if (receipt.size() != NEVM_DATA_VERSIONED_HASH_SIZE || receipt.front() != NEVM_DATA_NATIVE_PROOF_VERSION_BYTE) return NativeProofResult::INVALID;
    // Only the verifier supplies the recursion identity and batch statement.
    std::array<uint8_t, 64> verified{};
    const auto result = sysnat_verify_status(proof.data(), proof.size(), verified.data());
    if (result != NativeProofResult::VALID) return result;
    const auto digest = dev::sha3(dev::bytesConstRef(verified.data(), verified.size()));
    return std::equal(digest.begin(), digest.end(), receipt.begin() + 1)
        ? NativeProofResult::VALID : NativeProofResult::INVALID;
}

#endif // SYSCOIN_NATIVE_PROOF_H
