// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef SYSCOIN_NATIVE_PROOF_H
#define SYSCOIN_NATIVE_PROOF_H

#include <nevm/sha3.h>
#include <primitives/transaction.h>

#include <algorithm>
#include <array>

extern "C" bool sysnat_verify(const uint8_t* data, size_t size, uint8_t* output);

inline bool CheckNativeReceipt(const std::vector<uint8_t>& proof, const std::vector<uint8_t>& receipt)
{
    if (receipt.size() != NEVM_DATA_VERSIONED_HASH_SIZE || receipt.front() != NEVM_DATA_NATIVE_PROOF_VERSION_BYTE) return false;
    // Only the verifier supplies the recursion identity and batch statement.
    std::array<uint8_t, 64> verified{};
    if (!sysnat_verify(proof.data(), proof.size(), verified.data())) return false;
    const auto digest = dev::sha3(dev::bytesConstRef(verified.data(), verified.size()));
    return std::equal(digest.begin(), digest.end(), receipt.begin() + 1);
}

#endif // SYSCOIN_NATIVE_PROOF_H
