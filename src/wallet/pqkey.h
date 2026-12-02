// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_WALLET_PQKEY_H
#define SYSCOIN_WALLET_PQKEY_H

#include <crypto/slhdsa/slhdsa.h>
#include <wallet/crypter.h>
#include <uint256.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace wallet {

enum class PQKeyRole : uint8_t {
    VOTING = 1,
    OWNER = 2,
    COLLATERAL = 4,
};

struct PQKeyInfo {
    slhdsa::PublicKey public_key{};
    uint8_t roles{0};
};

/** Selective plaintext export. Roles describe wallet use, not on-chain authority. */
struct PQKeyExport {
    slhdsa::PublicKey public_key{};
    CKeyingMaterial secret;
    uint8_t roles{0};
};

/** An owner backup stores the 32-byte master seed and its genesis hash.
 * Initial and successor signing keys have independent derivation domains. */
[[nodiscard]] std::optional<slhdsa::SecretKey> DeriveOwnerSigningKey(
    const CKeyingMaterial& master, const uint256* pro_tx_hash = nullptr, uint32_t version = 0, const uint256& nonce = {});

struct PreparedOwnerKey {
    slhdsa::PublicKey master_public_key{};
    slhdsa::PublicKey opening{};
    slhdsa::PublicKey successor_commitment{};
    uint256 successor_nonce;
    std::optional<slhdsa::SecretKey> signing_key;
};

/** Network-independent, versioned checksummed hex record for SLH-DSA-SHAKE-128s. */
[[nodiscard]] std::optional<std::string> EncodePQKey(
    const PQKeyExport& record, std::string& error);

/** Bounded fixed-size decoding; validates the complete secret and matching public key. */
[[nodiscard]] std::optional<PQKeyExport> DecodePQKey(
    std::string_view encoded, std::string& error);

} // namespace wallet

#endif // SYSCOIN_WALLET_PQKEY_H
