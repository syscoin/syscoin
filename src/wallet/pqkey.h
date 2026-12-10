// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_WALLET_PQKEY_H
#define SYSCOIN_WALLET_PQKEY_H

#include <crypto/slhdsa/slhdsa.h>
#include <crypto/shrincs_dev.h>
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
    PAYMENT = 8,
    SHRINCS_OWNER = 16,
};

enum class ShrincsOwnerOperation : uint8_t { KEY = 0, DETACHED = 1, DETACHED_SHORT = 2, SPEND = 3, SPEND_SHORT = 4 };
bool DeriveShrincsOwner(const CKeyingMaterial& master, const uint256* anchor, uint32_t version,
                       const uint256& nonce, shrincs_dev::PublicKey& public_key, ShrincsOwnerOperation operation = ShrincsOwnerOperation::KEY,
                       const uint256& digest = {}, std::vector<unsigned char>* signature = nullptr);
slhdsa::PublicKey ShrincsOwnerIdentifier(const CKeyingMaterial& master);
struct PQKeyInfo {
    slhdsa::PublicKey public_key{};
    uint8_t roles{0};
};

/** An owner backup stores the 32-byte master seed and its genesis hash.
 * Initial and successor signing keys have independent derivation domains. */
[[nodiscard]] std::optional<slhdsa::SecretKey> DeriveOwnerSigningKey(
    const CKeyingMaterial& master, const uint256* pro_tx_hash = nullptr, uint32_t version = 0, const uint256& nonce = {});

/** Public coordinates needed to spend a derived owner output after that authority rotates away. */
struct OwnerKeyDerivation {
    // Version one uses the serialized collateral outpoint hash. Later versions use the ProRegTx hash.
    uint256 pro_tx_hash;
    uint32_t version{0};
    uint256 nonce;
    bool IsValid() const {
        return nonce.IsNull() ? pro_tx_hash.IsNull() && version == 0 : !pro_tx_hash.IsNull() && version >= 1;
    }
    SERIALIZE_METHODS(OwnerKeyDerivation, obj) { READWRITE(obj.pro_tx_hash, obj.version, obj.nonce); }
};

struct DerivedOwnerAddress {
    slhdsa::PublicKey root{};
    OwnerKeyDerivation path;
    SERIALIZE_METHODS(DerivedOwnerAddress, obj) { READWRITE(obj.root, obj.path); }
};

struct OwnerDumpPath {
    slhdsa::PublicKey master;
    DerivedOwnerAddress derived;
    SERIALIZE_METHODS(OwnerDumpPath, obj) { READWRITE(obj.master, obj.derived); }
};

/** Validate the public address and derivation coordinates against the backed-up owner master. */
[[nodiscard]] bool MatchesOwnerDerivation(const CKeyingMaterial& master, const DerivedOwnerAddress& address, bool shrincs = false);

/** Selective plaintext export. Roles describe wallet use, not on-chain authority. */
struct PQKeyExport {
    slhdsa::PublicKey public_key{};
    CKeyingMaterial secret;
    uint8_t roles{0};
    std::optional<DerivedOwnerAddress> derived_owner{};
    bool initial_owner_opened{false};
    std::optional<uint256> collateral_bootstrap_owner{};
};

struct PreparedOwnerKey {
    bool fresh_successor_nonce{false};
    OwnerKeyDerivation current_derivation;
    OwnerKeyDerivation next_derivation;
    slhdsa::PublicKey master_public_key{};
    slhdsa::PublicKey opening{};
    slhdsa::PublicKey successor_commitment{};
    uint256 successor_nonce;
    std::optional<slhdsa::SecretKey> signing_key;
    shrincs_dev::PublicKey shrincs_opening{};
};

/** Network-independent, versioned checksummed hex record for SLH-DSA-SHAKE-128s. */
[[nodiscard]] std::optional<std::string> EncodePQKey(
    const PQKeyExport& record, std::string& error);

/** Bounded fixed-size decoding; validates the complete secret and matching public key. */
[[nodiscard]] std::optional<PQKeyExport> DecodePQKey(
    std::string_view encoded, std::string& error);

} // namespace wallet

#endif // SYSCOIN_WALLET_PQKEY_H
