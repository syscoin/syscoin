// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_WALLET_PQKEY_H
#define SYSCOIN_WALLET_PQKEY_H

#include <crypto/shrincs_dev.h>
#include <evo/pq_role_types.h>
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
};

using PQKeyId = llmq::pq::RoleCommitment;
using PQStatelessSignature = std::array<unsigned char, shrincs_dev::STATELESS_SIGNATURE_BYTES>;
inline constexpr size_t PQ_MASTER_BYTES{2 * uint256::size()};

/** Wallet records identify a payment, voting or owner root or a cold commitment.
 * The opening stays private until the role actually needs to sign. */
PQKeyId ShrincsKeyId(PQKeyRole role, const CKeyingMaterial& master, shrincs_dev::PublicKey& opening);
enum class PQKeyUse { FUNDING_VOTE, SPEND };
bool SignShrincsRole(PQKeyRole role, PQKeyUse use, const CKeyingMaterial& master, const shrincs_dev::PublicKey& opening,
                     const uint256& digest, PQStatelessSignature& signature);

enum class ShrincsOwnerOperation : uint8_t { KEY = 0, DETACHED = 1, DETACHED_SHORT = 2, SPEND = 3, SPEND_SHORT = 4 };
bool DeriveShrincsOwner(const CKeyingMaterial& master, const uint256* anchor, uint32_t version,
                       const uint256& nonce, shrincs_dev::PublicKey& public_key, ShrincsOwnerOperation operation = ShrincsOwnerOperation::KEY,
                       const uint256& digest = {}, std::vector<unsigned char>* signature = nullptr);
struct PQKeyInfo {
    PQKeyId public_key{};
    uint8_t roles{0};
};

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
    PQKeyId root{};
    OwnerKeyDerivation path;
    SERIALIZE_METHODS(DerivedOwnerAddress, obj) { READWRITE(obj.root, obj.path); }
};

struct OwnerDumpPath {
    PQKeyId master;
    DerivedOwnerAddress derived;
    SERIALIZE_METHODS(OwnerDumpPath, obj) { READWRITE(obj.master, obj.derived); }
};

/** Validate the public address and derivation coordinates against the backed-up owner master. */
[[nodiscard]] bool MatchesOwnerDerivation(const CKeyingMaterial& master, const DerivedOwnerAddress& address);

/** Selective plaintext export. Roles describe wallet use, not on-chain authority. */
struct PQKeyExport {
    PQKeyId public_key{};
    CKeyingMaterial secret;
    uint8_t roles{0};
    std::optional<DerivedOwnerAddress> derived_owner{};
    bool initial_owner_opened{false};
    std::optional<uint256> collateral_bootstrap_owner{};
};

struct PreparedOwnerKey {
    OwnerKeyDerivation current_derivation;
    OwnerKeyDerivation next_derivation;
    PQKeyId master_public_key{};
    PQKeyId successor_commitment{};
    uint256 successor_nonce;
    shrincs_dev::PublicKey shrincs_opening{};
};

/** Versioned backup of a network-bound SHRINCS master, without compact signing state. */
[[nodiscard]] std::optional<std::string> EncodePQKey(
    const PQKeyExport& record, std::string& error);

/** Bounded fixed-size decoding; validates the complete secret and matching public key. */
[[nodiscard]] std::optional<PQKeyExport> DecodePQKey(
    std::string_view encoded, std::string& error);

} // namespace wallet

#endif // SYSCOIN_WALLET_PQKEY_H
