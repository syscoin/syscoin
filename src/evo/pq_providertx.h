// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_EVO_PQ_PROVIDERTX_H
#define SYSCOIN_EVO_PQ_PROVIDERTX_H

#include <llmq/pq_chainlock_types.h>
#include <llmq/pq_global_auth.h>
#include <evo/pq_owner_key.h>

#include <primitives/transaction.h>
#include <pubkey.h>
#include <serialize.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <array>
#include <ios>
#include <optional>
#include <string_view>
#include <vector>

class CDeterministicMNState;

namespace llmq::pq {

inline constexpr int32_t PQ_GLOBAL_KEY_TX_VERSION{SYSCOIN_TX_VERSION_PQ_GLOBAL_KEY};
inline constexpr uint8_t PQ_GLOBAL_KEY_PAYLOAD_VERSION{3};
enum class GlobalKeyOwner : uint8_t { ECDSA = 0, P2MR = 1 };
inline constexpr int32_t PQ_RECOVERY_READINESS_TX_VERSION{SYSCOIN_TX_VERSION_PQ_RECOVERY_READINESS};
inline constexpr std::size_t COMPACT_ECDSA_SIGNATURE_SIZE{65};
inline constexpr std::string_view PQ_GLOBAL_OWNER_REGISTER_DOMAIN{
    "SYS_PQ_GLOBAL_OWNER_REGISTER_V1"};

using CompactECDSAOwnerSignature =
    std::array<uint8_t, COMPACT_ECDSA_SIGNATURE_SIZE>;

enum class GlobalKeyOperation : uint8_t {
    INITIAL = 1,
    ROTATE = 2,
};

/**
 * Register, recover, or rotate the long-lived stateless SHRINCS operator key.
 *
 * The candidate always has activated_height == 0. Consensus derives the
 * activation height from the containing block, preventing a signer from
 * choosing state-transition metadata outside the signed transaction.
 */
struct GlobalKeyTxPayload {
    static constexpr int32_t SPECIALTX_TYPE{PQ_GLOBAL_KEY_TX_VERSION};
    static constexpr std::size_t WIRE_SIZE{
        3 + 2 * uint256::size() + GlobalKeyRecord::WIRE_SIZE +
        COMPACT_ECDSA_SIGNATURE_SIZE + GLOBAL_SIGNATURE_SIZE};
    static constexpr std::size_t PQ_OWNER_WIRE_SIZE{
        WIRE_SIZE - COMPACT_ECDSA_SIGNATURE_SIZE + sizeof(uint32_t) + 2 +
        sizeof(shrincs_dev::PublicKey) + ROLE_COMMITMENT_SIZE + uint256::size() +
        3 + shrincs_dev::STATELESS_SIGNATURE_BYTES};
    static constexpr std::size_t MAX_WIRE_SIZE{PQ_OWNER_WIRE_SIZE + GLOBAL_SIGNATURE_SIZE};

    uint8_t version{PQ_GLOBAL_KEY_PAYLOAD_VERSION};
    GlobalKeyOwner owner_type{GlobalKeyOwner::ECDSA};
    GlobalKeyOperation operation{GlobalKeyOperation::INITIAL};
    uint256 pro_tx_hash;
    GlobalKeyRecord candidate;
    uint256 transaction_inputs_hash;
    /** Required for INITIAL registration/recovery; verified against the owner. */
    CompactECDSAOwnerSignature owner_authorization{};
    /** Enrolled owners approve all root installations and atomically rotate their own authority. */
    uint32_t owner_key_version{0};
    uint8_t owner_leaf_version{0};
    shrincs_dev::PublicKey shrincs_owner_opening{};
    uint8_t next_owner_suite{shrincs_dev::OWNER_SUITE};
    std::vector<unsigned char> shrincs_owner_authorization;
    RoleCommitment next_owner_commitment{};
    uint256 next_owner_nonce;
    /** New-key PoP for INITIAL/recovery, current-key auth for ROTATE. */
    GlobalSignature authorization{};
    /** Rotation also proves possession of the new operator secret. */
    GlobalSignature candidate_pop{};

    SERIALIZE_METHODS(GlobalKeyTxPayload, obj)
    {
        SER_WRITE(obj, if (!obj.IsTriviallyValid(SPECIALTX_TYPE)) {
            throw std::ios_base::failure("non-canonical PQ global-key payload");
        });
        uint8_t operation{static_cast<uint8_t>(obj.operation)};
        uint8_t owner_type{static_cast<uint8_t>(obj.owner_type)};
        READWRITE(obj.version, owner_type, operation, obj.pro_tx_hash, obj.candidate,
                  obj.transaction_inputs_hash);
        SER_READ(obj, obj.operation = static_cast<GlobalKeyOperation>(operation));
        SER_READ(obj, obj.owner_type = static_cast<GlobalKeyOwner>(owner_type));
        if (obj.version != PQ_GLOBAL_KEY_PAYLOAD_VERSION) throw std::ios_base::failure("unknown operator payload");
        if (obj.owner_type == GlobalKeyOwner::P2MR) {
            READWRITE(obj.owner_key_version, obj.owner_leaf_version, obj.shrincs_owner_opening,
                      obj.next_owner_suite, obj.next_owner_commitment, obj.next_owner_nonce);
            SER_WRITE(obj, s << obj.shrincs_owner_authorization);
            SER_READ(obj, {
                const auto n{ReadCompactSize(s)};
                if (n > shrincs_dev::STATELESS_SIGNATURE_BYTES) throw std::ios_base::failure("oversized SHRINCS owner signature");
                obj.shrincs_owner_authorization.resize(n);
                s.read(AsWritableBytes(Span{obj.shrincs_owner_authorization}));
                obj.owner_authorization = {};
            });
        } else {
            READWRITE(obj.owner_authorization);
            SER_READ(obj, {
                obj.owner_key_version = obj.owner_leaf_version = 0;
                obj.shrincs_owner_opening = {};
                obj.shrincs_owner_authorization.clear();
                obj.next_owner_suite = shrincs_dev::OWNER_SUITE;
                obj.next_owner_commitment = {};
                obj.next_owner_nonce.SetNull();
            });
        }
        READWRITE(obj.authorization);
        if (obj.operation == GlobalKeyOperation::ROTATE) READWRITE(obj.candidate_pop);
        else SER_READ(obj, obj.candidate_pop = {});
        SER_READ(obj, if (!obj.IsTriviallyValid(SPECIALTX_TYPE)) {
            throw std::ios_base::failure("non-canonical PQ global-key payload");
        });
    }

    [[nodiscard]] bool IsTriviallyValid(int32_t transaction_version) const noexcept;
    friend bool operator==(const GlobalKeyTxPayload&, const GlobalKeyTxPayload&) = default;
};

/**
 * Digest of operator registration, recovery or rotation, including the new hidden owner commitment.
 *
 * The signature bytes are excluded to avoid recursion. Consensus must first
 * check transaction_inputs_hash against CalcTxInputsHash, then verify this
 * digest against the owner authority from the previous deterministic-MN snapshot.
 */
[[nodiscard]] std::optional<uint256>
GetGlobalOwnerRegistrationAuthorizationHash(
    const uint256& genesis_hash,
    const GlobalKeyTxPayload& payload);
[[nodiscard]] bool VerifyGlobalOwnerRegistrationAuthorization(
    const uint256& genesis_hash,
    const GlobalKeyTxPayload& payload,
    const CKeyID& previous_owner_key_id);
/** Selects exactly one owner algorithm from the parent DMN state. */
[[nodiscard]] bool VerifyGlobalOwnerRegistrationAuthorization(
    const uint256& genesis_hash,
    const GlobalKeyTxPayload& payload,
    const CKeyID& previous_owner_key_id,
    const OwnerKeyRecord& previous_owner);

static_assert(GlobalKeyTxPayload::WIRE_SIZE == 6'049);
static_assert(GlobalKeyTxPayload::PQ_OWNER_WIRE_SIZE == 11'882);
static_assert(GlobalKeyTxPayload::MAX_WIRE_SIZE == 17'659);

struct RecoveryReadinessTxPayload {
    static constexpr int32_t SPECIALTX_TYPE{PQ_RECOVERY_READINESS_TX_VERSION};
    static constexpr std::size_t WIRE_SIZE{
        RecoveryReadinessAuthorization::WIRE_SIZE + GLOBAL_SIGNATURE_SIZE};

    RecoveryReadinessAuthorization readiness;
    GlobalSignature signature{};

    SERIALIZE_METHODS(RecoveryReadinessTxPayload, obj)
    {
        SER_WRITE(obj, if (!obj.IsTriviallyValid(SPECIALTX_TYPE)) {
            throw std::ios_base::failure("non-canonical PQ recovery-readiness payload");
        });
        READWRITE(obj.readiness, obj.signature);
        SER_READ(obj, if (!obj.IsTriviallyValid(SPECIALTX_TYPE)) {
            throw std::ios_base::failure("non-canonical PQ recovery-readiness payload");
        });
    }

    [[nodiscard]] bool IsTriviallyValid(int32_t transaction_version) const noexcept;
    friend bool operator==(const RecoveryReadinessTxPayload&,
                           const RecoveryReadinessTxPayload&) = default;
};

static_assert(RecoveryReadinessTxPayload::WIRE_SIZE == 5'887);

/** Public operator keys cannot serve as an owner's or a delegate's secret. */
[[nodiscard]] bool OperatorOpensAuthority(const uint256& genesis, const GlobalPublicKey& operator_key,
                                          const RoleCommitment& owner_root, const RoleCommitment& voting_root);

/** Check a proposed global key and its owner successor against the sentry's other registered roles. */
[[nodiscard]] const char* GlobalAuthorityError(const uint256& genesis, const GlobalKeyTxPayload& payload,
                                               const CDeterministicMNState& member);

/** Does either public authority in this update open the sentry's cold collateral? */
[[nodiscard]] bool OpensCollateral(const uint256& genesis, const CScript& collateral_script, const uint256& bound_commitment,
                                   const shrincs_dev::PublicKey& key);
[[nodiscard]] bool GlobalKeyExposesCollateral(const uint256& genesis, const GlobalKeyTxPayload& payload,
                                             const CScript& collateral_script, const uint256& bound_commitment = {});

/** Strict decoders reject truncation, oversize input, and trailing bytes. */
[[nodiscard]] bool DecodeGlobalKeyTxPayload(
    const std::vector<unsigned char>& encoded,
    GlobalKeyTxPayload& payload) noexcept;
[[nodiscard]] bool DecodeRecoveryReadinessTxPayload(
    const std::vector<unsigned char>& encoded,
    RecoveryReadinessTxPayload& payload) noexcept;

} // namespace llmq::pq

#endif // SYSCOIN_EVO_PQ_PROVIDERTX_H
