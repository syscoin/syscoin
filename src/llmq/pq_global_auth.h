// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_LLMQ_PQ_GLOBAL_AUTH_H
#define SYSCOIN_LLMQ_PQ_GLOBAL_AUTH_H

#include <evo/pq_role_types.h>
#include <llmq/pq_chainlock_types.h>

#include <uint256.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

class CService;

namespace llmq::pq {

struct VotingKeyRecord;

inline constexpr uint16_t PROVIDER_SERVICE_AUTH_VERSION{1};
inline constexpr uint16_t PROVIDER_REVOKE_AUTH_VERSION{1};
inline constexpr uint16_t MNAUTH_TRANSCRIPT_VERSION{1};
inline constexpr uint8_t GOVERNANCE_AUTHORIZATION_VERSION{1};
enum class GovernanceSigner : uint8_t { OPERATOR = 0, FUNDING_VOTER = 1 };
inline constexpr uint16_t MAX_PROVIDER_REVOCATION_REASON{3};
inline constexpr std::size_t MAX_PROVIDER_PAYOUT_SCRIPT_SIZE{10'000};
inline constexpr std::size_t NEVM_ADDRESS_SIZE{20};

inline constexpr std::string_view PROVIDER_SERVICE_DOMAIN{"SYS_PQ_PROVIDER_SERVICE_V1"};
inline constexpr std::string_view PROVIDER_REVOKE_DOMAIN{"SYS_PQ_PROVIDER_REVOKE_V1"};
inline constexpr std::string_view MNAUTH_DOMAIN{"SYS_PQ_MNAUTH_V1"};
inline constexpr std::string_view GOVERNANCE_TRIGGER_DOMAIN{
    "SYS_PQ_GOV_TRIGGER_V1"};
inline constexpr std::string_view GOVERNANCE_VOTE_DOMAIN{
    "SYS_PQ_GOV_VOTE_V1"};
inline constexpr std::string_view GOVERNANCE_PROPOSAL_VOTE_DOMAIN{
    "SYS_PQ_GOV_PROPOSAL_VOTE_V1"};
inline constexpr std::string_view GOVERNANCE_PROPOSAL_FUNDING_VOTE_DOMAIN{
    "SYS_PQ_GOV_PROPOSAL_FUNDING_VOTE_V1"};
inline constexpr std::string_view RECOVERY_READINESS_DOMAIN{
    "SYS_PQ_RECOVERY_READINESS_V1"};

enum class GlobalAuthPurpose : uint8_t {
    GLOBAL_REGISTRATION = 0,
    GLOBAL_ROTATION = 1,
    PROVIDER_SERVICE = 2,
    PROVIDER_REVOKE = 3,
    MNAUTH = 4,
    GOVERNANCE_TRIGGER = 5,
    GOVERNANCE_VOTE = 6,
    GOVERNANCE_PROPOSAL_VOTE = 8,
    RECOVERY_READINESS = 9,
    GOVERNANCE_PROPOSAL_FUNDING_VOTE = 10,
};

struct RecoveryReadinessAuthorization {
    static constexpr uint16_t VERSION{1};
    static constexpr std::size_t WIRE_SIZE{sizeof(uint16_t) + 3 * 32 + 3 * sizeof(uint32_t)};

    uint16_t version{VERSION};
    uint256 pro_tx_hash;
    uint32_t global_key_version{0};
    uint32_t group{0};
    int32_t reference_height{-1};
    uint256 reference_hash;
    uint256 transaction_inputs_hash;

    SERIALIZE_METHODS(RecoveryReadinessAuthorization, obj)
    {
        READWRITE(obj.version, obj.pro_tx_hash, obj.global_key_version,
                  obj.group, obj.reference_height, obj.reference_hash,
                  obj.transaction_inputs_hash);
    }

    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    friend bool operator==(const RecoveryReadinessAuthorization&,
                           const RecoveryReadinessAuthorization&) = default;
};

[[nodiscard]] std::optional<uint256> GetRecoveryReadinessAuthorizationHash(
    const uint256& genesis_hash,
    const GlobalKeyRecord& current,
    const RecoveryReadinessAuthorization& authorization);
[[nodiscard]] bool VerifyRecoveryReadinessAuthorization(
    const uint256& genesis_hash,
    const GlobalKeyRecord& current,
    const RecoveryReadinessAuthorization& authorization,
    const GlobalSignature& signature);

enum class GovernanceAuthPurpose : uint8_t {
    TRIGGER = 0,
    TRIGGER_VOTE = 1,
    PROPOSAL_VOTE = 2,
    PROPOSAL_FUNDING_VOTE = 3,
};

/**
 * Fixed authorization carried in the existing governance signature field.
 *
 * The signed block binds the authorization to an exact branch position. The
 * verifier resolves the exact active key at its validation tip and requires
 * that key to have activated by the signed height. A later rotation or
 * revocation therefore invalidates the off-chain authorization immediately.
 */
struct GovernanceAuthorization {
    static constexpr std::size_t WIRE_SIZE{
        2 * sizeof(uint8_t) + sizeof(int32_t) + 32 * 2 +
        sizeof(uint32_t) + GLOBAL_SIGNATURE_SIZE};

    static constexpr std::size_t FUNDING_WIRE_SIZE{WIRE_SIZE + sizeof(uint8_t) + GLOBAL_PUBLIC_KEY_SIZE};

    uint8_t version{GOVERNANCE_AUTHORIZATION_VERSION};
    GovernanceSigner signer_type{GovernanceSigner::OPERATOR};
    int32_t signed_height{-1};
    uint256 signed_block_hash;
    uint256 pro_tx_hash;
    uint32_t global_key_version{0};
    uint8_t voting_leaf_version{0};
    LegacyRoleOpening voting_public_key{};
    // The v1 envelope encodes a fixed 7856-byte field for BOTH the operator
    // and the legacy funding voter. Keep that wire size independent of future
    // operator profiles; v2 must decode each role's own length explicitly.
    LegacyRoleProof signature{};

    SERIALIZE_METHODS(GovernanceAuthorization, obj)
    {
        uint8_t signer_type{static_cast<uint8_t>(obj.signer_type)};
        READWRITE(obj.version, signer_type, obj.signed_height, obj.signed_block_hash,
                  obj.pro_tx_hash, obj.global_key_version);
        SER_READ(obj, obj.signer_type = static_cast<GovernanceSigner>(signer_type));
        if (obj.signer_type == GovernanceSigner::FUNDING_VOTER) {
            READWRITE(obj.voting_leaf_version, obj.voting_public_key);
        } else {
            SER_READ(obj, obj.voting_leaf_version = 0; obj.voting_public_key = {});
        }
        READWRITE(obj.signature);
    }

    [[nodiscard]] bool IsHeaderStructurallyValid() const noexcept;
    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    friend bool operator==(const GovernanceAuthorization&,
                           const GovernanceAuthorization&) = default;
};

static_assert(GovernanceAuthorization::WIRE_SIZE == 7'930);
static_assert(GovernanceAuthorization::FUNDING_WIRE_SIZE == 7'963);

/** Exact fixed-size codec for the legacy vector-valued signature field. */
[[nodiscard]] bool EncodeGovernanceAuthorization(
    const GovernanceAuthorization& authorization,
    std::vector<unsigned char>& encoded) noexcept;
[[nodiscard]] bool DecodeGovernanceAuthorization(
    std::span<const unsigned char> encoded,
    GovernanceAuthorization& authorization) noexcept;

[[nodiscard]] std::optional<uint256> GetGovernanceAuthorizationHash(
    const uint256& genesis_hash,
    const GlobalKeyRecord& signing_key,
    const GovernanceAuthorization& authorization,
    GovernanceAuthPurpose purpose,
    const uint256& unsigned_payload_hash);
[[nodiscard]] bool VerifyGovernanceAuthorization(
    const uint256& genesis_hash,
    const GlobalKeyRecord& signing_key,
    const GovernanceAuthorization& authorization,
    GovernanceAuthPurpose purpose,
    const uint256& unsigned_payload_hash);

/** Funding uses only the owner's delegated voting record, never operator state. */
[[nodiscard]] std::optional<uint256> GetGovernanceFundingAuthorizationHash(
    const uint256& genesis_hash,
    const VotingKeyRecord& signing_key,
    const GovernanceAuthorization& authorization,
    const uint256& unsigned_payload_hash);
[[nodiscard]] bool VerifyGovernanceFundingAuthorization(
    const uint256& genesis_hash,
    const VotingKeyRecord& signing_key,
    const GovernanceAuthorization& authorization,
    const uint256& unsigned_payload_hash);
[[nodiscard]] bool GovernanceAuthorizationMatchesCurrentVotingKey(
    const uint256& genesis_hash,
    const GovernanceAuthorization& authorization,
    const VotingKeyRecord& current_key) noexcept;

/** Current-key match, including proof that it was active by signed_height. */
[[nodiscard]] bool GovernanceAuthorizationMatchesCurrentKey(
    const GovernanceAuthorization& authorization,
    const GlobalKeyRecord& current_key) noexcept;

/**
 * Return the exact FIPS 205 context for a global-key authorization purpose.
 *
 * The context is deliberately the same versioned ASCII tag used by the
 * canonical hash transcript. Callers must use this helper when signing and
 * must not construct a context from user-provided text.
 */
[[nodiscard]] std::span<const uint8_t> GetGlobalAuthContext(
    GlobalAuthPurpose purpose) noexcept;

/**
 * A provider payload carries an unactivated candidate. Consensus derives the
 * activation height from the containing block only after authorization.
 */
[[nodiscard]] bool IsGlobalKeyCandidateStructurallyValid(
    const GlobalKeyRecord& candidate) noexcept;

/** A current authorization key must already be part of deterministic MN state. */
[[nodiscard]] bool IsStoredGlobalKeyRecordStructurallyValid(
    const GlobalKeyRecord& record) noexcept;

/**
 * Initial-key proof of possession. It supplements, but never replaces, the
 * existing collateral/owner authorization for provider registration.
 */
[[nodiscard]] std::optional<uint256> GetGlobalRegistrationAuthorizationHash(
    const uint256& genesis_hash,
    const uint256& pro_tx_hash,
    const GlobalKeyRecord& candidate,
    const uint256& transaction_inputs_hash);
[[nodiscard]] bool VerifyGlobalKeyRegistration(
    const uint256& genesis_hash,
    const uint256& pro_tx_hash,
    const GlobalKeyRecord& candidate,
    const uint256& transaction_inputs_hash,
    const GlobalSignature& signature);

/** Recovery uses the registration transcript but requires exact +1 version. */
[[nodiscard]] std::optional<uint256> GetGlobalRecoveryAuthorizationHash(
    const uint256& genesis_hash,
    const uint256& pro_tx_hash,
    const GlobalKeyRecord& current,
    const GlobalKeyRecord& candidate,
    const uint256& transaction_inputs_hash);
[[nodiscard]] bool VerifyGlobalKeyRecovery(
    const uint256& genesis_hash,
    const uint256& pro_tx_hash,
    const GlobalKeyRecord& current,
    const GlobalKeyRecord& candidate,
    const uint256& transaction_inputs_hash,
    const GlobalSignature& signature);

/** Rotation is authorized by the currently stored global key. */
[[nodiscard]] std::optional<uint256> GetGlobalRotationAuthorizationHash(
    const uint256& genesis_hash,
    const uint256& pro_tx_hash,
    const GlobalKeyRecord& current,
    const GlobalKeyRecord& candidate,
    const uint256& transaction_inputs_hash);
[[nodiscard]] bool VerifyGlobalKeyRotation(
    const uint256& genesis_hash,
    const uint256& pro_tx_hash,
    const GlobalKeyRecord& current,
    const GlobalKeyRecord& candidate,
    const uint256& transaction_inputs_hash,
    const GlobalSignature& signature);

enum class EndpointNetwork : uint8_t {
    IPV4 = 1,
    IPV6 = 2,
    TOR_V3 = 3,
    I2P = 4,
    CJDNS = 5,
};

/** Fixed, serialization-version-independent service identity. */
struct NetworkEndpoint {
    EndpointNetwork network{EndpointNetwork::IPV4};
    uint8_t address_size{0};
    std::array<uint8_t, 32> address{};
    uint16_t port{0};

    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    friend bool operator==(const NetworkEndpoint&, const NetworkEndpoint&) = default;
};

/** Convert CService to fixed network bytes; no DNS or text formatting is used. */
[[nodiscard]] std::optional<NetworkEndpoint> MakeNetworkEndpoint(
    const CService& service) noexcept;

struct ProviderServiceAuthorization {
    uint16_t version{PROVIDER_SERVICE_AUTH_VERSION};
    uint16_t payload_version{0};
    uint256 pro_tx_hash;
    uint32_t global_key_version{0};
    NetworkEndpoint service;
    std::vector<uint8_t> operator_payout_script;
    std::optional<std::array<uint8_t, NEVM_ADDRESS_SIZE>> nevm_address;
    uint256 transaction_inputs_hash;

    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    friend bool operator==(const ProviderServiceAuthorization&,
                           const ProviderServiceAuthorization&) = default;
};

[[nodiscard]] std::optional<uint256> GetProviderServiceAuthorizationHash(
    const uint256& genesis_hash,
    const GlobalKeyRecord& current,
    const ProviderServiceAuthorization& authorization);
[[nodiscard]] bool VerifyProviderServiceAuthorization(
    const uint256& genesis_hash,
    const GlobalKeyRecord& current,
    const ProviderServiceAuthorization& authorization,
    const GlobalSignature& signature);

struct ProviderRevokeAuthorization {
    uint16_t version{PROVIDER_REVOKE_AUTH_VERSION};
    uint16_t payload_version{0};
    uint256 pro_tx_hash;
    uint32_t global_key_version{0};
    uint16_t reason{0};
    uint256 transaction_inputs_hash;

    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    friend bool operator==(const ProviderRevokeAuthorization&,
                           const ProviderRevokeAuthorization&) = default;
};

[[nodiscard]] std::optional<uint256> GetProviderRevokeAuthorizationHash(
    const uint256& genesis_hash,
    const GlobalKeyRecord& current,
    const ProviderRevokeAuthorization& authorization);
[[nodiscard]] bool VerifyProviderRevokeAuthorization(
    const uint256& genesis_hash,
    const GlobalKeyRecord& current,
    const ProviderRevokeAuthorization& authorization,
    const GlobalSignature& signature);

enum class MNAUTHSignerRole : uint8_t {
    INITIATOR = 0,
    RESPONDER = 1,
};

/**
 * Canonical peer-authentication transcript.
 *
 * Endpoints are the deterministic masternode service identities, not an
 * observer's potentially NAT-rewritten socket address. Cookies are admission
 * tokens, challenges are the per-connection VERSION challenges, and nonces are
 * the VERSION nonces. Naming by connection role makes both peers serialize the
 * same bytes despite having opposite local/inbound views.
 */
struct MNAUTHTranscript {
    uint16_t version{MNAUTH_TRANSCRIPT_VERSION};
    std::array<uint8_t, 4> network_magic{};
    uint256 initiator_pro_tx_hash;
    uint256 responder_pro_tx_hash;
    uint32_t initiator_global_key_version{0};
    uint32_t responder_global_key_version{0};
    uint256 initiator_cookie;
    uint256 responder_cookie;
    uint256 initiator_challenge;
    uint256 responder_challenge;
    uint64_t initiator_version_nonce{0};
    uint64_t responder_version_nonce{0};
    uint32_t initiator_protocol_version{0};
    uint32_t responder_protocol_version{0};
    uint64_t initiator_service_flags{0};
    uint64_t responder_service_flags{0};
    NetworkEndpoint initiator_endpoint;
    NetworkEndpoint responder_endpoint;
    MNAUTHSignerRole signer_role{MNAUTHSignerRole::INITIATOR};

    [[nodiscard]] bool IsStructurallyValid(uint64_t required_service_flags) const noexcept;
    friend bool operator==(const MNAUTHTranscript&, const MNAUTHTranscript&) = default;
};

[[nodiscard]] std::optional<uint256> GetMNAUTHAuthorizationHash(
    const uint256& genesis_hash,
    const GlobalKeyRecord& initiator_key,
    const GlobalKeyRecord& responder_key,
    const MNAUTHTranscript& transcript,
    uint64_t required_service_flags);
[[nodiscard]] bool VerifyMNAUTHAuthorization(
    const uint256& genesis_hash,
    const GlobalKeyRecord& initiator_key,
    const GlobalKeyRecord& responder_key,
    const MNAUTHTranscript& transcript,
    uint64_t required_service_flags,
    const GlobalSignature& signature);

} // namespace llmq::pq

#endif // SYSCOIN_LLMQ_PQ_GLOBAL_AUTH_H
