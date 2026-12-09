// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see COPYING.
#ifndef SYSCOIN_EVO_PQ_OPERATOR_PROVIDER_V3_H
#define SYSCOIN_EVO_PQ_OPERATOR_PROVIDER_V3_H

#include <evo/pq_owner_key.h>
#include <evo/specialtx_payload.h>
#include <llmq/pq_operator_shrincs.h>
#include <llmq/pq_operator_key_state.h>
#include <type_traits>

namespace llmq::pq::operator_v2 {

inline constexpr uint8_t PROVIDER_PAYLOAD_VERSION{3};
inline constexpr uint8_t PROVIDER_OWNER_P2MR{1};
inline constexpr size_t MAX_OWNER_PROOF_SIZE{5777};

/** Version 3 funded provider data. Only the native SHRINCS owner path is implemented.
 * Other owner formats are not inferred from payload length or opening bytes. */
struct ProviderKeyPayload {
    static constexpr size_t OWNER_FIELDS_SIZE{
        2 + 4 + 2 + PublicKey{}.size() + ROLE_COMMITMENT_SIZE + uint256::size()};
    static constexpr size_t MAX_OWNER_ENCODING_SIZE{
        OWNER_FIELDS_SIZE + 3 + MAX_OWNER_PROOF_SIZE};
    static constexpr size_t MAX_INITIAL_OR_RECOVERY_WIRE_SIZE{
        KeyTransition::WIRE_SIZE + MAX_OWNER_ENCODING_SIZE};
    static constexpr size_t MAX_WIRE_SIZE{
        KeyTransition::ROTATE_WIRE_SIZE + MAX_OWNER_ENCODING_SIZE};
    uint8_t version{PROVIDER_PAYLOAD_VERSION};
    uint8_t owner_type{PROVIDER_OWNER_P2MR};
    KeyTransition transition;
    uint32_t owner_key_version{0};
    uint8_t owner_suite{shrincs_dev::OWNER_SUITE};
    uint8_t successor_owner_suite{shrincs_dev::OWNER_SUITE};
    PublicKey owner_opening{};
    RoleCommitment successor_owner_root{};
    uint256 successor_owner_nonce;
    std::vector<unsigned char> owner_proof;

    bool HasOwnerHeader() const;
    bool IsValid() const;

    SERIALIZE_METHODS(ProviderKeyPayload, obj)
    {
        SER_WRITE(obj, if (!obj.IsValid()) throw std::ios_base::failure("invalid native operator provider payload"));
        READWRITE(obj.version, obj.owner_type);
        SER_READ(obj, if (obj.version != PROVIDER_PAYLOAD_VERSION || obj.owner_type != PROVIDER_OWNER_P2MR) {
            throw std::ios_base::failure("unsupported operator provider version or owner");
        });
        READWRITE(obj.transition, obj.owner_key_version, obj.owner_suite, obj.successor_owner_suite,
                  obj.owner_opening, obj.successor_owner_root, obj.successor_owner_nonce);
        SER_READ(obj, if (!obj.HasOwnerHeader()) throw std::ios_base::failure("invalid native operator owner header"));
        if constexpr (std::is_same_v<Operation, ActionSerialize>) ::Serialize(s, obj.owner_proof);
        SER_READ(obj, {
            const auto n{ReadCompactSize(s)};
            if (n > MAX_OWNER_PROOF_SIZE) throw std::ios_base::failure("oversized operator owner proof");
            obj.owner_proof.resize(n);
            s.read(AsWritableBytes(Span{obj.owner_proof}));
            if (!obj.IsValid()) throw std::ios_base::failure("invalid native operator provider proof");
        });
    }

    friend bool operator==(const ProviderKeyPayload&, const ProviderKeyPayload&) = default;
};

static_assert(ProviderKeyPayload::MAX_INITIAL_OR_RECOVERY_WIRE_SIZE == 11'883);
static_assert(ProviderKeyPayload::MAX_WIRE_SIZE == 17'660);

/** Parent-view values: supplied by the branch-indexed registry and DMN list, never by the transaction. */
struct ProviderParentState {
    uint256 protx;
    std::optional<OperatorRecord> current_operator;
    uint32_t revoked_height{0};
    uint32_t first_mutable_epoch{0};
    OwnerKeyRecord owner;
    RoleCommitment voting_root{};
    uint256 bound_collateral_owner_root;
    CScript collateral_script;
    CScript payout;
    CScript operator_payout;
};

struct ProviderSuccessor {
    OperatorRecord global;
    OwnerKeyRecord owner;
};

[[nodiscard]] bool DecodeProviderKeyPayload(const CTransaction& tx, ProviderKeyPayload& out);
/** Reserved v3 envelope predicate, not a relay permission. A future caller may
 * exempt only output_index from the normal data-push size limit, after exact
 * chain-preparation admission and active v3 provider validation are available.
 * UTXO/value conservation, fee, ordinary output, script and signature checks
 * remain mandatory in their normal positions. */
[[nodiscard]] bool IsProviderKeyRelayEnvelope(const CTransaction& tx, size_t output_index);
[[nodiscard]] std::optional<uint256> GetProviderOwnerDigest(const uint256& genesis,
    const ProviderParentState& parent, const ProviderKeyPayload& payload);

/** Check the candidate against real funded transaction inputs and apply both authorizations.
 * The caller still performs transaction input validation, branch admission, uniqueness,
 * other quorum schedule rules and atomic publishing. */
[[nodiscard]] std::optional<ProviderSuccessor> CheckProviderKeyTransition(
    const uint256& genesis, const ProviderParentState& parent, const CTransaction& tx,
    int32_t block_height);

} // namespace llmq::pq::operator_v2

#endif // SYSCOIN_EVO_PQ_OPERATOR_PROVIDER_V3_H
