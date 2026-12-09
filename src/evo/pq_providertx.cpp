// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/pq_providertx.h>
#include <evo/dmnstate.h>
#include <evo/pq_voting_key.h>

#include <llmq/pq_global_auth.h>
#include <hash.h>
#include <messagesigner.h>
#include <script/p2mr.h>
#include <span.h>
#include <streams.h>
#include <version.h>

#include <algorithm>
#include <utility>

namespace llmq::pq {
namespace {

bool HasAuthorization(const GlobalSignature& signature) noexcept
{
    return std::any_of(signature.begin(), signature.end(),
                       [](uint8_t byte) { return byte != 0; });
}

template <typename Signature>
bool IsAllZero(const Signature& signature) noexcept
{
    return std::all_of(signature.begin(), signature.end(),
                       [](uint8_t byte) { return byte == 0; });
}

bool IsStructurallyCanonicalCompactSignature(
    const CompactECDSAOwnerSignature& signature) noexcept
{
    static constexpr std::array<uint8_t, 32> SECP256K1_ORDER{
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
        0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
        0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41};
    static constexpr std::array<uint8_t, 32> SECP256K1_HALF_ORDER{
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d,
        0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0};
    const auto r_begin = signature.begin() + 1;
    const auto s_begin = r_begin + 32;
    const bool r_nonzero = std::any_of(
        r_begin, s_begin, [](uint8_t byte) { return byte != 0; });
    const bool s_nonzero = std::any_of(
        s_begin, signature.end(), [](uint8_t byte) { return byte != 0; });
    const bool r_below_order = std::lexicographical_compare(
        r_begin, s_begin, SECP256K1_ORDER.begin(), SECP256K1_ORDER.end());
    const bool s_above_half_order = std::lexicographical_compare(
        SECP256K1_HALF_ORDER.begin(), SECP256K1_HALF_ORDER.end(),
        s_begin, signature.end());
    // Bitcoin compact signatures encode recovery/compression in 27..34.
    // Rejecting high-S prevents an otherwise valid owner authorization from
    // giving the same registration two transaction IDs.
    return signature[0] >= 27 && signature[0] <= 34 && r_nonzero &&
           s_nonzero && r_below_order && !s_above_half_order;
}

template <typename Payload>
bool DecodeStrict(const std::vector<unsigned char>& encoded,
                  std::size_t minimum_size,
                  std::size_t maximum_size,
                  Payload& output) noexcept
{
    if (encoded.size() < minimum_size || encoded.size() > maximum_size) return false;
    try {
        CDataStream stream(encoded, SER_NETWORK, PROTOCOL_VERSION);
        Payload candidate;
        stream >> candidate;
        // Generic special-tx extraction does not reject suffix bytes. Consensus
        // must use this decoder so a payload has exactly one wire encoding.
        if (!stream.empty()) return false;
        output = std::move(candidate);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

} // namespace

bool GlobalKeyTxPayload::IsTriviallyValid(int32_t transaction_version) const noexcept
{
    if (transaction_version != SPECIALTX_TYPE ||
        (version != PQ_GLOBAL_KEY_PAYLOAD_VERSION && version != 2) ||
        (owner_type != GlobalKeyOwner::ECDSA && owner_type != GlobalKeyOwner::P2MR) ||
        pro_tx_hash.IsNull() || transaction_inputs_hash.IsNull() ||
        !IsGlobalKeyCandidateStructurallyValid(candidate) ||
        !HasAuthorization(authorization)) {
        return false;
    }
    const bool shrincs{owner_leaf_version == shrincs_dev::OWNER_SUITE};
    if ((version == 2) != (owner_type == GlobalKeyOwner::P2MR && (shrincs || next_owner_suite == shrincs_dev::OWNER_SUITE)) ||
        !IsOwnerSuite(next_owner_suite)) return false;
    if (owner_type == GlobalKeyOwner::P2MR) {
        return (operation == GlobalKeyOperation::INITIAL ||
                (operation == GlobalKeyOperation::ROTATE && candidate.key_version > 1)) &&
               owner_key_version != 0 && IsOwnerSuite(owner_leaf_version) &&
               (shrincs ? !IsAllZero(shrincs_owner_opening) : !IsNullOwnerPublicKey(owner_opening)) &&
               !IsNullOwnerPublicKey(next_owner_commitment) && IsAllZero(owner_authorization) &&
               (shrincs ? shrincs_dev::HasValidSignatureSize(shrincs_owner_authorization) : HasAuthorization(pq_owner_authorization));
    }
    if (owner_key_version != 0 || owner_leaf_version != 0 || !IsAllZero(owner_opening) || !IsAllZero(next_owner_commitment) || !next_owner_nonce.IsNull() ||
        !IsAllZero(pq_owner_authorization)) return false;
    if (operation == GlobalKeyOperation::INITIAL) {
        // Version one is first registration. Higher versions are the same
        // owner + new-key-PoP transcript used to recover a revoked operator;
        // registry state decides whether that recovery is currently allowed.
        return IsStructurallyCanonicalCompactSignature(owner_authorization);
    }
    if (operation == GlobalKeyOperation::ROTATE) {
        return candidate.key_version > 1 && IsAllZero(owner_authorization);
    }
    return false;
}

std::optional<uint256> GetGlobalOwnerRegistrationAuthorizationHash(
    const uint256& genesis_hash,
    const GlobalKeyTxPayload& payload)
{
    if (genesis_hash.IsNull() ||
        (payload.version != PQ_GLOBAL_KEY_PAYLOAD_VERSION && payload.version != 2) ||
        (payload.owner_type != GlobalKeyOwner::ECDSA && payload.owner_type != GlobalKeyOwner::P2MR) ||
        (payload.operation != GlobalKeyOperation::INITIAL && payload.operation != GlobalKeyOperation::ROTATE) ||
        payload.pro_tx_hash.IsNull() ||
        payload.transaction_inputs_hash.IsNull() ||
        !IsGlobalKeyCandidateStructurallyValid(payload.candidate)) {
        return std::nullopt;
    }

    CHashWriter writer{SER_GETHASH, 0};
    WriteDomain(writer, payload.owner_type == GlobalKeyOwner::P2MR
        ? PQ_GLOBAL_OWNER_REGISTER_CONTEXT : PQ_GLOBAL_OWNER_REGISTER_DOMAIN);
    writer << genesis_hash << PQ_GLOBAL_KEY_TX_VERSION << payload.version << static_cast<uint8_t>(payload.owner_type)
           << static_cast<uint8_t>(payload.operation) << payload.pro_tx_hash
           << payload.candidate.version << payload.candidate.profile
           << payload.candidate.key_version << payload.candidate.public_key
           << payload.candidate.child_key_commitment
           << payload.candidate.activated_height
           << payload.transaction_inputs_hash;
    if (payload.owner_type == GlobalKeyOwner::P2MR) {
        const auto current{OwnerOpeningCommitment(genesis_hash, payload.owner_leaf_version, payload.owner_opening, payload.shrincs_owner_opening)};
        if (IsNullOwnerPublicKey(current) || current == payload.next_owner_commitment ||
            payload.owner_opening == payload.candidate.public_key ||
            payload.next_owner_commitment == OwnerAuthorityCommitment(genesis_hash, payload.candidate.public_key) ||
            IsNullOwnerPublicKey(payload.next_owner_commitment) || payload.owner_key_version == 0) return std::nullopt;
        writer << payload.owner_key_version << payload.owner_leaf_version << current;
        if (payload.version == 2) writer << payload.next_owner_suite;
        writer << payload.next_owner_commitment << payload.next_owner_nonce;
    }
    return writer.GetHash();
}

bool VerifyGlobalOwnerRegistrationAuthorization(
    const uint256& genesis_hash,
    const GlobalKeyTxPayload& payload,
    const CKeyID& previous_owner_key_id)
{
    const auto digest = GetGlobalOwnerRegistrationAuthorizationHash(
        genesis_hash, payload);
    if (payload.owner_type != GlobalKeyOwner::ECDSA || previous_owner_key_id.IsNull() ||
        !digest || !payload.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION)) {
        return false;
    }
    // A legacy owner delegates rotations to its operator until enrolling a hidden owner commitment.
    if (payload.operation == GlobalKeyOperation::ROTATE) return true;
    const std::vector<unsigned char> signature{
        payload.owner_authorization.begin(),
        payload.owner_authorization.end()};
    return CHashSigner::VerifyHash(*digest, previous_owner_key_id, signature);
}

bool VerifyGlobalOwnerRegistrationAuthorization(
    const uint256& genesis_hash, const GlobalKeyTxPayload& payload,
    const CKeyID& previous_owner_key_id, const OwnerKeyRecord& previous_owner)
{
    if (!previous_owner.IsStructurallyValid()) return false;
    if (!previous_owner.HasActiveKey()) {
        return VerifyGlobalOwnerRegistrationAuthorization(genesis_hash, payload, previous_owner_key_id);
    }
    const auto digest = GetGlobalOwnerRegistrationAuthorizationHash(genesis_hash, payload);
    return payload.owner_type == GlobalKeyOwner::P2MR &&
           payload.owner_key_version == previous_owner.key_version && payload.owner_leaf_version == previous_owner.suite &&
           OwnerOpeningCommitment(genesis_hash, payload.owner_leaf_version, payload.owner_opening, payload.shrincs_owner_opening) == previous_owner.commitment && digest &&
           payload.IsTriviallyValid(PQ_GLOBAL_KEY_TX_VERSION) &&
           (payload.owner_leaf_version == shrincs_dev::OWNER_SUITE ?
            shrincs_dev::VerifyOwner(payload.shrincs_owner_opening, Span{*digest}, payload.shrincs_owner_authorization) :
            p2mr::VerifySignature(payload.owner_leaf_version, payload.owner_opening, *digest,
               std::span{reinterpret_cast<const uint8_t*>(PQ_GLOBAL_OWNER_REGISTER_CONTEXT.data()),
                         PQ_GLOBAL_OWNER_REGISTER_CONTEXT.size()}, payload.pq_owner_authorization));
}

bool OperatorOpensAuthority(const uint256& genesis, const GlobalPublicKey& operator_key,
                            const RoleCommitment& owner_root, const RoleCommitment& voting_root)
{
    if (IsNullOwnerPublicKey(operator_key)) return false;
    return OwnerAuthorityCommitment(genesis, operator_key) == owner_root ||
           VotingAuthorityCommitment(genesis, operator_key) == voting_root;
}

const char* GlobalAuthorityError(const uint256& genesis, const GlobalKeyTxPayload& payload,
                                 const CDeterministicMNState& member)
{
    const bool rotates_owner{payload.owner_type == GlobalKeyOwner::P2MR};
    const auto& owner{rotates_owner ? payload.next_owner_commitment : member.pqOwnerKey.commitment};
    const auto& voter{member.pqVotingKey.commitment};
    if (rotates_owner && !member.boundCollateralOwnerRoot.IsNull() &&
        member.boundCollateralOwnerRoot == uint256{Span{owner}}) return "bad-protx-bootstrap-owner-reuse";
    if (rotates_owner && owner == voter) return "bad-protx-pq-authority-reuse";
    if (p2mr::MatchesRoot(member.scriptPayout, owner) || p2mr::MatchesRoot(member.scriptOperatorPayout, owner)) {
        return "bad-protx-payee-reuse";
    }
    if (rotates_owner) {
        const auto opened_payment{OwnerOpeningPaymentScript(genesis, payload.owner_leaf_version, payload.owner_opening, payload.shrincs_owner_opening)};
        if (member.scriptPayout == opened_payment || member.scriptOperatorPayout == opened_payment) {
            return "bad-protx-payee-reuse";
        }
    }
    if (OperatorOpensAuthority(genesis, payload.candidate.public_key, owner, voter)) {
        return "bad-protx-pq-operator-reuse";
    }
    const auto payment_script{p2mr::AuthorityScript(genesis,
        p2mr::KeyCommitment(genesis, payload.candidate.public_key, p2mr::Role::PAYMENT), p2mr::Role::PAYMENT)};
    if (member.scriptPayout == payment_script || member.scriptOperatorPayout == payment_script) {
        return "bad-protx-payee-reuse";
    }
    return nullptr;
}

bool OpensCollateral(const uint256& genesis, const CScript& collateral_script, const uint256& bound_commitment,
                     const LegacyRoleOpening& key)
{
    if (IsNullOwnerPublicKey(key) || !p2mr::IsOutput(collateral_script)) return false;
    const uint256 commitment{p2mr::KeyCommitment(genesis, key)};
    return bound_commitment.IsNull() ? p2mr::CollateralScript(genesis, commitment) == collateral_script : commitment == bound_commitment;
}

bool GlobalKeyExposesCollateral(const uint256& genesis, const GlobalKeyTxPayload& payload,
                                const CScript& collateral_script, const uint256& bound_commitment)
{
    if (!p2mr::IsOutput(collateral_script)) return false;
    const auto opens_collateral = [&](const LegacyRoleOpening& key) {
        return OpensCollateral(genesis, collateral_script, bound_commitment, key);
    };
    return opens_collateral(payload.candidate.public_key) ||
           (payload.owner_type == GlobalKeyOwner::P2MR &&
            (opens_collateral(payload.owner_opening) || p2mr::MatchesRoot(collateral_script, payload.next_owner_commitment)));
}

bool DecodeGlobalKeyTxPayload(const std::vector<unsigned char>& encoded,
                              GlobalKeyTxPayload& payload) noexcept
{
    return DecodeStrict(encoded, GlobalKeyTxPayload::WIRE_SIZE,
                        GlobalKeyTxPayload::PQ_OWNER_WIRE_SIZE + 1, payload);
}

bool RecoveryReadinessTxPayload::IsTriviallyValid(int32_t transaction_version) const noexcept
{
    return transaction_version == SPECIALTX_TYPE && readiness.IsStructurallyValid() &&
           HasAuthorization(signature);
}

bool DecodeRecoveryReadinessTxPayload(const std::vector<unsigned char>& encoded,
                                     RecoveryReadinessTxPayload& payload) noexcept
{
    return DecodeStrict(encoded, RecoveryReadinessTxPayload::WIRE_SIZE,
                        RecoveryReadinessTxPayload::WIRE_SIZE, payload);
}

} // namespace llmq::pq
