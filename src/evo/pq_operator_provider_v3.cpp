// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see COPYING.
#include <evo/pq_operator_provider_v3.h>

namespace llmq::pq::operator_v2 {
namespace {

bool MatchesPayment(const ProviderParentState& parent, const RoleCommitment& root)
{
    return p2mr::MatchesRoot(parent.payout, root) || p2mr::MatchesRoot(parent.operator_payout, root) ||
           p2mr::MatchesRoot(parent.collateral_script, root);
}

bool DisclosesOtherRole(const uint256& genesis, const ProviderParentState& parent, const PublicKey& key)
{
    // Owner, vote and cold collateral commit to the same key under different domains.
    if (!IsNullOwnerPublicKey(parent.voting_root)) {
        const auto vote{p2mr::MakeShrincsVotingOpening(genesis, key)};
        if (!vote || vote->root == uint256{Span{parent.voting_root}}) return true;
    }
    if (!parent.bound_collateral_owner_root.IsNull() && p2mr::IsOutput(parent.collateral_script)) {
        const auto cold{p2mr::ShrincsColdCollateralKeyCommitment(genesis, key)};
        const auto bound{p2mr::ShrincsBoundCollateralRoot(genesis, cold, parent.bound_collateral_owner_root)};
        if (bound == uint256{Span{parent.collateral_script}.subspan(2)}) return true;
    }
    const uint256 root{p2mr::ShrincsPaymentRoot(genesis, key)};
    const CScript output{CScript{} << OP_2 << ToByteVector(root)};
    return output == parent.payout || output == parent.operator_payout || output == parent.collateral_script;
}

} // namespace

bool ProviderKeyPayload::HasOwnerHeader() const
{
    return version == PROVIDER_PAYLOAD_VERSION && owner_type == PROVIDER_OWNER_P2MR &&
           owner_key_version != 0 && owner_suite == shrincs_dev::OWNER_SUITE &&
           successor_owner_suite == shrincs_dev::OWNER_SUITE && !IsNullOwnerPublicKey(successor_owner_root);
}

bool ProviderKeyPayload::IsValid() const
{
    return HasOwnerHeader() && transition.IsValid() && shrincs_dev::HasValidSignatureSize(owner_proof);
}

bool DecodeProviderKeyPayload(const CTransaction& tx, ProviderKeyPayload& out)
{
    if (tx.nVersion != SYSCOIN_TX_VERSION_PQ_GLOBAL_KEY) return false;
    const int index{GetSyscoinDataOutput(tx)};
    if (index < 0) return false;
    const auto& output = tx.vout[index];
    if (output.nValue != 0 || output.scriptPubKey.size() > ProviderKeyPayload::MAX_WIRE_SIZE + 4) return false;
    std::vector<unsigned char> data;
    if (!GetSyscoinData(output.scriptPubKey, data) || data.size() > ProviderKeyPayload::MAX_WIRE_SIZE) return false;
    CScript canonical;
    canonical << OP_RETURN << data;
    if (output.scriptPubKey != canonical) return false;
    try {
        SpanReader stream{SER_NETWORK, PROTOCOL_VERSION, data};
        ProviderKeyPayload payload;
        stream >> payload;
        if (!stream.empty()) return false;
        out = std::move(payload);
        return true;
    } catch (const std::ios_base::failure&) {
        return false;
    }
}

bool IsProviderKeyRelayEnvelope(const CTransaction& tx, size_t output_index)
{
    if (tx.nVersion != SYSCOIN_TX_VERSION_PQ_GLOBAL_KEY ||
        tx.vin.empty() || output_index >= tx.vout.size() ||
        std::any_of(tx.vin.begin(), tx.vin.end(), [](const CTxIn& in) { return in.prevout.IsNull(); })) {
        return false;
    }
    const int envelope_index{GetSyscoinDataOutput(tx)};
    if (envelope_index < 0 || static_cast<size_t>(envelope_index) != output_index) return false;
    for (size_t i{0}; i < tx.vout.size(); ++i) {
        if (i == output_index) continue;
        const auto& script{tx.vout[i].scriptPubKey};
        if (!script.empty() && script.front() == OP_RETURN) return false;
    }
    ProviderKeyPayload payload;
    if (!DecodeProviderKeyPayload(tx, payload) ||
        payload.transition.inputs_hash != CalcTxInputsHash(tx)) return false;
    const bool rotate{payload.transition.operation == Operation::ROTATE};
    const auto inner_size{rotate ? KeyTransition::ROTATE_WIRE_SIZE : KeyTransition::WIRE_SIZE};
    const auto owner_proof_size{payload.owner_proof.size()};
    const auto body_size{inner_size + ProviderKeyPayload::OWNER_FIELDS_SIZE +
                         GetSizeOfCompactSize(owner_proof_size) + owner_proof_size};
    const auto limit{rotate ? ProviderKeyPayload::MAX_WIRE_SIZE :
                              ProviderKeyPayload::MAX_INITIAL_OR_RECOVERY_WIRE_SIZE};
    // Every v3 body is > 255 and < 65536, so the minimal encoding has a
    // single OP_RETURN and PUSHDATA2 with two length bytes. Decode additionally
    // reconstructs that exact script and consumes the whole body.
    static_assert(KeyTransition::WIRE_SIZE > 255 && ProviderKeyPayload::MAX_WIRE_SIZE < 65536);
    return body_size <= limit && tx.vout[output_index].scriptPubKey.size() == body_size + 4;
}

std::optional<uint256> GetProviderOwnerDigest(const uint256& genesis,
    const ProviderParentState& parent, const ProviderKeyPayload& payload)
{
    const auto& t{payload.transition};
    if (genesis.IsNull() || !payload.HasOwnerHeader() || t.protx != parent.protx ||
        !parent.owner.HasActiveKey() || parent.owner.suite != payload.owner_suite ||
        parent.owner.key_version != payload.owner_key_version) return std::nullopt;
    if (parent.revoked_height != 0 && (!parent.current_operator ||
        parent.revoked_height < parent.current_operator->activated_height)) return std::nullopt;
    if ((t.operation == Operation::RECOVERY) != (parent.revoked_height != 0)) return std::nullopt;
    if ((!parent.current_operator || t.candidate.child != parent.current_operator->child) &&
        t.candidate.child.first_epoch != parent.first_mutable_epoch) return std::nullopt;
    const auto hashes{GetTransitionDigests(genesis, parent.current_operator, t)};
    if (!hashes) return std::nullopt;
    const auto incumbent_root{OwnerOpeningCommitment(genesis, payload.owner_suite, {}, payload.owner_opening)};
    const auto operator_root{OwnerOpeningCommitment(genesis, payload.owner_suite, {}, t.candidate.public_key)};
    const auto& successor{payload.successor_owner_root};
    if (incumbent_root != parent.owner.commitment || payload.owner_opening == t.candidate.public_key ||
        incumbent_root == successor || successor == parent.voting_root ||
        operator_root == successor ||
        uint256{Span{successor}} == parent.bound_collateral_owner_root ||
        uint256{Span{operator_root}} == parent.bound_collateral_owner_root ||
        MatchesPayment(parent, successor) || MatchesPayment(parent, operator_root) ||
        DisclosesOtherRole(genesis, parent, payload.owner_opening) ||
        DisclosesOtherRole(genesis, parent, t.candidate.public_key)) return std::nullopt;
    if (parent.current_operator &&
        (payload.owner_opening == parent.current_operator->public_key ||
         successor == OwnerOpeningCommitment(genesis, payload.owner_suite, {}, parent.current_operator->public_key))) {
        return std::nullopt;
    }
    return TaggedHash("SYS_SHRINCS_OPERATOR_PROVIDER_OWNER_V3", genesis,
        payload.version, payload.owner_type, hashes->candidate, payload.owner_key_version,
        payload.owner_suite, incumbent_root, payload.successor_owner_suite, successor,
        payload.successor_owner_nonce);
}

std::optional<ProviderSuccessor> CheckProviderKeyTransition(const uint256& genesis,
    const ProviderParentState& parent, const CTransaction& tx, int32_t block_height)
{
    if (block_height <= 0 || tx.vin.empty()) return std::nullopt;
    ProviderKeyPayload payload;
    if (!DecodeProviderKeyPayload(tx, payload) ||
        payload.transition.inputs_hash != CalcTxInputsHash(tx)) return std::nullopt;
    if (payload.transition.operation == Operation::RECOVERY &&
        static_cast<uint64_t>(block_height) < static_cast<uint64_t>(parent.revoked_height) +
            OWNER_RECOVERY_DELAY_BLOCKS) return std::nullopt;
    if (parent.current_operator && static_cast<uint32_t>(block_height) <= parent.current_operator->activated_height) {
        return std::nullopt;
    }
    const auto owner_hash{GetProviderOwnerDigest(genesis, parent, payload)};
    if (!owner_hash || !shrincs_dev::VerifyOwner(payload.owner_opening, Span{*owner_hash}, payload.owner_proof) ||
        !VerifyTransition(genesis, parent.current_operator, payload.transition)) return std::nullopt;
    ProviderSuccessor result{payload.transition.candidate, parent.owner};
    if (!result.owner.UpdateCommitment(payload.successor_owner_root, block_height,
        payload.successor_owner_nonce, payload.successor_owner_suite)) return std::nullopt;
    result.global.activated_height = block_height;
    return result;
}

} // namespace llmq::pq::operator_v2
