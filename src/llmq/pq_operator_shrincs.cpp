// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see COPYING.
#include <llmq/pq_operator_shrincs.h>

namespace llmq::pq::operator_v2 {

std::optional<TransitionDigests> GetTransitionDigests(
    const uint256& genesis, const std::optional<OperatorRecord>& current,
    const KeyTransition& t)
{
    if (genesis.IsNull() || !t.IsHeaderValid() || !t.candidate.IsValid() ||
        t.candidate.activated_height != 0) return std::nullopt;
    const auto& candidate = t.candidate;
    const auto candidate_tree_id{GetChildKeyTreeId(genesis, t.protx,
        candidate.child.generation, candidate.child.first_epoch)};
    if (!candidate_tree_id || *candidate_tree_id != candidate.child.tree_id) return std::nullopt;
    if (t.operation == Operation::INITIAL) {
        if (current || candidate.key_version != 1 || candidate.child.generation != 1) return std::nullopt;
        return TransitionDigests{TaggedHash("SYS_OPERATOR_REGISTER_POP_V2", genesis,
            t.version, static_cast<uint8_t>(t.operation), t.protx, t.inputs_hash, candidate), std::nullopt};
    }
    if (!current || !current->IsValid() || current->activated_height == 0 ||
        current->key_version == std::numeric_limits<uint32_t>::max() ||
        candidate.key_version != current->key_version + 1 ||
        candidate.public_key == current->public_key) return std::nullopt;
    const bool same_child{candidate.child == current->child};
    if (same_child && t.operation == Operation::RECOVERY) return std::nullopt;
    if (!same_child && (!CanAdvanceChildKeyTreeGeneration(current->child.generation) ||
        candidate.child.generation != current->child.generation + 1 ||
        candidate.child.root == current->child.root ||
        candidate.child.tree_id == current->child.tree_id)) return std::nullopt;
    const auto transition = [&](std::string_view domain) {
        return TaggedHash(domain, genesis, t.version, static_cast<uint8_t>(t.operation),
                          t.protx, t.inputs_hash, *current, candidate);
    };
    if (t.operation == Operation::RECOVERY) {
        return TransitionDigests{transition("SYS_OPERATOR_RECOVERY_POP_V2"), std::nullopt};
    }
    return TransitionDigests{transition("SYS_OPERATOR_ROTATE_POP_V2"),
                             transition("SYS_OPERATOR_ROTATE_CURRENT_V2")};
}

bool VerifyTransition(const uint256& genesis,
    const std::optional<OperatorRecord>& current, const KeyTransition& transition)
{
    if (!transition.IsValid()) return false;
    const auto hashes{GetTransitionDigests(genesis, current, transition)};
    if (!hashes || !shrincs_dev::VerifyStatelessOperator(transition.candidate.public_key,
        Span{hashes->candidate}, transition.candidate_pop)) return false;
    return !hashes->current || shrincs_dev::VerifyStatelessOperator(current->public_key,
        Span{*hashes->current}, transition.current_authorization);
}

std::optional<uint256> GetProviderServiceAuthorizationHash(
    const uint256& genesis, const OperatorRecord& current,
    const ProviderServiceAuthorization& a)
{
    if (genesis.IsNull() || !current.IsValid() || current.activated_height == 0 ||
        !a.IsStructurallyValid() || a.global_key_version != current.key_version) return std::nullopt;
    CHashWriter writer{SER_GETHASH, 0};
    WriteDomain(writer, "SYS_OPERATOR_PROVIDER_SERVICE_V2");
    writer << genesis << a.version << a.payload_version << a.pro_tx_hash << current
           << static_cast<uint8_t>(a.service.network) << a.service.address_size
           << a.service.address << a.service.port << a.operator_payout_script
           << a.nevm_address.has_value();
    if (a.nevm_address) writer << *a.nevm_address;
    writer << a.transaction_inputs_hash;
    return writer.GetHash();
}

bool VerifyProviderServiceAuthorization(const uint256& genesis,
    const OperatorRecord& current, const ProviderServiceAuthorization& authorization,
    const Signature& signature)
{
    const auto digest{GetProviderServiceAuthorizationHash(genesis, current, authorization)};
    return digest && shrincs_dev::VerifyStatelessOperator(current.public_key, Span{*digest}, signature);
}

std::optional<uint256> GetProviderRevokeAuthorizationHash(
    const uint256& genesis, const OperatorRecord& current,
    const ProviderRevokeAuthorization& a)
{
    if (genesis.IsNull() || !current.IsValid() || current.activated_height == 0 ||
        !a.IsStructurallyValid() || a.global_key_version != current.key_version) return std::nullopt;
    return TaggedHash("SYS_OPERATOR_PROVIDER_REVOKE_V2", genesis, a.version, a.payload_version,
                      a.pro_tx_hash, current, a.reason, a.transaction_inputs_hash);
}

bool VerifyProviderRevokeAuthorization(const uint256& genesis,
    const OperatorRecord& current, const ProviderRevokeAuthorization& authorization,
    const Signature& signature)
{
    const auto digest{GetProviderRevokeAuthorizationHash(genesis, current, authorization)};
    return digest && shrincs_dev::VerifyStatelessOperator(current.public_key, Span{*digest}, signature);
}

std::optional<uint256> GetMNAUTHAuthorizationHash(
    const uint256& genesis, const OperatorRecord& initiator, const OperatorRecord& responder,
    const MNAUTHTranscript& t, uint64_t required_service_flags)
{
    if (genesis.IsNull() || !t.IsStructurallyValid(required_service_flags) ||
        !initiator.IsValid() || !responder.IsValid() || !initiator.activated_height ||
        !responder.activated_height || initiator.key_version != t.initiator_global_key_version ||
        responder.key_version != t.responder_global_key_version) return std::nullopt;
    CHashWriter writer{SER_GETHASH, 0};
    WriteDomain(writer, "SYS_OPERATOR_MNAUTH_V2");
    writer << genesis << MNAUTH_WIRE_VERSION << t.version << t.network_magic
           << t.initiator_pro_tx_hash << t.responder_pro_tx_hash << initiator << responder
           << t.initiator_cookie << t.responder_cookie << t.initiator_challenge
           << t.responder_challenge << t.initiator_version_nonce << t.responder_version_nonce
           << t.initiator_protocol_version << t.responder_protocol_version
           << t.initiator_service_flags << t.responder_service_flags;
    for (const auto* endpoint : {&t.initiator_endpoint, &t.responder_endpoint}) {
        writer << static_cast<uint8_t>(endpoint->network) << endpoint->address_size
               << endpoint->address << endpoint->port;
    }
    writer << static_cast<uint8_t>(t.signer_role);
    return writer.GetHash();
}

bool VerifyMNAUTH(const uint256& genesis, const OperatorRecord& initiator,
    const OperatorRecord& responder, const MNAUTHTranscript& transcript,
    uint64_t required_service_flags, const MNAUTHMessage& message)
{
    if (!message.IsHeaderValid() || message.role != transcript.signer_role) return false;
    const bool is_initiator{message.role == MNAUTHSignerRole::INITIATOR};
    const auto& protx{is_initiator ? transcript.initiator_pro_tx_hash : transcript.responder_pro_tx_hash};
    const auto& signer{is_initiator ? initiator : responder};
    if (message.protx != protx || message.key_version != signer.key_version) return false;
    const auto digest{GetMNAUTHAuthorizationHash(genesis, initiator, responder, transcript, required_service_flags)};
    return digest && shrincs_dev::VerifyStatelessOperator(signer.public_key, Span{*digest}, message.signature);
}

} // namespace llmq::pq::operator_v2
