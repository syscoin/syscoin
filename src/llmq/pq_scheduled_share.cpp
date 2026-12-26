// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_scheduled_share.h>

#include <llmq/pq_chainlock_verify.h>

namespace llmq::pq::scheduled_share {
namespace {
bool ValidAuthority(const FrozenAuthority& authority)
{
    const auto& tree{authority.tree};
    const auto expected_id{GetChildKeyTreeId(tree.genesis_hash, authority.operator_id,
                                             tree.generation, tree.first_epoch)};
    return authority.profile == CHILD_SHRINCS_V1 && tree.profile == authority.profile &&
           expected_id && tree.tree_id == *expected_id &&
           tree.depth == CHILD_KEY_TREE_DEPTH &&
           tree.IndexForEpoch(authority.epoch).has_value() && !authority.outer_root.IsNull() &&
           !authority.quorum_base_hash.IsNull() && authority.member_index < QUORUM_SIZE;
}

template <typename Transcript>
bool MatchesMember(const FrozenAuthority& authority, const Transcript& transcript)
{
    return authority.operator_id == transcript.member_pro_tx_hash &&
           authority.member_index == transcript.member_index &&
           authority.epoch == transcript.quorum_epoch &&
           authority.quorum_base_hash == transcript.quorum_base_hash;
}
} // namespace

std::optional<FrozenAuthority> FrozenAuthority::FromRoster(const uint256& genesis,
    const FrozenQuorumRoster& roster, std::size_t member_index)
{
    const auto& descriptor{roster.descriptor};
    if (member_index >= roster.members.size() || !descriptor.IsStructurallyValid(CHILD_SHRINCS_V1) ||
        !IsQuorumMemberSet(descriptor.valid_members, member_index)) return std::nullopt;
    const auto& member{roster.members[member_index]};
    if (!member.eligible || !member.child_root) return std::nullopt;
    const auto& record{*member.child_root};
    const auto& commitment{record.commitment};
    if (record.pro_tx_hash != member.pro_tx_hash || record.epoch != descriptor.epoch ||
        record.global_key_version == 0 || commitment.version != CHILD_KEY_TREE_COMMITMENT_VERSION ||
        commitment.profile != descriptor.profile || commitment.usage_cap != SCHEDULED_USAGE_CAP) {
        return std::nullopt;
    }
    FrozenAuthority authority{
        .tree = {genesis, commitment.tree_id, commitment.generation, commitment.first_epoch,
                 commitment.depth, commitment.profile},
        .outer_root = commitment.root,
        .operator_id = member.pro_tx_hash,
        .epoch = descriptor.epoch,
        .quorum_base_hash = descriptor.base_hash,
        .member_index = static_cast<uint16_t>(member_index),
        .profile = commitment.profile,
    };
    if (!ValidAuthority(authority)) return std::nullopt;
    return authority;
}

ShareBinding::ShareBinding(const FrozenAuthority& authority, uint8_t slot, const uint256& message)
    : m_authority{authority}, m_slot{slot},
      m_message{TaggedHash("SYS_PQ_SHRINCS_SCHEDULED_SHARE_V1", authority.tree.genesis_hash,
                           authority.outer_root, authority.operator_id, authority.tree.tree_id,
                           authority.tree.generation, authority.epoch, slot, message)}
{}

std::optional<ShareBinding> MakeBinding(const FrozenAuthority& authority,
    const ChainLockScheduleConfig& schedule, const ChainLockShareTranscript& transcript)
{
    if (!ValidAuthority(authority) || !MatchesMember(authority, transcript) ||
        !transcript.IsStructurallyValid(CHILD_SHRINCS_V1)) return std::nullopt;
    const auto slot{ChainLockLeafIndex(schedule, authority.epoch, transcript.statement.height)};
    if (!slot) return std::nullopt;
    return ShareBinding{authority, *slot, GetChainLockShareHash(authority.tree.genesis_hash, transcript)};
}

std::optional<ShareBinding> MakeBinding(const FrozenAuthority& authority,
    const PaymentAuditScheduleConfig& schedule, const PaymentAuditShareTranscript& transcript)
{
    const auto& statement{transcript.statement};
    if (!ValidAuthority(authority) || !MatchesMember(authority, transcript) ||
        !transcript.IsStructurallyValid(CHILD_SHRINCS_V1)) return std::nullopt;
    const auto slot{PaymentAuditLeafIndex(schedule, statement.commitment.subject_epoch,
                                         statement.commitment.seal_height, authority.epoch)};
    if (!slot) return std::nullopt;
    return ShareBinding{authority, *slot, GetPaymentAuditShareHash(authority.tree.genesis_hash, transcript)};
}

bool VerifyEpochKey(const FrozenAuthority& authority, const ChildKeyProof& proof)
{
    return proof.IsStructurallyValid() &&
           VerifyChildKeyTreePath(authority.tree, authority.outer_root, authority.epoch,
                                  proof.public_key, proof.siblings);
}

bool VerifyFull(const ShareBinding& binding, const AuthenticatedChildSignature& proof)
{
    return VerifyEpochKey(binding.Authority(), proof.key_proof) &&
           shrincs_dev::VerifyScheduledShare(proof.key_proof.public_key, binding.Message(),
                                             proof.body, binding.Slot());
}
} // namespace llmq::pq::scheduled_share
