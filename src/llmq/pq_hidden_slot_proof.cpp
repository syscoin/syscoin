// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_hidden_slot_proof.h>

#include <llmq/pq_chainlock_verify.h>

#include <algorithm>
#include <utility>

namespace llmq::pq::hidden_slot {
namespace {
static_assert(crypto::CHAINLOCK_SLOTS == SCHEDULED_WOTS_CHAINLOCK_LEAF_COUNT);
static_assert(crypto::AUTHORIZED_SLOTS == SCHEDULED_WOTS_USAGE_CAP);

crypto::Hash HashBytes(const uint256& value)
{
    crypto::Hash bytes;
    std::copy(value.begin(), value.end(), bytes.begin());
    return bytes;
}

crypto::Context MakeContext(const FrozenAuthority& authority)
{
    return {HashBytes(authority.tree.genesis_hash), HashBytes(authority.operator_id),
            HashBytes(authority.tree.tree_id), authority.tree.generation, authority.epoch};
}

bool ValidAuthority(const FrozenAuthority& authority)
{
    const auto& tree{authority.tree};
    const auto expected_id{GetChildKeyTreeId(tree.genesis_hash, authority.operator_id,
                                             tree.generation, tree.first_epoch)};
    return authority.profile == crypto::PROFILE_ID && tree.profile == authority.profile &&
           expected_id && tree.tree_id == *expected_id &&
           tree.depth == CHILD_KEY_TREE_DEPTH &&
           tree.IndexForEpoch(authority.epoch).has_value() && !authority.outer_root.IsNull() &&
           !authority.quorum_base_hash.IsNull() && authority.member_index < QUORUM_SIZE;
}

bool SameAuthority(const FrozenAuthority& left, const FrozenAuthority& right)
{
    return left.tree.genesis_hash == right.tree.genesis_hash &&
           left.tree.tree_id == right.tree.tree_id && left.tree.generation == right.tree.generation &&
           left.tree.first_epoch == right.tree.first_epoch && left.tree.depth == right.tree.depth &&
           left.tree.profile == right.tree.profile &&
           left.outer_root == right.outer_root && left.operator_id == right.operator_id &&
           left.epoch == right.epoch && left.quorum_base_hash == right.quorum_base_hash &&
           left.member_index == right.member_index && left.profile == right.profile;
}

template <typename Transcript>
bool MatchesMember(const FrozenAuthority& authority, const Transcript& transcript)
{
    return authority.operator_id == transcript.member_pro_tx_hash &&
           authority.member_index == transcript.member_index &&
           authority.epoch == transcript.quorum_epoch &&
           authority.quorum_base_hash == transcript.quorum_base_hash;
}

bool VerifyEpochRoot(const FrozenAuthority& authority, const crypto::Hash& epoch_root,
                     const OuterPath& path)
{
    // Use the existing outer tree's epoch offset, domain, tree metadata and
    // ordered hashing. The reconstructed epoch root occupies its 32-byte leaf.
    return VerifyChildKeyTreePath(authority.tree, authority.outer_root, authority.epoch, epoch_root, path);
}
} // namespace

std::optional<FrozenAuthority> FrozenAuthority::FromRoster(const uint256& genesis,
    const FrozenQuorumRoster& roster, std::size_t member_index)
{
    const auto& descriptor{roster.descriptor};
    if (member_index >= roster.members.size() || !descriptor.IsStructurallyValid(crypto::PROFILE_ID) ||
        !IsQuorumMemberSet(descriptor.valid_members, member_index)) return std::nullopt;
    const auto& member{roster.members[member_index]};
    if (!member.eligible || !member.child_root) return std::nullopt;
    const auto& record{*member.child_root};
    const auto& commitment{record.commitment};
    if (record.pro_tx_hash != member.pro_tx_hash || record.epoch != descriptor.epoch ||
        record.global_key_version == 0 || commitment.version != CHILD_KEY_TREE_COMMITMENT_VERSION ||
        commitment.profile != descriptor.profile || commitment.usage_cap != SCHEDULED_WOTS_USAGE_CAP) {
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
    : m_authority{authority}, m_context{MakeContext(authority)}, m_slot{slot}, m_message{HashBytes(message)}
{}

crypto::Hash ShareBinding::OuterRoot() const noexcept
{
    return HashBytes(m_authority.outer_root);
}

std::optional<ShareBinding> MakeBinding(const FrozenAuthority& authority,
    const ChainLockScheduleConfig& schedule, const ChainLockShareTranscript& transcript)
{
    if (!ValidAuthority(authority) || !MatchesMember(authority, transcript) ||
        !transcript.IsStructurallyValid(crypto::PROFILE_ID)) return std::nullopt;
    const auto slot{ChainLockLeafIndex(schedule, authority.epoch, transcript.statement.height)};
    if (!slot) return std::nullopt;
    return ShareBinding{authority, *slot, GetChainLockShareHash(authority.tree.genesis_hash, transcript)};
}

std::optional<ShareBinding> MakeBinding(const FrozenAuthority& authority,
    const PaymentAuditScheduleConfig& schedule, const PaymentAuditShareTranscript& transcript)
{
    const auto& statement{transcript.statement};
    if (!ValidAuthority(authority) || !MatchesMember(authority, transcript) ||
        !transcript.IsStructurallyValid(crypto::PROFILE_ID)) return std::nullopt;
    const auto slot{PaymentAuditLeafIndex(schedule, statement.commitment.subject_epoch,
                                         statement.commitment.seal_height, authority.epoch)};
    if (!slot) return std::nullopt;
    return ShareBinding{authority, *slot, GetPaymentAuditShareHash(authority.tree.genesis_hash, transcript)};
}

bool VerifyFull(const ShareBinding& binding, const FullProof& proof, crypto::Hash* recovered_leaf)
{
    const auto& context{binding.SigningContext()};
    const auto leaf{crypto::RecoverLeaf(context, binding.Slot(), binding.OuterRoot(), binding.Message(), proof.body)};
    if (!leaf) return false;
    const auto epoch_root{crypto::RootFromPath(context, binding.Slot(), *leaf, proof.inner)};
    if (!epoch_root || !VerifyEpochRoot(binding.Authority(), *epoch_root, proof.outer)) return false;
    if (recovered_leaf) *recovered_leaf = *leaf;
    return true;
}

PairCache::PairCache(const FrozenAuthority& authority, const OuterPath& outer, crypto::PairTree tree)
    : m_authority{authority}, m_outer{outer}, m_tree{std::move(tree)}
{}

std::optional<PairCache> PairCache::Build(const FrozenAuthority& authority, const PairDescriptor& descriptor)
{
    if (!ValidAuthority(authority)) return std::nullopt;
    auto tree{crypto::PairTree::Build(MakeContext(authority), descriptor.pairs)};
    if (!VerifyEpochRoot(authority, tree.Root(), descriptor.outer)) return std::nullopt;
    return PairCache{authority, descriptor.outer, std::move(tree)};
}

bool PairCache::NeedsSibling(uint32_t slot) const noexcept
{
    return slot < crypto::AUTHORIZED_SLOTS - 1 && !m_expansions[slot / 2].has_value();
}

std::optional<crypto::Hash> PairCache::RememberPair(const ShareBinding& binding, const crypto::Hash& leaf,
                                                    const std::optional<crypto::Hash>& sibling)
{
    if (!SameAuthority(m_authority, binding.Authority())) return std::nullopt;
    const auto& context{binding.SigningContext()};
    const uint32_t slot{binding.Slot()};
    const uint32_t pair{slot / 2};
    const uint32_t side{slot % 2};
    auto& expanded{m_expansions[pair]};
    std::optional<crypto::Hash> neighbor{sibling};
    if (expanded) {
        if ((*expanded)[side] != leaf || (neighbor && *neighbor != (*expanded)[1 - side])) return std::nullopt;
        neighbor = (*expanded)[1 - side];
    } else if (slot == crypto::AUTHORIZED_SLOTS - 1) {
        const auto padding{crypto::PaddingLeaf(context, slot + 1)};
        if (neighbor && *neighbor != padding) return std::nullopt;
        neighbor = padding;
    }
    if (!neighbor) return std::nullopt;
    std::array<crypto::Hash, 2> children;
    children[side] = leaf;
    children[1 - side] = *neighbor;
    if (!expanded && m_tree.Pair(pair) != crypto::PairRoot(context, pair, children[0], children[1])) {
        return std::nullopt;
    }
    expanded = children;
    return neighbor;
}

std::optional<FullProof> PairCache::Expand(const ShareBinding& binding, const crypto::Body& body,
                                           const std::optional<crypto::Hash>& sibling)
{
    const auto leaf{crypto::RecoverLeaf(binding.SigningContext(), binding.Slot(), binding.OuterRoot(), binding.Message(), body)};
    if (!leaf) return std::nullopt;
    const auto neighbor{RememberPair(binding, *leaf, sibling)};
    if (!neighbor) return std::nullopt;
    return AssembleCandidate(binding.Slot(), body, neighbor);
}

std::optional<FullProof> PairCache::AssembleCandidate(uint32_t slot, const crypto::Body& body,
                                                     const std::optional<crypto::Hash>& sibling) const
{
    if (slot >= crypto::AUTHORIZED_SLOTS) return std::nullopt;
    auto neighbor{sibling};
    if (!neighbor) {
        if (const auto& pair{m_expansions[slot / 2]}) {
            neighbor = (*pair)[1 - slot % 2];
        } else if (slot == crypto::AUTHORIZED_SLOTS - 1) {
            neighbor = crypto::PaddingLeaf(MakeContext(m_authority), slot + 1);
        } else {
            return std::nullopt;
        }
    }
    const auto upper{m_tree.Path(slot / 2)};
    if (!upper) return std::nullopt;
    FullProof full{body, {}, m_outer};
    full.inner.front() = *neighbor;
    std::copy(upper->begin(), upper->end(), full.inner.begin() + 1);
    return full;
}
} // namespace llmq::pq::hidden_slot
