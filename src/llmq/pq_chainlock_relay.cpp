// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_chainlock_relay.h>

#include <llmq/pq_child_key_tree.h>

#include <algorithm>
#include <utility>
#include <vector>

namespace llmq::pq {
uint256 GetRelayRosterId(const uint256& genesis, const QuorumDescriptor& roster)
{
    return TaggedHash("SYS_PQ_RELAY_DESCRIPTOR_ROSTER_V1", genesis, roster);
}

std::optional<ChainLockRelayCache::RosterSlot> ChainLockRelayCache::Find(const uint256& id) const
{
    if (id.IsNull()) return std::nullopt;
    for (const auto* view : {&m_accepted, &m_prepared}) {
        const auto it{std::find(view->ids.begin(), view->ids.end(), id)};
        if (it != view->ids.end()) return RosterSlot{*view, static_cast<size_t>(it - view->ids.begin())};
    }
    return std::nullopt;
}

void ChainLockRelayCache::SetRosters(VerifiedRosterSetPtr rosters)
{
    UpdateRosters(std::move(rosters), false);
}

void ChainLockRelayCache::SetPreparedRosters(VerifiedRosterSetPtr rosters)
{
    UpdateRosters(std::move(rosters), true);
}

void ChainLockRelayCache::UpdateRosters(VerifiedRosterSetPtr rosters, bool prepared)
{
    std::vector<LocalDescriptor> ready;
    {
        LOCK(m_mutex);
        auto& view{prepared ? m_prepared : m_accepted};
        if (!rosters) {
            view = {};
            if (!prepared) {
                m_prepared = {};
                m_pending_local.clear();
            }
            return;
        }
        if (rosters == view.rosters) return;
        RosterView next;
        next.rosters = std::move(rosters);
        for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
            auto& id{next.ids[slot]};
            id = GetRelayRosterId(next.rosters->GenesisHash(), next.rosters->Rosters()[slot].descriptor);
            const auto existing{Find(id)};
            next.entries[slot] = existing ? existing->view.entries[existing->slot] : std::make_shared<RosterEntries>();
        }
        view = std::move(next);
        for (auto it{m_pending_local.begin()}; it != m_pending_local.end();) {
            if (Find(it->id)) {
                ready.push_back(std::move(*it));
                it = m_pending_local.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (const auto& local : ready) (void)Accept(local.id, local.member, local.descriptor);
}

ChainLockRelayAvailability ChainLockRelayCache::Availability(bool for_signing_peer) const
{
    LOCK(m_mutex);
    return AvailabilityLocked(for_signing_peer && m_prepared.rosters ? m_prepared : m_accepted);
}

ChainLockRelayAvailability ChainLockRelayCache::AvailabilityLocked(const RosterView& view) const
{
    ChainLockRelayAvailability result;
    result.roster_ids = view.ids;
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        if (view.entries[slot]) result.members[slot] = view.entries[slot]->members;
    }
    return result;
}

std::shared_ptr<const ChainLockRelaySnapshot> ChainLockRelayCache::Snapshot() const
{
    LOCK(m_mutex);
    if (!m_accepted.rosters) return {};
    auto snapshot{std::shared_ptr<ChainLockRelaySnapshot>{new ChainLockRelaySnapshot}};
    snapshot->m_genesis = m_accepted.rosters->GenesisHash();
    snapshot->m_availability = AvailabilityLocked(m_accepted);
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        snapshot->m_descriptors[slot] = m_accepted.rosters->Rosters()[slot].descriptor;
        snapshot->m_entries[slot] = m_accepted.entries[slot]->entries;
    }
    return snapshot;
}

std::optional<CompactChainLockShare> ChainLockRelayCache::ExpandShare(
    const DescriptorChainLockShare& share, const PreparedChainLockContext& context) const
{
    const auto signer{share.GetSignerPosition()};
    if (!signer || share.statement_logical_id != context.StatementLogicalId()) return std::nullopt;
    const auto& roster{context.Rosters()[signer->quorum_slot].descriptor};
    const auto leaf{ChainLockLeafIndex(context.Schedule(), roster.epoch, context.Statement().height)};
    if (!leaf) return std::nullopt;
    const auto id{GetRelayRosterId(context.GenesisHash(), roster)};
    std::shared_ptr<const ChainLockRelaySnapshot::Entry> entry;
    {
        LOCK(m_mutex);
        const auto found{Find(id)};
        if (found) entry = found->view.entries[found->slot]->entries[signer->member_index];
    }
    if (!entry) return std::nullopt;
    CompactChainLockShare result{static_cast<const ChainLockShareRef&>(share), {}};
    result.authenticated_signature.key_proof = entry->key_proof;
    if (!entry->prepared.Expand(*leaf, share.signature, result.authenticated_signature.signature)) return std::nullopt;
    return result;
}

std::optional<ChildRelayDescriptor> ChainLockRelayCache::Get(const uint256& id, uint16_t member) const
{
    LOCK(m_mutex);
    const auto slot{Find(id)};
    if (!slot || member >= QUORUM_SIZE) return std::nullopt;
    const auto& entry{slot->view.entries[slot->slot]->entries[member]};
    if (!entry) return std::nullopt;
    ChildRelayDescriptor descriptor;
    descriptor.key_proof = entry->key_proof;
    entry->prepared.GetSubtreeRoots(descriptor.subtree_roots);
    return descriptor;
}

RelayDescriptorAdmission ChainLockRelayCache::Accept(const uint256& id, uint16_t member,
                                                     const ChildRelayDescriptor& descriptor)
{
    VerifiedRosterSetPtr rosters;
    size_t slot;
    {
        LOCK(m_mutex);
        const auto current{Find(id)};
        if (!current) return RelayDescriptorAdmission::INACTIVE;
        if (member >= QUORUM_SIZE || !IsQuorumMemberSet(current->view.rosters->Rosters()[current->slot].descriptor.valid_members, member)) {
            return RelayDescriptorAdmission::INVALID;
        }
        if (current->view.entries[current->slot]->entries[member]) return RelayDescriptorAdmission::ALREADY_KNOWN;
        slot = current->slot;
        rosters = current->view.rosters;
    }
    const auto& roster{rosters->Rosters()[slot]};
    const auto& frozen{roster.members[member]};
    if (!frozen.eligible || !frozen.child_root ||
        !VerifyCommittedChildKeyProof(rosters->GenesisHash(), frozen.child_root->commitment,
                                      roster.descriptor.epoch, descriptor.key_proof)) {
        return RelayDescriptorAdmission::INVALID;
    }
    auto prepared{scheduled_wots::PreparedSubtreeRoots::Build(descriptor.key_proof.public_key,
                                                               descriptor.subtree_roots)};
    if (!prepared) return RelayDescriptorAdmission::INVALID;

    LOCK(m_mutex);
    const auto current{Find(id)};
    if (!current) return RelayDescriptorAdmission::INACTIVE;
    auto& cached{*current->view.entries[current->slot]};
    if (cached.entries[member]) return RelayDescriptorAdmission::ALREADY_KNOWN;
    cached.entries[member] = std::make_shared<const ChainLockRelaySnapshot::Entry>(descriptor.key_proof,
                                                                                  std::move(*prepared));
    SetQuorumMember(cached.members, member);
    return RelayDescriptorAdmission::ACCEPTED;
}

void ChainLockRelayCache::RememberLocal(const uint256& genesis, const QuorumDescriptor& roster,
                                        uint16_t member, const ChildKeyProof& proof,
                                        const scheduled_wots::SecretKey& key)
{
    if (member >= QUORUM_SIZE) return;
    const auto id{GetRelayRosterId(genesis, roster)};
    ChildRelayDescriptor descriptor;
    {
        LOCK(m_mutex);
        const auto slot{Find(id)};
        if (slot && slot->view.entries[slot->slot]->entries[member]) return;
        if (std::any_of(m_pending_local.begin(), m_pending_local.end(), [&](const auto& local) {
                return local.id == id && local.member == member;
            })) return;
        if (!key.GetSubtreeRoots(descriptor.subtree_roots)) return;
        descriptor.key_proof = proof;
        if (!slot) {
            if (m_pending_local.size() == ACTIVE_QUORUMS) m_pending_local.pop_front();
            m_pending_local.push_back({id, member, std::move(descriptor)});
            return;
        }
    }
    (void)Accept(id, member, descriptor);
}

bool ChainLockRelaySnapshot::Covers(const ChainLockAnnouncement& announcement) const
{
    if (!announcement.IsStructurallyValid() ||
        GetQuorumContextHash(m_genesis, announcement.height, announcement.block_hash,
                             m_descriptors) != announcement.quorum_context_hash) return false;
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        if (!IsQuorumBitmapSubset(announcement.signer_bitmaps[slot], m_availability.members[slot])) return false;
    }
    return true;
}

bool ChainLockRelaySnapshot::Expand(const ChainLockScheduleConfig& schedule, const CompactFinalChainLock& compact,
                                    FinalChainLock& result) const
{
    if (!compact.IsStructurallyValid() ||
        GetQuorumContextHash(m_genesis, compact.statement.height, compact.statement.block_hash,
                             m_descriptors) != compact.statement.quorum_context_hash) return false;
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        if (!IsQuorumBitmapSubset(compact.signer_bitmaps[slot], m_availability.members[slot])) return false;
    }
    FinalChainLock full{compact.statement, compact.selected_quorum_mask, compact.signer_bitmaps, {}};
    full.signatures.reserve(FINAL_SIGNATURE_COUNT);
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        if (!(compact.selected_quorum_mask & (1U << slot))) continue;
        const auto leaf{ChainLockLeafIndex(schedule, m_descriptors[slot].epoch, compact.statement.height)};
        if (!leaf) return false;
        for (size_t member{0}; member < QUORUM_SIZE; ++member) {
            if (!IsQuorumMemberSet(compact.signer_bitmaps[slot], member)) continue;
            const auto& entry{*m_entries[slot][member]};
            const auto& signature{compact.signatures[full.signatures.size()]};
            auto& restored{full.signatures.emplace_back()};
            restored.key_proof = entry.key_proof;
            if (!entry.prepared.Expand(*leaf, signature, restored.signature)) return false;
        }
    }
    result = std::move(full);
    return true;
}
} // namespace llmq::pq
