// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_chainlock_relay.h>

#include <llmq/pq_child_key_tree.h>

#include <algorithm>
#include <utility>
#include <vector>

namespace llmq::pq {
namespace {
uint256 RosterId(const uint256& genesis, const QuorumDescriptor& roster)
{
    return TaggedHash("SYS_PQ_RELAY_DESCRIPTOR_ROSTER_V1", genesis, roster);
}
} // namespace

std::optional<size_t> ChainLockRelayCache::Find(const uint256& id) const
{
    if (!m_rosters || id.IsNull()) return std::nullopt;
    const auto it{std::find(m_ids.begin(), m_ids.end(), id)};
    if (it == m_ids.end()) return std::nullopt;
    return it - m_ids.begin();
}

void ChainLockRelayCache::SetRosters(VerifiedRosterSetPtr rosters)
{
    std::vector<LocalDescriptor> ready;
    {
        LOCK(m_mutex);
        if (!rosters) {
            m_rosters.reset();
            m_ids = {};
            m_entries = {};
            m_pending_local.clear();
            return;
        }
        if (rosters == m_rosters) return;
        std::array<uint256, ACTIVE_QUORUMS> new_ids;
        std::array<QuorumDescriptor, ACTIVE_QUORUMS> descriptors;
        for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
            descriptors[slot] = rosters->Rosters()[slot].descriptor;
            new_ids[slot] = RosterId(rosters->GenesisHash(), descriptors[slot]);
        }
        if (new_ids != m_ids) {
            decltype(m_entries) new_entries;
            std::array<std::optional<size_t>, ACTIVE_QUORUMS> old_slots;
            for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
                old_slots[slot] = Find(new_ids[slot]);
                if (!old_slots[slot]) new_entries[slot] = std::make_unique<RosterEntries>();
            }
            for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
                if (old_slots[slot]) new_entries[slot] = std::move(m_entries[*old_slots[slot]]);
            }
            m_entries = std::move(new_entries);
            m_ids = new_ids;
            m_descriptors = std::move(descriptors);
        }
        m_rosters = std::move(rosters);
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

ChainLockRelayAvailability ChainLockRelayCache::Availability() const
{
    LOCK(m_mutex);
    return AvailabilityLocked();
}

ChainLockRelayAvailability ChainLockRelayCache::AvailabilityLocked() const
{
    ChainLockRelayAvailability result;
    result.roster_ids = m_ids;
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        if (m_entries[slot]) result.members[slot] = m_entries[slot]->members;
    }
    return result;
}

std::shared_ptr<const ChainLockRelaySnapshot> ChainLockRelayCache::Snapshot() const
{
    LOCK(m_mutex);
    if (!m_rosters) return {};
    auto snapshot{std::shared_ptr<ChainLockRelaySnapshot>{new ChainLockRelaySnapshot}};
    snapshot->m_genesis = m_rosters->GenesisHash();
    snapshot->m_descriptors = m_descriptors;
    snapshot->m_availability = AvailabilityLocked();
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        snapshot->m_entries[slot] = m_entries[slot]->entries;
    }
    return snapshot;
}

std::optional<ChildRelayDescriptor> ChainLockRelayCache::Get(const uint256& id, uint16_t member) const
{
    LOCK(m_mutex);
    const auto slot{Find(id)};
    if (!slot || member >= QUORUM_SIZE) return std::nullopt;
    const auto& entry{m_entries[*slot]->entries[member]};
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
        if (member >= QUORUM_SIZE || !IsQuorumMemberSet(m_descriptors[*current].valid_members, member)) {
            return RelayDescriptorAdmission::INVALID;
        }
        if (m_entries[*current]->entries[member]) return RelayDescriptorAdmission::ALREADY_KNOWN;
        slot = *current;
        rosters = m_rosters;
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
    auto& cached{*m_entries[*current]};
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
    const auto id{RosterId(genesis, roster)};
    ChildRelayDescriptor descriptor;
    {
        LOCK(m_mutex);
        const auto slot{Find(id)};
        if (slot && m_entries[*slot]->entries[member]) return;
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

bool ChainLockRelayCache::CanRelay(const ChainLockScheduleConfig& schedule, const FinalChainLock& full,
                                   const ChainLockRelayAvailability& receiver) const
{
    LOCK(m_mutex);
    if (!m_rosters || receiver.roster_ids != m_ids ||
        GetQuorumContextHash(m_rosters->GenesisHash(), full.statement.height, full.statement.block_hash,
                             m_descriptors) != full.statement.quorum_context_hash) return false;
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        if (!IsQuorumBitmapSubset(full.signer_bitmaps[slot], receiver.members[slot]) ||
            !IsQuorumBitmapSubset(full.signer_bitmaps[slot], m_entries[slot]->members)) return false;
    }
    // Only strip paths when this cache reconstructs the exact stored witness.
    // Logical ChainLock IDs can represent more than one valid witness.
    if (!full.IsStructurallyValid()) return false;
    size_t offset{0};
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        if (!(full.selected_quorum_mask & (1U << slot))) continue;
        const auto leaf{ChainLockLeafIndex(schedule, m_descriptors[slot].epoch, full.statement.height)};
        if (!leaf) return false;
        for (size_t member{0}; member < QUORUM_SIZE; ++member) {
            if (!IsQuorumMemberSet(full.signer_bitmaps[slot], member)) continue;
            const auto& entry{*m_entries[slot]->entries[member]};
            const auto& sig{full.signatures[offset++]};
            if (sig.key_proof != entry.key_proof) return false;
            scheduled_wots::CompactSignature compact;
            std::copy_n(sig.signature.begin(), compact.size(), compact.begin());
            scheduled_wots::Signature restored;
            if (!entry.prepared.Expand(*leaf, compact, restored) || restored != sig.signature) return false;
        }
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
