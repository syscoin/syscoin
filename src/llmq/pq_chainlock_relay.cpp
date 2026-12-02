// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_chainlock_relay.h>

#include <llmq/pq_child_key_tree.h>
#include <streams.h>

#include <algorithm>
#include <utility>
#include <vector>

namespace llmq::pq {
namespace {
constexpr size_t STATEMENT_BYTES{32};
constexpr std::array<size_t, 3> LIVE_SHARE_SIZES{
    DescriptorChainLockShare::WIRE_SIZE, DescriptorChainLockShare::WITH_SIBLING_SIZE, CompactChainLockShare::WIRE_SIZE};
}

std::vector<uint8_t> EncodeLiveShareBatch(std::span<const std::span<const uint8_t>> shares)
{
    if (shares.size() < 2 || shares.size() > MAX_LIVE_SHARE_BATCH || shares.front().size() < STATEMENT_BYTES) return {};
    const auto id{shares.front().first(STATEMENT_BYTES)};
    std::vector<uint8_t> wire(id.begin(), id.end());
    wire.push_back(static_cast<uint8_t>(shares.size()));
    for (const auto share : shares) {
        const auto form{std::find(LIVE_SHARE_SIZES.begin(), LIVE_SHARE_SIZES.end(), share.size())};
        if (form == LIVE_SHARE_SIZES.end() || !std::equal(id.begin(), id.end(), share.begin())) return {};
        wire.push_back(static_cast<uint8_t>(form - LIVE_SHARE_SIZES.begin()));
        wire.insert(wire.end(), share.begin() + STATEMENT_BYTES, share.end());
    }
    return wire;
}

std::optional<std::deque<std::vector<uint8_t>>> DecodeLiveShareBatch(std::span<const uint8_t> wire)
{
    if (wire.size() <= STATEMENT_BYTES) return std::nullopt;
    const auto id{wire.first(STATEMENT_BYTES)};
    const size_t count{wire[STATEMENT_BYTES]};
    if (count < 2 || count > MAX_LIVE_SHARE_BATCH) return std::nullopt;
    wire = wire.subspan(STATEMENT_BYTES + 1);
    std::deque<std::vector<uint8_t>> shares;
    for (size_t i{0}; i < count; ++i) {
        if (wire.empty() || wire.front() >= LIVE_SHARE_SIZES.size()) return std::nullopt;
        const size_t length{LIVE_SHARE_SIZES[wire.front()] - STATEMENT_BYTES};
        wire = wire.subspan(1);
        if (wire.size() < length) return std::nullopt;
        auto& share{shares.emplace_back(id.begin(), id.end())};
        share.insert(share.end(), wire.begin(), wire.begin() + length);
        wire = wire.subspan(length);
    }
    if (!wire.empty()) return std::nullopt;
    return shares;
}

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
        if (!view.entries[slot]) continue;
        const auto& entries{*view.entries[slot]};
        result.members[slot] = entries.members;
        LOCK(entries.pairs->mutex);
        if (entries.pairs->pair >= 0) {
            result.pair_indices[slot] = static_cast<uint8_t>(entries.pairs->pair);
            result.pair_members[slot] = entries.pairs->members;
        }
    }
    return result;
}

std::shared_ptr<const ChainLockRelaySnapshot> ChainLockRelayCache::Snapshot(const ChainLockAnnouncement* offer, const ChainLockScheduleConfig* schedule) const
{
    LOCK(m_mutex);
    for (const auto* view : {&m_accepted, &m_prepared}) {
        if (!view->rosters || (!offer && view == &m_prepared)) continue;
        std::array<QuorumDescriptor, ACTIVE_QUORUMS> descriptors;
        for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) descriptors[slot] = view->rosters->Rosters()[slot].descriptor;
        const auto& genesis{view->rosters->GenesisHash()};
        if (offer && GetQuorumContextHash(genesis, offer->height, offer->block_hash, descriptors) != offer->quorum_context_hash) continue;
        auto snapshot{std::shared_ptr<ChainLockRelaySnapshot>{new ChainLockRelaySnapshot}};
        snapshot->m_genesis = genesis;
        snapshot->m_availability = AvailabilityLocked(*view);
        snapshot->m_descriptors = std::move(descriptors);
        for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
            snapshot->m_entries[slot] = view->entries[slot]->entries;
            snapshot->m_needed[slot] = snapshot->m_availability.members[slot];
            if (!offer || !schedule) continue;
            const auto leaf{ChainLockLeafIndex(*schedule, snapshot->m_descriptors[slot].epoch, offer->height)};
            if (!leaf) continue;
            for (size_t member{0}; member < QUORUM_SIZE; ++member) {
                const auto& entry{snapshot->m_entries[slot][member]};
                if (!entry || !IsQuorumMemberSet(offer->signer_bitmaps[slot], member)) continue;
                LOCK(entry->mutex);
                if (!entry->cache.NeedsSibling(*leaf)) snapshot->m_needed[slot][member / 8] &= ~(1U << (member % 8));
            }
        }
        return snapshot;
    }
    return {};
}

std::optional<CompactChainLockShare> ChainLockRelayCache::ExpandShare(
    const DescriptorChainLockShare& share, const PreparedChainLockContext& context,
    const std::optional<scheduled_wots::hidden::Hash>& sibling) const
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
    auto proof{entry->Expand(context.Schedule(), context.Statement(), share.signature, sibling)};
    if (!proof) return std::nullopt;
    result.authenticated_signature = std::move(*proof);
    return result;
}

void ChainLockRelayCache::RememberVerifiedShare(const CompactChainLockShare& share, const PreparedChainLockContext& context,
                                                const ChainLockVerifier* verifier) const
{
    const auto pos{share.GetSignerPosition()};
    if (!pos || share.statement_logical_id != context.StatementLogicalId()) return;
    const auto& roster{context.Rosters()[pos->quorum_slot].descriptor};
    const auto leaf{ChainLockLeafIndex(context.Schedule(), roster.epoch, context.Statement().height)};
    if (!leaf) return;
    const auto id{GetRelayRosterId(context.GenesisHash(), roster)};
    std::shared_ptr<const ChainLockRelaySnapshot::Entry> entry;
    {
        LOCK(m_mutex);
        const auto found{Find(id)};
        if (found) entry = found->view.entries[found->slot]->entries[pos->member_index];
    }
    if (!entry) return;
    {
        LOCK(entry->mutex);
        if (!entry->cache.NeedsSibling(*leaf)) return;
    }
    if (verifier) {
        const auto& authority{entry->authority};
        const ChainLockShareTranscript transcript{context.Statement(), authority.epoch, authority.quorum_base_hash,
                                                  authority.member_index, authority.operator_id};
        const auto binding{hidden_slot::MakeBinding(authority, context.Schedule(), transcript)};
        if (!binding) return;
        const auto recovered{verifier->GetVerifiedLeaf(*binding, share.authenticated_signature)};
        if (recovered) {
            LOCK(entry->mutex);
            if (entry->cache.RememberPair(*binding, *recovered, share.authenticated_signature.inner.front())) {
                entry->PublishPair(binding->Slot());
            }
            return;
        }
    }
    (void)entry->Expand(context.Schedule(), context.Statement(), share.authenticated_signature.body,
                        share.authenticated_signature.inner.front());
}

void ChainLockRelayCache::RememberVerifiedCertificate(const FinalChainLock& full, const PreparedChainLockContext& context,
                                                      const ChainLockVerifier* verifier) const
{
    size_t ordinal{0};
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        for (size_t member{0}; member < QUORUM_SIZE; ++member) {
            if (!IsQuorumMemberSet(full.signer_bitmaps[slot], member)) continue;
            CompactChainLockShare share;
            share.statement_logical_id = context.StatementLogicalId();
            share.signer_position = slot * QUORUM_SIZE + member;
            share.authenticated_signature = full.signatures[ordinal++];
            RememberVerifiedShare(share, context, verifier);
        }
    }
}

std::optional<ChildRelayDescriptor> ChainLockRelayCache::Get(const uint256& id, uint16_t member) const
{
    LOCK(m_mutex);
    const auto slot{Find(id)};
    if (!slot || member >= QUORUM_SIZE) return std::nullopt;
    const auto& entry{slot->view.entries[slot->slot]->entries[member]};
    if (!entry) return std::nullopt;
    return entry->descriptor;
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
    auto authority{hidden_slot::FrozenAuthority::FromRoster(rosters->GenesisHash(), roster, member)};
    if (!authority) return RelayDescriptorAdmission::INVALID;
    auto prepared{hidden_slot::PairCache::Build(*authority, {descriptor.pairs, descriptor.outer})};
    if (!prepared) return RelayDescriptorAdmission::INVALID;

    LOCK(m_mutex);
    const auto current{Find(id)};
    if (!current) return RelayDescriptorAdmission::INACTIVE;
    auto& cached{*current->view.entries[current->slot]};
    if (cached.entries[member]) return RelayDescriptorAdmission::ALREADY_KNOWN;
    cached.entries[member] = std::make_shared<const ChainLockRelaySnapshot::Entry>(std::move(*authority), descriptor, std::move(*prepared), cached.pairs);
    SetQuorumMember(cached.members, member);
    return RelayDescriptorAdmission::ACCEPTED;
}

void ChainLockRelayCache::RememberLocal(const uint256& genesis, const QuorumDescriptor& roster,
                                        uint16_t member, const ChildKeyProof& proof,
                                        const scheduled_wots::hidden::EpochTree& key)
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
        descriptor.pairs = key.Pairs();
        descriptor.outer = proof.siblings;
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
    return Covers(announcement, announcement.signer_bitmaps);
}

bool ChainLockRelaySnapshot::Covers(const ChainLockAnnouncement& announcement, const ChainLockSignerBitmaps& members) const
{
    if (!announcement.IsStructurallyValid() ||
        GetQuorumContextHash(m_genesis, announcement.height, announcement.block_hash,
                             m_descriptors) != announcement.quorum_context_hash) return false;
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        if (!IsQuorumBitmapSubset(members[slot], m_availability.members[slot])) return false;
    }
    return true;
}

ChainLockSignerBitmaps ChainLockRelaySnapshot::NeededSiblings(const ChainLockSignerBitmaps& requested) const
{
    auto result{requested};
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot)
        for (size_t byte{0}; byte < BITMAP_SIZE; ++byte) result[slot][byte] &= m_needed[slot][byte];
    return result;
}

void ChainLockRelaySnapshot::Entry::PublishPair(uint8_t leaf) const
{
    LOCK(availability->mutex);
    const int pair{leaf / 2};
    if (pair > availability->pair) {
        availability->pair = pair;
        availability->members = {};
    }
    if (pair == availability->pair) SetQuorumMember(availability->members, authority.member_index);
}

std::optional<AuthenticatedChildSignature> ChainLockRelaySnapshot::Entry::Expand(
    const ChainLockScheduleConfig& schedule, const ChainLockStatement& statement,
    const scheduled_wots::hidden::Body& body, const std::optional<scheduled_wots::hidden::Hash>& sibling) const
{
    const ChainLockShareTranscript transcript{statement, authority.epoch, authority.quorum_base_hash,
                                             authority.member_index, authority.operator_id};
    const auto binding{hidden_slot::MakeBinding(authority, schedule, transcript)};
    if (!binding) return std::nullopt;
    LOCK(mutex);
    auto proof{cache.Expand(*binding, body, sibling)};
    if (proof) PublishPair(binding->Slot());
    return proof;
}

bool ChainLockRelaySnapshot::ExpandSignature(size_t slot, size_t member, const ChainLockScheduleConfig& schedule,
    const ChainLockStatement& statement, const scheduled_wots::hidden::Body& signature,
    const std::optional<scheduled_wots::hidden::Hash>& sibling, AuthenticatedChildSignature& result) const
{
    const auto& entry{m_entries[slot][member]};
    if (!entry) return false;
    auto proof{entry->Expand(schedule, statement, signature, sibling)};
    if (!proof) return false;
    result = std::move(*proof);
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
    size_t sibling_index{0};
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        if (!(compact.selected_quorum_mask & (1U << slot))) continue;
        const auto leaf{ChainLockLeafIndex(schedule, m_descriptors[slot].epoch, compact.statement.height)};
        if (!leaf) return false;
        for (size_t member{0}; member < QUORUM_SIZE; ++member) {
            if (!IsQuorumMemberSet(compact.signer_bitmaps[slot], member)) continue;
            const auto& signature{compact.signatures[full.signatures.size()]};
            auto& restored{full.signatures.emplace_back()};
            std::optional<scheduled_wots::hidden::Hash> sibling;
            if (IsQuorumMemberSet(compact.needed_siblings[slot], member)) {
                if (sibling_index >= compact.siblings.size()) return false;
                sibling = compact.siblings[sibling_index++];
            }
            if (!ExpandSignature(slot, member, schedule, compact.statement, signature, sibling, restored)) return false;
        }
    }
    if (sibling_index != compact.siblings.size()) return false;
    result = std::move(full);
    return true;
}

bool IsValidPartialChainLockMask(const ChainLockSignerBitmaps& offered, const ChainLockSignerBitmaps& missing)
{
    size_t count{0};
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        if (!IsQuorumBitmapSubset(missing[slot], offered[slot])) return false;
        count += CountSet(missing[slot]);
    }
    return count > 0 && count < FINAL_SIGNATURE_COUNT && missing != offered;
}

bool WritePartialChainLockSignatures(CVectorWriter& body, const FinalChainLock& full,
                                    const ChainLockSignerBitmaps& missing, bool compact, const ChainLockSignerBitmaps& needed)
{
    if (!full.IsStructurallyValid() || !IsValidPartialChainLockMask(full.signer_bitmaps, missing)) return false;
    size_t offset{0};
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        if (!IsQuorumBitmapSubset(needed[slot], missing[slot]) || (!compact && CountSet(needed[slot]))) return false;
        for (size_t member{0}; member < QUORUM_SIZE; ++member) {
            if (!IsQuorumMemberSet(full.signer_bitmaps[slot], member)) continue;
            const auto& signature{full.signatures[offset++]};
            if (!IsQuorumMemberSet(missing[slot], member)) continue;
            if (compact) {
                body << signature.body;
                if (IsQuorumMemberSet(needed[slot], member)) body << signature.inner.front();
            } else {
                body << signature;
            }
        }
    }
    return true;
}

PartialChainLockPlan::PartialChainLockPlan(const PreparedChainLockContext& context, const ChainLockAnnouncement& offer,
                                           ChainLockSignerBitmaps missing, std::vector<AuthenticatedChildSignature> local)
    : m_genesis{context.GenesisHash()}, m_schedule{context.Schedule()}, m_statement{context.Statement()},
      m_offer{offer}, m_missing{std::move(missing)}, m_local{std::move(local)}
{
}

bool PartialChainLockPlan::CanUseCompact(const ChainLockRelaySnapshot& snapshot) const
{
    return snapshot.Covers(m_offer, m_missing);
}

bool PartialChainLockPlan::Reconstruct(CDataStream& body, const ChainLockRelaySnapshot* compact_snapshot,
                                       FinalChainLock& result, const ChainLockSignerBitmaps& needed) const
{
    size_t siblings{0};
    for (const auto& bits : needed) siblings += CountSet(bits);
    const size_t entry_size{compact_snapshot ? sizeof(scheduled_wots::hidden::Body) : AuthenticatedChildSignature::WIRE_SIZE};
    if (body.size() != MissingCount() * entry_size + siblings * sizeof(scheduled_wots::hidden::Hash) || (compact_snapshot && !CanUseCompact(*compact_snapshot))) return false;

    FinalChainLock full{m_statement, m_offer.selected_quorum_mask, m_offer.signer_bitmaps, {}};
    full.signatures.reserve(FINAL_SIGNATURE_COUNT);
    auto local{m_local.begin()};
    for (size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        std::optional<uint16_t> leaf;
        if (compact_snapshot && CountSet(m_missing[slot]) != 0) {
            leaf = ChainLockLeafIndex(m_schedule, compact_snapshot->m_descriptors[slot].epoch, m_statement.height);
            if (!leaf) return false;
        }
        for (size_t member{0}; member < QUORUM_SIZE; ++member) {
            if (!IsQuorumMemberSet(m_offer.signer_bitmaps[slot], member)) continue;
            if (!IsQuorumMemberSet(m_missing[slot], member)) {
                full.signatures.push_back(*local++);
            } else if (compact_snapshot) {
                scheduled_wots::hidden::Body signature;
                body >> signature;
                std::optional<scheduled_wots::hidden::Hash> sibling;
                if (IsQuorumMemberSet(needed[slot], member)) body >> sibling.emplace();
                if (!compact_snapshot->ExpandSignature(slot, member, m_schedule, m_statement, signature, sibling, full.signatures.emplace_back())) return false;
            } else {
                body >> full.signatures.emplace_back();
            }
        }
    }
    // Even an independently valid local signature may differ from the
    // advertised witness. Only the exact bytes can proceed to normal validation.
    if (!full.IsStructurallyValid() || full.GetWitnessId(m_genesis) != m_offer.witness_id) return false;
    result = std::move(full);
    return true;
}
} // namespace llmq::pq
