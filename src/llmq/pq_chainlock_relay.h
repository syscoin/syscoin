// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_LLMQ_PQ_CHAINLOCK_RELAY_H
#define SYSCOIN_LLMQ_PQ_CHAINLOCK_RELAY_H

#include <llmq/pq_chainlock_schedule.h>
#include <llmq/pq_chainlock_verify.h>
#include <sync.h>

#include <array>
#include <deque>
#include <memory>
#include <optional>

namespace llmq::pq {

[[nodiscard]] uint256 GetRelayRosterId(const uint256& genesis, const QuorumDescriptor& roster);

enum class RelayDescriptorAdmission { ACCEPTED, ALREADY_KNOWN, INACTIVE, INVALID };

/** The exact paths advertised for one CompactFinalChainLock request. A later
 * rotation or cache refill cannot change the request's decoder. */
class ChainLockRelaySnapshot final {
public:
    [[nodiscard]] const ChainLockRelayAvailability& Availability() const noexcept { return m_availability; }
    [[nodiscard]] bool Covers(const ChainLockAnnouncement& announcement) const;
    [[nodiscard]] bool Expand(const ChainLockScheduleConfig& schedule, const CompactFinalChainLock& compact,
                              FinalChainLock& result) const;
private:
    friend class ChainLockRelayCache;
    ChainLockRelaySnapshot() = default;
    ChainLockRelaySnapshot(const ChainLockRelaySnapshot&) = delete;
    ChainLockRelaySnapshot& operator=(const ChainLockRelaySnapshot&) = delete;

    struct Entry {
        ChildKeyProof key_proof;
        scheduled_wots::PreparedSubtreeRoots prepared;
    };
    using MemberEntries = std::array<std::shared_ptr<const Entry>, QUORUM_SIZE>;
    uint256 m_genesis;
    std::array<QuorumDescriptor, ACTIVE_QUORUMS> m_descriptors{};
    ChainLockRelayAvailability m_availability;
    std::array<MemberEntries, ACTIVE_QUORUMS> m_entries{};
};

/** Accepted certificates and locally prepared signing contexts have independent roster
 * views. A shared roster retains one authenticated descriptor per member. */
class ChainLockRelayCache {
public:
    void SetRosters(VerifiedRosterSetPtr rosters) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void SetPreparedRosters(VerifiedRosterSetPtr rosters) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void RememberLocal(const uint256& genesis, const QuorumDescriptor& roster,
                       uint16_t member, const ChildKeyProof& proof, const scheduled_wots::SecretKey& key) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] ChainLockRelayAvailability Availability(bool for_signing_peer = false) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] std::optional<ChildRelayDescriptor> Get(const uint256& id, uint16_t member) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] RelayDescriptorAdmission Accept(const uint256& id, uint16_t member,
                                                  const ChildRelayDescriptor& descriptor) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] std::optional<CompactChainLockShare> ExpandShare(
        const DescriptorChainLockShare& share, const PreparedChainLockContext& context) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] std::shared_ptr<const ChainLockRelaySnapshot> Snapshot() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    struct RosterEntries {
        QuorumBitmap members{};
        ChainLockRelaySnapshot::MemberEntries entries{};
    };
    struct RosterView {
        VerifiedRosterSetPtr rosters;
        std::array<uint256, ACTIVE_QUORUMS> ids{};
        std::array<std::shared_ptr<RosterEntries>, ACTIVE_QUORUMS> entries{};
    };
    struct RosterSlot {
        const RosterView& view;
        size_t slot;
    };
    struct LocalDescriptor {
        uint256 id;
        uint16_t member;
        ChildRelayDescriptor descriptor;
    };
    void UpdateRosters(VerifiedRosterSetPtr rosters, bool prepared) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] std::optional<RosterSlot> Find(const uint256& id) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    [[nodiscard]] ChainLockRelayAvailability AvailabilityLocked(const RosterView& view) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);

    mutable Mutex m_mutex;
    RosterView m_accepted GUARDED_BY(m_mutex);
    RosterView m_prepared GUARDED_BY(m_mutex);
    // Local signers can produce shares before the first certificate of a new
    // epoch is accepted. Only these locally generated descriptors may wait.
    std::deque<LocalDescriptor> m_pending_local GUARDED_BY(m_mutex);
};

} // namespace llmq::pq

#endif // SYSCOIN_LLMQ_PQ_CHAINLOCK_RELAY_H
