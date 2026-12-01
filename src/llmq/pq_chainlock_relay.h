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

enum class RelayDescriptorAdmission { ACCEPTED, ALREADY_KNOWN, INACTIVE, INVALID };

/** The exact paths advertised for one CompactFinalChainLock request. A later
 * rotation or cache refill cannot change the request's decoder. */
class ChainLockRelaySnapshot final {
public:
    [[nodiscard]] const ChainLockRelayAvailability& Availability() const noexcept { return m_availability; }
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

/** Only a locally validated ChainLock changes the roster. A peer can populate an
 * empty member slot with its authenticated descriptor, but cannot evict it. */
class ChainLockRelayCache {
public:
    void SetRosters(VerifiedRosterSetPtr rosters) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void RememberLocal(const uint256& genesis, const QuorumDescriptor& roster,
                       uint16_t member, const ChildKeyProof& proof, const scheduled_wots::SecretKey& key) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] ChainLockRelayAvailability Availability() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] std::optional<ChildRelayDescriptor> Get(const uint256& id, uint16_t member) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] RelayDescriptorAdmission Accept(const uint256& id, uint16_t member,
                                                  const ChildRelayDescriptor& descriptor) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] bool CanRelay(const ChainLockScheduleConfig& schedule, const FinalChainLock& full,
                                const ChainLockRelayAvailability& receiver) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] std::shared_ptr<const ChainLockRelaySnapshot> Snapshot() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    struct RosterEntries {
        QuorumBitmap members{};
        ChainLockRelaySnapshot::MemberEntries entries{};
    };
    struct LocalDescriptor {
        uint256 id;
        uint16_t member;
        ChildRelayDescriptor descriptor;
    };
    [[nodiscard]] std::optional<size_t> Find(const uint256& id) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    [[nodiscard]] ChainLockRelayAvailability AvailabilityLocked() const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);

    mutable Mutex m_mutex;
    VerifiedRosterSetPtr m_rosters GUARDED_BY(m_mutex);
    std::array<QuorumDescriptor, ACTIVE_QUORUMS> m_descriptors GUARDED_BY(m_mutex){};
    std::array<uint256, ACTIVE_QUORUMS> m_ids GUARDED_BY(m_mutex){};
    std::array<std::unique_ptr<RosterEntries>, ACTIVE_QUORUMS> m_entries GUARDED_BY(m_mutex){};
    // Local signers can produce shares before the first certificate of a new
    // epoch is accepted. Only these locally generated descriptors may wait.
    std::deque<LocalDescriptor> m_pending_local GUARDED_BY(m_mutex);
};

} // namespace llmq::pq

#endif // SYSCOIN_LLMQ_PQ_CHAINLOCK_RELAY_H
