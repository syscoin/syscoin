// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_LLMQ_PQ_SIGNER_JOURNAL_H
#define SYSCOIN_LLMQ_PQ_SIGNER_JOURNAL_H

#include <dbwrapper.h>
#include <llmq/pq_chainlock_types.h>
#include <serialize.h>
#include <sync.h>
#include <uint256.h>
#include <util/fs.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace llmq {

class CChainLocksHandler;
namespace pq {
struct FinalChainLockRecordMetadata;
}
namespace test {
class PQPaymentAuditVerifyTestAccess;
class PQSignerJournalTestAccess;
class ScheduledShareJournalTestAccess;
}

inline constexpr std::size_t PQ_CHILD_SIGNATURE_SIZE{pq::CHILD_SIGNATURE_SIZE};
inline constexpr std::uint16_t PQ_CHILD_USAGE_CAP{pq::SCHEDULED_USAGE_CAP};
using PQChildSignature = pq::ChildSignature;

enum class PQSignerPurpose : std::uint8_t {
    CHAINLOCK = 1,
    PAYMENT_AUDIT = 2,
};

/**
 * Complete identity of one usage-limited child-key signing slot.
 *
 * Eligibility is a consensus-layer decision. The journal accepts only a
 * fully validated candidate and supplies the irreversible reservation needed
 * immediately before invoking the signer.
 */
struct PQSignerJournalKey
{
    uint256 genesis_hash;
    std::uint16_t child_profile{0};
    uint256 pro_tx_hash;
    std::uint32_t quorum_epoch{0};
    uint256 child_key_hash;
    std::uint8_t leaf_index{0xff};
    PQSignerPurpose purpose{PQSignerPurpose::CHAINLOCK};
    std::int32_t absolute_height{-1};

    bool operator==(const PQSignerJournalKey&) const = default;
    bool operator<(const PQSignerJournalKey& other) const;

    SERIALIZE_METHODS(PQSignerJournalKey, obj)
    {
        std::uint8_t purpose{static_cast<std::uint8_t>(obj.purpose)};
        READWRITE(obj.genesis_hash,
                  obj.child_profile,
                  obj.pro_tx_hash,
                  obj.quorum_epoch,
                  obj.child_key_hash,
                  obj.leaf_index,
                  purpose,
                  obj.absolute_height);
        SER_READ(obj, obj.purpose = static_cast<PQSignerPurpose>(purpose));
    }
};

/** Physical one-time leaf identity; purpose and height are stored metadata. */
struct PQSignerJournalLeafKey
{
    uint256 genesis_hash;
    std::uint16_t child_profile{0};
    uint256 pro_tx_hash;
    std::uint32_t quorum_epoch{0};
    uint256 child_key_hash;
    std::uint8_t leaf_index{0xff};

    explicit PQSignerJournalLeafKey(const PQSignerJournalKey& key)
        : genesis_hash{key.genesis_hash},
          child_profile{key.child_profile},
          pro_tx_hash{key.pro_tx_hash},
          quorum_epoch{key.quorum_epoch},
          child_key_hash{key.child_key_hash},
          leaf_index{key.leaf_index}
    {
    }

    bool operator==(const PQSignerJournalLeafKey&) const = default;
    bool operator<(const PQSignerJournalLeafKey& other) const;

    SERIALIZE_METHODS(PQSignerJournalLeafKey, obj)
    {
        READWRITE(obj.genesis_hash, obj.child_profile, obj.pro_tx_hash,
                  obj.quorum_epoch, obj.child_key_hash, obj.leaf_index);
    }
};

/**
 * Operator-wide exact-statement lock for one ChainLock target height.
 *
 * This is intentionally independent of a child key and epoch. Multiple roster
 * appearances at the same height must therefore reuse the same statement, while
 * a losing vote at one height cannot prevent signing a later target.
 */
struct PQSignerBranchLock
{
    std::int32_t height{-1};
    uint256 block_hash;
    uint256 statement_hash;

    [[nodiscard]] bool IsStructurallyValid() const noexcept
    {
        return height >= 0 && !block_hash.IsNull() && !statement_hash.IsNull();
    }

    bool operator==(const PQSignerBranchLock&) const = default;

    SERIALIZE_METHODS(PQSignerBranchLock, obj)
    {
        READWRITE(obj.height, obj.block_hash, obj.statement_hash);
    }
};

enum class PQSignerJournalOutcome : std::uint8_t {
    /** A durable, fsynced reservation was created; signing may begin once. */
    RESERVED,
    /** The signature was durably committed and may now be announced. */
    STORED,
    /** The same message was already signed; return the stored signature. */
    REPLAY,
    /** The slot belongs to a different message and is permanently unusable. */
    CONFLICT,
    /** The slot is reserved, but this process does not own the reservation. */
    CONSUMED,
    /** No reservation exists for a requested signature commit. */
    NOT_RESERVED,
    /** The candidate conflicts with the exact durable row for this height. */
    BRANCH_CONFLICT,
    /** The exact certificate reconciliation was already committed. */
    CERTIFICATE_REPLAY,
    /** The certificate was recorded in its immutable per-height row. */
    CERTIFICATE_RECORDED,
    /** The key is structurally invalid; no database mutation occurred. */
    INVALID_ARGUMENT,
    /** Stored journal state is inconsistent or has an unsupported format. */
    CORRUPT,
    /** A database operation failed and the journal stopped accepting work. */
    DATABASE_ERROR,
    /** The external operator has not reserved this height for this session. */
    OUTSIDE_RESERVATION,
};

// SYSCOIN: Only the upper bound survives a restart. A new instance
// starts with an empty interval and must obtain a new off-host grant.
struct PQSigningReservation {
    uint256 session;
    uint256 genesis_hash;
    uint256 pro_tx_hash;
    int32_t skip_through{0};
    int32_t reserved_through{0};

    bool Allows(const uint256& genesis, const uint256& pro_tx, int32_t height) const
    {
        return genesis_hash == genesis && pro_tx_hash == pro_tx &&
               skip_through < height && height <= reserved_through;
    }
};

struct PQSignerJournalResult
{
    PQSignerJournalOutcome outcome{PQSignerJournalOutcome::DATABASE_ERROR};
    std::optional<PQChildSignature> signature;
};

/**
 * Durable burn-before-sign state for scheduled SHRINCS child keys.
 *
 * This database must live outside chainstate/EvoDB and must never be restored,
 * rewound, or erased during a reorg. A RESERVED entry is intentionally not
 * recoverable after process restart: the signature operation might already
 * have happened, so the slot remains consumed. The local database cannot
 * detect rollback or cloning of its entire storage. A clone cannot gain extra
 * quorum weight because collectors count one frozen roster slot, but it can
 * make that identity equivocate and exceed this profile's per-key usage bound.
 * After synchronized startup, the handler therefore fsyncs tombstones for
 * absent physical slots that were already live at the captured startup tip.
 * Existing reservations and signatures remain authoritative, while future and
 * expired schedule slots are not rewritten. A coordinated restart can make
 * many operators miss the current ChainLock or audit opportunity; this bounded
 * liveness cost protects sequential restore recovery without pretending that
 * local state detects a concurrent clone.
 * Supported operation therefore keeps one active signer datadir and never
 * restores this journal behind its signing history. External monotonic leases
 * are optional hardening for clustered deployments, not a consensus rule.
 */
class CPQSignerJournal final
{
public:
    static constexpr std::uint32_t DB_FORMAT_VERSION{1};

    using FailureCallback = std::function<void(const std::string&)>;

    /** Report the first storage failure after releasing the journal mutex.
     * The owner callback must not throw or destroy this journal.
     */
    explicit CPQSignerJournal(const fs::path& path, std::size_t cache_bytes = 1 << 20,
                              FailureCallback on_failure = {});

    /** Pair the live signer with an installation record outside the journal directory. */
    CPQSignerJournal(const fs::path& path, std::size_t cache_bytes,
                     FailureCallback on_failure, const fs::path& marker,
                     bool managed = false);

    [[nodiscard]] std::optional<PQSigningReservation> GetReservation() const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] bool AdvanceReservation(const PQSigningReservation& grant)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] bool AllowsSigning(const uint256& genesis, const uint256& pro_tx, int32_t height) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    CPQSignerJournal(const CPQSignerJournal&) = delete;
    CPQSignerJournal& operator=(const CPQSignerJournal&) = delete;

    /**
     * Atomically fsync the first exact ChainLock vote at this target height and
     * EMPTY -> RESERVED before returning RESERVED. REPLAY is the only outcome
     * carrying a signature and never calls a cryptographic signer.
     */
    [[nodiscard]] PQSignerJournalResult Reserve(
        const PQSignerJournalKey& key,
        const uint256& message_hash,
        const PQSignerBranchLock& candidate_lock,
        const std::optional<PQSignerBranchLock>& expected_lock)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Reserve a payment-audit leaf only when the exact seal certificate has
     * already been durably accepted. This never reads or writes a vote row.
     */
    [[nodiscard]] PQSignerJournalResult ReservePaymentAudit(
        const PQSignerJournalKey& key,
        const uint256& message_hash,
        const PQSignerBranchLock& expected_certificate)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Fsync RESERVED -> SIGNED. This succeeds only for a reservation created
     * by this live journal instance, preventing restart from reviving an
     * uncertain signing operation.
     */
    [[nodiscard]] PQSignerJournalResult StoreSignature(
        const PQSignerJournalKey& key,
        const uint256& message_hash,
        const PQChildSignature& signature) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    [[nodiscard]] bool IsHealthy() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Latch a signed journal row that failed the signer's cryptographic replay check. */
    [[nodiscard]] PQSignerJournalOutcome ReportCorruptReplay() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Read the immutable local vote for one exact target height. A null result
     * means no signature has been reserved at that height; callers must
     * separately require IsHealthy() to distinguish DB failure.
     */
    [[nodiscard]] std::optional<PQSignerBranchLock> GetBranchLock(
        const uint256& genesis_hash,
        const uint256& pro_tx_hash,
        std::int32_t height) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Read one immutable durably accepted certificate row by height. */
    [[nodiscard]] std::optional<PQSignerBranchLock> GetAcceptedCertificate(
        const uint256& genesis_hash,
        const uint256& pro_tx_hash,
        std::int32_t height) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    friend class CChainLocksHandler;
    friend class test::PQPaymentAuditVerifyTestAccess;
    friend class test::PQSignerJournalTestAccess;
    friend class test::ScheduledShareJournalTestAccess;

    struct PendingReservation {
        uint256 message_hash;
    };

    struct ReconciliationMemo {
        uint256 genesis_hash;
        uint256 pro_tx_hash;
        PQSignerBranchLock lock;
        uint256 logical_id;
        uint256 witness_id;
    };

    class FailureNotifier;
    CDBWrapper m_db;
    const FailureCallback m_on_failure;
    mutable Mutex m_mutex;
    std::optional<PQSigningReservation> m_reservation GUARDED_BY(m_mutex);
    std::map<PQSignerJournalLeafKey, PendingReservation> m_pending GUARDED_BY(m_mutex);
    std::optional<PQSignerJournalOutcome> m_failure GUARDED_BY(m_mutex);
    std::string m_failure_reason GUARDED_BY(m_mutex);
    bool m_failure_reported GUARDED_BY(m_mutex){false};
    std::optional<ReconciliationMemo> m_last_successful_reconciliation
        GUARDED_BY(m_mutex);
    std::size_t m_reconciliation_memo_hits GUARDED_BY(m_mutex){0};

    void Initialize(const fs::path& marker, bool managed) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void Fail(PQSignerJournalOutcome outcome, const char* operation,
              const std::string& detail = {}) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void NotifyFailure() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    [[nodiscard]] PQSignerJournalResult ReserveImpl(
        const PQSignerJournalKey& key,
        const uint256& message_hash,
        const PQSignerBranchLock& statement_lock,
        const std::optional<PQSignerBranchLock>& expected_vote,
        bool require_accepted_certificate)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Record a fully verified, durably accepted certificate in its immutable
     * per-height row. Reconciliation never changes a local vote row.
     *
     * Only CChainLocksHandler can supply this authority, after finality-store
     * acceptance has completed its certificate fsync. The test friends exist
     * solely to exercise the durability boundary. Leaf-slot records are
     * independent and can never be refunded.
     */
    [[nodiscard]] PQSignerJournalResult ReconcileDurableAcceptedChainLock(
        const uint256& genesis_hash,
        const uint256& pro_tx_hash,
        const pq::FinalChainLockRecordMetadata& chainlock)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Fsync explicit tombstones only for physical leaves with no record.
     * Existing reservations and signatures are left untouched so their normal
     * consumed, replay, and conflict behavior remains authoritative.
     *
     * This is private because only the local startup signing gate may retire a
     * live schedule slot without a message or branch vote.
     */
    [[nodiscard]] bool ConsumeIfAbsent(
        const std::vector<PQSignerJournalKey>& keys)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
};

} // namespace llmq

#endif // SYSCOIN_LLMQ_PQ_SIGNER_JOURNAL_H
