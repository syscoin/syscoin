// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_signer_journal.h>

#include <llmq/pq_chainlock_store.h>

#include <hash.h>
#include <random.h>
#include <util/fs_helpers.h>
#include <util/readwritefile.h>

#include <algorithm>
#include <cstdio>
#include <exception>
#include <stdexcept>
#include <string_view>
#include <tuple>
#include <utility>

namespace llmq {
namespace {

constexpr std::uint8_t DB_SCHEMA_KEY{0x70};
constexpr std::uint8_t DB_SLOT_PREFIX{0x72};
constexpr std::uint8_t DB_BRANCH_LOCK_PREFIX{0x73};
constexpr std::uint8_t DB_ACCEPTED_CERTIFICATE_PREFIX{0x74};
constexpr std::uint8_t DB_INSTALLATION_ID{0x75};
constexpr std::uint8_t DB_SIGNING_CEILING{0x76};
constexpr std::uint32_t MANAGED_SCHEMA_GUARD{0x50514d31}; // "PQM1"
constexpr std::uint32_t SCHEMA_GUARD{0x50514a31}; // "PQJ1"
constexpr std::uint32_t SLOT_GUARD{0x534c5431};   // "SLT1"
constexpr std::uint32_t BRANCH_LOCK_GUARD{0x42524c31}; // "BRL1"
constexpr std::uint32_t ACCEPTED_CERTIFICATE_GUARD{0x41434331}; // "ACC1"
constexpr std::uint8_t SLOT_RESERVED{1};
constexpr std::uint8_t SLOT_SIGNED{2};
constexpr std::string_view STARTUP_CONSUMED_DOMAIN{
    "SYS_PQ_SIGNER_STARTUP_CONSUMED_V1"};

// SYSCOIN: LevelDB creates a new database when CURRENT is missing. Check
// before opening it, while the node holds the network datadir lock.
fs::path CheckedJournalPath(const fs::path& path, const fs::path& marker)
{
    if (marker.empty()) return path;
    const auto type{fs::symlink_status(marker).type()};
    if (type != fs::file_type::not_found) {
        if (type != fs::file_type::regular) {
            throw std::runtime_error("invalid signer journal identity file");
        }
        if (!fs::is_regular_file(path / "CURRENT")) {
            throw std::runtime_error("previously initialized signer journal is missing");
        }
    }
    return path;
}

bool PublishJournalIdentity(const fs::path& marker, const uint256& id)
{
    const auto temporary{fs::path{marker.parent_path()} / fs::u8path(GetRandHash().ToString() + ".new")};
    const auto text{id.ToString()};
    FILE* file{fsbridge::fopen(temporary, "wbx")};
    if (!file) return false;
    const bool committed{std::fwrite(text.data(), 1, text.size(), file) == text.size() && FileCommit(file)};
    if (std::fclose(file) != 0 || !committed || !RenameOver(temporary, marker)) {
        std::error_code ignored;
        fs::remove(temporary, ignored);
        return false;
    }
    return true;
}

struct SchemaValue
{
    std::uint32_t version{CPQSignerJournal::DB_FORMAT_VERSION};
    std::uint32_t guard{SCHEMA_GUARD};
    std::uint16_t child_profile{pq::CHILD_SHRINCS_V1};
    std::uint16_t usage_cap{PQ_CHILD_USAGE_CAP};
    std::uint32_t signature_size{PQ_CHILD_SIGNATURE_SIZE};

    SERIALIZE_METHODS(SchemaValue, obj)
    {
        READWRITE(obj.version, obj.guard, obj.child_profile, obj.usage_cap,
                  obj.signature_size);
    }

    friend bool operator==(const SchemaValue&, const SchemaValue&) = default;
};

struct SigningCeiling
{
    uint256 genesis_hash;
    uint256 pro_tx_hash;
    int32_t height{0};

    SERIALIZE_METHODS(SigningCeiling, obj)
    {
        READWRITE(obj.genesis_hash, obj.pro_tx_hash, obj.height);
    }

    bool IsValid() const
    {
        return height == 0 ? genesis_hash.IsNull() && pro_tx_hash.IsNull()
                           : height > 0 && !genesis_hash.IsNull() && !pro_tx_hash.IsNull();
    }
};

struct SlotDatabaseKey
{
    std::uint8_t prefix{DB_SLOT_PREFIX};
    std::uint32_t db_version{CPQSignerJournal::DB_FORMAT_VERSION};
    PQSignerJournalLeafKey key;

    explicit SlotDatabaseKey(const PQSignerJournalKey& key_in) : key{key_in} {}

    SERIALIZE_METHODS(SlotDatabaseKey, obj)
    {
        READWRITE(obj.prefix, obj.db_version, obj.key);
    }
};

struct SlotValue
{
    std::uint32_t version{CPQSignerJournal::DB_FORMAT_VERSION};
    std::uint8_t state{SLOT_RESERVED};
    PQSignerJournalKey logical_key;
    uint256 message_hash;
    PQChildSignature signature{};
    std::uint32_t guard{SLOT_GUARD};

    SERIALIZE_METHODS(SlotValue, obj)
    {
        // Keeping this fixed-size makes truncated and state-confused records
        // fail deserialization instead of being interpreted permissively.
        READWRITE(obj.version,
                  obj.state,
                  obj.logical_key,
                  obj.message_hash,
                  obj.signature,
                  obj.guard);
    }
};

struct BranchLockDatabaseKey
{
    std::uint8_t prefix{DB_BRANCH_LOCK_PREFIX};
    std::uint32_t db_version{CPQSignerJournal::DB_FORMAT_VERSION};
    uint256 genesis_hash;
    uint256 pro_tx_hash;
    std::int32_t height{-1};

    BranchLockDatabaseKey(const uint256& genesis_hash_in,
                          const uint256& pro_tx_hash_in,
                          std::int32_t height_in)
        : genesis_hash{genesis_hash_in}, pro_tx_hash{pro_tx_hash_in},
          height{height_in}
    {
    }

    SERIALIZE_METHODS(BranchLockDatabaseKey, obj)
    {
        READWRITE(obj.prefix, obj.db_version, obj.genesis_hash,
                  obj.pro_tx_hash, obj.height);
    }
};

struct BranchLockValue
{
    std::uint32_t version{CPQSignerJournal::DB_FORMAT_VERSION};
    PQSignerBranchLock lock;
    std::uint32_t guard{BRANCH_LOCK_GUARD};

    SERIALIZE_METHODS(BranchLockValue, obj)
    {
        READWRITE(obj.version, obj.lock, obj.guard);
    }
};

struct AcceptedCertificateDatabaseKey
{
    std::uint8_t prefix{DB_ACCEPTED_CERTIFICATE_PREFIX};
    std::uint32_t db_version{CPQSignerJournal::DB_FORMAT_VERSION};
    uint256 genesis_hash;
    uint256 pro_tx_hash;
    std::int32_t height{-1};

    AcceptedCertificateDatabaseKey(const uint256& genesis_hash_in,
                                   const uint256& pro_tx_hash_in,
                                   std::int32_t height_in)
        : genesis_hash{genesis_hash_in}, pro_tx_hash{pro_tx_hash_in},
          height{height_in}
    {
    }

    SERIALIZE_METHODS(AcceptedCertificateDatabaseKey, obj)
    {
        READWRITE(obj.prefix, obj.db_version, obj.genesis_hash,
                  obj.pro_tx_hash, obj.height);
    }
};

struct AcceptedCertificateValue
{
    std::uint32_t version{CPQSignerJournal::DB_FORMAT_VERSION};
    PQSignerBranchLock lock;
    uint256 logical_id;
    uint256 witness_id;
    std::uint32_t guard{ACCEPTED_CERTIFICATE_GUARD};

    SERIALIZE_METHODS(AcceptedCertificateValue, obj)
    {
        READWRITE(obj.version, obj.lock, obj.logical_id, obj.witness_id,
                  obj.guard);
    }

    bool operator==(const AcceptedCertificateValue&) const = default;
};

bool IsValidKey(const PQSignerJournalKey& key, std::uint16_t profile)
{
    const bool leaf_matches_purpose{
        (key.purpose == PQSignerPurpose::CHAINLOCK &&
         key.leaf_index < pq::SCHEDULED_PAYMENT_AUDIT_LEAF_BASE) ||
        (key.purpose == PQSignerPurpose::PAYMENT_AUDIT &&
         key.leaf_index >= pq::SCHEDULED_PAYMENT_AUDIT_LEAF_BASE &&
         key.leaf_index < PQ_CHILD_USAGE_CAP)};
    return !key.genesis_hash.IsNull() &&
           key.child_profile == profile &&
           !key.pro_tx_hash.IsNull() &&
           !key.child_key_hash.IsNull() &&
           leaf_matches_purpose &&
           key.absolute_height >= 0;
}

uint256 StartupConsumedMessageHash(const PQSignerJournalKey& key)
{
    CHashWriter writer{SER_GETHASH, 0};
    writer.write(AsBytes(Span{STARTUP_CONSUMED_DOMAIN.data(),
                              STARTUP_CONSUMED_DOMAIN.size()}));
    writer << key;
    return writer.GetHash();
}

bool IsStartupConsumed(const SlotValue& slot)
{
    return slot.state == SLOT_RESERVED &&
           slot.message_hash == StartupConsumedMessageHash(slot.logical_key);
}

bool IsValidSlot(const SlotValue& slot, std::uint16_t profile)
{
    if (slot.version != CPQSignerJournal::DB_FORMAT_VERSION ||
        slot.guard != SLOT_GUARD || !IsValidKey(slot.logical_key, profile)) {
        return false;
    }
    if (slot.state == SLOT_SIGNED) return true;
    if (slot.state != SLOT_RESERVED) return false;
    return std::all_of(slot.signature.begin(), slot.signature.end(), [](unsigned char byte) {
        return byte == 0;
    });
}

bool IsValidBranchLock(const BranchLockValue& value)
{
    return value.version == CPQSignerJournal::DB_FORMAT_VERSION &&
           value.guard == BRANCH_LOCK_GUARD &&
           value.lock.IsStructurallyValid();
}

bool IsValidAcceptedCertificate(const AcceptedCertificateValue& value)
{
    return value.version == CPQSignerJournal::DB_FORMAT_VERSION &&
           value.guard == ACCEPTED_CERTIFICATE_GUARD &&
           value.lock.IsStructurallyValid() &&
           value.lock.statement_hash == value.logical_id &&
           !value.witness_id.IsNull();
}

bool IsValidBranchIdentity(const uint256& genesis_hash,
                           const uint256& pro_tx_hash,
                           std::int32_t height)
{
    return !genesis_hash.IsNull() && !pro_tx_hash.IsNull() && height >= 0;
}

PQSignerJournalResult Result(PQSignerJournalOutcome outcome)
{
    return {.outcome = outcome, .signature = std::nullopt};
}

PQSignerJournalResult Replay(const PQChildSignature& signature)
{
    return {.outcome = PQSignerJournalOutcome::REPLAY, .signature = signature};
}

} // namespace

bool PQSignerJournalKey::operator<(const PQSignerJournalKey& other) const
{
    return std::tie(genesis_hash,
                    child_profile,
                    pro_tx_hash,
                    quorum_epoch,
                    child_key_hash,
                    leaf_index,
                    purpose,
                    absolute_height) <
           std::tie(other.genesis_hash,
                    other.child_profile,
                    other.pro_tx_hash,
                    other.quorum_epoch,
                    other.child_key_hash,
                    other.leaf_index,
                    other.purpose,
                    other.absolute_height);
}

bool PQSignerJournalLeafKey::operator<(
    const PQSignerJournalLeafKey& other) const
{
    return std::tie(genesis_hash, child_profile, pro_tx_hash, quorum_epoch,
                    child_key_hash, leaf_index) <
           std::tie(other.genesis_hash, other.child_profile,
                    other.pro_tx_hash, other.quorum_epoch,
                    other.child_key_hash, other.leaf_index);
}

// Constructed before each operation's lock, so the owner can request shutdown
// without holding the journal mutex or refunding any uncertain reservation.
class CPQSignerJournal::FailureNotifier {
    CPQSignerJournal& m_journal;
public:
    explicit FailureNotifier(CPQSignerJournal& journal) : m_journal{journal} {}
    ~FailureNotifier() { m_journal.NotifyFailure(); }
};

void CPQSignerJournal::Fail(PQSignerJournalOutcome outcome, const char* operation,
                           const std::string& detail)
{
    AssertLockHeld(m_mutex);
    if (m_failure) return;
    m_failure = outcome;
    m_failure_reason = std::string{operation} + ": " +
        (outcome == PQSignerJournalOutcome::CORRUPT
            ? "corrupt or incompatible journal state" : "database operation failed");
    if (!detail.empty()) m_failure_reason += ": " + detail;
}

void CPQSignerJournal::NotifyFailure()
{
    std::string reason;
    {
        LOCK(m_mutex);
        if (!m_failure || m_failure_reported || !m_on_failure) return;
        m_failure_reported = true;
        reason = m_failure_reason;
    }
    m_on_failure(reason);
}

PQSignerJournalOutcome CPQSignerJournal::ReportCorruptReplay()
{
    FailureNotifier notify{*this};
    LOCK(m_mutex);
    Fail(PQSignerJournalOutcome::CORRUPT, __func__, "stored signature does not authenticate the reserved slot");
    m_pending.clear();
    return *m_failure;
}

CPQSignerJournal::CPQSignerJournal(const fs::path& path, std::size_t cache_bytes,
                                 FailureCallback on_failure) :
    CPQSignerJournal(path, cache_bytes, std::move(on_failure), {})
{
}

CPQSignerJournal::CPQSignerJournal(const fs::path& path, std::size_t cache_bytes,
                                 FailureCallback on_failure, const fs::path& marker, bool managed) :
    m_db{DBParams{
        .path = CheckedJournalPath(path, marker),
        .cache_bytes = cache_bytes,
        .memory_only = false,
        .wipe_data = false,
        .obfuscate = false}},
    m_on_failure{std::move(on_failure)}
{
    Initialize(marker, managed);
}

void CPQSignerJournal::Initialize(const fs::path& marker, bool managed)
{
    FailureNotifier notify{*this};
    LOCK(m_mutex);
    try {
        const bool established{!marker.empty() && fs::symlink_status(marker).type() != fs::file_type::not_found};
        // A managed journal must never silently reopen in ordinary mode,
        // including under a binary that predates height reservations.
        SchemaValue expected{};
        if (managed) expected.guard = MANAGED_SCHEMA_GUARD;
        if (!m_db.Exists(DB_SCHEMA_KEY)) {
            if (established || !m_db.IsEmpty()) {
                Fail(PQSignerJournalOutcome::CORRUPT, __func__, "missing signer journal schema");
                return;
            }
            CDBBatch batch{m_db};
            batch.Write(DB_SCHEMA_KEY, expected);
            if (managed) batch.Write(DB_SIGNING_CEILING, SigningCeiling{});
            if (!m_db.WriteBatch(batch, /*fSync=*/true)) {
                Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__);
                return;
            }
        } else {
            SchemaValue schema;
            if (!m_db.Read(DB_SCHEMA_KEY, schema) || schema != expected) {
                Fail(PQSignerJournalOutcome::CORRUPT, __func__);
                return;
            }
        }
        if (managed) {
            SigningCeiling saved;
            if (!m_db.Read(DB_SIGNING_CEILING, saved) || !saved.IsValid()) {
                Fail(PQSignerJournalOutcome::CORRUPT, __func__, "invalid managed signing ceiling");
                return;
            }
            m_reservation = PQSigningReservation{GetRandHash(), saved.genesis_hash, saved.pro_tx_hash,
                                                 saved.height, saved.height};
        }
        if (marker.empty()) return;

        // An intact pre-upgrade journal can enroll once. Commit the ID first
        // so an interrupted publication can resume without changing any votes.
        uint256 id;
        if (established || m_db.Exists(DB_INSTALLATION_ID)) {
            if (!m_db.Read(DB_INSTALLATION_ID, id) || id.IsNull()) {
                Fail(PQSignerJournalOutcome::CORRUPT, __func__, "missing signer journal identity");
                return;
            }
        } else {
            id = GetRandHash();
            if (!m_db.Write(DB_INSTALLATION_ID, id, /*fSync=*/true)) {
                Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__);
                return;
            }
        }
        if (established) {
            const auto [ok, saved]{ReadBinaryFile(marker, 65)};
            if (!ok || saved != id.ToString()) {
                Fail(PQSignerJournalOutcome::CORRUPT, __func__, "signer journal identity mismatch");
                return;
            }
        } else if (!PublishJournalIdentity(marker, id)) {
            Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__, "cannot persist signer journal identity");
            return;
        }
#ifndef WIN32
        // A failed directory sync can leave the rename visible. Retry the
        // barrier even on a matching restart before admitting the signer.
        if (!DirectoryCommit(marker.parent_path())) {
            Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__, "cannot sync signer journal identity directory");
        }
#endif
    } catch (const std::exception& exception) {
        Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__, exception.what());
    }
}

std::optional<PQSigningReservation> CPQSignerJournal::GetReservation() const
{
    LOCK(m_mutex);
    return m_failure ? std::nullopt : m_reservation;
}

bool CPQSignerJournal::AdvanceReservation(const PQSigningReservation& grant)
{
    FailureNotifier notify{*this};
    LOCK(m_mutex);
    if (m_failure || !m_reservation || grant.session.IsNull() ||
        grant.session != m_reservation->session || grant.genesis_hash.IsNull() ||
        grant.pro_tx_hash.IsNull() || grant.skip_through < m_reservation->reserved_through ||
        grant.reserved_through <= grant.skip_through) return false;

    const auto& current{*m_reservation};
    if (current.reserved_through > 0 &&
        (grant.genesis_hash != current.genesis_hash || grant.pro_tx_hash != current.pro_tx_hash)) return false;
    // A running signer may extend its existing interval. A new process
    // must skip the entire prior reservation, even if it never signed.
    const bool extending{current.skip_through < current.reserved_through};
    if (extending && grant.skip_through != current.reserved_through) return false;
    try {
        const SigningCeiling saved{grant.genesis_hash, grant.pro_tx_hash, grant.reserved_through};
        if (!m_db.Write(DB_SIGNING_CEILING, saved, /*fSync=*/true)) {
            Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__);
            return false;
        }
    } catch (const std::exception& exception) {
        Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__, exception.what());
        return false;
    }
    m_reservation = PQSigningReservation{grant.session, grant.genesis_hash, grant.pro_tx_hash,
        extending ? current.skip_through : grant.skip_through, grant.reserved_through};
    return true;
}

bool CPQSignerJournal::AllowsSigning(const uint256& genesis, const uint256& pro_tx, int32_t height) const
{
    LOCK(m_mutex);
    return !m_failure && (!m_reservation || m_reservation->Allows(genesis, pro_tx, height));
}

PQSignerJournalResult CPQSignerJournal::Reserve(
    const PQSignerJournalKey& key,
    const uint256& message_hash,
    const PQSignerBranchLock& candidate_lock,
    const std::optional<PQSignerBranchLock>& expected_lock)
{
    return ReserveImpl(key, message_hash, candidate_lock, expected_lock,
                       /*require_accepted_certificate=*/false);
}

PQSignerJournalResult CPQSignerJournal::ReservePaymentAudit(
    const PQSignerJournalKey& key,
    const uint256& message_hash,
    const PQSignerBranchLock& expected_certificate)
{
    return ReserveImpl(key, message_hash, expected_certificate, std::nullopt,
                       /*require_accepted_certificate=*/true);
}

PQSignerJournalResult CPQSignerJournal::ReserveImpl(
    const PQSignerJournalKey& key,
    const uint256& message_hash,
    const PQSignerBranchLock& statement_lock,
    const std::optional<PQSignerBranchLock>& expected_vote,
    bool require_accepted_certificate)
{
    FailureNotifier notify{*this};
    LOCK(m_mutex);
    if (m_failure) return Result(*m_failure);
    if (!IsValidKey(key, pq::CHILD_SHRINCS_V1) || message_hash.IsNull() ||
        !statement_lock.IsStructurallyValid() ||
        statement_lock.height != key.absolute_height ||
        (require_accepted_certificate !=
         (key.purpose == PQSignerPurpose::PAYMENT_AUDIT)) ||
        (expected_vote &&
         (!expected_vote->IsStructurallyValid() ||
          expected_vote->height != key.absolute_height))) {
        return Result(PQSignerJournalOutcome::INVALID_ARGUMENT);
    }
    // SYSCOIN: Enforce both bounds under the reservation lock for ordinary,
    // INITIALIZE and RECOVER votes and for the actual payment seal height.
    if (m_reservation && !m_reservation->Allows(key.genesis_hash, key.pro_tx_hash, key.absolute_height)) {
        return Result(PQSignerJournalOutcome::OUTSIDE_RESERVATION);
    }

    try {
        const PQSignerJournalLeafKey leaf_key{key};
        const SlotDatabaseKey slot_key{key};
        SlotValue slot;
        const bool slot_exists{m_db.Exists(slot_key)};
        if (slot_exists) {
            if (!m_db.Read(slot_key, slot) || !IsValidSlot(slot, pq::CHILD_SHRINCS_V1) ||
                PQSignerJournalLeafKey{slot.logical_key} != leaf_key) {
                Fail(PQSignerJournalOutcome::CORRUPT, __func__);
                m_pending.clear();
                return Result(*m_failure);
            }
            if (slot.logical_key != key) {
                return Result(PQSignerJournalOutcome::CONFLICT);
            }
            // Startup quarantine deliberately burns a physical leaf without
            // claiming that the operator cast a vote or accepted a seal.
            if (IsStartupConsumed(slot)) {
                return Result(PQSignerJournalOutcome::CONSUMED);
            }
        }

        const BranchLockDatabaseKey vote_key{
            key.genesis_hash, key.pro_tx_hash, key.absolute_height};
        BranchLockValue durable_branch;
        bool vote_exists{false};
        if (require_accepted_certificate) {
            const AcceptedCertificateDatabaseKey certificate_key{
                key.genesis_hash, key.pro_tx_hash, key.absolute_height};
            AcceptedCertificateValue durable_certificate;
            if (!m_db.Exists(certificate_key)) {
                if (slot_exists) {
                    // A normal audit slot could only have been reserved after
                    // this row existed. Missing authority is durable damage.
                    Fail(PQSignerJournalOutcome::CORRUPT, __func__);
                    m_pending.clear();
                    return Result(*m_failure);
                }
                return Result(PQSignerJournalOutcome::BRANCH_CONFLICT);
            }
            if (!m_db.Read(certificate_key, durable_certificate) ||
                !IsValidAcceptedCertificate(durable_certificate) ||
                durable_certificate.lock.height != key.absolute_height) {
                Fail(PQSignerJournalOutcome::CORRUPT, __func__);
                m_pending.clear();
                return Result(*m_failure);
            }
            if (durable_certificate.lock != statement_lock) {
                return Result(PQSignerJournalOutcome::BRANCH_CONFLICT);
            }
        } else {
            vote_exists = m_db.Exists(vote_key);
            if (!vote_exists && slot_exists) {
                // The first normal ChainLock slot and vote share one atomic
                // batch. Only the startup tombstone handled above may lack it.
                Fail(PQSignerJournalOutcome::CORRUPT, __func__);
                m_pending.clear();
                return Result(*m_failure);
            }
            if (vote_exists &&
                (!m_db.Read(vote_key, durable_branch) ||
                 !IsValidBranchLock(durable_branch) ||
                 durable_branch.lock.height != key.absolute_height)) {
                Fail(PQSignerJournalOutcome::CORRUPT, __func__);
                m_pending.clear();
                return Result(*m_failure);
            }
            if (!vote_exists) {
                const AcceptedCertificateDatabaseKey certificate_key{
                    key.genesis_hash, key.pro_tx_hash,
                    key.absolute_height};
                if (m_db.Exists(certificate_key)) {
                    AcceptedCertificateValue durable_certificate;
                    if (!m_db.Read(certificate_key,
                                   durable_certificate) ||
                        !IsValidAcceptedCertificate(
                            durable_certificate) ||
                        durable_certificate.lock.height !=
                            key.absolute_height) {
                        Fail(PQSignerJournalOutcome::CORRUPT, __func__);
                        m_pending.clear();
                        return Result(*m_failure);
                    }
                    // A certificate reconciled before this operator's first
                    // local vote fixes that vote. If the vote already existed,
                    // the immutable local vote above remains authoritative.
                    if (durable_certificate.lock != statement_lock) {
                        return Result(
                            PQSignerJournalOutcome::BRANCH_CONFLICT);
                    }
                }
            }
            if (vote_exists != expected_vote.has_value() ||
                (vote_exists && durable_branch.lock != *expected_vote) ||
                (vote_exists && durable_branch.lock != statement_lock)) {
                return Result(PQSignerJournalOutcome::BRANCH_CONFLICT);
            }
        }

        if (slot_exists) {
            if (slot.message_hash != message_hash) {
                return Result(PQSignerJournalOutcome::CONFLICT);
            }
            if (slot.state == SLOT_SIGNED) return Replay(slot.signature);

            // A second Reserve call cannot establish whether signing started.
            // The original live owner may still commit through StoreSignature.
            return Result(PQSignerJournalOutcome::CONSUMED);
        }

        if (m_pending.find(leaf_key) != m_pending.end()) {
            Fail(PQSignerJournalOutcome::CORRUPT, __func__);
            m_pending.clear();
            return Result(*m_failure);
        }

        SlotValue reserved;
        reserved.logical_key = key;
        reserved.message_hash = message_hash;

        // The first exact vote at a height and its physical leaf reservation
        // share one fsync boundary. Audits write only their physical leaf; the
        // accepted certificate row was independently fsynced on admission.
        CDBBatch batch{m_db};
        batch.Write(slot_key, reserved);
        if (!require_accepted_certificate && !vote_exists) {
            batch.Write(vote_key, BranchLockValue{.lock = statement_lock});
        }
        if (!m_db.WriteBatch(batch, /*fSync=*/true)) {
            Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__);
            m_pending.clear();
            return Result(*m_failure);
        }

        m_pending.emplace(leaf_key, PendingReservation{message_hash});
        return Result(PQSignerJournalOutcome::RESERVED);
    } catch (const std::exception& exception) {
        // A failed synchronous write has uncertain durability. Clearing the
        // live ownership prevents this process from attempting the signer.
        Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__, exception.what());
        m_pending.clear();
        return Result(*m_failure);
    }
}

bool CPQSignerJournal::ConsumeIfAbsent(
    const std::vector<PQSignerJournalKey>& keys)
{
    FailureNotifier notify{*this};
    LOCK(m_mutex);
    if (m_failure) return false;

    try {
        std::map<PQSignerJournalLeafKey, PQSignerJournalKey> unique;
        for (const auto& key : keys) {
            if (!IsValidKey(key, pq::CHILD_SHRINCS_V1)) return false;
            const PQSignerJournalLeafKey leaf_key{key};
            const auto [it, inserted]{unique.emplace(leaf_key, key)};
            if (!inserted && it->second != key) return false;
        }

        CDBBatch batch{m_db};
        bool has_writes{false};
        for (const auto& [leaf_key, key] : unique) {
            const SlotDatabaseKey slot_key{key};
            if (m_db.Exists(slot_key)) {
                SlotValue slot;
                if (!m_db.Read(slot_key, slot) || !IsValidSlot(slot, pq::CHILD_SHRINCS_V1) ||
                    PQSignerJournalLeafKey{slot.logical_key} != leaf_key) {
                    Fail(PQSignerJournalOutcome::CORRUPT, __func__);
                    m_pending.clear();
                    return false;
                }
                continue;
            }
            if (m_pending.find(leaf_key) != m_pending.end()) {
                Fail(PQSignerJournalOutcome::CORRUPT, __func__);
                m_pending.clear();
                return false;
            }

            SlotValue consumed;
            consumed.logical_key = key;
            consumed.message_hash = StartupConsumedMessageHash(key);
            batch.Write(slot_key, consumed);
            has_writes = true;
        }
        if (has_writes && !m_db.WriteBatch(batch, /*fSync=*/true)) {
            Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__);
            m_pending.clear();
            return false;
        }
        return true;
    } catch (const std::exception& exception) {
        Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__, exception.what());
        m_pending.clear();
        return false;
    }
}

std::optional<PQSignerBranchLock> CPQSignerJournal::GetBranchLock(
    const uint256& genesis_hash,
    const uint256& pro_tx_hash,
    std::int32_t height)
{
    FailureNotifier notify{*this};
    LOCK(m_mutex);
    if (m_failure ||
        !IsValidBranchIdentity(genesis_hash, pro_tx_hash, height)) {
        return std::nullopt;
    }
    try {
        const BranchLockDatabaseKey key{genesis_hash, pro_tx_hash, height};
        if (!m_db.Exists(key)) return std::nullopt;
        BranchLockValue value;
        if (!m_db.Read(key, value) || !IsValidBranchLock(value) ||
            value.lock.height != height) {
            Fail(PQSignerJournalOutcome::CORRUPT, __func__);
            m_pending.clear();
            return std::nullopt;
        }
        return value.lock;
    } catch (const std::exception& exception) {
        Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__, exception.what());
        m_pending.clear();
        return std::nullopt;
    }
}

std::optional<PQSignerBranchLock> CPQSignerJournal::GetAcceptedCertificate(
    const uint256& genesis_hash,
    const uint256& pro_tx_hash,
    std::int32_t height)
{
    FailureNotifier notify{*this};
    LOCK(m_mutex);
    if (m_failure ||
        !IsValidBranchIdentity(genesis_hash, pro_tx_hash, height)) {
        return std::nullopt;
    }
    try {
        const AcceptedCertificateDatabaseKey key{
            genesis_hash, pro_tx_hash, height};
        if (!m_db.Exists(key)) return std::nullopt;
        AcceptedCertificateValue value;
        if (!m_db.Read(key, value) || !IsValidAcceptedCertificate(value) ||
            value.lock.height != height) {
            Fail(PQSignerJournalOutcome::CORRUPT, __func__);
            m_pending.clear();
            return std::nullopt;
        }
        return value.lock;
    } catch (const std::exception& exception) {
        Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__, exception.what());
        m_pending.clear();
        return std::nullopt;
    }
}

PQSignerJournalResult CPQSignerJournal::ReconcileDurableAcceptedChainLock(
    const uint256& genesis_hash,
    const uint256& pro_tx_hash,
    const pq::FinalChainLockRecordMetadata& chainlock)
{
    FailureNotifier notify{*this};
    LOCK(m_mutex);
    if (m_failure) return Result(*m_failure);
    if (!IsValidBranchIdentity(genesis_hash, pro_tx_hash,
                               chainlock.statement.height) ||
        !chainlock.IsInternallyConsistent(genesis_hash, pq::CHILD_SHRINCS_V1)) {
        return Result(PQSignerJournalOutcome::INVALID_ARGUMENT);
    }

    const AcceptedCertificateValue accepted{
        .lock = PQSignerBranchLock{
            chainlock.statement.height,
            chainlock.statement.block_hash,
            chainlock.logical_id},
        .logical_id = chainlock.logical_id,
        .witness_id = chainlock.witness_id};
    if (!IsValidAcceptedCertificate(accepted)) {
        return Result(PQSignerJournalOutcome::INVALID_ARGUMENT);
    }

    const auto memo_matches = [&](const ReconciliationMemo& memo) {
        return memo.genesis_hash == genesis_hash &&
               memo.pro_tx_hash == pro_tx_hash &&
               memo.lock == accepted.lock &&
               memo.logical_id == accepted.logical_id &&
               memo.witness_id == accepted.witness_id;
    };
    if (m_last_successful_reconciliation &&
        memo_matches(*m_last_successful_reconciliation)) {
        ++m_reconciliation_memo_hits;
        return Result(PQSignerJournalOutcome::CERTIFICATE_REPLAY);
    }

    try {
        const AcceptedCertificateDatabaseKey certificate_key{
            genesis_hash, pro_tx_hash, accepted.lock.height};
        AcceptedCertificateValue durable_certificate;
        const bool certificate_exists{m_db.Exists(certificate_key)};
        if (certificate_exists &&
            (!m_db.Read(certificate_key, durable_certificate) ||
             !IsValidAcceptedCertificate(durable_certificate))) {
            Fail(PQSignerJournalOutcome::CORRUPT, __func__);
            m_pending.clear();
            return Result(*m_failure);
        }

        if (certificate_exists) {
            if (accepted != durable_certificate) {
                // One height has one durable winner. A conflicting restored
                // record is not authority to change either that winner or an
                // independent local vote at the same height.
                Fail(PQSignerJournalOutcome::CORRUPT, __func__);
                m_pending.clear();
                return Result(*m_failure);
            }
            m_last_successful_reconciliation = ReconciliationMemo{
                genesis_hash, pro_tx_hash, accepted.lock,
                accepted.logical_id, accepted.witness_id};
            return Result(PQSignerJournalOutcome::CERTIFICATE_REPLAY);
        }

        if (!m_db.Write(certificate_key, accepted, /*fSync=*/true)) {
            Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__);
            m_pending.clear();
            return Result(*m_failure);
        }
        m_last_successful_reconciliation = ReconciliationMemo{
            genesis_hash, pro_tx_hash, accepted.lock,
            accepted.logical_id, accepted.witness_id};
        return Result(PQSignerJournalOutcome::CERTIFICATE_RECORDED);
    } catch (const std::exception& exception) {
        Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__, exception.what());
        m_pending.clear();
        return Result(*m_failure);
    }
}

PQSignerJournalResult CPQSignerJournal::StoreSignature(
    const PQSignerJournalKey& key,
    const uint256& message_hash,
    const PQChildSignature& signature)
{
    FailureNotifier notify{*this};
    LOCK(m_mutex);
    if (m_failure) return Result(*m_failure);
    if (!IsValidKey(key, pq::CHILD_SHRINCS_V1) || message_hash.IsNull()) {
        return Result(PQSignerJournalOutcome::INVALID_ARGUMENT);
    }

    try {
        const PQSignerJournalLeafKey leaf_key{key};
        const SlotDatabaseKey slot_key{key};
        SlotValue slot;
        const bool slot_exists = m_db.Exists(slot_key);
        if (!slot_exists) {
            if (m_pending.find(leaf_key) != m_pending.end()) {
                Fail(PQSignerJournalOutcome::CORRUPT, __func__);
                m_pending.clear();
                return Result(*m_failure);
            }
            return Result(PQSignerJournalOutcome::NOT_RESERVED);
        }
        if (!m_db.Read(slot_key, slot) || !IsValidSlot(slot, pq::CHILD_SHRINCS_V1) ||
            PQSignerJournalLeafKey{slot.logical_key} != leaf_key) {
            Fail(PQSignerJournalOutcome::CORRUPT, __func__);
            m_pending.clear();
            return Result(*m_failure);
        }
        if (slot.logical_key != key) {
            return Result(PQSignerJournalOutcome::CONFLICT);
        }
        if (IsStartupConsumed(slot)) {
            return Result(PQSignerJournalOutcome::CONSUMED);
        }
        if (slot.message_hash != message_hash) {
            return Result(PQSignerJournalOutcome::CONFLICT);
        }
        if (slot.state == SLOT_SIGNED) return Replay(slot.signature);

        const auto pending = m_pending.find(leaf_key);
        if (pending == m_pending.end()) {
            // This includes RESERVED state loaded after a restart.
            return Result(PQSignerJournalOutcome::CONSUMED);
        }
        if (pending->second.message_hash != message_hash) {
            Fail(PQSignerJournalOutcome::CORRUPT, __func__);
            m_pending.clear();
            return Result(*m_failure);
        }

        slot.state = SLOT_SIGNED;
        slot.signature = signature;
        if (!m_db.Write(slot_key, slot, /*fSync=*/true)) {
            Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__);
            m_pending.clear();
            return Result(*m_failure);
        }

        m_pending.erase(pending);
        return Result(PQSignerJournalOutcome::STORED);
    } catch (const std::exception& exception) {
        Fail(PQSignerJournalOutcome::DATABASE_ERROR, __func__, exception.what());
        m_pending.clear();
        return Result(*m_failure);
    }
}

bool CPQSignerJournal::IsHealthy() const
{
    LOCK(m_mutex);
    return !m_failure.has_value();
}

} // namespace llmq
