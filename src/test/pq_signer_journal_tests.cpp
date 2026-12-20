// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_signer_journal.h>

#include <llmq/pq_chainlock_store.h>
#include <llmq/pq_chainlock_types.h>

#include <dbwrapper.h>
#include <test/pq_test_util.h>
#include <test/util/setup_common.h>
#include <util/fs_helpers.h>

#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <tuple>

namespace llmq::test {

class PQSignerJournalTestAccess
{
public:
    template <typename Key>
    static void CorruptRow(CPQSignerJournal& journal, const Key& key)
    {
        LOCK(journal.m_mutex);
        BOOST_REQUIRE(journal.m_db.Write(key, uint8_t{0xff}, /*fSync=*/true));
    }

    static PQSignerJournalResult Reconcile(
        CPQSignerJournal& journal,
        const uint256& genesis_hash,
        const uint256& pro_tx_hash,
        const pq::FinalChainLock& chainlock)
    {
        if (!chainlock.IsStructurallyValid()) {
            return journal.ReconcileDurableAcceptedChainLock(
                genesis_hash, pro_tx_hash, {});
        }
        const pq::FinalChainLockRecordMetadata metadata{
            chainlock.GetLogicalId(genesis_hash),
            chainlock.GetWitnessId(genesis_hash), chainlock.statement};
        return journal.ReconcileDurableAcceptedChainLock(
            genesis_hash, pro_tx_hash, metadata);
    }

    static PQSignerJournalResult Reconcile(
        CPQSignerJournal& journal,
        const uint256& genesis_hash,
        const uint256& pro_tx_hash,
        const pq::FinalChainLockRecordMetadata& metadata)
    {
        return journal.ReconcileDurableAcceptedChainLock(
            genesis_hash, pro_tx_hash, metadata);
    }

    static bool ConsumeIfAbsent(CPQSignerJournal& journal,
                                const PQSignerJournalKey& key)
    {
        return journal.ConsumeIfAbsent({key});
    }

    static bool ConsumeIfAbsent(
        CPQSignerJournal& journal,
        const std::vector<PQSignerJournalKey>& keys)
    {
        return journal.ConsumeIfAbsent(keys);
    }

    static std::size_t ReconciliationMemoHits(CPQSignerJournal& journal)
    {
        LOCK(journal.m_mutex);
        return journal.m_reconciliation_memo_hits;
    }
};

} // namespace llmq::test

namespace {

llmq::PQSignerJournalKey MakeKey()
{
    return {
        .genesis_hash = uint256{1},
        .child_profile = llmq::pq::CHILD_SHRINCS_V1,
        .pro_tx_hash = uint256{2},
        .quorum_epoch = 17,
        .child_key_hash = uint256{3},
        .leaf_index = 0,
        .absolute_height = 100,
    };
}

llmq::PQChildSignature MakeSignature(unsigned char salt)
{
    llmq::PQChildSignature signature;
    for (std::size_t i = 0; i < signature.size(); ++i) {
        signature[i] = static_cast<unsigned char>((i * 29 + salt) & 0xff);
    }
    return signature;
}

uint256 MakeHash(std::uint64_t value)
{
    uint256 hash;
    for (std::size_t i{0}; i < sizeof(value); ++i) {
        hash.begin()[i] = static_cast<std::uint8_t>(value >> (8 * i));
    }
    return hash;
}

struct HeightAuthorityDatabaseKey
{
    std::uint8_t prefix{0};
    std::uint32_t db_version{llmq::CPQSignerJournal::DB_FORMAT_VERSION};
    uint256 genesis_hash;
    uint256 pro_tx_hash;
    std::int32_t height{-1};

    SERIALIZE_METHODS(HeightAuthorityDatabaseKey, obj)
    {
        READWRITE(obj.prefix, obj.db_version, obj.genesis_hash,
                  obj.pro_tx_hash, obj.height);
    }
};

void SetFirstMembers(llmq::pq::QuorumBitmap& bitmap, std::size_t count)
{
    bitmap.fill(0);
    for (std::size_t member{0}; member < count; ++member) {
        bitmap[member / 8] |=
            static_cast<std::uint8_t>(std::uint8_t{1} << (member % 8));
    }
}

llmq::pq::RosterBeaconWindow MakeRosterBeaconWindow()
{
    llmq::pq::RosterBeaconWindow window;
    for (std::size_t slot{0}; slot < llmq::pq::ACTIVE_QUORUMS; ++slot) {
        auto& seed{window.active.seeds[slot]};
        seed.state = llmq::pq::RosterBeaconState::READY;
        seed.epoch = static_cast<uint32_t>(slot);
        seed.anchor_cursor = llmq::pq::BTCCursor{
            10 + static_cast<int32_t>(slot),
            MakeHash(10'000 + slot), MakeHash(20'000 + slot)};
        seed.anchor_btc_height = 800'000 + static_cast<int32_t>(slot);
        seed.future_btc_hash = MakeHash(30'000 + slot);
    }
    window.active.recovery_authority_source.normal_beacon =
        window.active.seeds.back();
    window.next.epoch = llmq::pq::ACTIVE_QUORUMS;
    return window;
}

llmq::pq::FinalChainLock MakeCertificate(
    std::int32_t height,
    const uint256& block_hash,
    unsigned char witness_salt)
{
    llmq::pq::FinalChainLock chainlock;
    chainlock.statement.height = height;
    chainlock.statement.block_hash = block_hash;
    chainlock.statement.previous_chainlock_height = height - 5;
    chainlock.statement.previous_chainlock_hash =
        MakeHash(static_cast<std::uint64_t>(30'000 + height));
    chainlock.statement.quorum_context_hash =
        MakeHash(static_cast<std::uint64_t>(40'000 + height));
    chainlock.statement.roster_transition =
        llmq::pq::RosterAuthorizationTransitionKind::KEEP;
    chainlock.statement.roster_beacons = MakeRosterBeaconWindow();
    chainlock.statement.roster_authorization_state_hash = MakeHash(45'000);
    chainlock.statement.roster_authorization_base = {
        chainlock.statement.previous_chainlock_height,
        chainlock.statement.previous_chainlock_hash,
        MakeHash(static_cast<std::uint64_t>(45'500 + height))};
    chainlock.statement.payment_probation_state_hash = MakeHash(50'000);
    chainlock.selected_quorum_mask = 0b1011;
    SetFirstMembers(chainlock.signer_bitmaps[0], llmq::pq::QUORUM_THRESHOLD);
    SetFirstMembers(chainlock.signer_bitmaps[1], llmq::pq::QUORUM_THRESHOLD);
    SetFirstMembers(chainlock.signer_bitmaps[3], llmq::pq::QUORUM_THRESHOLD);
    chainlock.signatures.resize(llmq::pq::FINAL_SIGNATURE_COUNT, llmq::pq::test::PlaceholderShare());
    chainlock.signatures[0].body[2] = witness_salt;
    return chainlock;
}

llmq::PQSignerBranchLock CertificateLock(
    const uint256& genesis_hash,
    const llmq::pq::FinalChainLock& chainlock)
{
    return {
        chainlock.statement.height,
        chainlock.statement.block_hash,
        chainlock.GetLogicalId(genesis_hash),
    };
}

llmq::PQSignerBranchLock MakeBranchLock(
    const llmq::PQSignerJournalKey& key)
{
    return {
        key.absolute_height,
        MakeHash(static_cast<std::uint64_t>(10'000 + key.absolute_height)),
        MakeHash(static_cast<std::uint64_t>(20'000 + key.absolute_height)),
    };
}

llmq::PQSignerJournalResult ReserveSlot(
    llmq::CPQSignerJournal& journal,
    const llmq::PQSignerJournalKey& key,
    const uint256& message_hash)
{
    if (key.purpose == llmq::PQSignerPurpose::PAYMENT_AUDIT) {
        const auto accepted{journal.GetAcceptedCertificate(
            key.genesis_hash, key.pro_tx_hash, key.absolute_height)};
        if (accepted) {
            return journal.ReservePaymentAudit(key, message_hash, *accepted);
        }
        return journal.ReservePaymentAudit(
            key, message_hash, MakeBranchLock(key));
    }
    const auto expected{journal.GetBranchLock(
        key.genesis_hash, key.pro_tx_hash, key.absolute_height)};
    auto candidate{MakeBranchLock(key)};
    if (expected) candidate = *expected;
    return journal.Reserve(key, message_hash, candidate, expected);
}

void CheckOutcome(
    const llmq::PQSignerJournalResult& result,
    llmq::PQSignerJournalOutcome expected)
{
    BOOST_CHECK_MESSAGE(
        result.outcome == expected,
        "journal outcome " << static_cast<int>(result.outcome)
                           << " != expected " << static_cast<int>(expected));
}

} // namespace

static_assert(llmq::CPQSignerJournal::DB_FORMAT_VERSION == 1);

BOOST_FIXTURE_TEST_SUITE(pq_signer_journal_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(managed_grant_bounds_every_scheduled_duty)
{
    using Outcome = llmq::PQSignerJournalOutcome;
    const auto path{m_path_root / "managed"};
    const auto marker{m_path_root / "managed.id"};
    const auto key{MakeKey()};
    auto seal{key};
    seal.purpose = llmq::PQSignerPurpose::PAYMENT_AUDIT;
    seal.leaf_index = llmq::pq::SCHEDULED_PAYMENT_AUDIT_LEAF_BASE;
    const auto accepted{MakeCertificate(key.absolute_height, MakeHash(120'000), 51)};
    const auto vote{CertificateLock(key.genesis_hash, accepted)};
    llmq::CPQSignerJournal journal{path, 1 << 20, {}, marker, /*managed=*/true};
    const auto initial{journal.GetReservation()};
    BOOST_REQUIRE(initial);
    BOOST_CHECK(!initial->session.IsNull());
    BOOST_CHECK_EQUAL(initial->reserved_through, 0);
    BOOST_CHECK(!journal.AllowsSigning(key.genesis_hash, key.pro_tx_hash, 1));
    CheckOutcome(llmq::test::PQSignerJournalTestAccess::Reconcile(
                     journal, key.genesis_hash, key.pro_tx_hash, accepted),
                 Outcome::CERTIFICATE_RECORDED);
    const auto both_denied = [&] {
        CheckOutcome(journal.Reserve(key, MakeHash(11), vote, std::nullopt), Outcome::OUTSIDE_RESERVATION);
        CheckOutcome(ReserveSlot(journal, seal, MakeHash(12)), Outcome::OUTSIDE_RESERVATION);
        BOOST_CHECK(!journal.GetBranchLock(key.genesis_hash, key.pro_tx_hash, key.absolute_height));
    };
    both_denied();
    llmq::PQSigningReservation grant{initial->session, key.genesis_hash, key.pro_tx_hash, 95, 99};
    BOOST_REQUIRE(journal.AdvanceReservation(grant));
    both_denied();
    BOOST_CHECK(!journal.AdvanceReservation(grant));
    BOOST_CHECK(!journal.AllowsSigning(key.genesis_hash, key.pro_tx_hash, 95));
    BOOST_CHECK(journal.AllowsSigning(key.genesis_hash, key.pro_tx_hash, 96));
    BOOST_CHECK(journal.AllowsSigning(key.genesis_hash, key.pro_tx_hash, 99));
    grant.reserved_through = 100;
    grant.skip_through = 98;
    BOOST_CHECK(!journal.AdvanceReservation(grant));
    grant.skip_through = 99;
    auto wrong{grant};
    wrong.pro_tx_hash = MakeHash(44);
    BOOST_CHECK(!journal.AdvanceReservation(wrong));
    wrong = grant;
    wrong.genesis_hash = MakeHash(45);
    BOOST_CHECK(!journal.AdvanceReservation(wrong));
    wrong = grant;
    wrong.session = MakeHash(46);
    BOOST_CHECK(!journal.AdvanceReservation(wrong));
    BOOST_REQUIRE(journal.AdvanceReservation(grant));
    BOOST_CHECK_EQUAL(journal.GetReservation()->skip_through, 95);
    BOOST_CHECK(!journal.AllowsSigning(key.genesis_hash, MakeHash(44), 100));
    auto other{key};
    other.genesis_hash = MakeHash(45);
    CheckOutcome(ReserveSlot(journal, other, MakeHash(13)), Outcome::OUTSIDE_RESERVATION);
    CheckOutcome(journal.Reserve(key, MakeHash(11), vote, std::nullopt), Outcome::RESERVED);
    CheckOutcome(journal.StoreSignature(key, MakeHash(11), MakeSignature(17)), Outcome::STORED);
    CheckOutcome(ReserveSlot(journal, key, MakeHash(11)), Outcome::REPLAY);
    CheckOutcome(ReserveSlot(journal, key, MakeHash(14)), Outcome::CONFLICT);
    CheckOutcome(ReserveSlot(journal, seal, MakeHash(12)), Outcome::RESERVED);
    BOOST_CHECK(journal.IsHealthy());
}

BOOST_AUTO_TEST_CASE(managed_restart_consumes_unused_range_and_rejects_mode_change)
{
    using Outcome = llmq::PQSignerJournalOutcome;
    const auto path{m_path_root / "managed"};
    const auto marker{m_path_root / "managed.id"};
    const auto key{MakeKey()};
    llmq::PQSigningReservation grant;
    {
        llmq::CPQSignerJournal journal{path, 1 << 20, {}, marker, true};
        BOOST_REQUIRE(journal.GetReservation());
        grant = {journal.GetReservation()->session, key.genesis_hash, key.pro_tx_hash, 0, 130};
        BOOST_REQUIRE(journal.AdvanceReservation(grant));
        CheckOutcome(ReserveSlot(journal, key, MakeHash(11)), Outcome::RESERVED);
        CheckOutcome(journal.StoreSignature(key, MakeHash(11), MakeSignature(17)), Outcome::STORED);
    }
    {
        llmq::CPQSignerJournal downgraded{path, 1 << 20, {}, marker};
        BOOST_CHECK(!downgraded.IsHealthy());
    }
    auto future{key};
    future.leaf_index = 7;
    future.absolute_height = 135;
    {
        llmq::CPQSignerJournal journal{path, 1 << 20, {}, marker, true};
        const auto startup{journal.GetReservation()};
        BOOST_REQUIRE(startup);
        BOOST_CHECK(startup->session != grant.session);
        BOOST_CHECK_EQUAL(startup->skip_through, 130);
        BOOST_CHECK_EQUAL(startup->reserved_through, 130);
        CheckOutcome(ReserveSlot(journal, key, MakeHash(11)), Outcome::OUTSIDE_RESERVATION);
        grant.skip_through = 130;
        grant.reserved_through = 160;
        BOOST_CHECK(!journal.AdvanceReservation(grant));
        grant.session = startup->session;
        grant.skip_through = 129;
        BOOST_CHECK(!journal.AdvanceReservation(grant));
        // A provider may have committed a grant when delivery to Core failed.
        grant.skip_through = 135;
        BOOST_REQUIRE(journal.AdvanceReservation(grant));
        CheckOutcome(ReserveSlot(journal, future, MakeHash(12)), Outcome::OUTSIDE_RESERVATION);
        ++future.leaf_index;
        future.absolute_height = 140;
        CheckOutcome(ReserveSlot(journal, future, MakeHash(13)), Outcome::RESERVED);
        llmq::test::PQSignerJournalTestAccess::CorruptRow(journal, uint8_t{0x76});
    }
    {
        llmq::CPQSignerJournal corrupt{path, 1 << 20, {}, marker, true};
        BOOST_CHECK(!corrupt.IsHealthy());
        BOOST_CHECK(!corrupt.GetReservation());
        BOOST_CHECK(!corrupt.AdvanceReservation(grant));
    }
    {
        llmq::CPQSignerJournal replaced{m_path_root / "fresh", 1 << 20, {}, m_path_root / "fresh.id", true};
        const auto fresh{replaced.GetReservation()};
        BOOST_REQUIRE(fresh);
        grant.skip_through = 160;
        grant.reserved_through = 190;
        BOOST_CHECK(!replaced.AdvanceReservation(grant));
        grant.session = fresh->session;
        BOOST_REQUIRE(replaced.AdvanceReservation(grant));
        CheckOutcome(ReserveSlot(replaced, future, MakeHash(14)), Outcome::OUTSIDE_RESERVATION);
        BOOST_CHECK(replaced.AllowsSigning(key.genesis_hash, key.pro_tx_hash, 161));
    }
}

BOOST_AUTO_TEST_CASE(ordinary_journal_cannot_be_relabelled_managed)
{
    const auto path{m_path_root / "ordinary"};
    const auto marker{m_path_root / "ordinary.id"};
    {
        llmq::CPQSignerJournal ordinary{path, 1 << 20, {}, marker};
        BOOST_REQUIRE(ordinary.IsHealthy());
        BOOST_CHECK(!ordinary.GetReservation());
        BOOST_CHECK(!ordinary.AdvanceReservation({MakeHash(23), MakeHash(1), MakeHash(2), 0, 100}));
        CheckOutcome(ReserveSlot(ordinary, MakeKey(), MakeHash(11)), llmq::PQSignerJournalOutcome::RESERVED);
    }
    llmq::CPQSignerJournal managed{path, 1 << 20, {}, marker, true};
    BOOST_CHECK(!managed.IsHealthy());
    BOOST_CHECK(!managed.GetReservation());
}

BOOST_AUTO_TEST_CASE(pairing_preserves_legacy_reservations_and_signed_replay)
{
    using Outcome = llmq::PQSignerJournalOutcome;
    const auto path{m_path_root / "pq-signer-journal"};
    const auto marker{m_path_root / "pq-signer-journal.id"};
    const auto key{MakeKey()};
    auto pending{key};
    ++pending.leaf_index;
    pending.absolute_height += 5;
    const auto signature{MakeSignature(17)};
    {
        llmq::CPQSignerJournal legacy{path};
        CheckOutcome(ReserveSlot(legacy, key, MakeHash(11)), Outcome::RESERVED);
        CheckOutcome(legacy.StoreSignature(key, MakeHash(11), signature), Outcome::STORED);
        CheckOutcome(ReserveSlot(legacy, pending, MakeHash(12)), Outcome::RESERVED);
    }
    BOOST_REQUIRE(!fs::exists(marker));
    const auto check_history = [&] {
        llmq::CPQSignerJournal journal{path, 1 << 20, {}, marker};
        BOOST_REQUIRE(journal.IsHealthy());
        BOOST_REQUIRE_EQUAL(fs::file_size(marker), 64U);
        CheckOutcome(ReserveSlot(journal, pending, MakeHash(12)), Outcome::CONSUMED);
        const auto replay{ReserveSlot(journal, key, MakeHash(11))};
        CheckOutcome(replay, Outcome::REPLAY);
        BOOST_REQUIRE(replay.signature.has_value());
        BOOST_CHECK(*replay.signature == signature);
    };
    check_history();
    check_history();

    const auto saved{m_path_root / "saved"};
    fs::rename(path, saved);
    {
        llmq::CPQSignerJournal other{path, 1 << 20, {}, m_path_root / "other.id"};
        BOOST_REQUIRE(other.IsHealthy());
    }
    {
        llmq::CPQSignerJournal mismatch{path, 1 << 20, {}, marker};
        BOOST_CHECK(!mismatch.IsHealthy());
    }
    fs::rename(path, m_path_root / "other");
    fs::rename(saved, path);
    check_history();
}

BOOST_AUTO_TEST_CASE(paired_journal_rejects_missing_current_and_empty_database)
{
    const auto path{m_path_root / "pq-signer-journal"};
    const auto marker{m_path_root / "pq-signer-journal.id"};
    {
        llmq::CPQSignerJournal original{path, 1 << 20, {}, marker};
        BOOST_REQUIRE(original.IsHealthy());
    }
    fs::rename(path, m_path_root / "saved");
    BOOST_REQUIRE(fs::create_directory(path));
    BOOST_CHECK_THROW((llmq::CPQSignerJournal{path, 1 << 20, {}, marker}), std::runtime_error);
    BOOST_REQUIRE(!fs::exists(path / "CURRENT"));

    const DBParams params{.path = path, .cache_bytes = 1 << 20, .obfuscate = false};
    {
        CDBWrapper raw{params};
        BOOST_REQUIRE(raw.IsEmpty());
    }
    BOOST_REQUIRE(fs::exists(path / "CURRENT"));
    {
        llmq::CPQSignerJournal replacement{path, 1 << 20, {}, marker};
        BOOST_CHECK(!replacement.IsHealthy());
    }
    CDBWrapper inspected{params};
    BOOST_CHECK(inspected.IsEmpty());
}

BOOST_AUTO_TEST_CASE(signer_journal_requires_successful_identity_publication)
{
    const auto path{m_path_root / "journal"};
    const auto marker{m_path_root / "absent" / "journal.id"};
    {
        llmq::CPQSignerJournal interrupted{path, 1 << 20, {}, marker};
        BOOST_CHECK(!interrupted.IsHealthy());
        BOOST_CHECK(!fs::exists(marker));
    }
    BOOST_REQUIRE(fs::create_directory(marker.parent_path()));
    {
        llmq::CPQSignerJournal recovered{path, 1 << 20, {}, marker};
        BOOST_REQUIRE(recovered.IsHealthy());
    }
    fs::resize_file(marker, 1);
    llmq::CPQSignerJournal truncated{path, 1 << 20, {}, marker};
    BOOST_CHECK(!truncated.IsHealthy());
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(signer_journal_retries_directory_sync_after_visible_rename)
{
    const auto path{m_path_root / "journal"};
    const auto directory{m_path_root / "identity"};
    const auto marker{directory / "journal.id"};
    BOOST_REQUIRE(fs::create_directory(directory));
    // Search and write permissions allow publication and reading the file,
    // while opening its parent for sync fails for an unprivileged process.
    fs::permissions(directory, fs::perms::owner_write | fs::perms::owner_exec);
    const bool privileged{DirectoryCommit(directory)};
    if (!privileged) {
        for (int attempt{0}; attempt < 2; ++attempt) {
            llmq::CPQSignerJournal journal{path, 1 << 20, {}, marker};
            BOOST_CHECK(!journal.IsHealthy());
            BOOST_CHECK(fs::is_regular_file(marker));
        }
    }
    fs::permissions(directory, fs::perms::owner_all);
    llmq::CPQSignerJournal recovered{path, 1 << 20, {}, marker};
    BOOST_CHECK(recovered.IsHealthy());
}
#endif

BOOST_AUTO_TEST_CASE(signed_message_replays_exact_bytes_across_restart)
{
    const fs::path path = m_path_root / "pq_signer_journal_replay";
    const auto key = MakeKey();
    const uint256 message_hash{11};
    const auto signature = MakeSignature(7);

    {
        llmq::CPQSignerJournal journal{path};
        BOOST_REQUIRE(journal.IsHealthy());
        CheckOutcome(ReserveSlot(journal, key, message_hash), llmq::PQSignerJournalOutcome::RESERVED);
        CheckOutcome(
            journal.StoreSignature(key, message_hash, signature),
            llmq::PQSignerJournalOutcome::STORED);

        const auto replay = ReserveSlot(journal, key, message_hash);
        CheckOutcome(replay, llmq::PQSignerJournalOutcome::REPLAY);
        BOOST_REQUIRE(replay.signature.has_value());
        BOOST_CHECK(*replay.signature == signature);
    }

    {
        llmq::CPQSignerJournal restarted{path};
        BOOST_REQUIRE(restarted.IsHealthy());
        const auto replay = ReserveSlot(restarted, key, message_hash);
        CheckOutcome(replay, llmq::PQSignerJournalOutcome::REPLAY);
        BOOST_REQUIRE(replay.signature.has_value());
        BOOST_CHECK(*replay.signature == signature);

        // StoreSignature is idempotent but never replaces the first bytes.
        const auto different_signature = MakeSignature(8);
        const auto stored_replay = restarted.StoreSignature(key, message_hash, different_signature);
        CheckOutcome(stored_replay, llmq::PQSignerJournalOutcome::REPLAY);
        BOOST_REQUIRE(stored_replay.signature.has_value());
        BOOST_CHECK(*stored_replay.signature == signature);
    }
}

BOOST_AUTO_TEST_CASE(reserved_after_restart_is_permanently_consumed)
{
    const fs::path path = m_path_root / "pq_signer_journal_consumed";
    const auto key = MakeKey();
    const uint256 message_hash{21};

    {
        llmq::CPQSignerJournal journal{path};
        CheckOutcome(ReserveSlot(journal, key, message_hash), llmq::PQSignerJournalOutcome::RESERVED);
        // Simulate a crash after fsync and before the signature commit.
    }

    llmq::CPQSignerJournal restarted{path};
    BOOST_REQUIRE(
        llmq::test::PQSignerJournalTestAccess::ConsumeIfAbsent(restarted,
                                                               key));
    CheckOutcome(ReserveSlot(restarted, key, message_hash), llmq::PQSignerJournalOutcome::CONSUMED);
    CheckOutcome(
        restarted.StoreSignature(key, message_hash, MakeSignature(1)),
        llmq::PQSignerJournalOutcome::CONSUMED);
    CheckOutcome(ReserveSlot(restarted, key, uint256{22}), llmq::PQSignerJournalOutcome::CONFLICT);
}

BOOST_AUTO_TEST_CASE(startup_consumption_burns_only_an_absent_physical_slot)
{
    const fs::path path = m_path_root / "pq_signer_journal_startup_burn";
    const auto key{MakeKey()};

    {
        llmq::CPQSignerJournal journal{path};
        BOOST_REQUIRE(
            llmq::test::PQSignerJournalTestAccess::ConsumeIfAbsent(journal,
                                                                   key));
        // Every scheduler pass, including a same-height replacement context,
        // may repeat this without turning quarantine into live ownership.
        BOOST_REQUIRE(
            llmq::test::PQSignerJournalTestAccess::ConsumeIfAbsent(journal,
                                                                   key));
        BOOST_CHECK(!journal.GetBranchLock(
            key.genesis_hash, key.pro_tx_hash, key.absolute_height));
        CheckOutcome(ReserveSlot(journal, key, MakeHash(23)),
                     llmq::PQSignerJournalOutcome::CONSUMED);

        auto wrong_height{key};
        wrong_height.absolute_height += 5;
        CheckOutcome(ReserveSlot(journal, wrong_height, MakeHash(24)),
                     llmq::PQSignerJournalOutcome::CONFLICT);

        // A replacement context at the same height may introduce a different
        // physical child key after an earlier scheduler pass.
        auto replacement_context{key};
        replacement_context.child_key_hash = MakeHash(30);
        BOOST_REQUIRE(
            llmq::test::PQSignerJournalTestAccess::ConsumeIfAbsent(
                journal, replacement_context));
        CheckOutcome(ReserveSlot(journal, replacement_context, MakeHash(31)),
                     llmq::PQSignerJournalOutcome::CONSUMED);
    }

    llmq::CPQSignerJournal restarted{path};
    CheckOutcome(ReserveSlot(restarted, key, MakeHash(23)),
                 llmq::PQSignerJournalOutcome::CONSUMED);

    auto next_leaf{key};
    ++next_leaf.leaf_index;
    next_leaf.absolute_height += 5;
    CheckOutcome(ReserveSlot(restarted, next_leaf, MakeHash(25)),
                 llmq::PQSignerJournalOutcome::RESERVED);
}

BOOST_AUTO_TEST_CASE(startup_consumption_preserves_existing_signed_replay)
{
    const fs::path path = m_path_root / "pq_signer_journal_startup_replay";
    const auto key{MakeKey()};
    const uint256 message{MakeHash(26)};
    const auto signature{MakeSignature(12)};
    llmq::CPQSignerJournal journal{path};
    CheckOutcome(ReserveSlot(journal, key, message),
                 llmq::PQSignerJournalOutcome::RESERVED);
    CheckOutcome(journal.StoreSignature(key, message, signature),
                 llmq::PQSignerJournalOutcome::STORED);

    BOOST_REQUIRE(
        llmq::test::PQSignerJournalTestAccess::ConsumeIfAbsent(journal, key));
    const auto replay{ReserveSlot(journal, key, message)};
    CheckOutcome(replay, llmq::PQSignerJournalOutcome::REPLAY);
    BOOST_REQUIRE(replay.signature);
    BOOST_CHECK(*replay.signature == signature);
    CheckOutcome(ReserveSlot(journal, key, MakeHash(27)),
                 llmq::PQSignerJournalOutcome::CONFLICT);
}

BOOST_AUTO_TEST_CASE(startup_consumption_preserves_existing_live_reservation)
{
    const fs::path path = m_path_root / "pq_signer_journal_startup_reserved";
    const auto key{MakeKey()};
    const uint256 message{MakeHash(28)};
    const auto signature{MakeSignature(13)};
    llmq::CPQSignerJournal journal{path};
    CheckOutcome(ReserveSlot(journal, key, message),
                 llmq::PQSignerJournalOutcome::RESERVED);

    BOOST_REQUIRE(
        llmq::test::PQSignerJournalTestAccess::ConsumeIfAbsent(journal, key));
    CheckOutcome(ReserveSlot(journal, key, message),
                 llmq::PQSignerJournalOutcome::CONSUMED);
    CheckOutcome(ReserveSlot(journal, key, MakeHash(29)),
                 llmq::PQSignerJournalOutcome::CONFLICT);
    CheckOutcome(journal.StoreSignature(key, message, signature),
                 llmq::PQSignerJournalOutcome::STORED);
    const auto replay{ReserveSlot(journal, key, message)};
    CheckOutcome(replay, llmq::PQSignerJournalOutcome::REPLAY);
    BOOST_REQUIRE(replay.signature);
    BOOST_CHECK(*replay.signature == signature);
}

BOOST_AUTO_TEST_CASE(competing_message_never_replaces_live_reservation)
{
    const fs::path path = m_path_root / "pq_signer_journal_conflict";
    const auto key = MakeKey();
    const uint256 first_message{31};
    const uint256 competing_message{32};
    const auto signature = MakeSignature(3);

    llmq::CPQSignerJournal journal{path};
    CheckOutcome(ReserveSlot(journal, key, first_message), llmq::PQSignerJournalOutcome::RESERVED);
    CheckOutcome(ReserveSlot(journal, key, competing_message), llmq::PQSignerJournalOutcome::CONFLICT);
    CheckOutcome(
        journal.StoreSignature(key, competing_message, signature),
        llmq::PQSignerJournalOutcome::CONFLICT);

    // Rejecting the competitor does not revoke the original live owner.
    CheckOutcome(
        journal.StoreSignature(key, first_message, signature),
        llmq::PQSignerJournalOutcome::STORED);
    CheckOutcome(ReserveSlot(journal, key, competing_message), llmq::PQSignerJournalOutcome::CONFLICT);
}

BOOST_AUTO_TEST_CASE(operator_statement_locks_are_atomic_exact_and_per_height)
{
    const fs::path path = m_path_root / "pq_signer_journal_branch_lock";
    auto first_key = MakeKey();
    const auto first_lock = MakeBranchLock(first_key);

    {
        llmq::CPQSignerJournal journal{path};
        CheckOutcome(
            journal.Reserve(first_key, uint256{71}, first_lock, std::nullopt),
            llmq::PQSignerJournalOutcome::RESERVED);
        BOOST_REQUIRE(journal.GetBranchLock(
            first_key.genesis_hash, first_key.pro_tx_hash,
            first_key.absolute_height));
        BOOST_CHECK(*journal.GetBranchLock(
                        first_key.genesis_hash, first_key.pro_tx_hash,
                        first_key.absolute_height) == first_lock);

        auto competing_lock = first_lock;
        competing_lock.block_hash = uint256{99};
        auto competing_key = first_key;
        ++competing_key.quorum_epoch;
        competing_key.child_key_hash = MakeHash(98);
        ++competing_key.leaf_index;
        CheckOutcome(
            journal.Reserve(competing_key, uint256{72}, competing_lock,
                            first_lock),
            llmq::PQSignerJournalOutcome::BRANCH_CONFLICT);

        auto next_key = first_key;
        next_key.absolute_height += 5;
        ++next_key.leaf_index;
        const auto next_lock = MakeBranchLock(next_key);
        CheckOutcome(
            journal.Reserve(next_key, uint256{73}, next_lock, std::nullopt),
            llmq::PQSignerJournalOutcome::RESERVED);
        BOOST_CHECK(*journal.GetBranchLock(
                        next_key.genesis_hash, next_key.pro_tx_hash,
                        next_key.absolute_height) == next_lock);
        BOOST_CHECK(*journal.GetBranchLock(
                        first_key.genesis_hash, first_key.pro_tx_hash,
                        first_key.absolute_height) == first_lock);
    }

    llmq::CPQSignerJournal restarted{path};
    const auto durable_first{restarted.GetBranchLock(
        first_key.genesis_hash, first_key.pro_tx_hash,
        first_key.absolute_height)};
    const auto durable_next{restarted.GetBranchLock(
        first_key.genesis_hash, first_key.pro_tx_hash,
        first_key.absolute_height + 5)};
    BOOST_REQUIRE(durable_first);
    BOOST_REQUIRE(durable_next);
    BOOST_CHECK(*durable_first == first_lock);
    BOOST_CHECK(durable_next->height == first_key.absolute_height + 5);
    CheckOutcome(
        restarted.Reserve(first_key, uint256{71}, first_lock, durable_first),
        llmq::PQSignerJournalOutcome::CONSUMED);
}

BOOST_AUTO_TEST_CASE(normal_slot_without_its_atomic_vote_fails_closed)
{
    const fs::path path = m_path_root / "pq_signer_journal_missing_vote";
    const auto key{MakeKey()};
    const uint256 message{MakeHash(74)};
    {
        llmq::CPQSignerJournal journal{path};
        CheckOutcome(ReserveSlot(journal, key, message),
                     llmq::PQSignerJournalOutcome::RESERVED);
    }
    {
        CDBWrapper raw_db{DBParams{
            .path = path,
            .cache_bytes = 1 << 20,
            .memory_only = false,
            .wipe_data = false,
            .obfuscate = false}};
        BOOST_REQUIRE(raw_db.Erase(
            HeightAuthorityDatabaseKey{
                .prefix = 0x73,
                .genesis_hash = key.genesis_hash,
                .pro_tx_hash = key.pro_tx_hash,
                .height = key.absolute_height},
            /*fSync=*/true));
    }

    llmq::CPQSignerJournal restarted{path};
    CheckOutcome(ReserveSlot(restarted, key, message),
                 llmq::PQSignerJournalOutcome::CORRUPT);
    BOOST_CHECK(!restarted.IsHealthy());
}

BOOST_AUTO_TEST_CASE(durable_certificate_never_rewrites_vote_or_refunds_slot)
{
    const fs::path path = m_path_root / "pq_signer_journal_reconcile";
    const auto fork_a_key{MakeKey()};
    const auto fork_a_lock{MakeBranchLock(fork_a_key)};
    const uint256 fork_a_message{81};
    const auto fork_a_signature{MakeSignature(11)};
    const auto fork_b_certificate{
        MakeCertificate(fork_a_key.absolute_height, MakeHash(50'000), 12)};
    const auto fork_b_lock{
        CertificateLock(fork_a_key.genesis_hash, fork_b_certificate)};

    {
        llmq::CPQSignerJournal journal{path};
        CheckOutcome(
            journal.Reserve(fork_a_key, fork_a_message, fork_a_lock,
                            std::nullopt),
            llmq::PQSignerJournalOutcome::RESERVED);
        CheckOutcome(
            journal.StoreSignature(
                fork_a_key, fork_a_message, fork_a_signature),
            llmq::PQSignerJournalOutcome::STORED);

        // A valid-looking but merely pending certificate has no journal API
        // authority. Until durable acceptance invokes the private boundary,
        // the conflicting branch remains rejected.
        CheckOutcome(
            journal.Reserve(fork_a_key, uint256{82}, fork_b_lock, fork_a_lock),
            llmq::PQSignerJournalOutcome::BRANCH_CONFLICT);
        const llmq::pq::FinalChainLock invalid_certificate;
        CheckOutcome(
            llmq::test::PQSignerJournalTestAccess::Reconcile(
                journal, fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
                invalid_certificate),
            llmq::PQSignerJournalOutcome::INVALID_ARGUMENT);
        auto invalid_metadata{llmq::pq::FinalChainLockRecordMetadata{
            fork_b_certificate.GetLogicalId(fork_a_key.genesis_hash),
            fork_b_certificate.GetWitnessId(fork_a_key.genesis_hash),
            fork_b_certificate.statement}};
        invalid_metadata.logical_id = MakeHash(50'001);
        CheckOutcome(
            llmq::test::PQSignerJournalTestAccess::Reconcile(
                journal, fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
                invalid_metadata),
            llmq::PQSignerJournalOutcome::INVALID_ARGUMENT);
        invalid_metadata.logical_id =
            fork_b_certificate.GetLogicalId(fork_a_key.genesis_hash);
        invalid_metadata.witness_id.SetNull();
        CheckOutcome(
            llmq::test::PQSignerJournalTestAccess::Reconcile(
                journal, fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
                invalid_metadata),
            llmq::PQSignerJournalOutcome::INVALID_ARGUMENT);
        BOOST_REQUIRE(journal.GetBranchLock(
            fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
            fork_a_key.absolute_height));
        BOOST_CHECK(*journal.GetBranchLock(
                        fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
                        fork_a_key.absolute_height) ==
                    fork_a_lock);
    }

    // Startup full verification supplies the durably accepted winner to this
    // idempotent boundary without changing the operator's losing local vote.
    {
        llmq::CPQSignerJournal restarted{path};
        CheckOutcome(
            llmq::test::PQSignerJournalTestAccess::Reconcile(
                restarted, fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
                fork_b_certificate),
            llmq::PQSignerJournalOutcome::CERTIFICATE_RECORDED);
        const auto durable_vote{restarted.GetBranchLock(
            fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
            fork_a_key.absolute_height)};
        const auto durable_certificate{restarted.GetAcceptedCertificate(
            fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
            fork_a_key.absolute_height)};
        BOOST_REQUIRE(durable_vote);
        BOOST_REQUIRE(durable_certificate);
        BOOST_CHECK(*durable_vote == fork_a_lock);
        BOOST_CHECK(*durable_certificate == fork_b_lock);
        BOOST_CHECK_EQUAL(
            llmq::test::PQSignerJournalTestAccess::ReconciliationMemoHits(
                restarted),
            0U);
        CheckOutcome(
            llmq::test::PQSignerJournalTestAccess::Reconcile(
                restarted, fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
                fork_b_certificate),
            llmq::PQSignerJournalOutcome::CERTIFICATE_REPLAY);
        BOOST_CHECK_EQUAL(
            llmq::test::PQSignerJournalTestAccess::ReconciliationMemoHits(
                restarted),
            1U);

        const llmq::pq::FinalChainLock invalid_certificate;
        CheckOutcome(
            llmq::test::PQSignerJournalTestAccess::Reconcile(
                restarted, fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
                invalid_certificate),
            llmq::PQSignerJournalOutcome::INVALID_ARGUMENT);
        BOOST_CHECK_EQUAL(
            llmq::test::PQSignerJournalTestAccess::ReconciliationMemoHits(
                restarted),
            1U);

        // Reconciliation changes only accepted-certificate authority. The
        // losing local vote and its exact signature remain immutable.
        const auto replay{restarted.Reserve(
            fork_a_key, fork_a_message, fork_a_lock, fork_a_lock)};
        CheckOutcome(replay, llmq::PQSignerJournalOutcome::REPLAY);
        BOOST_REQUIRE(replay.signature.has_value());
        BOOST_CHECK(*replay.signature == fork_a_signature);
        CheckOutcome(
            restarted.Reserve(
                fork_a_key, uint256{82}, fork_b_lock, fork_a_lock),
            llmq::PQSignerJournalOutcome::BRANCH_CONFLICT);

        auto descendant_key{fork_a_key};
        descendant_key.absolute_height += 5;
        ++descendant_key.leaf_index;
        const llmq::PQSignerBranchLock descendant_lock{
            descendant_key.absolute_height,
            MakeHash(50'005),
            MakeHash(60'005),
        };
        CheckOutcome(
            restarted.Reserve(descendant_key, uint256{83}, descendant_lock,
                              std::nullopt),
            llmq::PQSignerJournalOutcome::RESERVED);
        CheckOutcome(
            llmq::test::PQSignerJournalTestAccess::Reconcile(
                restarted, fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
                fork_b_certificate),
            llmq::PQSignerJournalOutcome::CERTIFICATE_REPLAY);
        BOOST_CHECK_EQUAL(
            llmq::test::PQSignerJournalTestAccess::ReconciliationMemoHits(
                restarted),
            2U);
    }

    llmq::CPQSignerJournal restarted_again{path};
    CheckOutcome(
        llmq::test::PQSignerJournalTestAccess::Reconcile(
            restarted_again, fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
            fork_b_certificate),
        llmq::PQSignerJournalOutcome::CERTIFICATE_REPLAY);
    BOOST_CHECK_EQUAL(
        llmq::test::PQSignerJournalTestAccess::ReconciliationMemoHits(
            restarted_again),
        0U);
    CheckOutcome(
        llmq::test::PQSignerJournalTestAccess::Reconcile(
            restarted_again, fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
            fork_b_certificate),
        llmq::PQSignerJournalOutcome::CERTIFICATE_REPLAY);
    BOOST_CHECK_EQUAL(
        llmq::test::PQSignerJournalTestAccess::ReconciliationMemoHits(
            restarted_again),
        1U);
    const auto durable_vote{restarted_again.GetBranchLock(
        fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
        fork_a_key.absolute_height)};
    const auto durable_descendant_vote{restarted_again.GetBranchLock(
        fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
        fork_a_key.absolute_height + 5)};
    const auto durable_certificate{restarted_again.GetAcceptedCertificate(
        fork_a_key.genesis_hash, fork_a_key.pro_tx_hash,
        fork_a_key.absolute_height)};
    BOOST_REQUIRE(durable_vote);
    BOOST_REQUIRE(durable_descendant_vote);
    BOOST_REQUIRE(durable_certificate);
    BOOST_CHECK(*durable_vote == fork_a_lock);
    BOOST_CHECK(durable_descendant_vote->block_hash == MakeHash(50'005));
    BOOST_CHECK(*durable_certificate == fork_b_lock);
}

BOOST_AUTO_TEST_CASE(accepted_certificate_fixes_a_later_first_vote)
{
    const fs::path path{
        m_path_root / "pq_signer_journal_accepted_first"};
    const auto base_key{MakeKey()};
    const auto certificate{MakeCertificate(
        base_key.absolute_height, MakeHash(65'000), 19)};
    const auto accepted_lock{
        CertificateLock(base_key.genesis_hash, certificate)};

    auto conflicting_key{base_key};
    ++conflicting_key.quorum_epoch;
    conflicting_key.child_key_hash = MakeHash(65'001);
    ++conflicting_key.leaf_index;
    auto conflicting_lock{accepted_lock};
    conflicting_lock.block_hash = MakeHash(65'002);
    conflicting_lock.statement_hash = MakeHash(65'003);

    auto exact_key{conflicting_key};
    ++exact_key.quorum_epoch;
    exact_key.child_key_hash = MakeHash(65'004);
    ++exact_key.leaf_index;

    {
        llmq::CPQSignerJournal journal{path};
        CheckOutcome(
            llmq::test::PQSignerJournalTestAccess::Reconcile(
                journal, base_key.genesis_hash, base_key.pro_tx_hash,
                certificate),
            llmq::PQSignerJournalOutcome::CERTIFICATE_RECORDED);
        CheckOutcome(
            journal.Reserve(conflicting_key, MakeHash(65'005),
                            conflicting_lock, std::nullopt),
            llmq::PQSignerJournalOutcome::BRANCH_CONFLICT);
        BOOST_CHECK(!journal.GetBranchLock(
            base_key.genesis_hash, base_key.pro_tx_hash,
            base_key.absolute_height));

        CheckOutcome(
            journal.Reserve(exact_key, MakeHash(65'006), accepted_lock,
                            std::nullopt),
            llmq::PQSignerJournalOutcome::RESERVED);
        const auto vote{journal.GetBranchLock(
            base_key.genesis_hash, base_key.pro_tx_hash,
            base_key.absolute_height)};
        BOOST_REQUIRE(vote);
        BOOST_CHECK(*vote == accepted_lock);
    }

    llmq::CPQSignerJournal restarted{path};
    const auto durable_vote{restarted.GetBranchLock(
        base_key.genesis_hash, base_key.pro_tx_hash,
        base_key.absolute_height)};
    BOOST_REQUIRE(durable_vote);
    BOOST_CHECK(*durable_vote == accepted_lock);
    CheckOutcome(
        restarted.Reserve(conflicting_key, MakeHash(65'007),
                          conflicting_lock, durable_vote),
        llmq::PQSignerJournalOutcome::BRANCH_CONFLICT);
    CheckOutcome(
        restarted.Reserve(exact_key, MakeHash(65'006), accepted_lock,
                          durable_vote),
        llmq::PQSignerJournalOutcome::CONSUMED);
}

BOOST_AUTO_TEST_CASE(certificate_marker_detects_conflicting_durable_restore)
{
    const fs::path path = m_path_root / "pq_signer_journal_cert_conflict";
    const auto key{MakeKey()};
    const auto certificate{
        MakeCertificate(key.absolute_height, MakeHash(70'000), 21)};
    auto conflicting_witness{certificate};
    conflicting_witness.signatures[0].body[2] = 22;

    llmq::CPQSignerJournal journal{path};
    CheckOutcome(
        llmq::test::PQSignerJournalTestAccess::Reconcile(
            journal, key.genesis_hash, key.pro_tx_hash, certificate),
        llmq::PQSignerJournalOutcome::CERTIFICATE_RECORDED);
    CheckOutcome(
        llmq::test::PQSignerJournalTestAccess::Reconcile(
            journal, key.genesis_hash, key.pro_tx_hash,
            conflicting_witness),
        llmq::PQSignerJournalOutcome::CORRUPT);
    BOOST_CHECK_EQUAL(
        llmq::test::PQSignerJournalTestAccess::ReconciliationMemoHits(journal),
        0U);
    CheckOutcome(
        llmq::test::PQSignerJournalTestAccess::Reconcile(
            journal, key.genesis_hash, key.pro_tx_hash, certificate),
        llmq::PQSignerJournalOutcome::CORRUPT);
    BOOST_CHECK_EQUAL(
        llmq::test::PQSignerJournalTestAccess::ReconciliationMemoHits(journal),
        0U);
    BOOST_CHECK(!journal.IsHealthy());
}

BOOST_AUTO_TEST_CASE(accepted_certificate_rows_are_independent_and_immutable)
{
    const fs::path path = m_path_root / "pq_signer_journal_no_rewind";
    auto key{MakeKey()};
    key.absolute_height += 5;
    const auto local_lock{MakeBranchLock(key)};
    const auto lower_certificate{
        MakeCertificate(key.absolute_height - 5, MakeHash(80'000), 31)};
    const auto adjudicating_certificate{
        MakeCertificate(key.absolute_height, MakeHash(80'005), 32)};

    llmq::CPQSignerJournal journal{path};
    CheckOutcome(
        journal.Reserve(key, uint256{91}, local_lock, std::nullopt),
        llmq::PQSignerJournalOutcome::RESERVED);
    CheckOutcome(
        llmq::test::PQSignerJournalTestAccess::Reconcile(
            journal, key.genesis_hash, key.pro_tx_hash, lower_certificate),
        llmq::PQSignerJournalOutcome::CERTIFICATE_RECORDED);
    BOOST_REQUIRE(journal.GetBranchLock(
        key.genesis_hash, key.pro_tx_hash, key.absolute_height));
    BOOST_CHECK(*journal.GetBranchLock(
                    key.genesis_hash, key.pro_tx_hash,
                    key.absolute_height) == local_lock);
    CheckOutcome(
        llmq::test::PQSignerJournalTestAccess::Reconcile(
            journal, key.genesis_hash, key.pro_tx_hash, lower_certificate),
        llmq::PQSignerJournalOutcome::CERTIFICATE_REPLAY);

    // A certificate at the local vote's height is stored independently and
    // cannot rewrite the one-time signer decision made at that height.
    CheckOutcome(
        llmq::test::PQSignerJournalTestAccess::Reconcile(
            journal, key.genesis_hash, key.pro_tx_hash,
            adjudicating_certificate),
        llmq::PQSignerJournalOutcome::CERTIFICATE_RECORDED);
    const auto durable_vote{journal.GetBranchLock(
        key.genesis_hash, key.pro_tx_hash, key.absolute_height)};
    BOOST_REQUIRE(durable_vote);
    BOOST_CHECK(*durable_vote == local_lock);
    const auto lower_accepted{journal.GetAcceptedCertificate(
        key.genesis_hash, key.pro_tx_hash, key.absolute_height - 5)};
    const auto same_height_accepted{journal.GetAcceptedCertificate(
        key.genesis_hash, key.pro_tx_hash, key.absolute_height)};
    BOOST_REQUIRE(lower_accepted);
    BOOST_REQUIRE(same_height_accepted);
    BOOST_CHECK(*lower_accepted == CertificateLock(
        key.genesis_hash, lower_certificate));
    BOOST_CHECK(*same_height_accepted == CertificateLock(
        key.genesis_hash, adjudicating_certificate));
    BOOST_CHECK_EQUAL(
        llmq::test::PQSignerJournalTestAccess::ReconciliationMemoHits(journal),
        1U);
    CheckOutcome(
        llmq::test::PQSignerJournalTestAccess::Reconcile(
            journal, key.genesis_hash, key.pro_tx_hash, lower_certificate),
        llmq::PQSignerJournalOutcome::CERTIFICATE_REPLAY);
    BOOST_CHECK_EQUAL(
        llmq::test::PQSignerJournalTestAccess::ReconciliationMemoHits(journal),
        1U);
    BOOST_CHECK(journal.IsHealthy());
}

BOOST_AUTO_TEST_CASE(authorized_leaf_domain_is_exact_without_usage_counter)
{
    const fs::path path = m_path_root / "pq_signer_journal_leaf_domain";
    const auto first_key{MakeKey()};
    auto last_chainlock_key{first_key};
    last_chainlock_key.leaf_index =
        llmq::pq::SCHEDULED_PAYMENT_AUDIT_LEAF_BASE - 1;
    auto first_audit_key{first_key};
    first_audit_key.purpose = llmq::PQSignerPurpose::PAYMENT_AUDIT;
    first_audit_key.leaf_index =
        llmq::pq::SCHEDULED_PAYMENT_AUDIT_LEAF_BASE;
    auto last_audit_key{first_audit_key};
    last_audit_key.leaf_index = llmq::PQ_CHILD_USAGE_CAP - 1;
    auto invalid_key{first_key};
    invalid_key.leaf_index = llmq::PQ_CHILD_USAGE_CAP;

    {
        llmq::CPQSignerJournal journal{path};
        CheckOutcome(ReserveSlot(journal, first_key, uint256{1}),
                     llmq::PQSignerJournalOutcome::RESERVED);
        CheckOutcome(ReserveSlot(journal, last_chainlock_key, uint256{2}),
                     llmq::PQSignerJournalOutcome::RESERVED);
        const auto accepted_certificate{MakeCertificate(
            first_key.absolute_height, MakeHash(110'000), 41)};
        CheckOutcome(
            llmq::test::PQSignerJournalTestAccess::Reconcile(
                journal, first_key.genesis_hash, first_key.pro_tx_hash,
                accepted_certificate),
            llmq::PQSignerJournalOutcome::CERTIFICATE_RECORDED);
        CheckOutcome(ReserveSlot(journal, first_audit_key, uint256{3}),
                     llmq::PQSignerJournalOutcome::RESERVED);
        CheckOutcome(ReserveSlot(journal, last_audit_key, uint256{4}),
                     llmq::PQSignerJournalOutcome::RESERVED);

        auto wrong_chainlock_leaf{first_key};
        wrong_chainlock_leaf.leaf_index =
            llmq::pq::SCHEDULED_PAYMENT_AUDIT_LEAF_BASE;
        CheckOutcome(ReserveSlot(journal, wrong_chainlock_leaf, uint256{5}),
                     llmq::PQSignerJournalOutcome::INVALID_ARGUMENT);
        auto wrong_audit_leaf{first_key};
        wrong_audit_leaf.purpose = llmq::PQSignerPurpose::PAYMENT_AUDIT;
        CheckOutcome(ReserveSlot(journal, wrong_audit_leaf, uint256{6}),
                     llmq::PQSignerJournalOutcome::INVALID_ARGUMENT);

        invalid_key.purpose = llmq::PQSignerPurpose::PAYMENT_AUDIT;
        CheckOutcome(ReserveSlot(journal, invalid_key, uint256{7}),
                     llmq::PQSignerJournalOutcome::INVALID_ARGUMENT);
        invalid_key.leaf_index = std::numeric_limits<uint8_t>::max();
        CheckOutcome(ReserveSlot(journal, invalid_key, uint256{8}),
                     llmq::PQSignerJournalOutcome::INVALID_ARGUMENT);
    }

    llmq::CPQSignerJournal restarted{path};
    CheckOutcome(ReserveSlot(restarted, first_key, uint256{1}),
                 llmq::PQSignerJournalOutcome::CONSUMED);
    CheckOutcome(ReserveSlot(restarted, last_chainlock_key, uint256{2}),
                 llmq::PQSignerJournalOutcome::CONSUMED);
    CheckOutcome(ReserveSlot(restarted, first_audit_key, uint256{3}),
                 llmq::PQSignerJournalOutcome::CONSUMED);
    CheckOutcome(ReserveSlot(restarted, last_audit_key, uint256{4}),
                 llmq::PQSignerJournalOutcome::CONSUMED);
}

BOOST_AUTO_TEST_CASE(same_leaf_with_different_logical_metadata_conflicts)
{
    const fs::path path{m_path_root / "pq_signer_journal_leaf_conflict"};
    llmq::CPQSignerJournal journal{path};
    const auto key{MakeKey()};
    const uint256 message{MakeHash(180)};
    CheckOutcome(ReserveSlot(journal, key, message),
                 llmq::PQSignerJournalOutcome::RESERVED);

    auto other_height{key};
    other_height.absolute_height += 5;
    CheckOutcome(ReserveSlot(journal, other_height, MakeHash(181)),
                 llmq::PQSignerJournalOutcome::CONFLICT);
}

BOOST_AUTO_TEST_CASE(payment_audit_uses_distinct_slot_without_moving_branch_lock)
{
    const fs::path path{m_path_root / "pq_signer_journal_purpose"};
    llmq::CPQSignerJournal journal{path};
    BOOST_REQUIRE(journal.IsHealthy());
    const auto chainlock_key{MakeKey()};
    const auto accepted_certificate{MakeCertificate(
        chainlock_key.absolute_height, MakeHash(120'000), 51)};
    const auto seal_lock{CertificateLock(
        chainlock_key.genesis_hash, accepted_certificate)};
    const uint256 chainlock_message{MakeHash(201)};
    CheckOutcome(journal.Reserve(chainlock_key, chainlock_message,
                                 seal_lock, std::nullopt),
                 llmq::PQSignerJournalOutcome::RESERVED);
    CheckOutcome(journal.StoreSignature(
                     chainlock_key, chainlock_message, MakeSignature(1)),
                 llmq::PQSignerJournalOutcome::STORED);
    const auto branch_lock{journal.GetBranchLock(
        chainlock_key.genesis_hash, chainlock_key.pro_tx_hash,
        chainlock_key.absolute_height)};
    BOOST_REQUIRE(branch_lock);
    BOOST_CHECK(*branch_lock == seal_lock);

    // A local vote alone is not proof that the seal became the durable winner.
    auto audit_key{chainlock_key};
    audit_key.purpose = llmq::PQSignerPurpose::PAYMENT_AUDIT;
    audit_key.leaf_index =
        llmq::pq::SCHEDULED_PAYMENT_AUDIT_LEAF_BASE;
    const uint256 audit_message{MakeHash(202)};
    CheckOutcome(journal.ReservePaymentAudit(
                     audit_key, audit_message, seal_lock),
                 llmq::PQSignerJournalOutcome::BRANCH_CONFLICT);
    CheckOutcome(
        llmq::test::PQSignerJournalTestAccess::Reconcile(
            journal, chainlock_key.genesis_hash,
            chainlock_key.pro_tx_hash, accepted_certificate),
        llmq::PQSignerJournalOutcome::CERTIFICATE_RECORDED);

    CheckOutcome(journal.ReservePaymentAudit(
                     audit_key, audit_message, seal_lock),
                 llmq::PQSignerJournalOutcome::RESERVED);
    CheckOutcome(journal.StoreSignature(
                     audit_key, audit_message, MakeSignature(2)),
                 llmq::PQSignerJournalOutcome::STORED);
    BOOST_CHECK(journal.GetBranchLock(chainlock_key.genesis_hash,
                                      chainlock_key.pro_tx_hash,
                                      chainlock_key.absolute_height) ==
                branch_lock);
    CheckOutcome(journal.ReservePaymentAudit(
                     audit_key, MakeHash(203), seal_lock),
                 llmq::PQSignerJournalOutcome::CONFLICT);

    const auto replay{journal.Reserve(
        chainlock_key, chainlock_message, seal_lock, branch_lock)};
    CheckOutcome(replay, llmq::PQSignerJournalOutcome::REPLAY);
    BOOST_REQUIRE(replay.signature);
    BOOST_CHECK(*replay.signature == MakeSignature(1));
}

BOOST_AUTO_TEST_CASE(audit_slot_without_accepted_certificate_fails_closed)
{
    const fs::path path{m_path_root / "pq_signer_journal_missing_seal"};
    const auto base_key{MakeKey()};
    const auto certificate{MakeCertificate(
        base_key.absolute_height, MakeHash(130'000), 61)};
    const auto seal_lock{CertificateLock(base_key.genesis_hash, certificate)};
    auto audit_key{base_key};
    audit_key.purpose = llmq::PQSignerPurpose::PAYMENT_AUDIT;
    audit_key.leaf_index =
        llmq::pq::SCHEDULED_PAYMENT_AUDIT_LEAF_BASE;
    const uint256 message{MakeHash(204)};
    {
        llmq::CPQSignerJournal journal{path};
        CheckOutcome(
            llmq::test::PQSignerJournalTestAccess::Reconcile(
                journal, base_key.genesis_hash, base_key.pro_tx_hash,
                certificate),
            llmq::PQSignerJournalOutcome::CERTIFICATE_RECORDED);
        CheckOutcome(journal.ReservePaymentAudit(
                         audit_key, message, seal_lock),
                     llmq::PQSignerJournalOutcome::RESERVED);
    }
    {
        CDBWrapper raw_db{DBParams{
            .path = path,
            .cache_bytes = 1 << 20,
            .memory_only = false,
            .wipe_data = false,
            .obfuscate = false}};
        BOOST_REQUIRE(raw_db.Erase(
            HeightAuthorityDatabaseKey{
                .prefix = 0x74,
                .genesis_hash = base_key.genesis_hash,
                .pro_tx_hash = base_key.pro_tx_hash,
                .height = base_key.absolute_height},
            /*fSync=*/true));
    }

    llmq::CPQSignerJournal restarted{path};
    CheckOutcome(restarted.ReservePaymentAudit(
                     audit_key, message, seal_lock),
                 llmq::PQSignerJournalOutcome::CORRUPT);
    BOOST_CHECK(!restarted.IsHealthy());
}

BOOST_AUTO_TEST_CASE(all_key_dimensions_are_isolated)
{
    const fs::path path = m_path_root / "pq_signer_journal_isolation";
    const auto base = MakeKey();
    const uint256 message_hash{41};
    llmq::CPQSignerJournal journal{path};

    CheckOutcome(ReserveSlot(journal, base, message_hash),
                 llmq::PQSignerJournalOutcome::RESERVED);

    auto other = base;
    other.genesis_hash = uint256{5};
    CheckOutcome(ReserveSlot(journal, other, message_hash),
                 llmq::PQSignerJournalOutcome::RESERVED);

    other = base;
    other.child_profile = 3; // retired prelaunch profile
    CheckOutcome(ReserveSlot(journal, other, message_hash),
                 llmq::PQSignerJournalOutcome::INVALID_ARGUMENT);

    other = base;
    other.pro_tx_hash = uint256{6};
    CheckOutcome(ReserveSlot(journal, other, message_hash),
                 llmq::PQSignerJournalOutcome::RESERVED);

    other = base;
    other.quorum_epoch = base.quorum_epoch + 1;
    CheckOutcome(ReserveSlot(journal, other, message_hash),
                 llmq::PQSignerJournalOutcome::RESERVED);

    other = base;
    other.child_key_hash = uint256{7};
    CheckOutcome(ReserveSlot(journal, other, message_hash),
                 llmq::PQSignerJournalOutcome::RESERVED);

    other = base;
    ++other.leaf_index;
    CheckOutcome(ReserveSlot(journal, other, message_hash),
                 llmq::PQSignerJournalOutcome::RESERVED);

    other = base;
    // The physical SHRINCS slot remains unique even across malformed metadata.
    other.absolute_height -= 5;
    CheckOutcome(ReserveSlot(journal, other, message_hash),
                 llmq::PQSignerJournalOutcome::CONFLICT);
}

BOOST_AUTO_TEST_CASE(null_message_hash_never_consumes_a_slot)
{
    const fs::path path = m_path_root / "pq_signer_journal_null_message";
    const auto key = MakeKey();
    llmq::CPQSignerJournal journal{path};

    CheckOutcome(ReserveSlot(journal, key, uint256{}),
                 llmq::PQSignerJournalOutcome::INVALID_ARGUMENT);
    CheckOutcome(journal.StoreSignature(key, uint256{}, MakeSignature(9)),
                 llmq::PQSignerJournalOutcome::INVALID_ARGUMENT);
    CheckOutcome(ReserveSlot(journal, key, uint256{61}),
                 llmq::PQSignerJournalOutcome::RESERVED);
}

BOOST_AUTO_TEST_CASE(schema_less_nonempty_database_fails_closed)
{
    const fs::path path = m_path_root / "pq_signer_journal_corrupt";
    {
        CDBWrapper raw_db{DBParams{
            .path = path,
            .cache_bytes = 1 << 20,
            .memory_only = false,
            .wipe_data = false,
            .obfuscate = false}};
        BOOST_REQUIRE(raw_db.Write(std::uint8_t{0x01}, std::uint32_t{7}, /*fSync=*/true));
    }

    std::vector<std::string> reports;
    llmq::CPQSignerJournal journal{path, 1 << 20,
        [&](const std::string& reason) { reports.push_back(reason); }};
    BOOST_CHECK(!journal.IsHealthy());
    BOOST_REQUIRE_EQUAL(reports.size(), 1U);
    BOOST_CHECK(reports.front().find("Initialize: corrupt or incompatible") != std::string::npos);
    CheckOutcome(ReserveSlot(journal, MakeKey(), uint256{51}),
                 llmq::PQSignerJournalOutcome::CORRUPT);
    BOOST_CHECK_EQUAL(reports.size(), 1U);
}

BOOST_AUTO_TEST_CASE(first_runtime_failure_reports_after_unlock_and_preserves_journal)
{
    using Access = llmq::test::PQSignerJournalTestAccess;
    using Outcome = llmq::PQSignerJournalOutcome;
    const auto base{MakeKey()};
    const auto certificate{MakeCertificate(base.absolute_height, MakeHash(150'001), 1)};
    const auto lock{CertificateLock(base.genesis_hash, certificate)};
    const std::array<const char*, 7> operations{
        "GetBranchLock", "GetAcceptedCertificate", "ReserveImpl",
        "ReserveImpl", "ConsumeIfAbsent", "StoreSignature",
        "ReconcileDurableAcceptedChainLock"};
    for (std::size_t operation{0}; operation < operations.size(); ++operation) {
        BOOST_TEST_CONTEXT("operation=" << operations[operation] << " variant=" << operation) {
            const fs::path path{m_path_root / fs::u8path("journal_failure_" + std::to_string(operation))};
            std::vector<std::string> reports;
            llmq::CPQSignerJournal* observed{nullptr};
            auto key{base};
            if (operation == 3) {
                key.purpose = llmq::PQSignerPurpose::PAYMENT_AUDIT;
                key.leaf_index = llmq::pq::SCHEDULED_PAYMENT_AUDIT_LEAF_BASE;
            }
            const auto slot_key{std::make_tuple(uint8_t{0x72},
                llmq::CPQSignerJournal::DB_FORMAT_VERSION,
                llmq::PQSignerJournalLeafKey{key})};
            const HeightAuthorityDatabaseKey authority{
                .prefix = operation == 0 ? uint8_t{0x73} : uint8_t{0x74},
                .genesis_hash = key.genesis_hash, .pro_tx_hash = key.pro_tx_hash,
                .height = key.absolute_height};
            const bool slot_corruption{operation == 2 || operation == 4 || operation == 5};
            {
                llmq::CPQSignerJournal journal{path, 1 << 20, [&](const std::string& reason) {
                    // Re-entering a journal method proves reporting released its mutex.
                    BOOST_REQUIRE(observed);
                    BOOST_CHECK(!observed->IsHealthy());
                    reports.push_back(reason);
                }};
                observed = &journal;
                BOOST_REQUIRE(journal.IsHealthy());
                if (operation == 5) {
                    CheckOutcome(journal.Reserve(key, uint256{41}, lock, std::nullopt), Outcome::RESERVED);
                }
                if (slot_corruption) Access::CorruptRow(journal, slot_key);
                else Access::CorruptRow(journal, authority);
                switch (operation) {
                case 0: BOOST_CHECK(!journal.GetBranchLock(key.genesis_hash, key.pro_tx_hash, key.absolute_height)); break;
                case 1: BOOST_CHECK(!journal.GetAcceptedCertificate(key.genesis_hash, key.pro_tx_hash, key.absolute_height)); break;
                case 2: CheckOutcome(journal.Reserve(key, uint256{41}, lock, std::nullopt), Outcome::CORRUPT); break;
                case 3: CheckOutcome(journal.ReservePaymentAudit(key, uint256{41}, lock), Outcome::CORRUPT); break;
                case 4: BOOST_CHECK(!Access::ConsumeIfAbsent(journal, key)); break;
                case 5: CheckOutcome(journal.StoreSignature(key, uint256{41}, MakeSignature(1)), Outcome::CORRUPT); break;
                case 6: CheckOutcome(Access::Reconcile(journal, key.genesis_hash, key.pro_tx_hash, certificate), Outcome::CORRUPT); break;
                }
                BOOST_REQUIRE_EQUAL(reports.size(), 1U);
                BOOST_CHECK(reports.front().find(operations[operation]) != std::string::npos);
                BOOST_CHECK(reports.front().find("corrupt or incompatible") != std::string::npos);
                const auto first{reports.front()};
                BOOST_CHECK(!journal.GetBranchLock(key.genesis_hash, key.pro_tx_hash, key.absolute_height));
                BOOST_CHECK(!Access::ConsumeIfAbsent(journal, key));
                CheckOutcome(journal.StoreSignature(key, uint256{41}, MakeSignature(1)), Outcome::CORRUPT);
                CheckOutcome(Access::Reconcile(journal, key.genesis_hash, key.pro_tx_hash, certificate), Outcome::CORRUPT);
                BOOST_CHECK_EQUAL(reports.size(), 1U);
                BOOST_CHECK_EQUAL(reports.front(), first);
            }
            // The failed row remains intact; reporting does not recreate the store.
            CDBWrapper raw{DBParams{.path = path, .cache_bytes = 1 << 20, .obfuscate = false}};
            uint8_t value{0};
            BOOST_REQUIRE(slot_corruption ? raw.Read(slot_key, value) : raw.Read(authority, value));
            BOOST_CHECK_EQUAL(value, 0xff);
        }
    }
}

BOOST_AUTO_TEST_CASE(normal_signing_refusals_do_not_report_storage_failure)
{
    std::vector<std::string> reports;
    llmq::CPQSignerJournal journal{m_path_root / "journal_normal_refusals", 1 << 20,
        [&](const std::string& reason) { reports.push_back(reason); }};
    const auto key{MakeKey()};
    const auto lock{MakeBranchLock(key)};
    using Outcome = llmq::PQSignerJournalOutcome;
    CheckOutcome(journal.StoreSignature(key, uint256{51}, MakeSignature(1)), Outcome::NOT_RESERVED);
    CheckOutcome(journal.Reserve(key, uint256{}, lock, std::nullopt), Outcome::INVALID_ARGUMENT);
    CheckOutcome(journal.Reserve(key, uint256{51}, lock, std::nullopt), Outcome::RESERVED);
    CheckOutcome(journal.Reserve(key, uint256{51}, lock, lock), Outcome::CONSUMED);
    CheckOutcome(journal.Reserve(key, uint256{52}, lock, lock), Outcome::CONFLICT);
    auto other{lock};
    other.block_hash = uint256{53};
    CheckOutcome(journal.Reserve(key, uint256{51}, other, lock), Outcome::BRANCH_CONFLICT);
    CheckOutcome(journal.StoreSignature(key, uint256{51}, MakeSignature(1)), Outcome::STORED);
    CheckOutcome(journal.Reserve(key, uint256{51}, lock, lock), Outcome::REPLAY);
    BOOST_CHECK(journal.IsHealthy());
    BOOST_CHECK(reports.empty());
}

BOOST_AUTO_TEST_SUITE_END()
