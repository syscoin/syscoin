// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>

#include <test/util/setup_common.h>
#include <util/fs.h>
#include <wallet/shrincs_slot_journal.h>

#include <array>
#include <thread>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(shrincs_slot_journal_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(reopen_restore_and_concurrent_reservation)
{
    const auto path = fs::PathToString(m_args.GetDataDirNet() / "compact-test.sqlite");
    const std::array<unsigned char, 32> key{42}, binding{1}, restored_binding{2};
    BOOST_CHECK(!UpdateShrincsSlot(path, key, binding, ShrincsSlotOp::Consume));
    BOOST_REQUIRE(UpdateShrincsSlot(path, key, binding, ShrincsSlotOp::Enroll));
    BOOST_CHECK(!UpdateShrincsSlot(path, key, restored_binding, ShrincsSlotOp::Consume));
    BOOST_CHECK(!UpdateShrincsSlot(path, key, restored_binding, ShrincsSlotOp::Enroll));

    // Each call opens a different connection, including the concurrent pair.
    bool a{false}, b{false};
    std::thread one([&] { a = UpdateShrincsSlot(path, key, binding, ShrincsSlotOp::Consume); });
    std::thread two([&] { b = UpdateShrincsSlot(path, key, binding, ShrincsSlotOp::Consume); });
    one.join();
    two.join();
    BOOST_CHECK_NE(a, b);
    BOOST_CHECK(!UpdateShrincsSlot(path, key, binding, ShrincsSlotOp::Consume));
    BOOST_CHECK(!UpdateShrincsSlot(path, key, binding, ShrincsSlotOp::Enroll));

    const std::array<unsigned char, 32> exported_key{43};
    BOOST_REQUIRE(UpdateShrincsSlot(path, exported_key, binding, ShrincsSlotOp::Enroll));
    BOOST_REQUIRE(UpdateShrincsSlot(path, exported_key, {}, ShrincsSlotOp::Retire));
    BOOST_CHECK(!UpdateShrincsSlot(path, exported_key, binding, ShrincsSlotOp::Consume));
}

BOOST_AUTO_TEST_CASE(rotated_slots_require_continued_master_custody)
{
    using Op = ShrincsSlotOp;
    const auto path = fs::PathToString(m_args.GetDataDirNet() / "successor-test.sqlite");
    const std::array<unsigned char, 32> master{1}, other{2}, first{3}, second{4}, third{5}, binding{6}, restored{7};
    BOOST_CHECK(!UpdateShrincsSlot(path, first, binding, Op::Enroll, master));
    BOOST_REQUIRE(UpdateShrincsSlot(path, master, binding, Op::Enroll));
    BOOST_REQUIRE(UpdateShrincsSlot(path, other, binding, Op::Enroll));
    BOOST_REQUIRE(UpdateShrincsSlot(path, master, binding, Op::Consume));
    BOOST_CHECK(!UpdateShrincsSlot(path, first, restored, Op::Enroll, master));
    BOOST_REQUIRE(UpdateShrincsSlot(path, first, binding, Op::Enroll, master));
    BOOST_CHECK(!UpdateShrincsSlot(path, first, binding, Op::Consume, other));
    BOOST_CHECK(!UpdateShrincsSlot(path, first, restored, Op::Consume, master));
    BOOST_REQUIRE(UpdateShrincsSlot(path, first, binding, Op::Consume, master));
    BOOST_CHECK(!UpdateShrincsSlot(path, first, binding, Op::Consume, master));
    BOOST_CHECK(!UpdateShrincsSlot(path, first, binding, Op::Enroll, master));
    BOOST_REQUIRE(UpdateShrincsSlot(path, second, binding, Op::Enroll, master));
    BOOST_REQUIRE(UpdateShrincsSlot(path, master, {}, Op::Retire));
    BOOST_CHECK(!UpdateShrincsSlot(path, second, binding, Op::Consume, master));
    BOOST_CHECK(!UpdateShrincsSlot(path, third, binding, Op::Enroll, master));
    BOOST_CHECK(!UpdateShrincsSlot(path, master, binding, Op::Enroll));
}

BOOST_AUTO_TEST_CASE(legacy_journal_migrates_only_proven_custody)
{
    using Op = ShrincsSlotOp;
    const auto path = fs::PathToString(m_args.GetDataDirNet() / "legacy-test.sqlite");
    const std::array<unsigned char, 32> binding{1}, restored{2}, spent{3}, first{4}, bootstrap{5}, child{6}, handoff{7};
    const SQLiteConnectionGuard sqlite;
    BOOST_REQUIRE_EQUAL(sqlite.Result(), SQLITE_OK);
    sqlite3* handle{nullptr};
    BOOST_REQUIRE_EQUAL(sqlite3_open(path.c_str(), &handle), SQLITE_OK);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db(handle, sqlite3_close);
    BOOST_REQUIRE_EQUAL(sqlite3_exec(handle, "CREATE TABLE compact_owner(key_id BLOB PRIMARY KEY, binding BLOB, used INTEGER)",
                                     nullptr, nullptr, nullptr), SQLITE_OK);
    for (const auto& master : {spent, first, bootstrap}) {
        sqlite3_stmt* raw{nullptr};
        BOOST_REQUIRE_EQUAL(sqlite3_prepare_v2(handle, "INSERT INTO compact_owner VALUES(?1,?2,?3)", -1, &raw, nullptr), SQLITE_OK);
        const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> stmt(raw, sqlite3_finalize);
        BOOST_REQUIRE_EQUAL(sqlite3_bind_blob(raw, 1, master.data(), master.size(), SQLITE_STATIC), SQLITE_OK);
        BOOST_REQUIRE_EQUAL(sqlite3_bind_blob(raw, 2, binding.data(), binding.size(), SQLITE_STATIC), SQLITE_OK);
        BOOST_REQUIRE_EQUAL(sqlite3_bind_int(raw, 3, master == spent), SQLITE_OK);
        BOOST_REQUIRE_EQUAL(sqlite3_step(raw), SQLITE_DONE);
    }
    BOOST_CHECK(!UpdateShrincsSlot(path, child, binding, Op::Enroll, spent));
    BOOST_CHECK(!UpdateShrincsSlot(path, first, restored, Op::Consume));
    BOOST_REQUIRE(UpdateShrincsSlot(path, first, binding, Op::Consume));
    BOOST_REQUIRE(UpdateShrincsSlot(path, child, binding, Op::Enroll, first));
    BOOST_REQUIRE(UpdateShrincsSlot(path, child, binding, Op::Consume, first));
    BOOST_REQUIRE(UpdateShrincsSlot(path, handoff, binding, Op::Enroll, bootstrap));
    BOOST_REQUIRE(UpdateShrincsSlot(path, bootstrap, binding, Op::Consume));
    BOOST_REQUIRE(UpdateShrincsSlot(path, handoff, binding, Op::Consume, bootstrap));
}

BOOST_AUTO_TEST_CASE(journal_and_wallet_share_sqlite_lifetime)
{
    const auto root = m_args.GetDataDirNet();
    const auto path = fs::PathToString(root / "compact-wallet.sqlite");
    const std::array<unsigned char, 32> first{44}, second{45}, binding{1};
    BOOST_REQUIRE(UpdateShrincsSlot(path, first, binding, ShrincsSlotOp::Enroll));
    {
        SQLiteDatabase wallet{root, root / "wallet-mock.sqlite", DatabaseOptions{}, /*mock=*/true};
        BOOST_REQUIRE(UpdateShrincsSlot(path, first, binding, ShrincsSlotOp::Consume));
        BOOST_REQUIRE(wallet.Rewrite(nullptr));
        BOOST_REQUIRE(UpdateShrincsSlot(path, second, binding, ShrincsSlotOp::Enroll));
    }
    BOOST_REQUIRE(UpdateShrincsSlot(path, second, binding, ShrincsSlotOp::Consume));
    BOOST_CHECK(!UpdateShrincsSlot(path, first, binding, ShrincsSlotOp::Consume));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
