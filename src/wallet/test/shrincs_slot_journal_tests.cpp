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

BOOST_AUTO_TEST_CASE(successors_belong_only_to_their_creator)
{
    const auto path = fs::PathToString(m_args.GetDataDirNet() / "compact-rotated.sqlite");
    const std::array<unsigned char, 32> master{1}, creator{2}, copy{3}, child{4}, next{5}, later{6};
    BOOST_REQUIRE(UpdateShrincsSlot(path, child, creator, ShrincsSlotOp::Enroll, master));
    BOOST_CHECK(!UpdateShrincsSlot(path, child, copy, ShrincsSlotOp::Consume, master));
    BOOST_CHECK(!UpdateShrincsSlot(path, child, creator, ShrincsSlotOp::Consume, next));
    BOOST_REQUIRE(UpdateShrincsSlot(path, child, creator, ShrincsSlotOp::Consume, master));
    BOOST_CHECK(!UpdateShrincsSlot(path, child, creator, ShrincsSlotOp::Consume, master));
    BOOST_REQUIRE(UpdateShrincsSlot(path, next, creator, ShrincsSlotOp::Enroll, master));
    BOOST_REQUIRE(UpdateShrincsSlot(path, master, {}, ShrincsSlotOp::Retire));
    BOOST_CHECK(!UpdateShrincsSlot(path, next, creator, ShrincsSlotOp::Consume, master));
    BOOST_CHECK(!UpdateShrincsSlot(path, next, copy, ShrincsSlotOp::Enroll, master));
    BOOST_REQUIRE(UpdateShrincsSlot(path, later, copy, ShrincsSlotOp::Enroll, master));
    BOOST_REQUIRE(UpdateShrincsSlot(path, later, copy, ShrincsSlotOp::Consume, master));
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
