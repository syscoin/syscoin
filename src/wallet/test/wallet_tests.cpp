// Copyright (c) 2012-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/wallet.h>

// SYSCOIN BEGIN: PQ voting-key dump/import regression dependencies.
#include <fstream>
// SYSCOIN END: PQ voting-key dump/import regression dependencies.
#include <future>
#include <memory>
#include <stdint.h>
#include <vector>

#include <addresstype.h>
#include <script/p2mr.h> // SYSCOIN
#include <psbt.h> // SYSCOIN: role witnesses finalize without the signing wallet.
#include <evo/pq_owner_key.h> // SYSCOIN: opening and reorg tests.
#include <evo/providertx.h> // SYSCOIN: bound collateral registration.
#include <evo/specialtx_payload.h> // SYSCOIN
#include <interfaces/chain.h>
#include <interfaces/wallet.h> // SYSCOIN: exercise the GUI wallet unlock interface.
#include <key_io.h>
#include <llmq/pq_global_auth.h>
#include <node/blockstorage.h>
#include <policy/policy.h>
#include <rpc/server.h>
#include <script/solver.h>
#include <test/util/logging.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h> // SYSCOIN: encode a known-input PSBT for the wallet RPC.
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/receive.h>
#ifdef USE_BDB
#include <wallet/salvage.h>
#endif
#ifdef USE_SQLITE
#include <wallet/sqlite.h> // SYSCOIN: transactional PQ import regression.
#include <sqlite3.h>
#endif
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

using node::MAX_BLOCKFILE_SIZE;

namespace wallet {
RPCHelpMan importmulti();
RPCHelpMan dumpwallet();
RPCHelpMan importwallet();
RPCHelpMan encryptwallet();
RPCHelpMan walletpassphrase(); // SYSCOIN
RPCHelpMan getbalance(); // SYSCOIN
RPCHelpMan listunspent(); // SYSCOIN
RPCHelpMan walletprocesspsbt(); // SYSCOIN
RPCHelpMan dumppqkey(); // SYSCOIN

// Ensure that fee levels defined in the wallet are at least as high
// as the default levels for node policy.
static_assert(DEFAULT_TRANSACTION_MINFEE >= DEFAULT_MIN_RELAY_TX_FEE, "wallet minimum fee is smaller than default relay fee");
static_assert(WALLET_INCREMENTAL_RELAY_FEE >= DEFAULT_INCREMENTAL_RELAY_FEE, "wallet incremental fee is smaller than default incremental relay fee");

BOOST_FIXTURE_TEST_SUITE(wallet_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(shrincs_owner_conformance)
{
    // The detached vectors use the SHA-256 reference implementation. Pin the separate v1 spend context for the same public test master.
    const auto bytes{ParseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f941152008c340ab4c7f1f124ea67ece42acbcb8590e7ad05ac6ff451d2c2a228")};
    const CKeyingMaterial master{bytes.begin(), bytes.end()};
    const auto digest_bytes{ParseHex("f3fea69ec795ada2e45216dac027934a5eef9439a8bbf079091788c3ee8b3aea")};
    const uint256 digest{Span{digest_bytes}};
    const std::pair<ShrincsOwnerOperation, const char*> cases[]{
        {ShrincsOwnerOperation::DETACHED_SHORT, "403002c2681a0ce0007659cbf49a7a955976e462250b038809be5a69dac6a8b2"},
        {ShrincsOwnerOperation::DETACHED, "f76d052bd0a7bc517707a486d9ca6ca1751dbc4be68ccea3601ea7b1ed6ce9af"},
        {ShrincsOwnerOperation::SPEND, "e1ecea296d01ff3acd78dedb076ab8370ffe5e9dc6f4db8a3a43bff46e67036e"},
    };
    for (const auto& [operation, expected] : cases) {
        shrincs_dev::PublicKey opening{};
        std::vector<unsigned char> signature;
        BOOST_REQUIRE(DeriveShrincsOwner(master, nullptr, 0, {}, opening, operation, digest, &signature));
        BOOST_CHECK_EQUAL(HexStr(opening), "c3f11c3f7c22e7be3169764f661f6d22460b22d3b8e11554b2ff3a3307bade433f262d26e5424b9ddbb79ec601b365f6");
        HashWriter hash;
        hash.write(AsBytes(Span{signature}));
        BOOST_CHECK_EQUAL(HexStr(hash.GetSHA256()), expected);
    }
}

struct PQPaymentSetup : TestingSetup {
    PQPaymentSetup() : TestingSetup{ChainType::REGTEST,
        {"-pqpreparationheight=103", "-pqchainlockepochorigin=1440", "-pqregistrationcutoffblocks=288", "-pqfuturehorizonepochs=8"}} {}
};

struct ActivePQWalletSetup : PQPaymentSetup {
    CWallet m_wallet{m_node.chain.get(), "", CreateMockableWalletDatabase()};
    ActivePQWalletSetup()
    {
        BOOST_REQUIRE_EQUAL(m_wallet.LoadWallet(), DBErrors::LOAD_OK);
        WITH_LOCK(m_wallet.cs_wallet, m_wallet.SetLastBlockProcessed(p2mr::ShrincsPreparationStart(Params().GetConsensus()) - 1, uint256{1}));
    }
};

#ifdef USE_SQLITE
// Exercise the RPC result after encryption commits but the new P2MR pool cannot be saved.
BOOST_FIXTURE_TEST_CASE(pq_payment_encryption_reports_pending_refill, PQPaymentSetup)
{
    DatabaseOptions options;
    DatabaseStatus status;
    bilingual_str db_error;
    auto db{MakeSQLiteDatabase(m_path_root / "pq-payment-encryption", options, status, db_error)};
    BOOST_REQUIRE_MESSAGE(db, db_error.original);
    auto* conn{db->m_db};
    auto wallet{std::make_shared<CWallet>(m_node.chain.get(), "", std::move(db))};
    std::string error;
    BOOST_REQUIRE_MESSAGE(wallet->TopUpPQPaymentKeys(error, 1), error);

    const auto first_child = std::make_tuple(DBKeys::PQ_PAYMENT_CHILD, uint8_t{0}, uint32_t{0});
    PQKeyId old_child;
    BOOST_REQUIRE(wallet->GetDatabase().MakeBatch()->Read(first_child, old_child));
    CDataStream key{SER_DISK, CLIENT_VERSION};
    key << first_child;
    // Seed rotation moves the old rows to branches 2 and 3. Only the subsequent refill inserts this row.
    const auto sql{"CREATE TEMP TRIGGER refuse_refill BEFORE INSERT ON main WHEN NEW.key=X'" +
                   HexStr(MakeUCharSpan(key)) + "' BEGIN SELECT RAISE(ABORT, 'refused payment refill'); END"};
    BOOST_REQUIRE_EQUAL(sqlite3_exec(conn, sql.c_str(), nullptr, nullptr, nullptr), SQLITE_OK);

    WalletContext context;
    context.args = &m_args;
    BOOST_REQUIRE(AddWallet(context, wallet));
    node::JSONRPCRequest request;
    request.context = &context;
    request.params.setArray();
    request.params.push_back("payment-encryption-test");
    const auto result{encryptwallet().HandleRequest(request).get_str()};
    BOOST_CHECK(result.find("wallet encrypted") != std::string::npos);
    BOOST_CHECK(result.find("make a new backup") != std::string::npos);
    BOOST_CHECK(result.find("P2MR keypool refill is pending") != std::string::npos);
    BOOST_CHECK(wallet->IsCrypted() && wallet->IsLocked());
    BOOST_REQUIRE(wallet->IsWalletFlagSet(WALLET_FLAG_PQ_PAYMENT_HD_RETIRED));
    BOOST_CHECK(!wallet->GetDatabase().MakeBatch()->Exists(first_child));

    BOOST_REQUIRE_EQUAL(sqlite3_exec(conn, "DROP TRIGGER refuse_refill", nullptr, nullptr, nullptr), SQLITE_OK);
    BOOST_REQUIRE(wallet->Unlock(SecureString{"payment-encryption-test"}));
    BOOST_REQUIRE_MESSAGE(wallet->TopUpPQPaymentKeys(error, 1), error);
    PQKeyId new_child, retired_child;
    BOOST_REQUIRE(wallet->GetDatabase().MakeBatch()->Read(first_child, new_child));
    BOOST_REQUIRE(wallet->GetDatabase().MakeBatch()->Read(std::make_tuple(DBKeys::PQ_PAYMENT_CHILD, uint8_t{2}, uint32_t{0}), retired_child));
    BOOST_CHECK(retired_child == old_child);
    BOOST_CHECK(new_child != old_child);
    RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
}
#endif

// SYSCOIN: Pin recovery of existing seed backups across changes to the key derivation implementation.
BOOST_AUTO_TEST_CASE(pq_payment_seed_derivation_vectors)
{
    auto database{CreateMockableWalletDatabase()};
    CKeyingMaterial seed(32);
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<unsigned char>(i);
    const auto id{uint256S("6a3bd99d52b8f1093d3a1873c6a5a0e9b98f42d18dbcdeb93b485fa6b75ebb78")};
    {
        WalletBatch batch{*database};
        BOOST_REQUIRE(batch.WriteWalletFlags(WALLET_FLAG_PQ_PAYMENT_HD));
        BOOST_REQUIRE(batch.WritePQPaymentSeed(id, seed));
        BOOST_REQUIRE(batch.WritePQPaymentCursor(0, 0));
        BOOST_REQUIRE(batch.WritePQPaymentCursor(1, 0));
    }
    CWallet wallet{m_node.chain.get(), "", std::move(database)};
    BOOST_REQUIRE_EQUAL(wallet.LoadWallet(), DBErrors::LOAD_OK);
    std::string error;
    BOOST_REQUIRE_MESSAGE(wallet.TopUpPQPaymentKeys(error, /*lookahead=*/2), error);

    // Independent HMAC-SHA512 vectors on mainnet for the synthetic 00..1f seed.
    const auto check_child = [&](uint8_t branch, uint32_t index, const char* expected) {
        PQKeyId pubkey;
        BOOST_REQUIRE(wallet.GetDatabase().MakeBatch()->Read(std::make_tuple(DBKeys::PQ_PAYMENT_CHILD, branch, index), pubkey));
        PQKeyExport key;
        BOOST_REQUIRE_MESSAGE(wallet.ExportPQKey(pubkey, key, error), error);
        BOOST_REQUIRE_EQUAL(key.secret.size(), PQ_MASTER_BYTES);
        BOOST_CHECK_EQUAL(HexStr(key.secret), expected);
    };
    check_child(0, 0, "92d43e7df9e2d45a60be912aa9c46ba3ca3a2c15560e8818fdc47faa51207cf5aba7617a36851f6cc91e25f4d4652ef1f47174392a1ce0b64603db4226020000");
    check_child(0, 1, "8a13fafcc9995aae4a5b6cb411e7c79b8597eca679157055b162db65fe380af4aba7617a36851f6cc91e25f4d4652ef1f47174392a1ce0b64603db4226020000");
    check_child(1, 0, "179a1fcf28f8f45fae7d673ada51cdfce9251d7680e97e217517aa797ec069eeaba7617a36851f6cc91e25f4d4652ef1f47174392a1ce0b64603db4226020000");
    check_child(1, 1, "8e5e9b0c4d87413e523e84f3e560f551805ed3cee8e3f92ca02dc230eeabcde9aba7617a36851f6cc91e25f4d4652ef1f47174392a1ce0b64603db4226020000");
}

// SYSCOIN: Dropped or mismatched payment derivation records must never restart an address sequence.
BOOST_AUTO_TEST_CASE(pq_payment_derivation_records_reject_corruption)
{
    PQKeyId first;
    std::string error;
    BOOST_REQUIRE_MESSAGE(m_wallet.GeneratePaymentKey(first, error), error);
    const auto receive_cursor{std::make_pair(DBKeys::PQ_PAYMENT_CURSOR, false)};
    const auto change_cursor{std::make_pair(DBKeys::PQ_PAYMENT_CURSOR, true)};
    const auto check_corruption = [&](const auto& mutate) {
        auto db{DuplicateMockDatabase(m_wallet.GetDatabase())};
        {
            auto batch{db->MakeBatch()};
            mutate(*batch);
        }
        CWallet restored{m_node.chain.get(), "", std::move(db)};
        BOOST_CHECK_EQUAL(restored.LoadWallet(), DBErrors::CORRUPT);
    };
    check_corruption([](DatabaseBatch& batch) {
        BOOST_REQUIRE(batch.Erase(DBKeys::PQ_PAYMENT_SEED));
    });
    check_corruption([](DatabaseBatch& batch) {
        uint64_t flags;
        BOOST_REQUIRE(batch.Read(DBKeys::FLAGS, flags));
        BOOST_REQUIRE(batch.Write(DBKeys::FLAGS, flags & ~uint64_t{WALLET_FLAG_PQ_PAYMENT_HD}));
    });
    check_corruption([](DatabaseBatch& batch) {
        std::pair<uint256, CKeyingMaterial> seed_record;
        BOOST_REQUIRE(batch.Read(DBKeys::PQ_PAYMENT_SEED, seed_record));
        BOOST_REQUIRE_EQUAL(seed_record.second.size(), 32U);
        seed_record.second[0] ^= 1;
        BOOST_REQUIRE(batch.Write(DBKeys::PQ_PAYMENT_SEED, seed_record));
    });
    check_corruption([&](DatabaseBatch& batch) {
        BOOST_REQUIRE(batch.Erase(change_cursor));
    });
    check_corruption([&](DatabaseBatch& batch) {
        BOOST_REQUIRE(batch.Write(receive_cursor, std::numeric_limits<uint32_t>::max()));
    });
    check_corruption([&](DatabaseBatch& batch) {
        BOOST_REQUIRE(batch.Write(std::make_tuple(DBKeys::PQ_PAYMENT_CHILD, true, uint32_t{0}), first));
    });
    check_corruption([](DatabaseBatch& batch) {
        BOOST_REQUIRE(batch.Write(std::make_pair(DBKeys::PQ_PAYMENT_CURSOR, uint8_t{4}), uint32_t{0}));
    });
    check_corruption([](DatabaseBatch& batch) {
        BOOST_REQUIRE(batch.Write(DBKeys::PQ_PAYMENT_RESCAN_HEIGHT, int32_t{-2}));
    });
    const SecureString passphrase{"pq-payment-seed-test"};
    std::pair<uint256, CKeyingMaterial> old_seed;
    BOOST_REQUIRE(m_wallet.GetDatabase().MakeBatch()->Read(DBKeys::PQ_PAYMENT_SEED, old_seed));
    BOOST_REQUIRE(m_wallet.EncryptWallet(passphrase));
    BOOST_REQUIRE(m_wallet.IsWalletFlagSet(WALLET_FLAG_PQ_PAYMENT_HD_RETIRED));
    {
        auto batch{m_wallet.GetDatabase().MakeBatch()};
        BOOST_REQUIRE(!batch->Exists(DBKeys::PQ_PAYMENT_SEED));
        uint256 id, checksum;
        std::vector<unsigned char> ciphertext;
        auto record{std::tie(id, ciphertext, checksum)};
        BOOST_REQUIRE(batch->Read(DBKeys::PQ_PAYMENT_RETIRED_SEED, record));
        BOOST_CHECK(id == old_seed.first);
        BOOST_REQUIRE(batch->Read(DBKeys::PQ_PAYMENT_CRYPTED_SEED, record));
        BOOST_CHECK(id != old_seed.first);
        PQKeyId retired_receive;
        BOOST_REQUIRE(batch->Read(std::make_tuple(DBKeys::PQ_PAYMENT_CHILD, uint8_t{2}, uint32_t{0}), retired_receive));
        BOOST_CHECK(retired_receive == first);
    }
    check_corruption([](DatabaseBatch& batch) {
        BOOST_REQUIRE(batch.Erase(DBKeys::PQ_PAYMENT_RETIRED_SEED));
    });
    check_corruption([](DatabaseBatch& batch) {
        std::tuple<uint256, std::vector<unsigned char>, uint256> active_seed;
        BOOST_REQUIRE(batch.Read(DBKeys::PQ_PAYMENT_CRYPTED_SEED, active_seed));
        BOOST_REQUIRE(batch.Write(DBKeys::PQ_PAYMENT_RETIRED_SEED, active_seed));
    });
    check_corruption([](DatabaseBatch& batch) {
        BOOST_REQUIRE(batch.Erase(std::make_pair(DBKeys::PQ_PAYMENT_CURSOR, uint8_t{2})));
    });
    check_corruption([](DatabaseBatch& batch) {
        uint64_t flags;
        BOOST_REQUIRE(batch.Read(DBKeys::FLAGS, flags));
        BOOST_REQUIRE(batch.Write(DBKeys::FLAGS, flags & ~uint64_t{WALLET_FLAG_PQ_PAYMENT_HD_RETIRED}));
    });
    auto db{DuplicateMockDatabase(m_wallet.GetDatabase())};
    {
        auto batch{db->MakeBatch()};
        uint256 id, checksum;
        std::vector<unsigned char> ciphertext;
        auto record{std::tie(id, ciphertext, checksum)};
        BOOST_REQUIRE(batch->Read(DBKeys::PQ_PAYMENT_CRYPTED_SEED, record));
        BOOST_REQUIRE_EQUAL(ciphertext.size(), 32 + WALLET_CRYPTO_IV_SIZE);
        ciphertext[0] ^= 1;
        checksum = Hash(id, ciphertext);
        BOOST_REQUIRE(batch->Write(DBKeys::PQ_PAYMENT_CRYPTED_SEED, record));
    }
    CWallet restored{m_node.chain.get(), "", std::move(db)};
    BOOST_REQUIRE_EQUAL(restored.LoadWallet(), DBErrors::LOAD_OK);
    BOOST_CHECK(!restored.Unlock(passphrase));
    BOOST_CHECK(restored.IsLocked());
}

// SYSCOIN: A pruned payment checkpoint must not prevent ordinary wallet catch-up.
BOOST_FIXTURE_TEST_CASE(pq_payment_pruned_wallet_reopen, TestChain100Setup)
{
    const auto* checkpoint{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    const int old_file{WITH_LOCK(cs_main, return checkpoint->GetBlockPos().nFile)};
    WITH_LOCK(cs_main, m_node.chainman->m_blockman.GetBlockFileInfo(old_file)->nSize = MAX_BLOCKFILE_SIZE);
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    bilingual_str load_error;
    std::vector<bilingual_str> warnings;
    auto original{CWallet::Create(context, "pruned-payment", CreateMockableWalletDatabase(), WALLET_FLAG_DESCRIPTORS, load_error, warnings)};
    BOOST_REQUIRE_MESSAGE(original, load_error.original);
    PQKeyId key;
    std::string error;
    BOOST_REQUIRE_MESSAGE(original->GeneratePaymentKey(key, error), error);
    const auto receive{original->GetNewDestination(OutputType::BECH32, "")};
    BOOST_REQUIRE(receive);
    BOOST_REQUIRE(WalletBatch(original->GetDatabase()).WritePQPaymentRescanHeight(checkpoint->nHeight));
    auto recent{DuplicateMockDatabase(original->GetDatabase())};
    auto obsolete{DuplicateMockDatabase(original->GetDatabase())};
    BOOST_REQUIRE(WalletBatch(*obsolete).WriteBestBlock(WITH_LOCK(cs_main, return GetLocator(checkpoint))));
    TestUnloadWallet(std::move(original));

    // SYSCOIN: Give the restored wallet a confirmed ordinary payment newer
    // than its locator, independent of the pruned P2MR history.
    const auto payment{CreateValidMempoolTransaction(m_coinbase_txns.at(0), 0, 1, coinbaseKey, GetScriptForDestination(*receive), COIN, /*submit=*/false)};
    const auto payment_block{CreateAndProcessBlock({payment}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()))};
    BOOST_REQUIRE_EQUAL(payment_block.vtx.size(), 2U);
    {
        LOCK(cs_main);
        auto& blockman{m_node.chainman->m_blockman};
        BOOST_REQUIRE(m_node.chainman->ActiveChain().Tip()->GetBlockPos().nFile != old_file);
        blockman.PruneOneBlockFile(old_file);
        blockman.m_have_pruned = true;
    }

    // Ordinary payments since the saved locator are still recoverable. The older
    // P2MR checkpoint stays pending across both this catch-up and a tip-current reopen.
    for (int reopen = 0; reopen < 2; ++reopen) {
        warnings.clear();
        auto restored{CWallet::Create(context, "pruned-payment", std::move(recent), 0, load_error, warnings)};
        BOOST_REQUIRE_MESSAGE(restored, load_error.original);
        BOOST_CHECK(std::any_of(warnings.begin(), warnings.end(), [&](const bilingual_str& warning) {
            return warning.original == strprintf("P2MR payment recovery requires pruned block data from height %d", checkpoint->nHeight);
        }));
        BOOST_CHECK(restored->PQPaymentRescanHeight() == checkpoint->nHeight);
        BOOST_REQUIRE(WITH_LOCK(restored->cs_wallet, return restored->GetWalletTx(payment.GetHash()) != nullptr));
        BOOST_REQUIRE(AddWallet(context, restored));
        node::JSONRPCRequest request;
        request.context = &context;
        request.params.setArray();
        BOOST_CHECK_EQUAL(AmountFromValue(getbalance().HandleRequest(request)), COIN);
        const auto coins{listunspent().HandleRequest(request)};
        BOOST_REQUIRE_EQUAL(coins.size(), 1U);
        BOOST_CHECK_EQUAL(coins[0]["txid"].get_str(), payment.GetHash().GetHex());

        CMutableTransaction spend;
        spend.vin.emplace_back(payment.GetHash(), 0);
        spend.vout.emplace_back(COIN - 10000, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        CDataStream serialized(SER_NETWORK, PROTOCOL_VERSION);
        serialized << PartiallySignedTransaction{spend};
        request.params.push_back(EncodeBase64(serialized.str()));
        BOOST_CHECK(walletprocesspsbt().HandleRequest(request)["complete"].get_bool());
        BOOST_CHECK(restored->PQPaymentRescanHeight() == checkpoint->nHeight);
        BOOST_REQUIRE(RemoveWallet(context, restored, /*load_on_start=*/std::nullopt));
        PQKeyExport exported;
        BOOST_REQUIRE_MESSAGE(restored->ExportPQKey(key, exported, error), error);
        PQKeyId fresh;
        BOOST_CHECK(!restored->GeneratePaymentKey(fresh, error));
        BOOST_CHECK(error.find("P2MR payment recovery is pending") != std::string::npos);
        if (reopen == 0) recent = DuplicateMockDatabase(restored->GetDatabase());
        TestUnloadWallet(std::move(restored));
    }

    // The same missing block is mandatory for a wallet with an older ordinary locator.
    warnings.clear();
    BOOST_CHECK(!CWallet::Create(context, "obsolete-payment", std::move(obsolete), 0, load_error, warnings));
    BOOST_CHECK(load_error.original.find("Prune: last wallet synchronisation") != std::string::npos);
}

// SYSCOIN: Intercept timer registration between authentication and recovery in walletpassphrase.
struct PaymentUnlockTestTimer final : RPCTimerInterface {
    std::function<void()> during_registration;
    PaymentUnlockTestTimer() { RPCSetTimerInterfaceIfUnset(this); }
    ~PaymentUnlockTestTimer() override { RPCUnsetTimerInterface(this); }
    const char* Name() override { return "wallet unlock test"; }
    RPCTimerBase* NewTimer(std::function<void()>&, int64_t) override
    {
        if (during_registration) during_registration();
        return new RPCTimerBase();
    }
};

// SYSCOIN: A balance RPC racing payment recovery gives the authenticated unlocker priority.
BOOST_FIXTURE_TEST_CASE(pq_payment_unlock_concurrent_balance, TestChain100Setup)
{
    auto wallet{std::make_shared<CWallet>(m_node.chain.get(), "concurrent-balance", CreateMockableWalletDatabase())};
    const auto* tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    WITH_LOCK(wallet->cs_wallet, wallet->SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash()));
    std::string error;
    PQKeyId key;
    BOOST_REQUIRE_MESSAGE(wallet->GeneratePaymentKey(key, error), error);
    const SecureString passphrase{"concurrent-balance"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    BOOST_REQUIRE(wallet->Unlock(passphrase));
    BOOST_REQUIRE_MESSAGE(wallet->TopUpPQPaymentKeys(error), error);
    BOOST_REQUIRE(WalletBatch(wallet->GetDatabase()).WritePQPaymentRescanHeight(tip->nHeight));
    BOOST_REQUIRE(WITH_LOCK(wallet->cs_wallet, return wallet->LoadPQPaymentRescanHeight(tip->nHeight)));
    BOOST_REQUIRE(wallet->Lock());

    WalletContext context;
    context.args = &m_args;
    BOOST_REQUIRE(AddWallet(context, wallet));
    PaymentUnlockTestTimer timer;
    node::JSONRPCRequest read;
    read.context = &context;
    read.params.setArray();
    timer.during_registration = [&] {
        auto balance{std::async(std::launch::async, [&]() -> std::string {
            try {
                getbalance().HandleRequest(read);
                return {};
            } catch (const std::runtime_error& err) {
                return err.what();
            }
        })};
        BOOST_CHECK_EQUAL(balance.get(), "Wallet unlock or P2MR payment recovery is in progress. Retry after it finishes.");
    };
    node::JSONRPCRequest unlock{read};
    unlock.params.push_back("concurrent-balance");
    unlock.params.push_back(120);
    BOOST_REQUIRE(walletpassphrase().HandleRequest(unlock).isNull());
    BOOST_CHECK(!wallet->IsLocked());
    BOOST_CHECK(!wallet->PQPaymentRescanHeight());
    BOOST_CHECK(getbalance().HandleRequest(read).isNum());
    RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
}

// SYSCOIN: Exercise both interactive unlock paths against a pending payment checkpoint.
BOOST_FIXTURE_TEST_CASE(pq_payment_unlock_recovery_errors, TestChain100Setup)
{
    auto wallet{std::make_shared<CWallet>(m_node.chain.get(), "payment-recovery", CreateMockableWalletDatabase())};
    const auto* checkpoint{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    const int old_block_file{WITH_LOCK(cs_main, return checkpoint->GetBlockPos().nFile)};
    WITH_LOCK(cs_main, m_node.chainman->m_blockman.GetBlockFileInfo(old_block_file)->nSize = MAX_BLOCKFILE_SIZE);
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    const auto* tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(WITH_LOCK(cs_main, return tip->GetBlockPos().nFile != old_block_file));
    WITH_LOCK(wallet->cs_wallet, wallet->SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash()));
    std::string error;
    PQKeyId key;
    BOOST_REQUIRE_MESSAGE(wallet->GeneratePaymentKey(key, error), error);
    PQKeyExport expected;
    BOOST_REQUIRE_MESSAGE(wallet->ExportPQKey(key, expected, error), error);
    const SecureString passphrase{"pq-payment-unlock-test"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    BOOST_REQUIRE(wallet->Unlock(passphrase));
    BOOST_REQUIRE_MESSAGE(wallet->TopUpPQPaymentKeys(error), error);
    BOOST_REQUIRE(WalletBatch(wallet->GetDatabase()).WritePQPaymentRescanHeight(checkpoint->nHeight));
    BOOST_REQUIRE(WITH_LOCK(wallet->cs_wallet, return wallet->LoadPQPaymentRescanHeight(checkpoint->nHeight)));
    {
        WalletRescanReserver other_scan{*wallet};
        BOOST_REQUIRE(other_scan.reserve());
        BOOST_CHECK_THROW(wallet->BlockUntilSyncedToCurrentChain(), std::runtime_error);
    }
    const std::atomic<bool> gui_closed{true};
    BOOST_CHECK(wallet->RecoverPQPaymentHistory(error, &gui_closed) == CWallet::PQPaymentRecovery::ABORTED);
    BOOST_CHECK(wallet->PQPaymentRescanHeight() == checkpoint->nHeight);
    BOOST_REQUIRE(wallet->Lock());

    WalletContext context;
    context.args = &m_args;
    BOOST_REQUIRE(AddWallet(context, wallet));
    auto gui{interfaces::MakeWallet(context, wallet)};
    PaymentUnlockTestTimer timer;
    node::JSONRPCRequest request;
    request.context = &context;
    request.params.setArray();
    request.params.push_back("pq-payment-unlock-test");
    request.params.push_back(120);

    timer.during_registration = [] { throw JSONRPCError(RPC_INTERNAL_ERROR, "Test timer registration failed"); };
    BOOST_CHECK_EXCEPTION(walletpassphrase().HandleRequest(request), UniValue, [](const UniValue& err) {
        return err["message"].get_str() == "Test timer registration failed";
    });
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK_EQUAL(WITH_LOCK(wallet->cs_wallet, return wallet->nRelockTime), 0);
    timer.during_registration = {};

    // An unsuccessful checkpoint erase makes the scan throw after authentication.
    GetMockableDatabase(*wallet).m_pass = false;
    {
        ASSERT_DEBUG_LOG("Failed to record completed P2MR payment recovery");
        BOOST_CHECK_EXCEPTION(gui->unlock(passphrase), std::runtime_error, [](const std::runtime_error& err) {
            return std::string_view{err.what()} == "Failed to record completed P2MR payment recovery";
        });
    }
    BOOST_CHECK(gui->isLocked());
    BOOST_CHECK(!gui->unlock(SecureString{"incorrect-passphrase"}));
    BOOST_CHECK(gui->isLocked());
    BOOST_CHECK_EXCEPTION(walletpassphrase().HandleRequest(request), UniValue, [](const UniValue& err) {
        return err["message"].get_str() == "Failed to record completed P2MR payment recovery";
    });
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK_EQUAL(WITH_LOCK(wallet->cs_wallet, return wallet->nRelockTime), 0);
    BOOST_REQUIRE(wallet->PQPaymentRescanHeight() == checkpoint->nHeight);
    GetMockableDatabase(*wallet).m_pass = true;

    // Prune after the GUI scan's availability check. A subsequent RPC unlock
    // sees the same missing block before it starts scanning.
    {
        bool pruned{false};
        boost::signals2::scoped_connection prune{wallet->ShowProgress.connect([&](const std::string&, int progress) {
            if (pruned || progress != 0) return;
            LOCK(cs_main);
            auto& blockman{m_node.chainman->m_blockman};
            blockman.PruneOneBlockFile(old_block_file);
            blockman.m_have_pruned = true;
            pruned = true;
        })};
        BOOST_REQUIRE(gui->unlock(passphrase));
        BOOST_CHECK(pruned);
    }
    BOOST_CHECK(!gui->isLocked());
    BOOST_REQUIRE(gui->lock());
    BOOST_CHECK(walletpassphrase().HandleRequest(request).isNull());
    BOOST_CHECK(!wallet->IsLocked());
    const int64_t deadline{WITH_LOCK(wallet->cs_wallet, return wallet->nRelockTime)};
    BOOST_CHECK_GT(deadline, 0);
    request.params.setArray();
    request.params.push_back("incorrect-passphrase");
    request.params.push_back(120);
    BOOST_CHECK_THROW(walletpassphrase().HandleRequest(request), UniValue);
    BOOST_CHECK(!wallet->IsLocked());
    BOOST_CHECK_EQUAL(WITH_LOCK(wallet->cs_wallet, return wallet->nRelockTime), deadline);
    BOOST_CHECK(wallet->PQPaymentRescanHeight() == checkpoint->nHeight);
    const uint256 root{Span{key}};
    request.params.setArray();
    request.params.push_back(EncodeP2MRAddress(root));
    const auto record{EncodePQKey(expected, error)};
    BOOST_REQUIRE_MESSAGE(record, error);
    BOOST_CHECK(dumppqkey().HandleRequest(request).get_str() == *record);
    // SYSCOIN: Missing history remains visible after ordinary RPCs succeed.
    request.params.setArray();
    BOOST_CHECK(getbalance().HandleRequest(request).isNum());
    BOOST_CHECK(wallet->PQPaymentRescanHeight() == checkpoint->nHeight);
    RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
}

// SYSCOIN: Older wallet files can already contain the receipt without its address-book entry.
BOOST_AUTO_TEST_CASE(pq_payment_receipt_backfilled_on_load)
{
    PQKeyId key;
    std::string error;
    BOOST_REQUIRE_MESSAGE(m_wallet.GeneratePaymentKey(key, error), error);
    const auto script{CScript{} << OP_2 << ToByteVector(key)};
    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(script, dest));
    CMutableTransaction payment;
    payment.vin.emplace_back(uint256::ONEV, 0);
    payment.vout.emplace_back(COIN, script);
    {
        LOCK(m_wallet.cs_wallet);
        BOOST_REQUIRE(m_wallet.AddToWallet(MakeTransactionRef(payment), TxStateInactive{}));
        BOOST_REQUIRE(!m_wallet.FindAddressBookEntry(dest));
    }
    CWallet restored{m_node.chain.get(), "", DuplicateMockDatabase(m_wallet.GetDatabase())};
    BOOST_REQUIRE_EQUAL(restored.LoadWallet(), DBErrors::LOAD_OK);
    {
        LOCK(restored.cs_wallet);
        const auto* entry{restored.FindAddressBookEntry(dest)};
        BOOST_REQUIRE(entry);
        BOOST_CHECK(entry->purpose == AddressPurpose::RECEIVE);
        BOOST_CHECK(entry->GetLabel().empty());
    }
    auto batch{restored.GetDatabase().MakeBatch()};
    std::string label;
    BOOST_REQUIRE(batch->Read(std::make_pair(DBKeys::NAME, EncodeDestination(dest)), label));
    BOOST_CHECK(label.empty());
}

BOOST_FIXTURE_TEST_CASE(p2mr_payment_fee_keeps_bound_registration_collateral_key_hidden, ActivePQWalletSetup)
{
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    PQKeyId payment, independent;
    std::string error;
    BOOST_REQUIRE(m_wallet.GeneratePaymentKey(payment, error));
    BOOST_REQUIRE(m_wallet.GenerateCollateralKey(independent, error));

    CMutableTransaction funding;
    funding.vin.emplace_back(uint256::ONEV, 8);
    funding.vout.emplace_back(COIN, CScript{} << OP_2 << ToByteVector(payment));
    PQKeyExport record;
    BOOST_REQUIRE(m_wallet.ExportPQKey(payment, record, error));
    shrincs_dev::PublicKey opening;
    BOOST_REQUIRE(ShrincsKeyId(PQKeyRole::PAYMENT, record.secret, opening) == payment);
    const auto prior{MakeTransactionRef(funding)};
    CMutableTransaction tx;
    tx.vin.emplace_back(prior->GetHash(), 0);
    tx.vout.emplace_back(COIN - 1000, CScript{} << OP_TRUE);
    const std::map<COutPoint, Coin> coins{{tx.vin[0].prevout, Coin{funding.vout[0], 1, false}}};
    const auto check = [&](const CMutableTransaction& draft, const char* rejection = nullptr) {
        const bool allowed{!rejection};
        auto raw{draft};
        std::map<int, bilingual_str> errors;
        BOOST_CHECK(m_wallet.SignTransaction(raw, coins, SIGHASH_DEFAULT, errors) == allowed);
        BOOST_CHECK(raw.vin[0].scriptWitness.IsNull() == !allowed);
        if (!allowed) {
            BOOST_REQUIRE(errors.contains(0));
            BOOST_CHECK_EQUAL(errors.at(0).original, rejection);
        }
        for (bool finalize : {false, true}) {
            PartiallySignedTransaction psbt{draft};
            psbt.inputs[0].non_witness_utxo = prior;
            bool complete{false};
            size_t signed_inputs{0};
            const auto result{m_wallet.FillPSBT(psbt, complete, SIGHASH_DEFAULT, true, false, &signed_inputs, finalize)};
            BOOST_CHECK(result == (allowed ? TransactionError::OK : TransactionError::INVALID_PSBT));
            BOOST_CHECK(psbt.inputs[0].HasP2MRPartialWitness() == (allowed && !finalize));
            BOOST_CHECK(psbt.inputs[0].final_script_witness.IsNull() == !(allowed && finalize));
            if (!allowed) BOOST_CHECK_EQUAL(signed_inputs, 0U);
        }
    };
    check(tx);
    tx.nVersion = CProRegTx::SPECIALTX_TYPE;
    check(tx, "Cannot decode the registration before signing the P2MR payment input");
    CProRegTx registration;
    registration.nVersion = CProRegTx::PQ_VERSION;
    registration.nMode = CProRegTx::SHRINCS_BOUND_EXTERNAL_COLLATERAL;
    registration.collateralOutpoint = COutPoint{uint256{4}, 0};
    registration.collateralKeyCommitment = p2mr::ShrincsColdCollateralKeyCommitment(genesis, opening);
    SetTxPayload(tx, registration);
    check(tx, "Signing this P2MR payment input would expose the collateral key");
    registration.collateralKeyCommitment = uint256{Span{independent}};
    SetTxPayload(tx, registration);
    check(tx);
    registration.nMode = 0;
    SetTxPayload(tx, registration);
    check(tx);
    registration.nMode = CProRegTx::SHRINCS_FUNDED_COLLATERAL;
    registration.collateralOutpoint = COutPoint{uint256{}, 0};
    tx.vout[0].scriptPubKey = p2mr::CollateralScript(genesis, registration.collateralKeyCommitment);
    SetTxPayload(tx, registration);
    check(tx);
    registration.collateralKeyCommitment = p2mr::ShrincsColdCollateralKeyCommitment(genesis, opening);
    SetTxPayload(tx, registration);
    check(tx, "Cannot verify the funded collateral policy before signing the P2MR payment input");
    tx.vout[0].scriptPubKey = p2mr::CollateralScript(genesis, registration.collateralKeyCommitment);
    check(tx, "Signing this P2MR payment input would expose the collateral key");
    registration.nMode = 0;
    SetTxPayload(tx, registration);
    check(tx, "Cannot verify the funded collateral policy before signing the P2MR payment input");
}

BOOST_FIXTURE_TEST_CASE(p2mr_owner_and_voting_psbt, ActivePQWalletSetup)
{
    PQKeyId owner, voter;
    std::string error;
    BOOST_REQUIRE(m_wallet.GenerateOwnerKey(owner, error));
    BOOST_REQUIRE(m_wallet.GenerateVotingKey(voter, error));
    CMutableTransaction funding;
    funding.vin.emplace_back(uint256::ONEV, 8);
    funding.vout.emplace_back(COIN, CScript{} << OP_2 << ToByteVector(owner));
    funding.vout.emplace_back(COIN, CScript{} << OP_2 << ToByteVector(voter));
    const auto prior{MakeTransactionRef(funding)};
    CMutableTransaction tx;
    tx.vin.emplace_back(prior->GetHash(), 0);
    tx.vin.emplace_back(prior->GetHash(), 1);
    tx.vout.emplace_back(COIN, CScript{} << OP_TRUE);
    PartiallySignedTransaction proposal{tx};
    for (auto& input : proposal.inputs) input.non_witness_utxo = prior;
    bool complete{false};
    const auto process = [&](PartiallySignedTransaction& psbt, bool sign, bool finalize, int mode = SIGHASH_DEFAULT) {
        return m_wallet.FillPSBT(psbt, complete, mode, sign, false, nullptr, finalize);
    };
    auto unsigned_psbt{proposal};
    for (size_t i = 0; i < unsigned_psbt.inputs.size(); ++i) unsigned_psbt.inputs[i].witness_utxo = funding.vout[i];
    BOOST_CHECK(process(unsigned_psbt, false, false) == TransactionError::OK);
    BOOST_CHECK(!complete && !unsigned_psbt.inputs[0].HasP2MRPartialWitness());
    BOOST_CHECK(unsigned_psbt.inputs[0].non_witness_utxo);
    const auto& root{owner};
    BOOST_CHECK(!m_wallet.HasIssuedOwnerCommitment(root));
    auto wrong{proposal};
    wrong.inputs[1].sighash_type = SIGHASH_ALL;
    BOOST_CHECK(process(wrong, true, true) == TransactionError::SIGHASH_MISMATCH);
    BOOST_CHECK(process(proposal, true, true, SIGHASH_ALL) == TransactionError::SIGHASH_MISMATCH);
    // A conflicting instruction on a different input must fail before the owner opening.
    for (const int version : {0, 1, 2, 3}) {
        wrong = proposal;
        auto& other{wrong.inputs[1]};
        other.non_witness_utxo.reset();
        other.witness_utxo = CTxOut{COIN, CScript{} << version << std::vector<unsigned char>(32, 1)};
        if (version == 0) {
            other.sighash_type = SIGHASH_DEFAULT;
            BOOST_CHECK(process(wrong, true, false) == TransactionError::SIGHASH_MISMATCH);
            BOOST_CHECK(!m_wallet.HasIssuedOwnerCommitment(root));
        }
        other.sighash_type = version == 0 ? SIGHASH_NONE : SIGHASH_ALL;
        BOOST_CHECK(process(wrong, true, false) == TransactionError::SIGHASH_MISMATCH);
        BOOST_CHECK(!wrong.inputs[0].HasP2MRPartialWitness());
        BOOST_CHECK(!m_wallet.HasIssuedOwnerCommitment(root));
    }
    wrong = proposal;
    wrong.inputs[1].witness_utxo = funding.vout[1];
    ++wrong.inputs[1].witness_utxo.nValue;
    BOOST_CHECK(process(wrong, true, true) == TransactionError::INVALID_PSBT);
    wrong = proposal;
    wrong.inputs[0].non_witness_utxo.reset();
    wrong.inputs[0].witness_utxo = funding.vout[0];
    BOOST_CHECK(process(wrong, true, true) == TransactionError::MISSING_INPUTS);
    BOOST_CHECK(!m_wallet.HasIssuedOwnerCommitment(root));

    auto partial{proposal};
    BOOST_REQUIRE(process(partial, true, false) == TransactionError::OK);
    BOOST_CHECK(!complete && m_wallet.HasIssuedOwnerCommitment(root));
    for (const auto& input : partial.inputs) {
        BOOST_CHECK(input.HasP2MRPartialWitness());
        BOOST_CHECK(input.final_script_witness.IsNull());
    }
    CDataStream wire{SER_NETWORK, PROTOCOL_VERSION};
    wire << partial;
    PartiallySignedTransaction decoded;
    wire >> decoded;
    PartiallySignedTransaction combined{proposal};
    BOOST_REQUIRE(combined.Merge(decoded));
    auto corrupt{combined};
    auto& records{corrupt.inputs[0].m_proprietary};
    BOOST_REQUIRE_EQUAL(records.size(), 1U);
    auto changed{*records.begin()};
    changed.value[0] ^= 1;
    records.clear();
    records.insert(changed);
    CMutableTransaction extracted;
    BOOST_CHECK(!FinalizeAndExtractPSBT(corrupt, extracted, m_wallet.ExtraPaymentVerificationFlags()));
    BOOST_CHECK(corrupt.inputs[0].final_script_witness.IsNull());
    BOOST_REQUIRE(FinalizeAndExtractPSBT(combined, extracted, m_wallet.ExtraPaymentVerificationFlags()));
    for (const auto& input : combined.inputs) {
        BOOST_CHECK(!input.HasP2MRPartialWitness());
        BOOST_CHECK(!input.final_script_witness.IsNull());
    }
    BOOST_REQUIRE(process(decoded, false, true) == TransactionError::OK);
    BOOST_CHECK(complete);
    BOOST_REQUIRE(process(proposal, true, true) == TransactionError::OK);
    BOOST_CHECK(complete);
    BOOST_REQUIRE(FinalizeAndExtractPSBT(proposal, extracted, m_wallet.ExtraPaymentVerificationFlags()));
}

BOOST_AUTO_TEST_CASE(pq_voting_keys_generation_and_domain)
{
    PQKeyId first, second;
    std::string error;
    BOOST_REQUIRE(m_wallet.GenerateVotingKey(first, error));
    BOOST_REQUIRE(m_wallet.GenerateVotingKey(second, error));
    BOOST_CHECK(first != second);
    BOOST_CHECK(m_wallet.HasVotingKey(first));
    BOOST_CHECK(m_wallet.HasVotingKey(second));
    BOOST_CHECK(m_wallet.IsWalletFlagSet(WALLET_FLAG_PQ_VOTING_KEYS));
    BOOST_CHECK((WALLET_FLAG_PQ_VOTING_KEYS >> 32) != 0);
    const uint256 digest{GetRandHash()};
    shrincs_dev::PublicKey opening, other;
    BOOST_REQUIRE(m_wallet.GetVotingOpening(first, opening, error));
    BOOST_REQUIRE(m_wallet.GetVotingOpening(second, other, error));
    PQStatelessSignature signature, repeated;
    BOOST_REQUIRE(m_wallet.SignVotingAuthorization(first, digest, signature, error));
    BOOST_REQUIRE(m_wallet.SignVotingAuthorization(first, digest, repeated, error));
    BOOST_CHECK(signature == repeated);
    BOOST_CHECK(shrincs_dev::VerifyFundingVote(opening, digest, signature));
    BOOST_CHECK(!shrincs_dev::VerifyFundingVote(other, digest, signature));
    BOOST_CHECK(!shrincs_dev::VerifyFundingVote(opening, GetRandHash(), signature));
    BOOST_CHECK(!shrincs_dev::VerifyVotingSpend(opening, digest, signature));
    BOOST_CHECK(!m_wallet.SignVotingAuthorization({}, digest, signature, error));
    BOOST_CHECK(!m_wallet.SignVotingAuthorization(first, {}, signature, error));

    CWallet disabled(m_node.chain.get(), "", CreateMockableWalletDatabase());
    WITH_LOCK(disabled.cs_wallet, disabled.SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS));
    BOOST_CHECK(!disabled.GenerateVotingKey(second, error));
    BOOST_CHECK(!disabled.IsWalletFlagSet(WALLET_FLAG_PQ_VOTING_KEYS));
    CWallet failed(m_node.chain.get(), "", CreateMockableWalletDatabase());
    GetMockableDatabase(failed).m_pass = false;
    BOOST_CHECK(!failed.GenerateVotingKey(second, error));
    BOOST_CHECK(!failed.IsWalletFlagSet(WALLET_FLAG_PQ_VOTING_KEYS));
    BOOST_CHECK(second == PQKeyId{});
}

BOOST_AUTO_TEST_CASE(pq_voting_keys_encryption_reload)
{
    PQKeyId first, second;
    std::string error;
    BOOST_REQUIRE(m_wallet.GenerateVotingKey(first, error));
    const auto plain_record{std::make_pair(DBKeys::PQ_VOTING_KEY, first)};
    const auto encrypted_record{std::make_pair(DBKeys::PQ_VOTING_CRYPTED_KEY, first)};
    BOOST_CHECK(m_wallet.GetDatabase().MakeBatch()->Exists(plain_record));
    BOOST_CHECK(!m_wallet.GetDatabase().MakeBatch()->Exists(encrypted_record));
    const uint256 digest{GetRandHash()};
    PQStatelessSignature original, restored;
    BOOST_REQUIRE(m_wallet.SignVotingAuthorization(first, digest, original, error));
    BOOST_REQUIRE(m_wallet.EncryptWallet(SecureString{"pq-wallet-test"}));
    BOOST_CHECK(m_wallet.IsLocked());
    BOOST_CHECK(m_wallet.HasVotingKey(first));
    BOOST_CHECK(!m_wallet.GetDatabase().MakeBatch()->Exists(plain_record));
    BOOST_CHECK(m_wallet.GetDatabase().MakeBatch()->Exists(encrypted_record));
    BOOST_CHECK(!m_wallet.SignVotingAuthorization(first, digest, restored, error));
    BOOST_CHECK(!m_wallet.GenerateVotingKey(second, error));
    BOOST_CHECK(!m_wallet.Unlock(SecureString{"wrong-passphrase"}));
    BOOST_REQUIRE(m_wallet.Unlock(SecureString{"pq-wallet-test"}));
    BOOST_REQUIRE(m_wallet.GenerateVotingKey(second, error));
    BOOST_CHECK(!m_wallet.GetDatabase().MakeBatch()->Exists(std::make_pair(DBKeys::PQ_VOTING_KEY, second)));
    BOOST_CHECK(m_wallet.GetDatabase().MakeBatch()->Exists(std::make_pair(DBKeys::PQ_VOTING_CRYPTED_KEY, second)));
    BOOST_REQUIRE(m_wallet.SignVotingAuthorization(first, digest, restored, error));
    BOOST_CHECK(original == restored);
    BOOST_REQUIRE(m_wallet.ChangeWalletPassphrase(SecureString{"pq-wallet-test"}, SecureString{"pq-wallet-new"}));

    CWallet reloaded(m_node.chain.get(), "", DuplicateMockDatabase(m_wallet.GetDatabase()));
    BOOST_REQUIRE_EQUAL(reloaded.LoadWallet(), DBErrors::LOAD_OK);
    BOOST_CHECK(reloaded.IsLocked());
    BOOST_CHECK(reloaded.HasVotingKey(first));
    BOOST_CHECK(reloaded.HasVotingKey(second));
    BOOST_CHECK(!reloaded.Unlock(SecureString{"pq-wallet-test"}));
    BOOST_REQUIRE(reloaded.Unlock(SecureString{"pq-wallet-new"}));
    BOOST_REQUIRE(reloaded.SignVotingAuthorization(first, digest, restored, error));
    BOOST_CHECK(original == restored);
}

BOOST_AUTO_TEST_CASE(pq_voting_keys_reject_corruption)
{
    PQKeyId public_key;
    std::string error;
    BOOST_REQUIRE(m_wallet.GenerateVotingKey(public_key, error));
    {
        auto database{DuplicateMockDatabase(m_wallet.GetDatabase())};
        BOOST_REQUIRE(database->MakeBatch()->Write(DBKeys::FLAGS, uint64_t{0}));
        CWallet corrupted(m_node.chain.get(), "", std::move(database));
        BOOST_CHECK_EQUAL(corrupted.LoadWallet(), DBErrors::CORRUPT);
    }
    {
        auto database{DuplicateMockDatabase(m_wallet.GetDatabase())};
        BOOST_REQUIRE(database->MakeBatch()->Write(std::make_pair(DBKeys::PQ_VOTING_KEY, public_key),
                                                 CKeyingMaterial(PQ_MASTER_BYTES, 0)));
        CWallet corrupted(m_node.chain.get(), "", std::move(database));
        BOOST_CHECK_EQUAL(corrupted.LoadWallet(), DBErrors::CORRUPT);
    }
    BOOST_REQUIRE(m_wallet.EncryptWallet(SecureString{"pq-wallet-test"}));
    {
        auto database{DuplicateMockDatabase(m_wallet.GetDatabase())};
        std::pair<std::vector<unsigned char>, uint256> encrypted;
        const auto record{std::make_pair(DBKeys::PQ_VOTING_CRYPTED_KEY, public_key)};
        BOOST_REQUIRE(database->MakeBatch()->Read(record, encrypted));
        encrypted.first.front() ^= 1;
        BOOST_REQUIRE(database->MakeBatch()->Write(record, encrypted));
        CWallet corrupted(m_node.chain.get(), "", std::move(database));
        BOOST_CHECK_EQUAL(corrupted.LoadWallet(), DBErrors::CORRUPT);
    }
    {
        auto database{DuplicateMockDatabase(m_wallet.GetDatabase())};
        std::pair<std::vector<unsigned char>, uint256> encrypted;
        const auto record{std::make_pair(DBKeys::PQ_VOTING_CRYPTED_KEY, public_key)};
        BOOST_REQUIRE(database->MakeBatch()->Read(record, encrypted));
        encrypted.first.front() ^= 1;
        encrypted.second = Hash(encrypted.first);
        BOOST_REQUIRE(database->MakeBatch()->Write(record, encrypted));
        CWallet corrupted(m_node.chain.get(), "", std::move(database));
        BOOST_REQUIRE_EQUAL(corrupted.LoadWallet(), DBErrors::LOAD_OK);
        BOOST_CHECK(!corrupted.Unlock(SecureString{"pq-wallet-test"}));
        BOOST_CHECK(corrupted.IsLocked());
    }
}

// SYSCOIN BEGIN: Independent PQ voting-key import validation and persistence.
BOOST_AUTO_TEST_CASE(pq_voting_keys_import_validation)
{
    PQKeyId first, second;
    std::string error;
    BOOST_REQUIRE(m_wallet.GenerateVotingKey(first, error));
    BOOST_REQUIRE(m_wallet.GenerateVotingKey(second, error));
    std::map<PQKeyId, CKeyingMaterial> keys;
    BOOST_REQUIRE(m_wallet.ExportVotingKeys(keys, error));
    BOOST_REQUIRE_EQUAL(keys.size(), 2U);

    CWallet imported(m_node.chain.get(), "", CreateMockableWalletDatabase());
    auto invalid_keys{keys};
    invalid_keys.begin()->second.pop_back();
    BOOST_CHECK(!imported.ImportVotingKeys(invalid_keys, error));
    BOOST_CHECK(!imported.HasVotingKey(first));
    BOOST_CHECK(!imported.HasVotingKey(second));
    BOOST_CHECK(!imported.IsWalletFlagSet(WALLET_FLAG_PQ_VOTING_KEYS));
    BOOST_CHECK(GetMockableDatabase(imported).m_records.empty());

    invalid_keys = keys;
    invalid_keys[first] = keys.at(second);
    BOOST_CHECK(!imported.ImportVotingKeys(invalid_keys, error));
    BOOST_CHECK(!imported.HasVotingKey(first));
    BOOST_CHECK(!imported.HasVotingKey(second));
    BOOST_CHECK(GetMockableDatabase(imported).m_records.empty());

    GetMockableDatabase(imported).m_pass = false;
    BOOST_CHECK(!imported.ImportVotingKeys(keys, error));
    BOOST_CHECK(!imported.IsWalletFlagSet(WALLET_FLAG_PQ_VOTING_KEYS));
    BOOST_CHECK(!imported.HasVotingKey(first));
    BOOST_CHECK(!imported.HasVotingKey(second));
    BOOST_CHECK(GetMockableDatabase(imported).m_records.empty());
    GetMockableDatabase(imported).m_pass = true;

    BOOST_REQUIRE(imported.ImportVotingKeys(keys, error));
    const auto records{GetMockableDatabase(imported).m_records};
    BOOST_REQUIRE(imported.ImportVotingKeys(keys, error));
    BOOST_CHECK(GetMockableDatabase(imported).m_records == records);
    BOOST_CHECK(imported.HasVotingKey(first));
    BOOST_CHECK(imported.HasVotingKey(second));

    for (const auto flag : {WALLET_FLAG_DISABLE_PRIVATE_KEYS, WALLET_FLAG_EXTERNAL_SIGNER}) {
        CWallet disabled(m_node.chain.get(), "", CreateMockableWalletDatabase());
        disabled.SetWalletFlag(flag);
        const auto records_before_empty_import{GetMockableDatabase(disabled).m_records};
        BOOST_CHECK(disabled.ImportVotingKeys({}, error));
        BOOST_CHECK(GetMockableDatabase(disabled).m_records == records_before_empty_import);
        BOOST_CHECK(!disabled.ImportVotingKeys(keys, error));
        BOOST_CHECK(!disabled.IsWalletFlagSet(WALLET_FLAG_PQ_VOTING_KEYS));
        BOOST_CHECK(!disabled.HasVotingKey(first));
    }
}
// SYSCOIN END: Independent PQ voting-key import validation and persistence.

// SYSCOIN: Owner keys use a separate store, compatibility flag and signing domains.
#ifdef USE_SQLITE
BOOST_AUTO_TEST_CASE(owner_import_rolls_back_key_and_openings_together)
{
    std::string error;
    PQKeyId master;
    BOOST_REQUIRE(m_wallet.GenerateOwnerKey(master, error));
    PQKeyExport portable;
    BOOST_REQUIRE(m_wallet.ExportPQKey(master, portable, error));
    const auto& initial{master};
    PreparedOwnerKey successor;
    BOOST_REQUIRE(m_wallet.PrepareOwnerKey(initial, GetRandHash(), 1, {}, successor, error));
    const DerivedOwnerAddress derived{successor.successor_commitment, successor.next_derivation};
    portable.initial_owner_opened = true;
    portable.derived_owner = derived;

    DatabaseOptions options;
    DatabaseStatus status;
    bilingual_str database_error;
    const auto db_path{m_path_root / "pq-owner-import"};
    auto db{MakeSQLiteDatabase(db_path, options, status, database_error)};
    BOOST_REQUIRE_MESSAGE(db, database_error.original);
    auto* conn{db->m_db};
    const auto fail_opening = [&](const PQKeyId& root) {
        CDataStream key{SER_DISK, CLIENT_VERSION};
        key << std::make_pair(DBKeys::PQ_OWNER_SUCCESSOR, root);
        const auto sql{"CREATE TEMP TRIGGER refuse_opening BEFORE INSERT ON main WHEN NEW.key=X'" +
                       HexStr(MakeUCharSpan(key)) + "' BEGIN SELECT RAISE(ABORT, 'refused owner disclosure'); END"};
        BOOST_REQUIRE_EQUAL(sqlite3_exec(conn, sql.c_str(), nullptr, nullptr, nullptr), SQLITE_OK);
    };
    {
        CWallet imported(m_node.chain.get(), "", std::move(db));
        fail_opening(initial);
        BOOST_CHECK(!imported.ImportPQKey(portable, error));
        BOOST_CHECK(!imported.HasOwnerKey(master));
        BOOST_CHECK(!imported.IsWalletFlagSet(WALLET_FLAG_PQ_OWNER_KEYS));
        BOOST_CHECK(!imported.HasIssuedOwnerCommitment(initial));
        BOOST_CHECK(!imported.GetOwnerDerivation(derived.root));
        const auto persisted{imported.GetDatabase().MakeBatch()};
        BOOST_CHECK(!persisted->Exists(std::make_pair(DBKeys::PQ_OWNER_KEY, master)));
        BOOST_CHECK(!persisted->Exists(std::make_pair(DBKeys::PQ_OWNER_SUCCESSOR, initial)));
        BOOST_CHECK(!persisted->Exists(std::make_pair(DBKeys::PQ_OWNER_SUCCESSOR, derived.root)));
        BOOST_CHECK(!persisted->Exists(DBKeys::FLAGS));
        BOOST_REQUIRE_EQUAL(sqlite3_exec(conn, "DROP TRIGGER refuse_opening", nullptr, nullptr, nullptr), SQLITE_OK);

        // An existing master still needs an atomic update of all new markers.
        BOOST_REQUIRE(imported.ImportOwnerKeys({{master, portable.secret}}, error));
        // The rows are written in root order. Fail the second so the first
        // opening has actually been written and must be rolled back.
        fail_opening(std::max(initial, derived.root));
        BOOST_CHECK(!imported.ImportPQKeys({}, {{master, portable.secret}}, error, {}, {master}, {{master, derived}}));
        BOOST_CHECK(imported.HasOwnerKey(master));
        BOOST_CHECK(!imported.HasIssuedOwnerCommitment(initial));
        BOOST_CHECK(!persisted->Exists(std::make_pair(DBKeys::PQ_OWNER_SUCCESSOR, initial)));
        BOOST_CHECK(!persisted->Exists(std::make_pair(DBKeys::PQ_OWNER_SUCCESSOR, derived.root)));
        BOOST_REQUIRE_EQUAL(sqlite3_exec(conn, "DROP TRIGGER refuse_opening", nullptr, nullptr, nullptr), SQLITE_OK);
        BOOST_REQUIRE(imported.ImportPQKey(portable, error));
        BOOST_REQUIRE(imported.ImportPQKey(portable, error));
    }
    CWallet reopened(m_node.chain.get(), "", MakeSQLiteDatabase(db_path, options, status, database_error));
    BOOST_REQUIRE_EQUAL(reopened.LoadWallet(), DBErrors::LOAD_OK);
    BOOST_CHECK(reopened.HasOwnerKey(master));
    BOOST_CHECK(reopened.HasIssuedOwnerCommitment(initial));
    BOOST_CHECK(reopened.GetOwnerDerivation(derived.root).has_value());
}
#endif

BOOST_FIXTURE_TEST_CASE(offline_owner_output_signature_is_journaled_before_release, ActivePQWalletSetup)
{
    PQKeyId owner;
    std::string error;
    BOOST_REQUIRE(m_wallet.GenerateOwnerKey(owner, error));
    const auto& root{owner};
    const auto script{CScript{} << OP_2 << ToByteVector(root)};
    BOOST_REQUIRE(!m_wallet.HasIssuedOwnerCommitment(root));
    const COutPoint prevout{GetRandHash(), 0};
    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(0, CScript{} << OP_RETURN);
    const std::map<COutPoint, Coin> coins{{prevout, Coin{CTxOut{COIN, script}, 1, false}}};
    std::map<int, bilingual_str> input_errors;
    auto& db{GetMockableDatabase(m_wallet)};
    db.m_pass = false;
    BOOST_CHECK(!m_wallet.SignTransaction(tx, coins, SIGHASH_DEFAULT, input_errors));
    BOOST_CHECK(tx.vin.front().scriptWitness.IsNull());
    BOOST_CHECK(!m_wallet.HasIssuedOwnerCommitment(root));
    db.m_pass = true;
    input_errors.clear();
    BOOST_REQUIRE(m_wallet.SignTransaction(tx, coins, SIGHASH_DEFAULT, input_errors));
    BOOST_REQUIRE(!tx.vin.front().scriptWitness.IsNull());
    BOOST_CHECK(m_wallet.HasIssuedOwnerCommitment(root));
    CWallet restored(m_node.chain.get(), "", DuplicateMockDatabase(m_wallet.GetDatabase()));
    BOOST_REQUIRE_EQUAL(restored.LoadWallet(), DBErrors::LOAD_OK);
    BOOST_CHECK(restored.HasIssuedOwnerCommitment(root));
}

BOOST_AUTO_TEST_CASE(pq_owner_keys_roles_and_domains)
{
    PQKeyId owner, voting, replacement;
    std::string error;
    BOOST_REQUIRE(m_wallet.GenerateOwnerKey(owner, error));
    BOOST_REQUIRE(m_wallet.GenerateVotingKey(voting, error));
    BOOST_CHECK(owner != voting);
    BOOST_CHECK(m_wallet.HasOwnerKey(owner));
    BOOST_CHECK(!m_wallet.HasOwnerKey(voting));
    BOOST_CHECK(!m_wallet.HasVotingKey(owner));
    BOOST_CHECK(m_wallet.IsWalletFlagSet(WALLET_FLAG_PQ_OWNER_KEYS));
    BOOST_CHECK((WALLET_FLAG_PQ_OWNER_KEYS >> 32) != 0);
    const uint256 digest{GetRandHash()};
    PreparedOwnerKey signer;
    BOOST_CHECK(!m_wallet.PrepareOwnerKey(voting, uint256{1}, 1, {}, signer, error));
    BOOST_REQUIRE(m_wallet.PrepareOwnerKey(owner, uint256{1}, 1, {}, signer, error));
    std::vector<unsigned char> signature;
    BOOST_CHECK(!m_wallet.SignShrincsOwner(signer, {}, false, signature, error));
    BOOST_REQUIRE(m_wallet.SignShrincsOwner(signer, digest, false, signature, error));
    BOOST_CHECK_EQUAL(signature.size(), 548U);
    BOOST_CHECK(shrincs_dev::VerifyOwner(signer.shrincs_opening, digest, signature));
    BOOST_CHECK(!shrincs_dev::VerifyOwner(signer.shrincs_opening, GetRandHash(), signature));
    BOOST_CHECK(!shrincs_dev::VerifyOwnerSpend(signer.shrincs_opening, digest, signature));
    BOOST_CHECK(!shrincs_dev::VerifyFundingVote(signer.shrincs_opening, digest, signature));
    PQStatelessSignature vote;
    BOOST_CHECK(!m_wallet.SignVotingAuthorization(owner, digest, vote, error));
    for (const auto flag : {WALLET_FLAG_DISABLE_PRIVATE_KEYS, WALLET_FLAG_EXTERNAL_SIGNER}) {
        CWallet disabled(m_node.chain.get(), "", CreateMockableWalletDatabase());
        disabled.SetWalletFlag(flag);
        BOOST_CHECK(!disabled.GenerateOwnerKey(replacement, error));
        BOOST_CHECK(!disabled.IsWalletFlagSet(WALLET_FLAG_PQ_OWNER_KEYS));
        BOOST_CHECK(replacement == PQKeyId{});
    }
}

BOOST_AUTO_TEST_CASE(pq_owner_reorg_retains_exposure_and_allows_fresh_transfer)
{
    std::string error;
    PQKeyId master, fresh;
    BOOST_REQUIRE(m_wallet.GenerateOwnerKey(master, error));
    BOOST_REQUIRE(m_wallet.GenerateOwnerKey(fresh, error));
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    const auto& initial{master};
    const uint256 pro_tx_hash{GetRandHash()};
    CWallet restored(m_node.chain.get(), "", DuplicateMockDatabase(m_wallet.GetDatabase()));
    BOOST_REQUIRE_EQUAL(restored.LoadWallet(), DBErrors::LOAD_OK);
    PreparedOwnerKey first, second;
    BOOST_REQUIRE(m_wallet.PrepareOwnerKey(initial, pro_tx_hash, 1, {}, first, error));
    BOOST_REQUIRE(m_wallet.RecordOwnerAuthorization(initial, first.successor_commitment, first, error));
    BOOST_REQUIRE(m_wallet.RecordOwnerAuthorization(initial, first.successor_commitment, first, error));
    BOOST_REQUIRE(m_wallet.PrepareOwnerKey(first.successor_commitment, pro_tx_hash, 2, first.successor_nonce, second, error));
    BOOST_REQUIRE(m_wallet.RecordOwnerAuthorization(first.successor_commitment, second.successor_commitment, second, error));

    CWallet reloaded(m_node.chain.get(), "", DuplicateMockDatabase(m_wallet.GetDatabase()));
    BOOST_REQUIRE_EQUAL(reloaded.LoadWallet(), DBErrors::LOAD_OK);
    BOOST_CHECK(!reloaded.RecordOwnerAuthorization(initial, first.successor_commitment, first, error));
    BOOST_CHECK(error.find("already used") != std::string::npos);
    BOOST_REQUIRE(reloaded.RecordOwnerAuthorization(initial, fresh, first, error));

    // This copy predates the orphaned first -> second rotation and has no local exposure history.
    PreparedOwnerKey replacement, recovered;
    BOOST_REQUIRE(restored.PrepareOwnerKey(initial, pro_tx_hash, 1, {}, replacement, error));
    BOOST_CHECK(replacement.shrincs_opening == first.shrincs_opening);
    BOOST_CHECK(!replacement.successor_nonce.IsNull() && replacement.successor_nonce != first.successor_nonce);
    BOOST_CHECK(replacement.successor_commitment != first.successor_commitment);
    BOOST_REQUIRE(restored.PrepareOwnerKey(replacement.successor_commitment, pro_tx_hash, 2,
                                         replacement.successor_nonce, recovered, error));
    BOOST_CHECK(llmq::pq::OwnerAuthorityCommitment(genesis, recovered.shrincs_opening) == replacement.successor_commitment);
    BOOST_CHECK(!restored.PrepareOwnerKey(replacement.successor_commitment, pro_tx_hash, 2,
                                        first.successor_nonce, recovered, error));
}

// Force the same stateless mode on the source and on the re-imported copy.
static bool SignRestoredOwner(CWallet& wallet, const PQKeyId& id, const uint256& digest, PQStatelessSignature& out, std::string& error)
{
    PQKeyExport key;
    PreparedOwnerKey signer;
    std::vector<unsigned char> signature;
    if (!wallet.ExportPQKey(id, key, error) ||
        !wallet.PrepareOwnerKey(id, uint256{1}, 1, {}, signer, error) ||
        !wallet.SignShrincsOwner(signer, digest, false, signature, error) ||
        signature.size() != out.size()) return false;
    std::copy(signature.begin(), signature.end(), out.begin());
    return true;
}

BOOST_AUTO_TEST_CASE(pq_owner_keys_encryption_reload)
{
    PQKeyId first, second;
    std::string error;
    BOOST_REQUIRE(m_wallet.GenerateOwnerKey(first, error));
    const auto plain_record{std::make_pair(DBKeys::PQ_OWNER_KEY, first)};
    const auto encrypted_record{std::make_pair(DBKeys::PQ_OWNER_CRYPTED_KEY, first)};
    BOOST_CHECK(m_wallet.GetDatabase().MakeBatch()->Exists(plain_record));
    const uint256 digest{GetRandHash()};
    PQStatelessSignature original, restored;
    BOOST_REQUIRE(SignRestoredOwner(m_wallet, first, digest, original, error));
    BOOST_REQUIRE(m_wallet.EncryptWallet(SecureString{"pq-owner-test"}));
    BOOST_CHECK(m_wallet.IsLocked());
    BOOST_CHECK(!m_wallet.GetDatabase().MakeBatch()->Exists(plain_record));
    BOOST_CHECK(m_wallet.GetDatabase().MakeBatch()->Exists(encrypted_record));
    BOOST_CHECK(!SignRestoredOwner(m_wallet, first, digest, restored, error));
    BOOST_CHECK(!m_wallet.GenerateOwnerKey(second, error));
    std::map<PQKeyId, CKeyingMaterial> exported;
    BOOST_CHECK(!m_wallet.ExportOwnerKeys(exported, error));
    BOOST_CHECK(!m_wallet.Unlock(SecureString{"wrong-passphrase"}));
    BOOST_REQUIRE(m_wallet.Unlock(SecureString{"pq-owner-test"}));
    BOOST_REQUIRE(m_wallet.GenerateOwnerKey(second, error));
    BOOST_REQUIRE(m_wallet.ExportOwnerKeys(exported, error));
    BOOST_REQUIRE_EQUAL(exported.size(), 2U);
    BOOST_REQUIRE(m_wallet.ChangeWalletPassphrase(SecureString{"pq-owner-test"}, SecureString{"pq-owner-new"}));
    CWallet reloaded(m_node.chain.get(), "", DuplicateMockDatabase(m_wallet.GetDatabase()));
    BOOST_REQUIRE_EQUAL(reloaded.LoadWallet(), DBErrors::LOAD_OK);
    BOOST_CHECK(reloaded.IsLocked());
    BOOST_CHECK(reloaded.HasOwnerKey(first));
    BOOST_CHECK(reloaded.HasOwnerKey(second));
    BOOST_CHECK(!reloaded.HasVotingKey(first));
    BOOST_CHECK(!reloaded.Unlock(SecureString{"pq-owner-test"}));
    BOOST_REQUIRE(reloaded.Unlock(SecureString{"pq-owner-new"}));
    BOOST_REQUIRE(SignRestoredOwner(reloaded, first, digest, restored, error));
    BOOST_CHECK(original == restored);
}

BOOST_AUTO_TEST_CASE(pq_owner_keys_reject_corruption)
{
    PQKeyId public_key;
    std::string error;
    BOOST_REQUIRE(m_wallet.GenerateOwnerKey(public_key, error));
    {
        auto database{DuplicateMockDatabase(m_wallet.GetDatabase())};
        // A wallet understanding voting keys alone must not silently load owner secrets.
        BOOST_REQUIRE(database->MakeBatch()->Write(DBKeys::FLAGS, uint64_t{WALLET_FLAG_PQ_VOTING_KEYS}));
        CWallet corrupted(m_node.chain.get(), "", std::move(database));
        BOOST_CHECK_EQUAL(corrupted.LoadWallet(), DBErrors::CORRUPT);
    }
    {
        auto database{DuplicateMockDatabase(m_wallet.GetDatabase())};
        BOOST_REQUIRE(database->MakeBatch()->Write(std::make_pair(DBKeys::PQ_OWNER_KEY, public_key),
                                                 CKeyingMaterial(PQ_MASTER_BYTES, 0)));
        CWallet corrupted(m_node.chain.get(), "", std::move(database));
        BOOST_CHECK_EQUAL(corrupted.LoadWallet(), DBErrors::CORRUPT);
    }
    BOOST_REQUIRE(m_wallet.EncryptWallet(SecureString{"pq-owner-test"}));
    for (const bool repair_checksum : {false, true}) {
        auto database{DuplicateMockDatabase(m_wallet.GetDatabase())};
        std::pair<std::vector<unsigned char>, uint256> encrypted;
        const auto record{std::make_pair(DBKeys::PQ_OWNER_CRYPTED_KEY, public_key)};
        BOOST_REQUIRE(database->MakeBatch()->Read(record, encrypted));
        encrypted.first.front() ^= 1;
        if (repair_checksum) encrypted.second = Hash(encrypted.first);
        BOOST_REQUIRE(database->MakeBatch()->Write(record, encrypted));
        CWallet corrupted(m_node.chain.get(), "", std::move(database));
        if (repair_checksum) {
            BOOST_REQUIRE_EQUAL(corrupted.LoadWallet(), DBErrors::LOAD_OK);
            BOOST_CHECK(!corrupted.Unlock(SecureString{"pq-owner-test"}));
            BOOST_CHECK(corrupted.IsLocked());
        } else {
            BOOST_CHECK_EQUAL(corrupted.LoadWallet(), DBErrors::CORRUPT);
        }
    }
}

BOOST_AUTO_TEST_CASE(pq_owner_and_voting_import_is_atomic)
{
    PQKeyId owner, voting;
    std::string error;
    BOOST_REQUIRE(m_wallet.GenerateOwnerKey(owner, error));
    BOOST_REQUIRE(m_wallet.GenerateVotingKey(voting, error));
    std::map<PQKeyId, CKeyingMaterial> owners, voters;
    BOOST_REQUIRE(m_wallet.ExportOwnerKeys(owners, error));
    BOOST_REQUIRE(m_wallet.ExportVotingKeys(voters, error));
    CWallet imported(m_node.chain.get(), "", CreateMockableWalletDatabase());
    auto invalid{owners};
    invalid.begin()->second.pop_back();
    BOOST_CHECK(!imported.ImportPQKeys(voters, invalid, error));
    BOOST_CHECK(!imported.HasVotingKey(voting));
    BOOST_CHECK(!imported.HasOwnerKey(owner));
    BOOST_CHECK(GetMockableDatabase(imported).m_records.empty());
    BOOST_CHECK(!imported.IsWalletFlagSet(WALLET_FLAG_PQ_OWNER_KEYS | WALLET_FLAG_PQ_VOTING_KEYS));

    class CommitFailureBatch final : public MockableBatch {
        MockableData& m_records;
        MockableData m_before;
    public:
        explicit CommitFailureBatch(MockableData& records) : MockableBatch(records, true), m_records(records) {}
        bool TxnBegin() override { m_before = m_records; return true; }
        bool TxnCommit() override { return false; }
        bool TxnAbort() override { m_records = m_before; return true; }
    };
    class CommitFailureDatabase final : public MockableDatabase {
    public:
        std::unique_ptr<DatabaseBatch> MakeBatch(bool flush_on_close = true) override
        {
            return std::make_unique<CommitFailureBatch>(m_records);
        }
    };
    CWallet failed(m_node.chain.get(), "", std::make_unique<CommitFailureDatabase>());
    BOOST_CHECK(!failed.ImportPQKeys(voters, owners, error));
    BOOST_CHECK(!failed.HasOwnerKey(owner));
    BOOST_CHECK(!failed.HasVotingKey(voting));
    BOOST_CHECK(!failed.IsWalletFlagSet(WALLET_FLAG_PQ_OWNER_KEYS | WALLET_FLAG_PQ_VOTING_KEYS));
    BOOST_CHECK(GetMockableDatabase(failed).m_records.empty());
    const PQKeyExport both_roles{owner, owners.at(owner),
        static_cast<uint8_t>(static_cast<uint8_t>(PQKeyRole::VOTING) | static_cast<uint8_t>(PQKeyRole::OWNER))};
    BOOST_CHECK(!failed.ImportPQKey(both_roles, error));
    BOOST_CHECK(failed.ListPQKeys().empty());
    BOOST_CHECK(GetMockableDatabase(failed).m_records.empty());
    PQKeyId failed_generated;
    BOOST_CHECK(!failed.GenerateOwnerKey(failed_generated, error));
    BOOST_CHECK(failed_generated == PQKeyId{});
    BOOST_CHECK(GetMockableDatabase(failed).m_records.empty());

    BOOST_REQUIRE(imported.ImportPQKeys(voters, owners, error));
    const auto records{GetMockableDatabase(imported).m_records};
    BOOST_REQUIRE(imported.ImportOwnerKeys(owners, error));
    BOOST_CHECK(GetMockableDatabase(imported).m_records == records);
    BOOST_CHECK(imported.HasOwnerKey(owner));
    BOOST_CHECK(imported.HasVotingKey(voting));
    BOOST_CHECK(!imported.HasOwnerKey(voting));
    BOOST_CHECK(!imported.HasVotingKey(owner));
    BOOST_CHECK(!imported.ImportOwnerKeys(invalid, error));
    BOOST_CHECK(GetMockableDatabase(imported).m_records == records);
}

BOOST_AUTO_TEST_CASE(pq_key_management_listing_and_selective_export)
{
    constexpr uint8_t VOTING{static_cast<uint8_t>(PQKeyRole::VOTING)};
    constexpr uint8_t OWNER{static_cast<uint8_t>(PQKeyRole::OWNER)};
    PQKeyId voting, owner;
    std::string error;
    BOOST_CHECK(m_wallet.ListPQKeys().empty());
    BOOST_REQUIRE(m_wallet.GenerateVotingKey(voting, error));
    BOOST_REQUIRE(m_wallet.GenerateOwnerKey(owner, error));
    const auto listed_roles = [](const CWallet& wallet) {
        std::map<PQKeyId, uint8_t> result;
        for (const auto& key : wallet.ListPQKeys()) BOOST_CHECK(result.emplace(key.public_key, key.roles).second);
        return result;
    };
    // These keys have never been registered on-chain; enumeration is local.
    const std::map<PQKeyId, uint8_t> expected{{voting, VOTING}, {owner, OWNER}};
    BOOST_CHECK(listed_roles(m_wallet) == expected);
    PQKeyExport selected;
    BOOST_REQUIRE(m_wallet.ExportPQKey(voting, selected, error));
    BOOST_CHECK(selected.public_key == voting);
    BOOST_CHECK_EQUAL(selected.roles, VOTING);
    BOOST_REQUIRE_EQUAL(selected.secret.size(), PQ_MASTER_BYTES);
    const auto voting_secret{selected.secret};
    BOOST_REQUIRE(m_wallet.ExportPQKey(selected.public_key, selected, error));
    BOOST_CHECK(selected.public_key == voting); // Input/output alias is safe.
    BOOST_CHECK(!m_wallet.ExportPQKey({}, selected, error));
    BOOST_CHECK(selected.public_key == PQKeyId{});
    BOOST_CHECK(selected.secret.empty());
    BOOST_CHECK_EQUAL(selected.roles, 0);

    // Each key has one purpose even across backup and restore.
    BOOST_CHECK(!m_wallet.ImportPQKey({voting, voting_secret, OWNER}, error));
    BOOST_CHECK(listed_roles(m_wallet) == expected);
    BOOST_REQUIRE(m_wallet.ExportPQKey(voting, selected, error));
    BOOST_CHECK_EQUAL(selected.roles, VOTING);
    BOOST_CHECK(selected.secret == voting_secret);
    std::map<PQKeyId, CKeyingMaterial> voters, owners;
    BOOST_REQUIRE(m_wallet.ExportPQKeys(voters, owners, error));
    BOOST_REQUIRE_EQUAL(voters.size(), 1U);
    BOOST_REQUIRE_EQUAL(owners.size(), 1U);

    BOOST_REQUIRE(m_wallet.EncryptWallet(SecureString{"pq-unified-test"}));
    BOOST_CHECK(listed_roles(m_wallet) == expected);
    BOOST_CHECK(!m_wallet.ExportPQKey(voting, selected, error));
    BOOST_CHECK(selected.secret.empty());
    BOOST_CHECK_EQUAL(selected.roles, 0);
    BOOST_CHECK(!m_wallet.ExportPQKeys(voters, owners, error));
    BOOST_CHECK(voters.empty());
    BOOST_CHECK(owners.empty());
    BOOST_CHECK(!m_wallet.ImportPQKey({voting, voting_secret, OWNER}, error));
    CWallet restored(m_node.chain.get(), "", DuplicateMockDatabase(m_wallet.GetDatabase()));
    BOOST_REQUIRE_EQUAL(restored.LoadWallet(), DBErrors::LOAD_OK);
    BOOST_CHECK(restored.IsLocked());
    BOOST_CHECK(listed_roles(restored) == expected);
    BOOST_REQUIRE(restored.Unlock(SecureString{"pq-unified-test"}));
    BOOST_REQUIRE(restored.ExportPQKey(voting, selected, error));
    BOOST_CHECK_EQUAL(selected.roles, VOTING);
    BOOST_CHECK(selected.secret == voting_secret);
}

BOOST_AUTO_TEST_CASE(pq_key_management_import_conflicts_are_atomic)
{
    constexpr uint8_t VOTING{static_cast<uint8_t>(PQKeyRole::VOTING)};
    constexpr uint8_t OWNER{static_cast<uint8_t>(PQKeyRole::OWNER)};
    PQKeyId public_key;
    std::string error;
    BOOST_REQUIRE(m_wallet.GenerateVotingKey(public_key, error));
    PQKeyExport original;
    BOOST_REQUIRE(m_wallet.ExportPQKey(public_key, original, error));
    CWallet imported(m_node.chain.get(), "", CreateMockableWalletDatabase());
    for (const uint8_t roles : {uint8_t{0}, uint8_t{3}, uint8_t{255}}) {
        auto invalid{original};
        invalid.roles = roles;
        BOOST_CHECK(!imported.ImportPQKey(invalid, error));
    }
    auto malformed{original};
    malformed.secret.pop_back();
    BOOST_CHECK(!imported.ImportPQKey(malformed, error));
    malformed = original;
    malformed.public_key = {};
    BOOST_CHECK(!imported.ImportPQKey(malformed, error));
    BOOST_CHECK(imported.ListPQKeys().empty());
    BOOST_CHECK(GetMockableDatabase(imported).m_records.empty());

    auto conflicting{original};
    conflicting.secret[0] ^= 1;
    BOOST_CHECK(!imported.ImportPQKeys({{public_key, original.secret}}, {{public_key, conflicting.secret}}, error));
    BOOST_CHECK(imported.ListPQKeys().empty());

    for (const bool encrypted : {false, true}) {
        CWallet target(m_node.chain.get(), "", CreateMockableWalletDatabase());
        BOOST_REQUIRE(target.ImportPQKey(original, error));
        if (encrypted) {
            BOOST_REQUIRE(target.EncryptWallet(SecureString{"pq-conflict-test"}));
            BOOST_REQUIRE(target.Unlock(SecureString{"pq-conflict-test"}));
        }
        const auto before{GetMockableDatabase(target).m_records};
        conflicting.roles = VOTING;
        BOOST_CHECK(!target.ImportPQKey(conflicting, error));
        conflicting.roles = OWNER;
        BOOST_CHECK(!target.ImportPQKey(conflicting, error));
        BOOST_CHECK(!target.HasOwnerKey(public_key));
        BOOST_CHECK(GetMockableDatabase(target).m_records == before);
        BOOST_REQUIRE(target.ImportPQKey(original, error));
        BOOST_CHECK(GetMockableDatabase(target).m_records == before);
        auto both{original};
        both.roles = VOTING | OWNER;
        BOOST_CHECK(!target.ImportPQKey(both, error));
        PQKeyExport exported;
        BOOST_REQUIRE(target.ExportPQKey(public_key, exported, error));
        BOOST_CHECK_EQUAL(exported.roles, VOTING);
        BOOST_CHECK(exported.secret == original.secret);
    }
    for (const auto flag : {WALLET_FLAG_DISABLE_PRIVATE_KEYS, WALLET_FLAG_EXTERNAL_SIGNER}) {
        CWallet disabled(m_node.chain.get(), "", CreateMockableWalletDatabase());
        disabled.SetWalletFlag(flag);
        const auto before{GetMockableDatabase(disabled).m_records};
        BOOST_CHECK(!disabled.ImportPQKey(original, error));
        BOOST_CHECK(disabled.ListPQKeys().empty());
        BOOST_CHECK(GetMockableDatabase(disabled).m_records == before);
    }
}

BOOST_AUTO_TEST_CASE(pq_key_management_legacy_and_descriptor_storage)
{
    PQKeyId public_key;
    std::string error;
    BOOST_REQUIRE(m_wallet.GenerateOwnerKey(public_key, error));
    PQKeyExport original;
    BOOST_REQUIRE(m_wallet.ExportPQKey(public_key, original, error));
    for (const bool descriptors : {false, true}) {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        if (descriptors) {
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
        } else {
            WITH_LOCK(wallet.cs_wallet, wallet.SetupLegacyScriptPubKeyMan());
        }
        BOOST_REQUIRE(wallet.ImportPQKey(original, error));
        BOOST_CHECK(!wallet.HasVotingKey(public_key));
        BOOST_CHECK(wallet.HasOwnerKey(public_key));
        CWallet reloaded(m_node.chain.get(), "", DuplicateMockDatabase(wallet.GetDatabase()));
        BOOST_REQUIRE_EQUAL(reloaded.LoadWallet(), DBErrors::LOAD_OK);
        BOOST_CHECK_EQUAL(reloaded.IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS), descriptors);
        const auto listed{reloaded.ListPQKeys()};
        BOOST_REQUIRE_EQUAL(listed.size(), 1U);
        BOOST_CHECK(listed[0].public_key == public_key);
        BOOST_CHECK_EQUAL(listed[0].roles, original.roles);
        PQKeyExport exported;
        BOOST_REQUIRE(reloaded.ExportPQKey(public_key, exported, error));
        BOOST_CHECK(exported.secret == original.secret);
        BOOST_CHECK_EQUAL(exported.roles, original.roles);
    }
}

static CMutableTransaction TestSimpleSpend(const CTransaction& from, uint32_t index, const CKey& key, const CScript& pubkey)
{
    CMutableTransaction mtx;
    mtx.vout.emplace_back(from.vout[index].nValue - DEFAULT_TRANSACTION_MAXFEE, pubkey);
    mtx.vin.push_back({CTxIn{from.GetHash(), index}});
    FillableSigningProvider keystore;
    keystore.AddKey(key);
    std::map<COutPoint, Coin> coins;
    coins[mtx.vin[0].prevout].out = from.vout[index];
    std::map<int, bilingual_str> input_errors;
    BOOST_CHECK(SignTransaction(mtx, &keystore, coins, SIGHASH_ALL, input_errors));
    return mtx;
}

static void AddKey(CWallet& wallet, const CKey& key)
{
    LOCK(wallet.cs_wallet);
    FlatSigningProvider provider;
    std::string error;
    std::unique_ptr<Descriptor> desc = Parse("combo(" + EncodeSecret(key) + ")", provider, error, /* require_checksum=*/ false);
    assert(desc);
    WalletDescriptor w_desc(std::move(desc), 0, 0, 1, 1);
    if (!wallet.AddWalletDescriptor(w_desc, provider, "", false)) assert(false);
}

BOOST_FIXTURE_TEST_CASE(p2mr_mixed_sighash, ActivePQWalletSetup)
{
    WITH_LOCK(m_wallet.cs_wallet, m_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS));
    CKey key;
    key.MakeNewKey(true);
    AddKey(m_wallet, key);
    PQKeyId payment;
    std::string error;
    BOOST_REQUIRE(m_wallet.GeneratePaymentKey(payment, error));
    CMutableTransaction funding;
    funding.vin.emplace_back(uint256::ONEV, 0);
    funding.vout.emplace_back(COIN, GetScriptForDestination(WitnessV0KeyHash{key.GetPubKey()}));
    funding.vout.emplace_back(COIN, CScript{} << OP_2 << ToByteVector(payment));
    const auto prev{MakeTransactionRef(funding)};
    CMutableTransaction tx;
    tx.vin.emplace_back(prev->GetHash(), 0);
    tx.vout.emplace_back(COIN - 1000, CScript{} << OP_TRUE);
    bool complete{false};
    const auto sign = [&](PartiallySignedTransaction& psbt) {
        for (auto& input : psbt.inputs) input.non_witness_utxo = prev;
        psbt.inputs[0].sighash_type = SIGHASH_ALL;
        return m_wallet.FillPSBT(psbt, complete, SIGHASH_DEFAULT, true, false, nullptr, false);
    };
    PartiallySignedTransaction ordinary{tx};
    BOOST_CHECK(sign(ordinary) == TransactionError::SIGHASH_MISMATCH);

    CMutableTransaction offline{tx};
    offline.vin.emplace_back(uint256::ONEV, 3);
    PartiallySignedTransaction partial{offline};
    partial.inputs[0].non_witness_utxo = prev;
    partial.inputs[1].sighash_type = SIGHASH_DEFAULT;
    BOOST_REQUIRE(m_wallet.FillPSBT(partial, complete, SIGHASH_DEFAULT, true, false, nullptr, false) == TransactionError::OK);
    BOOST_CHECK(!complete && partial.inputs[1].partial_sigs.empty());
    BOOST_REQUIRE_EQUAL(partial.inputs[0].partial_sigs.size(), 1U);
    const auto& partial_sig{partial.inputs[0].partial_sigs.begin()->second.second};
    BOOST_CHECK(!partial_sig.empty() && partial_sig.back() == SIGHASH_ALL);

    tx.vin.emplace_back(prev->GetHash(), 1);
    PartiallySignedTransaction mixed{tx};
    BOOST_REQUIRE(sign(mixed) == TransactionError::OK);
    BOOST_CHECK(!complete && mixed.inputs[1].HasP2MRPartialWitness());
    BOOST_REQUIRE_EQUAL(mixed.inputs[0].partial_sigs.size(), 1U);
    const auto& sig{mixed.inputs[0].partial_sigs.begin()->second.second};
    BOOST_CHECK(!sig.empty() && sig.back() == SIGHASH_ALL);
    CMutableTransaction extracted;
    BOOST_CHECK(FinalizeAndExtractPSBT(mixed, extracted, m_wallet.ExtraPaymentVerificationFlags()));
}

BOOST_FIXTURE_TEST_CASE(p2mr_asset_psbt, ActivePQWalletSetup)
{
    PQKeyId payment;
    std::string error;
    BOOST_REQUIRE(m_wallet.GeneratePaymentKey(payment, error));
    CAssetAllocation allocation;
    allocation.voutAssets.emplace_back(1, std::vector<CAssetOutValue>{{0, 1}});
    std::vector<unsigned char> data;
    allocation.SerializeData(data);
    CMutableTransaction funding;
    funding.nVersion = SYSCOIN_TX_VERSION_ALLOCATION_SEND;
    funding.vin.emplace_back(uint256::ONEV, 0);
    funding.vout.emplace_back(COIN, CScript{} << OP_2 << ToByteVector(payment));
    funding.vout.emplace_back(0, CScript{} << OP_RETURN << data);
    funding.LoadAssets();
    const auto parent{MakeTransactionRef(funding)};
    const auto& coin{parent->vout[0]};
    BOOST_REQUIRE(!coin.assetInfo.IsNull());
    {
        LOCK(m_wallet.cs_wallet);
        BOOST_REQUIRE(m_wallet.AddToWallet(parent, TxStateInactive{}));
    }

    CMutableTransaction spend{funding};
    spend.vin[0].prevout = COutPoint{parent->GetHash(), 0};
    spend.vout[0].nValue -= 1000;
    PartiallySignedTransaction proposal{spend};
    proposal.inputs[0].witness_utxo = CTxOut{coin.nValue, coin.scriptPubKey};
    bool complete{false};
    const auto sign = [&](PartiallySignedTransaction& psbt, bool finalize) {
        return m_wallet.FillPSBT(psbt, complete, SIGHASH_DEFAULT, true, false, nullptr, finalize);
    };
    for (const auto& wrong : {CTxOut{coin.nValue + 1, coin.scriptPubKey}, CTxOut{coin.nValue, CScript{OP_TRUE}},
                              CTxOut{coin.nValue, coin.scriptPubKey, CAssetCoinInfo{1, 2}}}) {
        auto invalid{proposal};
        invalid.inputs[0].witness_utxo = wrong;
        BOOST_CHECK(sign(invalid, true) == TransactionError::INVALID_PSBT);
        BOOST_CHECK(!PSBTInputSigned(invalid.inputs[0]));
    }
    auto direct{proposal};
    BOOST_REQUIRE(sign(direct, true) == TransactionError::OK && complete);
    BOOST_REQUIRE(sign(proposal, false) == TransactionError::OK && !complete);
    BOOST_REQUIRE(proposal.inputs[0].HasP2MRPartialWitness());
    CDataStream wire{SER_NETWORK, PROTOCOL_VERSION};
    wire << proposal;
    PartiallySignedTransaction decoded;
    wire >> decoded;
    BOOST_CHECK(decoded.inputs[0].witness_utxo.assetInfo.IsNull());
    decoded.inputs[0].non_witness_utxo = parent;
    CMutableTransaction result;
    BOOST_REQUIRE(FinalizeAndExtractPSBT(decoded, result, m_wallet.ExtraPaymentVerificationFlags()));
    BOOST_CHECK(result.GetHash() == spend.GetHash());
}

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions, TestChain100Setup)
{
    // Cap last block file size, and mine new block in a new block file.
    CBlockIndex* oldTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());
    WITH_LOCK(::cs_main, m_node.chainman->m_blockman.GetBlockFileInfo(oldTip->GetBlockPos().nFile)->nSize = MAX_BLOCKFILE_SIZE);
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    CBlockIndex* newTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());

    // Verify ScanForWalletTransactions fails to read an unknown start block.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/{}, /*start_height=*/0, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 0);
    }

    // Verify ScanForWalletTransactions picks up transactions in both the old
    // and new block files.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        std::chrono::steady_clock::time_point fake_time;
        reserver.setNow([&] { fake_time += 60s; return fake_time; });
        reserver.reserve();

        {
            CBlockLocator locator;
            BOOST_CHECK(!WalletBatch{wallet.GetDatabase()}.ReadBestBlock(locator));
            BOOST_CHECK(locator.IsNull());
        }

        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/true);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::SUCCESS);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK_EQUAL(result.last_scanned_block, newTip->GetBlockHash());
        BOOST_CHECK_EQUAL(*result.last_scanned_height, newTip->nHeight);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 100 * COIN);

        {
            CBlockLocator locator;
            BOOST_CHECK(WalletBatch{wallet.GetDatabase()}.ReadBestBlock(locator));
            BOOST_CHECK(!locator.IsNull());
        }
    }

    // Prune the older block file.
    int file_number;
    {
        LOCK(cs_main);
        file_number = oldTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify ScanForWalletTransactions only picks transactions in the new block
    // file.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, oldTip->GetBlockHash());
        BOOST_CHECK_EQUAL(result.last_scanned_block, newTip->GetBlockHash());
        BOOST_CHECK_EQUAL(*result.last_scanned_height, newTip->nHeight);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 50 * COIN);
    }

    // Prune the remaining block file.
    {
        LOCK(cs_main);
        file_number = newTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify ScanForWalletTransactions scans no blocks.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, newTip->GetBlockHash());
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 0);
    }
}

BOOST_FIXTURE_TEST_CASE(importmulti_rescan, TestChain100Setup)
{
    // Cap last block file size, and mine new block in a new block file.
    CBlockIndex* oldTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());
    WITH_LOCK(::cs_main, m_node.chainman->m_blockman.GetBlockFileInfo(oldTip->GetBlockPos().nFile)->nSize = MAX_BLOCKFILE_SIZE);
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    CBlockIndex* newTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());

    // Prune the older block file.
    int file_number;
    {
        LOCK(cs_main);
        file_number = oldTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify importmulti RPC returns failure for a key whose creation time is
    // before the missing block, and success for a key whose creation time is
    // after.
    {
        const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
        wallet->SetupLegacyScriptPubKeyMan();
        WITH_LOCK(wallet->cs_wallet, wallet->SetLastBlockProcessed(newTip->nHeight, newTip->GetBlockHash()));
        WalletContext context;
        context.args = &m_args;
        AddWallet(context, wallet);
        UniValue keys;
        keys.setArray();
        UniValue key;
        key.setObject();
        key.pushKV("scriptPubKey", HexStr(GetScriptForRawPubKey(coinbaseKey.GetPubKey())));
        key.pushKV("timestamp", 0);
        key.pushKV("internal", UniValue(true));
        keys.push_back(key);
        key.clear();
        key.setObject();
        CKey futureKey;
        futureKey.MakeNewKey(true);
        key.pushKV("scriptPubKey", HexStr(GetScriptForRawPubKey(futureKey.GetPubKey())));
        key.pushKV("timestamp", newTip->GetBlockTimeMax() + TIMESTAMP_WINDOW + 1);
        key.pushKV("internal", UniValue(true));
        keys.push_back(key);
        node::JSONRPCRequest request;
        request.context = &context;
        request.params.setArray();
        request.params.push_back(keys);

        UniValue response = importmulti().HandleRequest(request);
        BOOST_CHECK_EQUAL(response.write(),
            strprintf("[{\"success\":false,\"error\":{\"code\":-1,\"message\":\"Rescan failed for key with creation "
                      "timestamp %d. There was an error reading a block from time %d, which is after or within %d "
                      "seconds of key creation, and could contain transactions pertaining to the key. As a result, "
                      "transactions and coins using this key may not appear in the wallet. This error could be caused "
                      "by pruning or data corruption (see syscoind log for details) and could be dealt with by "
                      "downloading and rescanning the relevant blocks (see -reindex option and rescanblockchain "
                      "RPC).\"}},{\"success\":true}]",
                              0, oldTip->GetBlockTimeMax(), TIMESTAMP_WINDOW));
        RemoveWallet(context, wallet, /* load_on_start= */ std::nullopt);
    }
}

// Verify importwallet RPC starts rescan at earliest block with timestamp
// greater or equal than key birthday. Previously there was a bug where
// importwallet RPC would start the scan at the latest block with timestamp less
// than or equal to key birthday.
BOOST_FIXTURE_TEST_CASE(importwallet_rescan, TestChain100Setup)
{
    // Create two blocks with same timestamp to verify that importwallet rescan
    // will pick up both blocks, not just the first.
    const int64_t BLOCK_TIME = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip()->GetBlockTimeMax() + 5);
    SetMockTime(BLOCK_TIME);
    m_coinbase_txns.emplace_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    m_coinbase_txns.emplace_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);

    // Set key birthday to block time increased by the timestamp window, so
    // rescan will start at the block time.
    const int64_t KEY_TIME = BLOCK_TIME + TIMESTAMP_WINDOW;
    SetMockTime(KEY_TIME);
    m_coinbase_txns.emplace_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);

    std::string backup_file = fs::PathToString(m_args.GetDataDirNet() / "wallet.backup");

    // Import key into wallet and call dumpwallet to create backup file.
    {
        WalletContext context;
        context.args = &m_args;
        const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            auto spk_man = wallet->GetOrCreateLegacyScriptPubKeyMan();
            LOCK2(wallet->cs_wallet, spk_man->cs_KeyStore);
            spk_man->mapKeyMetadata[coinbaseKey.GetPubKey().GetID()].nCreateTime = KEY_TIME;
            spk_man->AddKeyPubKey(coinbaseKey, coinbaseKey.GetPubKey());

            AddWallet(context, wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet->SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        node::JSONRPCRequest request;
        request.context = &context;
        request.params.setArray();
        request.params.push_back(backup_file);

        wallet::dumpwallet().HandleRequest(request);
        RemoveWallet(context, wallet, /* load_on_start= */ std::nullopt);
    }

    // Call importwallet RPC and verify all blocks with timestamps >= BLOCK_TIME
    // were scanned, and no prior blocks were scanned.
    {
        const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
        LOCK(wallet->cs_wallet);
        wallet->SetupLegacyScriptPubKeyMan();

        WalletContext context;
        context.args = &m_args;
        node::JSONRPCRequest request;
        request.context = &context;
        request.params.setArray();
        request.params.push_back(backup_file);
        AddWallet(context, wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        wallet->SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        wallet::importwallet().HandleRequest(request);
        RemoveWallet(context, wallet, /* load_on_start= */ std::nullopt);

        BOOST_CHECK_EQUAL(wallet->mapWallet.size(), 3U);
        BOOST_CHECK_EQUAL(m_coinbase_txns.size(), 103U);
        for (size_t i = 0; i < m_coinbase_txns.size(); ++i) {
            bool found = wallet->GetWalletTx(m_coinbase_txns[i]->GetHash());
            bool expected = i >= 100;
            BOOST_CHECK_EQUAL(found, expected);
        }
    }
}

// SYSCOIN BEGIN: Legacy RPC dumps must preserve independent PQ voting keys.
BOOST_FIXTURE_TEST_CASE(pq_voting_keys_dumpwallet_roundtrip, TestChain100Setup)
{
    const auto make_wallet = [&] {
        auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet->cs_wallet);
            wallet->SetupLegacyScriptPubKeyMan();
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet->SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        return wallet;
    };
    const auto call_rpc = [&](const std::shared_ptr<CWallet>& wallet, RPCHelpMan&& rpc, const std::string& filename) {
        WalletContext context;
        context.args = &m_args;
        AddWallet(context, wallet);
        node::JSONRPCRequest request;
        request.context = &context;
        request.params.setArray();
        request.params.push_back(filename);
        try {
            auto result = rpc.HandleRequest(request);
            RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
            return result;
        } catch (...) {
            RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
            throw;
        }
    };

    const std::string backup_file{fs::PathToString(m_args.GetDataDirNet() / "pq-voting-wallet.dump")};
    // Legacy labels may exceed the locked allocator's 256 KiB allocation limit.
    const std::string long_label(300 * 1024, 'x');
    const auto spending_address{PKHash(coinbaseKey.GetPubKey())};
    const SecureString passphrase{"pq-voting-dump-test"};
    const uint256 digest{GetRandHash()};
    PQKeyId first, second, first_owner, second_owner;
    std::string error;
    auto source{make_wallet()};
    {
        auto spk_man = source->GetLegacyScriptPubKeyMan();
        LOCK2(source->cs_wallet, spk_man->cs_KeyStore);
        spk_man->mapKeyMetadata[coinbaseKey.GetPubKey().GetID()].nCreateTime = GetTime();
        BOOST_REQUIRE(spk_man->AddKeyPubKey(coinbaseKey, coinbaseKey.GetPubKey()));
        BOOST_REQUIRE(source->SetAddressBook(spending_address, long_label, AddressPurpose::RECEIVE));
    }
    BOOST_REQUIRE(source->GenerateVotingKey(first, error));
    BOOST_REQUIRE(source->GenerateOwnerKey(first_owner, error));
    BOOST_REQUIRE(source->EncryptWallet(passphrase));
    BOOST_CHECK_THROW(call_rpc(source, wallet::dumpwallet(), backup_file), UniValue);
    BOOST_CHECK(!fs::exists(fs::PathFromString(backup_file)));
    std::map<PQKeyId, CKeyingMaterial> exported_keys, exported_owners;
    BOOST_CHECK(!source->ExportVotingKeys(exported_keys, error));
    BOOST_CHECK(!source->ExportOwnerKeys(exported_owners, error));
    BOOST_REQUIRE(source->Unlock(passphrase));
    BOOST_REQUIRE(source->GenerateVotingKey(second, error));
    BOOST_REQUIRE(source->GenerateOwnerKey(second_owner, error));
    BOOST_REQUIRE(source->ExportOwnerKeys(exported_owners, error));
    BOOST_REQUIRE(source->ExportVotingKeys(exported_keys, error));
    std::map<PQKeyId, PQStatelessSignature> original_signatures;
    for (const auto& public_key : {first, second}) {
        auto& signature = original_signatures[public_key];
        BOOST_REQUIRE(source->SignVotingAuthorization(public_key, digest, signature, error));
        shrincs_dev::PublicKey opening;
        BOOST_REQUIRE(source->GetVotingOpening(public_key, opening, error));
        BOOST_REQUIRE(shrincs_dev::VerifyFundingVote(opening, digest, signature));
    }
    for (const auto& public_key : {first_owner, second_owner}) {
        BOOST_REQUIRE(SignRestoredOwner(*source, public_key, digest, original_signatures[public_key], error));
    }
    const auto& initial_owner_root{first_owner};
    PreparedOwnerKey rotated;
    BOOST_REQUIRE(source->PrepareOwnerKey(initial_owner_root, uint256{9}, 1, {}, rotated, error));
    BOOST_REQUIRE(source->RecordOwnerAuthorization(initial_owner_root, rotated.successor_commitment, rotated, error));
    const auto dump_result{call_rpc(source, wallet::dumpwallet(), backup_file)};
    BOOST_REQUIRE_EQUAL(dump_result["filename"].get_str(), backup_file);

    for (const bool encrypted : {false, true}) {
        auto restored{make_wallet()};
        if (encrypted) {
            BOOST_REQUIRE(restored->EncryptWallet(passphrase));
            BOOST_CHECK_THROW(call_rpc(restored, wallet::importwallet(), backup_file), UniValue);
            BOOST_CHECK(!restored->HasVotingKey(first));
            BOOST_CHECK(!restored->HasOwnerKey(first_owner));
            BOOST_CHECK(!restored->ImportOwnerKeys(exported_owners, error));
            BOOST_CHECK(!restored->ImportVotingKeys(exported_keys, error));
            BOOST_REQUIRE(restored->Unlock(passphrase));
        }
        call_rpc(restored, wallet::importwallet(), backup_file);
        BOOST_CHECK(restored->HasIssuedOwnerCommitment(initial_owner_root));
        const auto path{restored->GetOwnerDerivation(rotated.successor_commitment)};
        BOOST_REQUIRE(path);
        BOOST_CHECK(path->pro_tx_hash == uint256{9});
        BOOST_CHECK_EQUAL(path->version, 2U);
        BOOST_CHECK(path->nonce == rotated.successor_nonce);
        // Importing an existing key again must neither fail nor alter its secret.
        call_rpc(restored, wallet::importwallet(), backup_file);
        std::map<PQKeyId, CKeyingMaterial> restored_votes, restored_owners;
        BOOST_REQUIRE(restored->ExportPQKeys(restored_votes, restored_owners, error));
        BOOST_CHECK(restored_votes == exported_keys);
        BOOST_CHECK(restored_owners == exported_owners);
        PQKeyExport single;
        BOOST_REQUIRE(restored->ExportPQKey(first, single, error));
        BOOST_CHECK_EQUAL(single.roles, static_cast<uint8_t>(PQKeyRole::VOTING));
        CKey restored_spending_key;
        BOOST_REQUIRE(restored->GetKey(coinbaseKey.GetPubKey().GetID(), restored_spending_key));
        std::vector<unsigned char> spending_signature;
        BOOST_REQUIRE(restored_spending_key.Sign(digest, spending_signature));
        BOOST_REQUIRE(coinbaseKey.GetPubKey().Verify(digest, spending_signature));
        {
            LOCK(restored->cs_wallet);
            const auto* address_book{restored->FindAddressBookEntry(spending_address)};
            BOOST_REQUIRE(address_book);
            BOOST_CHECK(address_book->GetLabel() == long_label);
        }
        for (const auto& public_key : {first, second}) {
            BOOST_CHECK(restored->HasVotingKey(public_key));
            PQStatelessSignature signature;
            BOOST_REQUIRE(restored->SignVotingAuthorization(public_key, digest, signature, error));
            BOOST_CHECK(signature == original_signatures.at(public_key));
            auto batch{restored->GetDatabase().MakeBatch()};
            BOOST_CHECK_EQUAL(batch->Exists(std::make_pair(DBKeys::PQ_VOTING_KEY, public_key)), !encrypted);
            BOOST_CHECK_EQUAL(batch->Exists(std::make_pair(DBKeys::PQ_VOTING_CRYPTED_KEY, public_key)), encrypted);
        }
        for (const auto& public_key : {first_owner, second_owner}) {
            BOOST_CHECK(restored->HasOwnerKey(public_key));
            BOOST_CHECK(!restored->HasVotingKey(public_key));
            PQStatelessSignature signature;
            BOOST_REQUIRE(SignRestoredOwner(*restored, public_key, digest, signature, error));
            BOOST_CHECK(signature == original_signatures.at(public_key));
            auto batch{restored->GetDatabase().MakeBatch()};
            BOOST_CHECK_EQUAL(batch->Exists(std::make_pair(DBKeys::PQ_OWNER_KEY, public_key)), !encrypted);
            BOOST_CHECK_EQUAL(batch->Exists(std::make_pair(DBKeys::PQ_OWNER_CRYPTED_KEY, public_key)), encrypted);
        }
        CWallet reloaded(m_node.chain.get(), "", DuplicateMockDatabase(restored->GetDatabase()));
        BOOST_REQUIRE_EQUAL(reloaded.LoadWallet(), DBErrors::LOAD_OK);
        BOOST_CHECK_EQUAL(reloaded.IsLocked(), encrypted);
        if (encrypted) {
            PQStatelessSignature signature;
            BOOST_CHECK(!reloaded.SignVotingAuthorization(first, digest, signature, error));
            BOOST_REQUIRE(reloaded.Unlock(passphrase));
        }
        for (const auto& public_key : {first, second}) {
            PQStatelessSignature signature;
            BOOST_REQUIRE(reloaded.SignVotingAuthorization(public_key, digest, signature, error));
            BOOST_CHECK(signature == original_signatures.at(public_key));
        }
        for (const auto& public_key : {first_owner, second_owner}) {
            PQStatelessSignature signature;
            BOOST_REQUIRE(SignRestoredOwner(reloaded, public_key, digest, signature, error));
            BOOST_CHECK(signature == original_signatures.at(public_key));
        }
    }

    // Invalid PQ records must reject the entire import before adding ordinary
    // spending keys or valid PQ records elsewhere in the same dump.
    std::ifstream dump_file{fs::PathFromString(backup_file)};
    const std::string valid_dump{std::istreambuf_iterator<char>{dump_file}, std::istreambuf_iterator<char>{}};
    BOOST_REQUIRE(!valid_dump.empty());
    const auto compatible_path{m_args.GetDataDirNet() / "pq-voting-crlf.dump"};
    {
        std::ifstream input{fs::PathFromString(backup_file)};
        std::ofstream output{compatible_path, std::ios::binary};
        for (std::string line; std::getline(input, line);) {
            output << line;
            if (line.starts_with("pqvotingkey=") || line.starts_with("shrincsownerkey=")) output << " # independent PQ key";
            output << "\r\n";
        }
    }
    auto compatible{make_wallet()};
    call_rpc(compatible, wallet::importwallet(), fs::PathToString(compatible_path));
    for (const auto& public_key : {first, second}) {
        PQStatelessSignature signature;
        BOOST_REQUIRE(compatible->SignVotingAuthorization(public_key, digest, signature, error));
        BOOST_CHECK(signature == original_signatures.at(public_key));
    }
    for (const auto& public_key : {first_owner, second_owner}) {
        PQStatelessSignature signature;
        BOOST_REQUIRE(SignRestoredOwner(*compatible, public_key, digest, signature, error));
        BOOST_CHECK(signature == original_signatures.at(public_key));
    }
    CKey compatible_spending_key;
    BOOST_CHECK(compatible->GetKey(coinbaseKey.GetPubKey().GetID(), compatible_spending_key));
    {
        LOCK(compatible->cs_wallet);
        const auto* address_book{compatible->FindAddressBookEntry(spending_address)};
        BOOST_REQUIRE(address_book);
        BOOST_CHECK(address_book->GetLabel() == long_label);
    }

    const auto& secret{exported_keys.at(first)};
    const std::vector<std::string> malformed_records{
        "pqvotingkey=",
        "pqvotingkey=00 " + HexStr(first),
        "pqvotingkey=" + HexStr(secret) + " " + HexStr(second),
        "pqvotingkey=" + HexStr(secret) + " " + HexStr(first) + " unexpected",
        "pqowneropened=00",
        "pqowneropened=" + std::string(64, '0'),
        "pqownerpath=" + std::string(264, '0'),
        "shrincsownerkey=",
        "shrincsownerkey=00 " + HexStr(first_owner),
        "shrincsownerkey=" + HexStr(exported_owners.at(first_owner)) + " " + HexStr(second_owner),
        "shrincsownerkey=" + HexStr(exported_owners.at(first_owner)) + " " + HexStr(first_owner) + " unexpected",
    };
    for (size_t i = 0; i < malformed_records.size(); ++i) {
        const auto malformed_path{m_args.GetDataDirNet() / fs::PathFromString(strprintf("pq-voting-malformed-%d.dump", i))};
        {
            std::ofstream malformed_file{malformed_path};
            malformed_file << valid_dump << malformed_records[i] << '\n';
        }
        auto rejected{make_wallet()};
        BOOST_CHECK_THROW(call_rpc(rejected, wallet::importwallet(), fs::PathToString(malformed_path)), UniValue);
        BOOST_CHECK(!rejected->HasOwnerKey(first_owner));
        BOOST_CHECK(!rejected->HasOwnerKey(second_owner));
        BOOST_CHECK(!rejected->IsWalletFlagSet(WALLET_FLAG_PQ_OWNER_KEYS));
        BOOST_CHECK(!rejected->HasVotingKey(first));
        BOOST_CHECK(!rejected->HasVotingKey(second));
        BOOST_CHECK(!rejected->IsWalletFlagSet(WALLET_FLAG_PQ_VOTING_KEYS));
        CKey spending_key;
        BOOST_CHECK(!rejected->GetKey(coinbaseKey.GetPubKey().GetID(), spending_key));
    }

    const auto pq_only_path{m_args.GetDataDirNet() / "pq-voting-only.dump"};
    {
        std::ofstream pq_only_file{pq_only_path};
        pq_only_file << "pqvotingkey=" << HexStr(secret) << ' ' << HexStr(first) << '\n';
    }
    auto disabled{make_wallet()};
    disabled->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    BOOST_CHECK_THROW(call_rpc(disabled, wallet::importwallet(), fs::PathToString(pq_only_path)), UniValue);
    BOOST_CHECK(!disabled->HasVotingKey(first));
    BOOST_CHECK(!disabled->IsWalletFlagSet(WALLET_FLAG_PQ_VOTING_KEYS));
}
// SYSCOIN END: Legacy RPC dumps must preserve independent PQ voting keys.

// Check that GetImmatureCredit() returns a newly calculated value instead of
// the cached value after a MarkDirty() call.
//
// This is a regression test written to verify a bugfix for the immature credit
// function. Similar tests probably should be written for the other credit and
// debit functions.
BOOST_FIXTURE_TEST_CASE(coin_mark_dirty_immature_credit, TestChain100Setup)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());

    LOCK(wallet.cs_wallet);
    LOCK(Assert(m_node.chainman)->GetMutex());
    CWalletTx wtx{m_coinbase_txns.back(), TxStateConfirmed{m_node.chainman->ActiveChain().Tip()->GetBlockHash(), m_node.chainman->ActiveChain().Height(), /*index=*/0}};
    wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet.SetupDescriptorScriptPubKeyMans();

    wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());

    // Call GetImmatureCredit() once before adding the key to the wallet to
    // cache the current immature credit amount, which is 0.
    BOOST_CHECK_EQUAL(CachedTxGetImmatureCredit(wallet, wtx, ISMINE_SPENDABLE), 0);

    // Invalidate the cached value, add the key, and make sure a new immature
    // credit amount is calculated.
    wtx.MarkDirty();
    AddKey(wallet, coinbaseKey);
    BOOST_CHECK_EQUAL(CachedTxGetImmatureCredit(wallet, wtx, ISMINE_SPENDABLE), 50*COIN);
}

static int64_t AddTx(ChainstateManager& chainman, CWallet& wallet, uint32_t lockTime, int64_t mockTime, int64_t blockTime)
{
    CMutableTransaction tx;
    TxState state = TxStateInactive{};
    tx.nLockTime = lockTime;
    SetMockTime(mockTime);
    CBlockIndex* block = nullptr;
    if (blockTime > 0) {
        LOCK(cs_main);
        auto inserted = chainman.BlockIndex().emplace(std::piecewise_construct, std::make_tuple(GetRandHash()), std::make_tuple());
        assert(inserted.second);
        const uint256& hash = inserted.first->first;
        block = &inserted.first->second;
        block->nTime = blockTime;
        block->phashBlock = &hash;
        state = TxStateConfirmed{hash, block->nHeight, /*index=*/0};
    }
    return wallet.AddToWallet(MakeTransactionRef(tx), state, [&](CWalletTx& wtx, bool /* new_tx */) {
        // Assign wtx.m_state to simplify test and avoid the need to simulate
        // reorg events. Without this, AddToWallet asserts false when the same
        // transaction is confirmed in different blocks.
        wtx.m_state = state;
        return true;
    })->nTimeSmart;
}

// Simple test to verify assignment of CWalletTx::nSmartTime value. Could be
// expanded to cover more corner cases of smart time logic.
BOOST_AUTO_TEST_CASE(ComputeTimeSmart)
{
    // New transaction should use clock time if lower than block time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 1, 100, 120), 100);

    // Test that updating existing transaction does not change smart time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 1, 200, 220), 100);

    // New transaction should use clock time if there's no block time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 2, 300, 0), 300);

    // New transaction should use block time if lower than clock time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 3, 420, 400), 400);

    // New transaction should use latest entry time if higher than
    // min(block time, clock time).
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 4, 500, 390), 400);

    // If there are future entries, new transaction should use time of the
    // newest entry that is no more than 300 seconds ahead of the clock time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 5, 50, 600), 300);
}

void TestLoadWallet(const std::string& name, DatabaseFormat format, std::function<void(std::shared_ptr<CWallet>)> f)
{
    node::NodeContext node;
    auto chain{interfaces::MakeChain(node)};
    DatabaseOptions options;
    options.require_format = format;
    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    auto database{MakeWalletDatabase(name, options, status, error)};
    auto wallet{std::make_shared<CWallet>(chain.get(), "", std::move(database))};
    BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
    WITH_LOCK(wallet->cs_wallet, f(wallet));
}

BOOST_FIXTURE_TEST_CASE(pq_voting_keys_database_reopen, TestingSetup)
{
    for (DatabaseFormat format : DATABASE_FORMATS) {
        const std::string name{strprintf("pq-voting-keys-%i", format)};
        PQKeyId first, second, owner;
        PQStatelessSignature original, restored, owner_original;
        const uint256 digest{GetRandHash()};
        std::string error;
        TestLoadWallet(name, format, [&](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
            BOOST_REQUIRE(wallet->GenerateVotingKey(first, error));
            BOOST_REQUIRE(wallet->GenerateOwnerKey(owner, error));
            BOOST_REQUIRE(SignRestoredOwner(*wallet, owner, digest, owner_original, error));
            BOOST_REQUIRE(wallet->SignVotingAuthorization(first, digest, original, error));
        });
        TestLoadWallet(name, format, [&](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(wallet->HasVotingKey(first));
            BOOST_CHECK(wallet->HasOwnerKey(owner));
            BOOST_REQUIRE(wallet->SignVotingAuthorization(first, digest, restored, error));
            BOOST_CHECK(restored == original);
            BOOST_REQUIRE(wallet->EncryptWallet(SecureString{"pq-persistent-wallet"}));
            BOOST_REQUIRE(wallet->Unlock(SecureString{"pq-persistent-wallet"}));
            BOOST_REQUIRE(wallet->GenerateVotingKey(second, error));
        });
        TestLoadWallet(name, format, [&](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(wallet->IsLocked());
            BOOST_CHECK(wallet->HasVotingKey(first));
            BOOST_CHECK(wallet->HasOwnerKey(owner));
            BOOST_CHECK(wallet->HasVotingKey(second));
            BOOST_CHECK(!wallet->SignVotingAuthorization(first, digest, restored, error));
            auto batch{wallet->GetDatabase().MakeBatch()};
            for (const auto& public_key : {first, second}) {
                BOOST_CHECK(!batch->Exists(std::make_pair(DBKeys::PQ_VOTING_KEY, public_key)));
                BOOST_CHECK(batch->Exists(std::make_pair(DBKeys::PQ_VOTING_CRYPTED_KEY, public_key)));
            }
            BOOST_CHECK(!batch->Exists(std::make_pair(DBKeys::PQ_OWNER_KEY, owner)));
            BOOST_CHECK(batch->Exists(std::make_pair(DBKeys::PQ_OWNER_CRYPTED_KEY, owner)));
            BOOST_REQUIRE(wallet->Unlock(SecureString{"pq-persistent-wallet"}));
            PQStatelessSignature owner_restored;
            BOOST_REQUIRE(SignRestoredOwner(*wallet, owner, digest, owner_restored, error));
            BOOST_CHECK(owner_original == owner_restored);
            BOOST_REQUIRE(wallet->SignVotingAuthorization(first, digest, restored, error));
            BOOST_CHECK(restored == original);
        });
    }
}

#ifdef USE_BDB
BOOST_FIXTURE_TEST_CASE(pq_voting_keys_salvage_refuses_loss, TestingSetup)
{
    for (bool owner : {false, true}) {
        for (bool encrypted : {false, true}) {
            const std::string name{strprintf("pq-salvage-%d-%d", owner, encrypted)};
            PQKeyId public_key;
            TestLoadWallet(name, DatabaseFormat::BERKELEY, [&](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
                std::string key_error;
                BOOST_REQUIRE(owner ? wallet->GenerateOwnerKey(public_key, key_error) : wallet->GenerateVotingKey(public_key, key_error));
                if (encrypted) BOOST_REQUIRE(wallet->EncryptWallet(SecureString{"pq-salvage-test"}));
            });
            const fs::path path{GetWalletDir() / fs::PathFromString(name)};
            const auto directory_entries = [&] {
                std::set<fs::path> entries;
                for (const auto& entry : fs::directory_iterator(path)) entries.insert(entry.path());
                return entries;
            };
            const auto before{directory_entries()};
            bilingual_str error;
            std::vector<bilingual_str> warnings;
            BOOST_CHECK(!RecoverDatabaseFile(m_args, path, error, warnings));
            BOOST_CHECK_MESSAGE(error.original.find("does not support wallets containing PQ keys") != std::string::npos, error.original);
            BOOST_CHECK(before == directory_entries());
            TestLoadWallet(name, DatabaseFormat::BERKELEY, [&](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
                BOOST_CHECK(owner ? wallet->HasOwnerKey(public_key) : wallet->HasVotingKey(public_key));
                BOOST_CHECK(wallet->IsWalletFlagSet(owner ? WALLET_FLAG_PQ_OWNER_KEYS : WALLET_FLAG_PQ_VOTING_KEYS));
                if (encrypted) BOOST_REQUIRE(wallet->Unlock(SecureString{"pq-salvage-test"}));
                PQStatelessSignature signature;
                std::string key_error;
                BOOST_CHECK(owner ? SignRestoredOwner(*wallet, public_key, GetRandHash(), signature, key_error)
                                  : wallet->SignVotingAuthorization(public_key, GetRandHash(), signature, key_error));
            });
        }
    }
}
#endif

BOOST_FIXTURE_TEST_CASE(LoadReceiveRequests, TestingSetup)
{
    for (DatabaseFormat format : DATABASE_FORMATS) {
        const std::string name{strprintf("receive-requests-%i", format)};
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(PKHash()));
            WalletBatch batch{wallet->GetDatabase()};
            BOOST_CHECK(batch.WriteAddressPreviouslySpent(PKHash(), true));
            BOOST_CHECK(batch.WriteAddressPreviouslySpent(ScriptHash(), true));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "0", "val_rr00"));
            BOOST_CHECK(wallet->EraseAddressReceiveRequest(batch, PKHash(), "0"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "1", "val_rr10"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "1", "val_rr11"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, ScriptHash(), "2", "val_rr20"));
        });
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(wallet->IsAddressPreviouslySpent(PKHash()));
            BOOST_CHECK(wallet->IsAddressPreviouslySpent(ScriptHash()));
            auto requests = wallet->GetAddressReceiveRequests();
            auto erequests = {"val_rr11", "val_rr20"};
            BOOST_CHECK_EQUAL_COLLECTIONS(requests.begin(), requests.end(), std::begin(erequests), std::end(erequests));
            WalletBatch batch{wallet->GetDatabase()};
            BOOST_CHECK(batch.WriteAddressPreviouslySpent(PKHash(), false));
            BOOST_CHECK(batch.EraseAddressData(ScriptHash()));
        });
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(PKHash()));
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(ScriptHash()));
            auto requests = wallet->GetAddressReceiveRequests();
            auto erequests = {"val_rr11"};
            BOOST_CHECK_EQUAL_COLLECTIONS(requests.begin(), requests.end(), std::begin(erequests), std::end(erequests));
        });
    }
}

// Test some watch-only LegacyScriptPubKeyMan methods by the procedure of loading (LoadWatchOnly),
// checking (HaveWatchOnly), getting (GetWatchPubKey) and removing (RemoveWatchOnly) a
// given PubKey, resp. its corresponding P2PK Script. Results of the impact on
// the address -> PubKey map is dependent on whether the PubKey is a point on the curve
static void TestWatchOnlyPubKey(LegacyScriptPubKeyMan* spk_man, const CPubKey& add_pubkey)
{
    CScript p2pk = GetScriptForRawPubKey(add_pubkey);
    CKeyID add_address = add_pubkey.GetID();
    CPubKey found_pubkey;
    LOCK(spk_man->cs_KeyStore);

    // all Scripts (i.e. also all PubKeys) are added to the general watch-only set
    BOOST_CHECK(!spk_man->HaveWatchOnly(p2pk));
    spk_man->LoadWatchOnly(p2pk);
    BOOST_CHECK(spk_man->HaveWatchOnly(p2pk));

    // only PubKeys on the curve shall be added to the watch-only address -> PubKey map
    bool is_pubkey_fully_valid = add_pubkey.IsFullyValid();
    if (is_pubkey_fully_valid) {
        BOOST_CHECK(spk_man->GetWatchPubKey(add_address, found_pubkey));
        BOOST_CHECK(found_pubkey == add_pubkey);
    } else {
        BOOST_CHECK(!spk_man->GetWatchPubKey(add_address, found_pubkey));
        BOOST_CHECK(found_pubkey == CPubKey()); // passed key is unchanged
    }

    spk_man->RemoveWatchOnly(p2pk);
    BOOST_CHECK(!spk_man->HaveWatchOnly(p2pk));

    if (is_pubkey_fully_valid) {
        BOOST_CHECK(!spk_man->GetWatchPubKey(add_address, found_pubkey));
        BOOST_CHECK(found_pubkey == add_pubkey); // passed key is unchanged
    }
}

// Cryptographically invalidate a PubKey whilst keeping length and first byte
static void PollutePubKey(CPubKey& pubkey)
{
    std::vector<unsigned char> pubkey_raw(pubkey.begin(), pubkey.end());
    std::fill(pubkey_raw.begin()+1, pubkey_raw.end(), 0);
    pubkey = CPubKey(pubkey_raw);
    assert(!pubkey.IsFullyValid());
    assert(pubkey.IsValid());
}

// Test watch-only logic for PubKeys
BOOST_AUTO_TEST_CASE(WatchOnlyPubKeys)
{
    CKey key;
    CPubKey pubkey;
    LegacyScriptPubKeyMan* spk_man = m_wallet.GetOrCreateLegacyScriptPubKeyMan();

    BOOST_CHECK(!spk_man->HaveWatchOnly());

    // uncompressed valid PubKey
    key.MakeNewKey(false);
    pubkey = key.GetPubKey();
    assert(!pubkey.IsCompressed());
    TestWatchOnlyPubKey(spk_man, pubkey);

    // uncompressed cryptographically invalid PubKey
    PollutePubKey(pubkey);
    TestWatchOnlyPubKey(spk_man, pubkey);

    // compressed valid PubKey
    key.MakeNewKey(true);
    pubkey = key.GetPubKey();
    assert(pubkey.IsCompressed());
    TestWatchOnlyPubKey(spk_man, pubkey);

    // compressed cryptographically invalid PubKey
    PollutePubKey(pubkey);
    TestWatchOnlyPubKey(spk_man, pubkey);

    // invalid empty PubKey
    pubkey = CPubKey();
    TestWatchOnlyPubKey(spk_man, pubkey);
}

class ListCoinsTestingSetup : public TestChain100Setup
{
public:
    ListCoinsTestingSetup()
    {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);
    }

    ~ListCoinsTestingSetup()
    {
        wallet.reset();
    }

    CWalletTx& AddTx(CRecipient recipient)
    {
        CTransactionRef tx;
        CCoinControl dummy;
        {
            constexpr int RANDOM_CHANGE_POSITION = -1;
            auto res = CreateTransaction(*wallet, {recipient}, RANDOM_CHANGE_POSITION, dummy);
            BOOST_CHECK(res);
            tx = res->tx;
        }
        wallet->CommitTransaction(tx, {}, {});
        CMutableTransaction blocktx;
        {
            LOCK(wallet->cs_wallet);
            blocktx = CMutableTransaction(*wallet->mapWallet.at(tx->GetHash()).tx);
        }
        CreateAndProcessBlock({CMutableTransaction(blocktx)}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));

        LOCK(wallet->cs_wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        wallet->SetLastBlockProcessed(wallet->GetLastBlockHeight() + 1, m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        auto it = wallet->mapWallet.find(tx->GetHash());
        BOOST_CHECK(it != wallet->mapWallet.end());
        it->second.m_state = TxStateConfirmed{m_node.chainman->ActiveChain().Tip()->GetBlockHash(), m_node.chainman->ActiveChain().Height(), /*index=*/1};
        return it->second;
    }

    std::unique_ptr<CWallet> wallet;
};

BOOST_FIXTURE_TEST_CASE(ListCoinsTest, ListCoinsTestingSetup)
{
    std::string coinbaseAddress = coinbaseKey.GetPubKey().GetID().ToString();

    // Confirm ListCoins initially returns 1 coin grouped under coinbaseKey
    // address.
    std::map<CTxDestination, std::vector<COutput>> list;
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 1U);

    // Check initial balance from one mature coinbase transaction.
    BOOST_CHECK_EQUAL(50 * COIN, WITH_LOCK(wallet->cs_wallet, return AvailableCoins(*wallet).GetTotalAmount()));

    // Add a transaction creating a change address, and confirm ListCoins still
    // returns the coin associated with the change address underneath the
    // coinbaseKey pubkey, even though the change address has a different
    // pubkey.
    AddTx(CRecipient{PubKeyDestination{{}}, 1 * COIN, /*subtract_fee=*/false});
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 2U);

    // Lock both coins. Confirm number of available coins drops to 0.
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(AvailableCoinsListUnspent(*wallet).Size(), 2U);
    }
    for (const auto& group : list) {
        for (const auto& coin : group.second) {
            LOCK(wallet->cs_wallet);
            wallet->LockCoin(coin.outpoint);
        }
    }
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(AvailableCoinsListUnspent(*wallet).Size(), 0U);
    }
    // Confirm ListCoins still returns same result as before, despite coins
    // being locked.
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 2U);
}

void TestCoinsResult(ListCoinsTest& context, OutputType out_type, CAmount amount,
                     std::map<OutputType, size_t>& expected_coins_sizes)
{
    LOCK(context.wallet->cs_wallet);
    util::Result<CTxDestination> dest = Assert(context.wallet->GetNewDestination(out_type, ""));
    CWalletTx& wtx = context.AddTx(CRecipient{*dest, amount, /*fSubtractFeeFromAmount=*/true});
    CoinFilterParams filter;
    filter.skip_locked = false;
    CoinsResult available_coins = AvailableCoins(*context.wallet, nullptr, std::nullopt, filter);
    // Lock outputs so they are not spent in follow-up transactions
    for (uint32_t i = 0; i < wtx.tx->vout.size(); i++) context.wallet->LockCoin({wtx.GetHash(), i});
    for (const auto& [type, size] : expected_coins_sizes) BOOST_CHECK_EQUAL(size, available_coins.coins[type].size());
}

BOOST_FIXTURE_TEST_CASE(BasicOutputTypesTest, ListCoinsTest)
{
    std::map<OutputType, size_t> expected_coins_sizes;
    for (const auto& out_type : OUTPUT_TYPES) { expected_coins_sizes[out_type] = 0U; }

    // Verify our wallet has one usable coinbase UTXO before starting
    // This UTXO is a P2PK, so it should show up in the Other bucket
    expected_coins_sizes[OutputType::UNKNOWN] = 1U;
    CoinsResult available_coins = WITH_LOCK(wallet->cs_wallet, return AvailableCoins(*wallet));
    BOOST_CHECK_EQUAL(available_coins.Size(), expected_coins_sizes[OutputType::UNKNOWN]);
    BOOST_CHECK_EQUAL(available_coins.coins[OutputType::UNKNOWN].size(), expected_coins_sizes[OutputType::UNKNOWN]);

    // We will create a self transfer for each of the OutputTypes and
    // verify it is put in the correct bucket after running GetAvailablecoins
    //
    // For each OutputType, We expect 2 UTXOs in our wallet following the self transfer:
    //   1. One UTXO as the recipient
    //   2. One UTXO from the change, due to payment address matching logic

    for (const auto& out_type : OUTPUT_TYPES) {
        if (out_type == OutputType::UNKNOWN) continue;
        expected_coins_sizes[out_type] = 2U;
        TestCoinsResult(*this, out_type, 1 * COIN, expected_coins_sizes);
    }
}

BOOST_FIXTURE_TEST_CASE(wallet_disableprivkeys, TestChain100Setup)
{
    {
        const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
        wallet->SetupLegacyScriptPubKeyMan();
        wallet->SetMinVersion(FEATURE_LATEST);
        wallet->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        BOOST_CHECK(!wallet->TopUpKeyPool(1000));
        BOOST_CHECK(!wallet->GetNewDestination(OutputType::BECH32, ""));
    }
    {
        const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet->SetMinVersion(FEATURE_LATEST);
        wallet->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        BOOST_CHECK(!wallet->GetNewDestination(OutputType::BECH32, ""));
    }
}

// Explicit calculation which is used to test the wallet constant
// We get the same virtual size due to rounding(weight/4) for both use_max_sig values
static size_t CalculateNestedKeyhashInputSize(bool use_max_sig)
{
    // Generate ephemeral valid pubkey
    CKey key;
    key.MakeNewKey(true);
    CPubKey pubkey = key.GetPubKey();

    // Generate pubkey hash
    uint160 key_hash(Hash160(pubkey));

    // Create inner-script to enter into keystore. Key hash can't be 0...
    CScript inner_script = CScript() << OP_0 << std::vector<unsigned char>(key_hash.begin(), key_hash.end());

    // Create outer P2SH script for the output
    uint160 script_id(Hash160(inner_script));
    CScript script_pubkey = CScript() << OP_HASH160 << std::vector<unsigned char>(script_id.begin(), script_id.end()) << OP_EQUAL;

    // Add inner-script to key store and key to watchonly
    FillableSigningProvider keystore;
    keystore.AddCScript(inner_script);
    keystore.AddKeyPubKey(key, pubkey);

    // Fill in dummy signatures for fee calculation.
    SignatureData sig_data;

    if (!ProduceSignature(keystore, use_max_sig ? DUMMY_MAXIMUM_SIGNATURE_CREATOR : DUMMY_SIGNATURE_CREATOR, script_pubkey, sig_data)) {
        // We're hand-feeding it correct arguments; shouldn't happen
        assert(false);
    }

    CTxIn tx_in;
    UpdateInput(tx_in, sig_data);
    return (size_t)GetVirtualTransactionInputSize(tx_in);
}

BOOST_FIXTURE_TEST_CASE(dummy_input_size_test, TestChain100Setup)
{
    BOOST_CHECK_EQUAL(CalculateNestedKeyhashInputSize(false), DUMMY_NESTED_P2WPKH_INPUT_SIZE);
    BOOST_CHECK_EQUAL(CalculateNestedKeyhashInputSize(true), DUMMY_NESTED_P2WPKH_INPUT_SIZE);
}

bool malformed_descriptor(std::ios_base::failure e)
{
    std::string s(e.what());
    return s.find("Missing checksum") != std::string::npos;
}

BOOST_FIXTURE_TEST_CASE(wallet_descriptor_test, BasicTestingSetup)
{
    std::vector<unsigned char> malformed_record;
    CVectorWriter vw{0, malformed_record, 0};
    vw << std::string("notadescriptor");
    vw << uint64_t{0};
    vw << int32_t{0};
    vw << int32_t{0};
    vw << int32_t{1};

    SpanReader vr{0, malformed_record};
    WalletDescriptor w_desc;
    BOOST_CHECK_EXCEPTION(vr >> w_desc, std::ios_base::failure, malformed_descriptor);
}

//! Test CWallet::Create() and its behavior handling potential race
//! conditions if it's called the same time an incoming transaction shows up in
//! the mempool or a new block.
//!
//! It isn't possible to verify there aren't race condition in every case, so
//! this test just checks two specific cases and ensures that timing of
//! notifications in these cases doesn't prevent the wallet from detecting
//! transactions.
//!
//! In the first case, block and mempool transactions are created before the
//! wallet is loaded, but notifications about these transactions are delayed
//! until after it is loaded. The notifications are superfluous in this case, so
//! the test verifies the transactions are detected before they arrive.
//!
//! In the second case, block and mempool transactions are created after the
//! wallet rescan and notifications are immediately synced, to verify the wallet
//! must already have a handler in place for them, and there's no gap after
//! rescanning where new transactions in new blocks could be lost.
BOOST_FIXTURE_TEST_CASE(CreateWallet, TestChain100Setup)
{
    m_args.ForceSetArg("-unsafesqlitesync", "1");
    // Create new wallet with known key and unload it.
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestLoadWallet(context);
    CKey key;
    key.MakeNewKey(true);
    AddKey(*wallet, key);
    TestUnloadWallet(std::move(wallet));


    // Add log hook to detect AddToWallet events from rescans, blockConnected,
    // and transactionAddedToMempool notifications
    int addtx_count = 0;
    DebugLogHelper addtx_counter("[default wallet] AddToWallet", [&](const std::string* s) {
        if (s) ++addtx_count;
        return false;
    });


    bool rescan_completed = false;
    DebugLogHelper rescan_check("[default wallet] Rescan completed", [&](const std::string* s) {
        if (s) rescan_completed = true;
        return false;
    });


    // Block the queue to prevent the wallet receiving blockConnected and
    // transactionAddedToMempool notifications, and create block and mempool
    // transactions paying to the wallet
    std::promise<void> promise;
    CallFunctionInValidationInterfaceQueue([&promise] {
        promise.get_future().wait();
    });
    std::string error;
    m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto block_tx = TestSimpleSpend(*m_coinbase_txns[0], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    m_coinbase_txns.push_back(CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto mempool_tx = TestSimpleSpend(*m_coinbase_txns[1], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    BOOST_CHECK(m_node.chain->broadcastTransaction(MakeTransactionRef(mempool_tx), DEFAULT_TRANSACTION_MAXFEE, false, error));


    // Reload wallet and make sure new transactions are detected despite events
    // being blocked
    // Loading will also ask for current mempool transactions
    wallet = TestLoadWallet(context);
    BOOST_CHECK(rescan_completed);
    // AddToWallet events for block_tx and mempool_tx (x2)
    BOOST_CHECK_EQUAL(addtx_count, 3);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->mapWallet.count(block_tx.GetHash()), 1U);
        BOOST_CHECK_EQUAL(wallet->mapWallet.count(mempool_tx.GetHash()), 1U);
    }


    // Unblock notification queue and make sure stale blockConnected and
    // transactionAddedToMempool events are processed
    promise.set_value();
    SyncWithValidationInterfaceQueue();
    // AddToWallet events for block_tx and mempool_tx events are counted a
    // second time as the notification queue is processed
    BOOST_CHECK_EQUAL(addtx_count, 5);


    TestUnloadWallet(std::move(wallet));


    // Load wallet again, this time creating new block and mempool transactions
    // paying to the wallet as the wallet finishes loading and syncing the
    // queue so the events have to be handled immediately. Releasing the wallet
    // lock during the sync is a little artificial but is needed to avoid a
    // deadlock during the sync and simulates a new block notification happening
    // as soon as possible.
    addtx_count = 0;
    auto handler = HandleLoadWallet(context, [&](std::unique_ptr<interfaces::Wallet> wallet) {
            BOOST_CHECK(rescan_completed);
            m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
            block_tx = TestSimpleSpend(*m_coinbase_txns[2], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
            m_coinbase_txns.push_back(CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
            mempool_tx = TestSimpleSpend(*m_coinbase_txns[3], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
            BOOST_CHECK(m_node.chain->broadcastTransaction(MakeTransactionRef(mempool_tx), DEFAULT_TRANSACTION_MAXFEE, false, error));
            SyncWithValidationInterfaceQueue();
        });
    wallet = TestLoadWallet(context);
    // Since mempool transactions are requested at the end of loading, there will
    // be 2 additional AddToWallet calls, one from the previous test, and a duplicate for mempool_tx
    BOOST_CHECK_EQUAL(addtx_count, 2 + 2);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->mapWallet.count(block_tx.GetHash()), 1U);
        BOOST_CHECK_EQUAL(wallet->mapWallet.count(mempool_tx.GetHash()), 1U);
    }


    TestUnloadWallet(std::move(wallet));
}

BOOST_FIXTURE_TEST_CASE(CreateWalletWithoutChain, BasicTestingSetup)
{
    WalletContext context;
    context.args = &m_args;
    auto wallet = TestLoadWallet(context);
    BOOST_CHECK(wallet);
    UnloadWallet(std::move(wallet));
}

BOOST_FIXTURE_TEST_CASE(ZapSelectTx, TestChain100Setup)
{
    m_args.ForceSetArg("-unsafesqlitesync", "1");
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestLoadWallet(context);
    CKey key;
    key.MakeNewKey(true);
    AddKey(*wallet, key);

    std::string error;
    m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto block_tx = TestSimpleSpend(*m_coinbase_txns[0], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));

    SyncWithValidationInterfaceQueue();

    {
        auto block_hash = block_tx.GetHash();
        auto prev_tx = m_coinbase_txns[0];

        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->HasWalletSpend(prev_tx));
        BOOST_CHECK_EQUAL(wallet->mapWallet.count(block_hash), 1u);

        std::vector<uint256> vHashIn{ block_hash }, vHashOut;
        BOOST_CHECK_EQUAL(wallet->ZapSelectTx(vHashIn, vHashOut), DBErrors::LOAD_OK);

        BOOST_CHECK(!wallet->HasWalletSpend(prev_tx));
        BOOST_CHECK_EQUAL(wallet->mapWallet.count(block_hash), 0u);
    }

    TestUnloadWallet(std::move(wallet));
}

/**
 * Checks a wallet invalid state where the inputs (prev-txs) of a new arriving transaction are not marked dirty,
 * while the transaction that spends them exist inside the in-memory wallet tx map (not stored on db due a db write failure).
 */
BOOST_FIXTURE_TEST_CASE(wallet_sync_tx_invalid_state_test, TestingSetup)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet.SetupDescriptorScriptPubKeyMans();
    }

    // Add tx to wallet
    const auto op_dest{*Assert(wallet.GetNewDestination(OutputType::BECH32M, ""))};

    CMutableTransaction mtx;
    mtx.vout.emplace_back(COIN, GetScriptForDestination(op_dest));
    mtx.vin.emplace_back(g_insecure_rand_ctx.rand256(), 0);
    const auto& tx_id_to_spend = wallet.AddToWallet(MakeTransactionRef(mtx), TxStateInMempool{})->GetHash();

    {
        // Cache and verify available balance for the wtx
        LOCK(wallet.cs_wallet);
        const CWalletTx* wtx_to_spend = wallet.GetWalletTx(tx_id_to_spend);
        BOOST_CHECK_EQUAL(CachedTxGetAvailableCredit(wallet, *wtx_to_spend), 1 * COIN);
    }

    // Now the good case:
    // 1) Add a transaction that spends the previously created transaction
    // 2) Verify that the available balance of this new tx and the old one is updated (prev tx is marked dirty)

    mtx.vin.clear();
    mtx.vin.emplace_back(tx_id_to_spend, 0);
    wallet.transactionAddedToMempool(MakeTransactionRef(mtx));
    const uint256& good_tx_id = mtx.GetHash();

    {
        // Verify balance update for the new tx and the old one
        LOCK(wallet.cs_wallet);
        const CWalletTx* new_wtx = wallet.GetWalletTx(good_tx_id);
        BOOST_CHECK_EQUAL(CachedTxGetAvailableCredit(wallet, *new_wtx), 1 * COIN);

        // Now the old wtx
        const CWalletTx* wtx_to_spend = wallet.GetWalletTx(tx_id_to_spend);
        BOOST_CHECK_EQUAL(CachedTxGetAvailableCredit(wallet, *wtx_to_spend), 0 * COIN);
    }

    // Now the bad case:
    // 1) Make db always fail
    // 2) Try to add a transaction that spends the previously created transaction and
    //    verify that we are not moving forward if the wallet cannot store it
    GetMockableDatabase(wallet).m_pass = false;
    mtx.vin.clear();
    mtx.vin.emplace_back(good_tx_id, 0);
    BOOST_CHECK_EXCEPTION(wallet.transactionAddedToMempool(MakeTransactionRef(mtx)),
                          std::runtime_error,
                          HasReason("DB error adding transaction to wallet, write failed"));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
