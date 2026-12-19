// Copyright (c) 2015-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/wallettests.h>
#include <qt/test/util.h>

#include <wallet/coincontrol.h>
#include <interfaces/chain.h>
#include <interfaces/handler.h> // SYSCOIN
#include <interfaces/node.h>
#include <key_io.h>
#include <policy/policy.h>
#include <qt/addresstablemodel.h> // SYSCOIN
#include <qt/askpassphrasedialog.h> // SYSCOIN: distinguish authentication and payment recovery errors.
#include <qt/syscoinamountfield.h>
#include <qt/syscoinunits.h>
#include <qt/clientmodel.h>
#include <qt/coincontroldialog.h>
#include <qt/optionsmodel.h>
#include <qt/overviewpage.h>
#include <qt/platformstyle.h>
#include <qt/psbtoperationsdialog.h>
#include <qt/qvalidatedlineedit.h>
#include <qt/receivecoinsdialog.h>
#include <qt/receiverequestdialog.h>
#include <qt/recentrequeststablemodel.h>
#include <qt/sendcoinsdialog.h>
#include <qt/sendcoinsentry.h>
#include <qt/transactiontablemodel.h>
#include <qt/transactionview.h>
#include <qt/walletmodel.h>
#include <script/p2mr.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <validation.h>
#include <validationinterface.h> // SYSCOIN: wait for a restored wallet's live block notifications.
#include <wallet/test/util.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h> // SYSCOIN

#include <chrono>
#include <memory>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox> // SYSCOIN
#include <QObject>
#include <QPushButton>
#include <QRadioButton>
#include <QTimer>
#include <QVBoxLayout>
#include <QTextEdit>
#include <QListView>
#include <QDialogButtonBox>

using wallet::AddWallet;
using wallet::CWallet;
using wallet::CreateMockableWalletDatabase;
using wallet::RemoveWallet;
using wallet::WALLET_FLAG_DESCRIPTORS;
using wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS;
using wallet::WalletContext;
using wallet::WalletDescriptor;
using wallet::WalletRescanReserver;

namespace
{
// SYSCOIN: The chain subscription holds the wallet alive. Unload after its Qt models
// are gone, including when a test assertion returns early.
auto UnloadOnExit(std::shared_ptr<CWallet>& wallet)
{
    return interfaces::MakeCleanupHandler([&wallet] { wallet::TestUnloadWallet(std::move(wallet)); });
}

//! Press "Yes" or "Cancel" buttons in modal send confirmation dialog.
void ConfirmSend(QString* text = nullptr, QMessageBox::StandardButton confirm_type = QMessageBox::Yes)
{
    QTimer::singleShot(0, [text, confirm_type]() {
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (widget->inherits("SendConfirmationDialog")) {
                SendConfirmationDialog* dialog = qobject_cast<SendConfirmationDialog*>(widget);
                if (text) *text = dialog->text();
                QAbstractButton* button = dialog->button(confirm_type);
                button->setEnabled(true);
                button->click();
            }
        }
    });
}

//! Send coins to address and return txid.
uint256 SendCoins(CWallet& wallet, SendCoinsDialog& sendCoinsDialog, const CTxDestination& address, CAmount amount, bool rbf,
                  QMessageBox::StandardButton confirm_type = QMessageBox::Yes, QString* review = nullptr)
{
    QVBoxLayout* entries = sendCoinsDialog.findChild<QVBoxLayout*>("entries");
    SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(address)));
    entry->findChild<SyscoinAmountField*>("payAmount")->setValue(amount);
    sendCoinsDialog.findChild<QFrame*>("frameFee")
        ->findChild<QFrame*>("frameFeeSelection")
        ->findChild<QCheckBox*>("optInRBF")
        ->setCheckState(rbf ? Qt::Checked : Qt::Unchecked);
    uint256 txid;
    boost::signals2::scoped_connection c(wallet.NotifyTransactionChanged.connect([&txid](const uint256& hash, ChangeType status) {
        if (status == CT_NEW) txid = hash;
    }));
    ConfirmSend(review, confirm_type);
    bool invoked = QMetaObject::invokeMethod(&sendCoinsDialog, "sendButtonClicked", Q_ARG(bool, false));
    assert(invoked);
    return txid;
}

//! Find index of txid in transaction list.
QModelIndex FindTx(const QAbstractItemModel& model, const uint256& txid)
{
    QString hash = QString::fromStdString(txid.ToString());
    int rows = model.rowCount({});
    for (int row = 0; row < rows; ++row) {
        QModelIndex index = model.index(row, 0, {});
        if (model.data(index, TransactionTableModel::TxHashRole) == hash) {
            return index;
        }
    }
    return {};
}

//! Invoke bumpfee on txid and check results.
void BumpFee(TransactionView& view, const uint256& txid, bool expectDisabled, std::string expectError, bool cancel)
{
    QTableView* table = view.findChild<QTableView*>("transactionView");
    QModelIndex index = FindTx(*table->selectionModel()->model(), txid);
    QVERIFY2(index.isValid(), "Could not find BumpFee txid");

    // Select row in table, invoke context menu, and make sure bumpfee action is
    // enabled or disabled as expected.
    QAction* action = view.findChild<QAction*>("bumpFeeAction");
    table->selectionModel()->select(index, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    action->setEnabled(expectDisabled);
    table->customContextMenuRequested({});
    QCOMPARE(action->isEnabled(), !expectDisabled);

    action->setEnabled(true);
    QString text;
    if (expectError.empty()) {
        ConfirmSend(&text, cancel ? QMessageBox::Cancel : QMessageBox::Yes);
    } else {
        ConfirmMessage(&text, 0ms);
    }
    action->trigger();
    QVERIFY(text.indexOf(QString::fromStdString(expectError)) != -1);
}

void CompareBalance(WalletModel& walletModel, CAmount expected_balance, QLabel* balance_label_to_check)
{
    SyscoinUnit unit = walletModel.getOptionsModel()->getDisplayUnit();
    QString balanceComparison = SyscoinUnits::formatWithUnit(unit, expected_balance, false, SyscoinUnits::SeparatorStyle::ALWAYS);
    QCOMPARE(balance_label_to_check->text().trimmed(), balanceComparison);
}

// Verify the 'useAvailableBalance' functionality. With and without manually selected coins.
// Case 1: No coin control selected coins.
// 'useAvailableBalance' should fill the amount edit box with the total available balance
// Case 2: With coin control selected coins.
// 'useAvailableBalance' should fill the amount edit box with the sum of the selected coins values.
void VerifyUseAvailableBalance(SendCoinsDialog& sendCoinsDialog, const WalletModel& walletModel)
{
    // Verify first entry amount and "useAvailableBalance" button
    QVBoxLayout* entries = sendCoinsDialog.findChild<QVBoxLayout*>("entries");
    QVERIFY(entries->count() == 1); // only one entry
    SendCoinsEntry* send_entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    QVERIFY(send_entry->getValue().amount == 0);
    // Now click "useAvailableBalance", check updated balance (the entire wallet balance should be set)
    Q_EMIT send_entry->useAvailableBalance(send_entry);
    QVERIFY(send_entry->getValue().amount == walletModel.getCachedBalance().balance);

    // Now manually select two coins and click on "useAvailableBalance". Then check updated balance
    // (only the sum of the selected coins should be set).
    int COINS_TO_SELECT = 2;
    auto coins = walletModel.wallet().listCoins();
    CAmount sum_selected_coins = 0;
    int selected = 0;
    QVERIFY(coins.size() == 1); // context check, coins received only on one destination
    for (const auto& [outpoint, tx_out] : coins.begin()->second) {
        sendCoinsDialog.getCoinControl()->Select(outpoint);
        sum_selected_coins += tx_out.txout.nValue;
        if (++selected == COINS_TO_SELECT) break;
    }
    QVERIFY(selected == COINS_TO_SELECT);

    // Now that we have 2 coins selected, "useAvailableBalance" should update the balance label only with
    // the sum of them.
    Q_EMIT send_entry->useAvailableBalance(send_entry);
    QVERIFY(send_entry->getValue().amount == sum_selected_coins);
}

void SyncUpWallet(const std::shared_ptr<CWallet>& wallet, interfaces::Node& node)
{
    WalletRescanReserver reserver(*wallet);
    reserver.reserve();
    CWallet::ScanResult result = wallet->ScanForWalletTransactions(Params().GetConsensus().hashGenesisBlock, /*start_height=*/0, /*max_height=*/{}, reserver, /*fUpdate=*/true, /*save_progress=*/false);
    QCOMPARE(result.status, CWallet::ScanResult::SUCCESS);
    QCOMPARE(result.last_scanned_block, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
    QVERIFY(result.last_failed_block.IsNull());
}

std::shared_ptr<CWallet> SetupLegacyWatchOnlyWallet(interfaces::Node& node, TestChain100Setup& test)
{
    std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(node.context()->chain.get(), "", CreateMockableWalletDatabase());
    wallet->LoadWallet();
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        wallet->SetupLegacyScriptPubKeyMan();
        // Add watched key
        CPubKey pubKey = test.coinbaseKey.GetPubKey();
        bool import_keys = wallet->ImportPubKeys({pubKey.GetID()}, {{pubKey.GetID(), pubKey}} , /*key_origins=*/{}, /*add_keypool=*/false, /*internal=*/false, /*timestamp=*/1);
        assert(import_keys);
        wallet->SetLastBlockProcessed(105, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
    }
    SyncUpWallet(wallet, node);
    return wallet;
}

std::shared_ptr<CWallet> SetupDescriptorsWallet(interfaces::Node& node, TestChain100Setup& test)
{
    std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(node.context()->chain.get(), "", CreateMockableWalletDatabase());
    wallet->LoadWallet();
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->SetupDescriptorScriptPubKeyMans();

    // Add the coinbase key
    FlatSigningProvider provider;
    std::string error;
    std::unique_ptr<Descriptor> desc = Parse("combo(" + EncodeSecret(test.coinbaseKey) + ")", provider, error, /* require_checksum=*/ false);
    assert(desc);
    WalletDescriptor w_desc(std::move(desc), 0, 0, 1, 1);
    if (!wallet->AddWalletDescriptor(w_desc, provider, "", false)) assert(false);
    CTxDestination dest = GetDestinationForKey(test.coinbaseKey.GetPubKey(), wallet->m_default_address_type);
    wallet->SetAddressBook(dest, "", wallet::AddressPurpose::RECEIVE);
    wallet->SetLastBlockProcessed(105, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
    SyncUpWallet(wallet, node);
    wallet->SetBroadcastTransactions(true);
    return wallet;
}

struct MiniGUI {
public:
    SendCoinsDialog sendCoinsDialog;
    TransactionView transactionView;
    OptionsModel optionsModel;
    std::unique_ptr<ClientModel> clientModel;
    std::unique_ptr<WalletModel> walletModel;

    MiniGUI(interfaces::Node& node, const PlatformStyle* platformStyle) : sendCoinsDialog(platformStyle), transactionView(platformStyle), optionsModel(node) {
        bilingual_str error;
        QVERIFY(optionsModel.Init(error));
        clientModel = std::make_unique<ClientModel>(node, &optionsModel);
    }

    void initModelForWallet(interfaces::Node& node, const std::shared_ptr<CWallet>& wallet, const PlatformStyle* platformStyle)
    {
        WalletContext& context = *node.walletLoader().context();
        AddWallet(context, wallet);
        walletModel = std::make_unique<WalletModel>(interfaces::MakeWallet(context, wallet), *clientModel, platformStyle);
        RemoveWallet(context, wallet, /* load_on_start= */ std::nullopt);
        sendCoinsDialog.setModel(walletModel.get());
        transactionView.setModel(walletModel.get());
    }

};

//! Simple qt wallet tests.
//
// Test widgets can be debugged interactively calling show() on them and
// manually running the event loop, e.g.:
//
//     sendCoinsDialog.show();
//     QEventLoop().exec();
//
// This also requires overriding the default minimal Qt platform:
//
//     QT_QPA_PLATFORM=xcb     src/qt/test/test_syscoin-qt  # Linux
//     QT_QPA_PLATFORM=windows src/qt/test/test_syscoin-qt  # Windows
//     QT_QPA_PLATFORM=cocoa   src/qt/test/test_syscoin-qt  # macOS
void TestGUI(interfaces::Node& node, const std::shared_ptr<CWallet>& wallet)
{
    // Create widgets for sending coins and listing transactions.
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    MiniGUI mini_gui(node, platformStyle.get());
    mini_gui.initModelForWallet(node, wallet, platformStyle.get());
    WalletModel& walletModel = *mini_gui.walletModel;
    SendCoinsDialog& sendCoinsDialog = mini_gui.sendCoinsDialog;
    TransactionView& transactionView = mini_gui.transactionView;

    // Update walletModel cached balance which will trigger an update for the 'labelBalance' QLabel.
    walletModel.pollBalanceChanged();
    // Check balance in send dialog
    CompareBalance(walletModel, walletModel.wallet().getBalance(), sendCoinsDialog.findChild<QLabel*>("labelBalance"));

    // Check 'UseAvailableBalance' functionality
    VerifyUseAvailableBalance(sendCoinsDialog, walletModel);

    // Send two transactions, and verify they are added to transaction list.
    TransactionTableModel* transactionTableModel = walletModel.getTransactionTableModel();
    QCOMPARE(transactionTableModel->rowCount({}), 105);
    uint256 txid1 = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 5 * COIN, /*rbf=*/false);
    uint256 txid2 = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 10 * COIN, /*rbf=*/true);
    // Transaction table model updates on a QueuedConnection, so process events to ensure it's updated.
    qApp->processEvents();
    QCOMPARE(transactionTableModel->rowCount({}), 107);
    QVERIFY(FindTx(*transactionTableModel, txid1).isValid());
    QVERIFY(FindTx(*transactionTableModel, txid2).isValid());

    // Call bumpfee. Test disabled, canceled, enabled, then failing cases.
    BumpFee(transactionView, txid1, /*expectDisabled=*/true, /*expectError=*/"not BIP 125 replaceable", /*cancel=*/false);
    BumpFee(transactionView, txid2, /*expectDisabled=*/false, /*expectError=*/{}, /*cancel=*/true);
    BumpFee(transactionView, txid2, /*expectDisabled=*/false, /*expectError=*/{}, /*cancel=*/false);
    BumpFee(transactionView, txid2, /*expectDisabled=*/true, /*expectError=*/"already bumped", /*cancel=*/false);

    // Check current balance on OverviewPage
    OverviewPage overviewPage(platformStyle.get());
    overviewPage.setWalletModel(&walletModel);
    walletModel.pollBalanceChanged(); // Manual balance polling update
    CompareBalance(walletModel, walletModel.wallet().getBalance(), overviewPage.findChild<QLabel*>("labelBalance"));

    // Check Request Payment button
    ReceiveCoinsDialog receiveCoinsDialog(platformStyle.get());
    receiveCoinsDialog.setModel(&walletModel);
    RecentRequestsTableModel* requestTableModel = walletModel.getRecentRequestsTableModel();

    // Label input
    QLineEdit* labelInput = receiveCoinsDialog.findChild<QLineEdit*>("reqLabel");
    labelInput->setText("TEST_LABEL_1");

    // Amount input
    SyscoinAmountField* amountInput = receiveCoinsDialog.findChild<SyscoinAmountField*>("reqAmount");
    amountInput->setValue(1);

    // Message input
    QLineEdit* messageInput = receiveCoinsDialog.findChild<QLineEdit*>("reqMessage");
    messageInput->setText("TEST_MESSAGE_1");
    int initialRowCount = requestTableModel->rowCount({});
    QPushButton* requestPaymentButton = receiveCoinsDialog.findChild<QPushButton*>("receiveButton");
    requestPaymentButton->click();
    QString address;
    for (QWidget* widget : QApplication::topLevelWidgets()) {
        if (widget->inherits("ReceiveRequestDialog")) {
            ReceiveRequestDialog* receiveRequestDialog = qobject_cast<ReceiveRequestDialog*>(widget);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("payment_header")->text(), QString("Payment information"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("uri_tag")->text(), QString("URI:"));
            QString uri = receiveRequestDialog->QObject::findChild<QLabel*>("uri_content")->text();
            QCOMPARE(uri.count("syscoin:"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("address_tag")->text(), QString("Address:"));
            QVERIFY(address.isEmpty());
            address = receiveRequestDialog->QObject::findChild<QLabel*>("address_content")->text();
            QVERIFY(!address.isEmpty());

            QCOMPARE(uri.count("amount=0.00000001"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("amount_tag")->text(), QString("Amount:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("amount_content")->text(), QString::fromStdString("0.00000001 " + CURRENCY_UNIT));

            QCOMPARE(uri.count("label=TEST_LABEL_1"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("label_tag")->text(), QString("Label:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("label_content")->text(), QString("TEST_LABEL_1"));

            QCOMPARE(uri.count("message=TEST_MESSAGE_1"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("message_tag")->text(), QString("Message:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("message_content")->text(), QString("TEST_MESSAGE_1"));
        }
    }

    // Clear button
    QPushButton* clearButton = receiveCoinsDialog.findChild<QPushButton*>("clearButton");
    clearButton->click();
    QCOMPARE(labelInput->text(), QString(""));
    QCOMPARE(amountInput->value(), CAmount(0));
    QCOMPARE(messageInput->text(), QString(""));

    // Check addition to history
    int currentRowCount = requestTableModel->rowCount({});
    QCOMPARE(currentRowCount, initialRowCount+1);

    // Check addition to wallet
    std::vector<std::string> requests = walletModel.wallet().getAddressReceiveRequests();
    QCOMPARE(requests.size(), size_t{1});
    RecentRequestEntry entry;
    DataStream{MakeUCharSpan(requests[0])} >> entry;
    QCOMPARE(entry.nVersion, int{1});
    QCOMPARE(entry.id, int64_t{1});
    QVERIFY(entry.date.isValid());
    QCOMPARE(entry.recipient.address, address);
    QCOMPARE(entry.recipient.label, QString{"TEST_LABEL_1"});
    QCOMPARE(entry.recipient.amount, CAmount{1});
    QCOMPARE(entry.recipient.message, QString{"TEST_MESSAGE_1"});
    QCOMPARE(entry.recipient.sPaymentRequest, std::string{});
    QCOMPARE(entry.recipient.authenticatedMerchant, QString{});

    // Check Remove button
    QTableView* table = receiveCoinsDialog.findChild<QTableView*>("recentRequestsView");
    table->selectRow(currentRowCount-1);
    QPushButton* removeRequestButton = receiveCoinsDialog.findChild<QPushButton*>("removeRequestButton");
    removeRequestButton->click();
    QCOMPARE(requestTableModel->rowCount({}), currentRowCount-1);

    // Check removal from wallet
    QCOMPARE(walletModel.wallet().getAddressReceiveRequests().size(), size_t{0});

    // SYSCOIN: Surface the checkpoint write error after a correct passphrase.
    const SecureString passphrase{"qt-payment-recovery"};
    QVERIFY(wallet->EncryptWallet(passphrase));
    QVERIFY(wallet->Unlock(passphrase));
    std::string refill_error;
    QVERIFY2(wallet->TopUpPQPaymentKeys(refill_error), refill_error.c_str());
    {
        LOCK(wallet->cs_wallet);
        const int height{wallet->GetLastBlockHeight()};
        QVERIFY(wallet::WalletBatch(wallet->GetDatabase()).WritePQPaymentRescanHeight(height));
        QVERIFY(wallet->LoadPQPaymentRescanHeight(height));
    }
    QVERIFY(wallet->Lock());
    auto unlock_message = [&](const QString& input) {
        AskPassphraseDialog dialog(AskPassphraseDialog::Unlock, nullptr);
        dialog.setModel(&walletModel);
        dialog.findChild<QLineEdit*>("passEdit1")->setText(input);
        QString text;
        ConfirmMessage(&text, std::chrono::milliseconds{0});
        dialog.accept();
        QApplication::processEvents();
        return text;
    };
    QCOMPARE(unlock_message("incorrect"), AskPassphraseDialog::tr("The passphrase entered for the wallet decryption was incorrect."));
    wallet::GetMockableDatabase(*wallet).m_pass = false;
    const QString checkpoint_error{unlock_message("qt-payment-recovery")};
    wallet::GetMockableDatabase(*wallet).m_pass = true;
    QCOMPARE(checkpoint_error, QString("Failed to record completed P2MR payment recovery"));
    QVERIFY(wallet->IsLocked());
}

void TestGUIWatchOnly(interfaces::Node& node, TestChain100Setup& test)
{
    const std::shared_ptr<CWallet>& wallet = SetupLegacyWatchOnlyWallet(node, test);

    // Create widgets and init models
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    MiniGUI mini_gui(node, platformStyle.get());
    mini_gui.initModelForWallet(node, wallet, platformStyle.get());
    WalletModel& walletModel = *mini_gui.walletModel;
    SendCoinsDialog& sendCoinsDialog = mini_gui.sendCoinsDialog;

    // Update walletModel cached balance which will trigger an update for the 'labelBalance' QLabel.
    walletModel.pollBalanceChanged();
    // Check balance in send dialog
    CompareBalance(walletModel, walletModel.wallet().getBalances().watch_only_balance,
                   sendCoinsDialog.findChild<QLabel*>("labelBalance"));

    // Set change address
    sendCoinsDialog.getCoinControl()->destChange = GetDestinationForKey(test.coinbaseKey.GetPubKey(), OutputType::LEGACY);

    // Time to reject "save" PSBT dialog ('SendCoins' locks the main thread until the dialog receives the event).
    QTimer timer;
    timer.setInterval(500);
    QObject::connect(&timer, &QTimer::timeout, [&](){
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (widget->inherits("QMessageBox")) {
                QMessageBox* dialog = qobject_cast<QMessageBox*>(widget);
                QAbstractButton* button = dialog->button(QMessageBox::Discard);
                button->setEnabled(true);
                button->click();
                timer.stop();
                break;
            }
        }
    });
    timer.start(500);

    // Send tx and verify PSBT copied to the clipboard.
    SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 5 * COIN, /*rbf=*/false, QMessageBox::Save);
    const std::string& psbt_string = QApplication::clipboard()->text().toStdString();
    QVERIFY(!psbt_string.empty());

    // Decode psbt
    std::optional<std::vector<unsigned char>> decoded_psbt = DecodeBase64(psbt_string);
    QVERIFY(decoded_psbt);
    PartiallySignedTransaction psbt;
    std::string err;
    QVERIFY(DecodeRawPSBT(psbt, MakeByteSpan(*decoded_psbt), err));
}

void TestGUI(interfaces::Node& node)
{
    // Set up wallet and chain with 105 blocks (5 mature blocks for spending).
    TestChain100Setup test;
    for (int i = 0; i < 5; ++i) {
        test.CreateAndProcessBlock({}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));
    }
    auto wallet_loader = interfaces::MakeWalletLoader(*test.m_node.chain, *Assert(test.m_node.args));
    test.m_node.wallet_loader = wallet_loader.get();
    node.setContext(&test.m_node);

    // "Full" GUI tests, use descriptor wallet
    const std::shared_ptr<CWallet>& desc_wallet = SetupDescriptorsWallet(node, test);
    TestGUI(node, desc_wallet);

    // Legacy watch-only wallet test
    // Verify PSBT creation.
    TestGUIWatchOnly(node, test);
}

} // namespace

void WalletTests::walletTests()
{
#ifdef Q_OS_MACOS
    if (QApplication::platformName() == "minimal") {
        // Disable for mac on "minimal" platform to avoid crashes inside the Qt
        // framework when it tries to look up unimplemented cocoa functions,
        // and fails to handle returned nulls
        // (https://bugreports.qt.io/browse/QTBUG-49686).
        QWARN("Skipping WalletTests on mac build with 'minimal' platform set due to Qt bugs. To run AppTests, invoke "
              "with 'QT_QPA_PLATFORM=cocoa test_syscoin-qt' on mac, or else use a linux or windows build.");
        return;
    }
#endif
    TestGUI(m_node);
}

// SYSCOIN: A blank descriptor wallet can request a P2MR address without enabling classical receiving.
void PQPaymentBalanceTests::blankPQReceive()
{
    TestChain100Setup test{ChainType::REGTEST,
        {"-pqpreparationheight=103", "-pqchainlockepochorigin=1440", "-pqregistrationcutoffblocks=288", "-pqfuturehorizonepochs=8"}};
    auto loader{interfaces::MakeWalletLoader(*test.m_node.chain, *test.m_node.args)};
    test.m_node.wallet_loader = loader.get();
    m_node.setContext(&test.m_node);
    for (int i = 0; i < 2; ++i) test.CreateAndProcessBlock({}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));

    WalletContext& context{*loader->context()};
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    auto wallet{CWallet::Create(context, "blank", CreateMockableWalletDatabase(),
        WALLET_FLAG_DESCRIPTORS | wallet::WALLET_FLAG_BLANK_WALLET, error, warnings)};
    QVERIFY2(wallet, error.original.c_str());
    const auto unload_wallet{UnloadOnExit(wallet)};
    std::unique_ptr<const PlatformStyle> style{PlatformStyle::instantiate("other")};
    OptionsModel options{m_node};
    QVERIFY2(options.Init(error), error.original.c_str());
    ClientModel client{m_node, &options};
    WalletModel model{interfaces::MakeWallet(context, wallet), client, style.get()};
    ReceiveCoinsDialog receive{style.get()};
    receive.setModel(&model);
    auto* const type{receive.findChild<QComboBox*>("addressType")};
    auto* const request{receive.findChild<QPushButton*>("receiveButton")};
    QVERIFY(type && request);
    QVERIFY(!model.wallet().canGetAddresses());
    QVERIFY(!request->isEnabled());
    type->setCurrentIndex(type->findData(static_cast<int>(OutputType::P2MR)));
    QVERIFY(request->isEnabled());
    // Exercise the button's receive path without opening a top-level dialog on Qt's minimal platform.
    const auto address{model.getAddressTableModel()->addRow(AddressTableModel::Receive, {}, {},
        static_cast<OutputType>(type->currentData().toInt()))};
    const auto dest{DecodeDestination(address.toStdString())};
    QVERIFY(p2mr::IsOutput(GetScriptForDestination(dest)));
    QVERIFY(model.wallet().isSpendable(dest));
    type->setCurrentIndex(type->findData(static_cast<int>(OutputType::BECH32)));
    QVERIFY(!request->isEnabled());
}

// SYSCOIN: A GUI-only restore must recover receipts outside the original payment lookahead.
void PQPaymentBalanceTests::livePQPaymentBalance()
{
    TestChain100Setup test{ChainType::REGTEST,
        {"-pqpreparationheight=103", "-pqchainlockepochorigin=1440", "-pqregistrationcutoffblocks=288", "-pqfuturehorizonepochs=8"}};
    auto loader{interfaces::MakeWalletLoader(*test.m_node.chain, *test.m_node.args)};
    test.m_node.wallet_loader = loader.get();
    m_node.setContext(&test.m_node);
    for (int i = 0; i < 2; ++i) test.CreateAndProcessBlock({}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));

    WalletContext& context{*loader->context()};
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    auto original{CWallet::Create(context, "source", CreateMockableWalletDatabase(), WALLET_FLAG_DESCRIPTORS, error, warnings)};
    QVERIFY2(original, error.original.c_str());
    const auto unload_original{UnloadOnExit(original)};
    auto restored{CWallet::Create(context, "restored", wallet::DuplicateMockDatabase(original->GetDatabase()), 0, error, warnings)};
    QVERIFY2(restored, error.original.c_str());
    const auto unload_restored{UnloadOnExit(restored)};

    // The backup knows indices 0 through 19. Its live receipt at 19 exposes the earlier payment at 20.
    std::vector<CScript> scripts;
    for (int i = 0; i <= 20; ++i) {
        auto address{original->GetNewDestination(OutputType::P2MR, "")};
        QVERIFY(address);
        scripts.push_back(GetScriptForDestination(*address));
    }
    std::unique_ptr<const PlatformStyle> style{PlatformStyle::instantiate("other")};
    OptionsModel options{m_node};
    QVERIFY2(options.Init(error), error.original.c_str());
    ClientModel client{m_node, &options};
    WalletModel model{interfaces::MakeWallet(context, restored), client, style.get()};
    OverviewPage overview{style.get()};
    overview.setWalletModel(&model);
    auto* const notice{overview.findChild<QLabel*>("labelPaymentRecovery")};
    auto* const total{overview.findChild<QLabel*>("labelTotal")};
    QVERIFY(notice);
    QVERIFY(total);
    QVERIFY(!notice->isVisibleTo(&overview));
    // SYSCOIN: Recovery only suspends the independent P2MR generator.
    ReceiveCoinsDialog receive{style.get()};
    receive.setModel(&model);
    auto* const type{receive.findChild<QComboBox*>("addressType")};
    auto* const request{receive.findChild<QPushButton*>("receiveButton")};
    QVERIFY(type && request);
    type->setCurrentIndex(type->findData(static_cast<int>(OutputType::P2MR)));
    QVERIFY(request->isEnabled());
    model.startPollBalance();

    const auto earlier{test.CreateAndProcessBlock({}, scripts[20])};
    SyncWithValidationInterfaceQueue();
    QCOMPARE(model.getCachedBalance().immature_balance, CAmount{0});
    const auto later{test.CreateAndProcessBlock({}, scripts[19])};
    SyncWithValidationInterfaceQueue();
    QVERIFY(restored->PQPaymentRescanHeight());
    const CAmount partial{later.vtx.front()->vout.front().nValue};
    const CAmount complete{partial + earlier.vtx.front()->vout.front().nValue};
    SendCoinsDialog send{style.get()};
    auto* const send_notice{send.findChild<QLabel*>("labelPaymentRecovery")};
    QVERIFY(send_notice);
    {
        // Pause just the background recovery so the timer observes the known receipt first.
        LOCK(restored->m_unlock_mutex);
        QTRY_COMPARE_WITH_TIMEOUT(model.getCachedBalance().immature_balance, partial, 30000);
        CompareBalance(model, partial, total);
        QVERIFY(notice->isVisibleTo(&overview));
        QCOMPARE(notice->text(), WalletModel::tr("Recovering payment history…"));
        // Opening Send during recovery must show the existing notice immediately.
        send.setModel(&model);
        QVERIFY(send_notice->isVisibleTo(&send));
        QCOMPARE(send_notice->text(), notice->text());
        // The wallet can advance before the GUI sees a tip notification.
        interfaces::WalletBalances snapshot;
        auto snapshot_tip{earlier.GetHash()};
        std::optional<std::string> recovery;
        QVERIFY(model.wallet().tryGetBalances(snapshot, snapshot_tip, /*refresh_balances=*/false, recovery));
        QVERIFY(snapshot_tip == later.GetHash());
        QCOMPARE(snapshot.immature_balance, partial);
        QVERIFY(recovery.has_value());
        QVERIFY(!model.wallet().getNewDestination(OutputType::P2MR, ""));
        // SYSCOIN: Switching types must re-evaluate the active recovery state.
        QVERIFY(!request->isEnabled());
        type->setCurrentIndex(type->findData(static_cast<int>(OutputType::BECH32)));
        QVERIFY(request->isEnabled());
        type->setCurrentIndex(type->findData(static_cast<int>(OutputType::P2MR)));
        QVERIFY(!request->isEnabled());
    }
    // Polling must publish the completed history even though the tip hasn't moved.
    QTRY_COMPARE_WITH_TIMEOUT(model.getCachedBalance().immature_balance, complete, 30000);
    CompareBalance(model, complete, total);
    QVERIFY(!notice->isVisibleTo(&overview));
    QVERIFY(!send_notice->isVisibleTo(&send));
    QVERIFY(!restored->PQPaymentRescanHeight());
    QVERIFY(request->isEnabled()); // SYSCOIN: recovery finished without a new block.
}

// Exercise the checkbox callback, fee/change preview, and the normal signed Send.
void PQCoinControlTests::pqCoinControlSend()
{
#ifdef Q_OS_MACOS
    if (QApplication::platformName() == "minimal") QSKIP("Qt wallet dialogs require the Cocoa platform on macOS.");
#endif
    TestChain100Setup test{ChainType::REGTEST,
        {"-pqpreparationheight=103", "-dip3params=103:103", "-pqchainlockepochorigin=1440", "-pqregistrationcutoffblocks=288",
         "-pqfuturehorizonepochs=8", "-fallbackfee=0.0001"}};
    auto loader{interfaces::MakeWalletLoader(*test.m_node.chain, *test.m_node.args)};
    test.m_node.wallet_loader = loader.get();
    m_node.setContext(&test.m_node);
    const CScript mining_script{GetScriptForRawPubKey(test.coinbaseKey.GetPubKey())};
    for (int i{0}; i < 5; ++i) test.CreateAndProcessBlock({}, mining_script);

    WalletContext& context{*loader->context()};
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    auto wallet{CWallet::Create(context, "coin-control", CreateMockableWalletDatabase(), WALLET_FLAG_DESCRIPTORS, error, warnings)};
    QVERIFY2(wallet, error.original.c_str());
    const auto unload_wallet{UnloadOnExit(wallet)};
    {
        LOCK(wallet->cs_wallet);
        FlatSigningProvider provider;
        std::string parse_error;
        auto descriptor{Parse("combo(" + EncodeSecret(test.coinbaseKey) + ")", provider, parse_error, false)};
        QVERIFY2(descriptor, parse_error.c_str());
        WalletDescriptor desc{std::move(descriptor), 0, 0, 1, 1};
        QVERIFY(wallet->AddWalletDescriptor(desc, provider, "", false));
    }
    SyncUpWallet(wallet, m_node);

    const auto pq_a{wallet->GetNewDestination(OutputType::P2MR, "")};
    const auto pq_b{wallet->GetNewDestination(OutputType::P2MR, "")};
    const auto classical{wallet->GetNewDestination(OutputType::LEGACY, "")};
    QVERIFY(pq_a && pq_b && classical);
    std::unique_ptr<const PlatformStyle> platform_style{PlatformStyle::instantiate("other")};
    OptionsModel options{m_node};
    QVERIFY2(options.Init(error), error.original.c_str());
    ClientModel client{m_node, &options};
    WalletModel model{interfaces::MakeWallet(context, wallet), client, platform_style.get()};

    wallet::CCoinControl funding_control;
    funding_control.m_feerate = CFeeRate{10000};
    int change_pos{-1};
    CAmount fee{0};
    const auto funding{model.wallet().createTransaction(
        {{*pq_a, 3 * COIN, false}, {*pq_b, 4 * COIN, false}, {*classical, 5 * COIN, false}},
        funding_control, /*sign=*/true, change_pos, fee)};
    QVERIFY2(funding, util::ErrorString(funding).original.c_str());
    test.CreateAndProcessBlock({CMutableTransaction{**funding}}, mining_script);
    SyncWithValidationInterfaceQueue();

    const auto outpoint_for = [&](const auto& destination) {
        const auto script{GetScriptForDestination(destination)};
        for (size_t i{0}; i < (*funding)->vout.size(); ++i) {
            if ((*funding)->vout[i].scriptPubKey == script) return COutPoint{(*funding)->GetHash(), static_cast<uint32_t>(i)};
        }
        return COutPoint{};
    };
    const COutPoint first{outpoint_for(*pq_a)}, second{outpoint_for(*pq_b)}, legacy{outpoint_for(*classical)};
    QVERIFY(!first.IsNull() && !second.IsNull() && !legacy.IsNull());
    const CTxDestination recipient{PKHash{}};
    const std::vector<wallet::CRecipient> recipients{{recipient, COIN, false}};

    const auto sign_psbt = [&](const std::vector<COutPoint>& prevouts, std::optional<int> sighash, bool expected) {
        CMutableTransaction draft;
        for (const auto& prevout : prevouts) draft.vin.emplace_back(prevout);
        draft.vout.emplace_back(COIN, GetScriptForDestination(recipient));
        PartiallySignedTransaction psbt{draft};
        psbt.inputs.front().sighash_type = sighash;
        PSBTOperationsDialog dialog{nullptr, &model, &client};
        dialog.openWithPSBT(std::move(psbt));
        auto* sign{dialog.findChild<QPushButton*>("signTransactionButton")};
        auto* broadcast{dialog.findChild<QPushButton*>("broadcastTransactionButton")};
        QVERIFY(sign && sign->isEnabled() && broadcast && !broadcast->isEnabled());
        sign->click();
        QCOMPARE(broadcast->isEnabled(), expected);
    };
    sign_psbt({legacy}, SIGHASH_ALL, true);
    sign_psbt({first}, SIGHASH_ALL, false);
    sign_psbt({first}, std::nullopt, true);
    sign_psbt({legacy, second}, std::nullopt, true);
    sign_psbt({legacy, second}, SIGHASH_ALL, true);
    sign_psbt({legacy, second}, SIGHASH_NONE, false);
    sign_psbt({second, legacy}, SIGHASH_ALL, false);

    // This wallet signs the ordinary input before the P2MR co-signer.
    for (const unsigned pq_index : {0U, 1U}) {
        const unsigned local_index{1U - pq_index};
        CMutableTransaction other;
        other.vin.emplace_back(uint256::ONEV, 0);
        other.vout.emplace_back(COIN, CScript{} << OP_2 << std::vector<unsigned char>(32, 1));
        CMutableTransaction draft;
        draft.vin.resize(2);
        draft.vin[local_index].prevout = legacy;
        draft.vin[pq_index].prevout = COutPoint{other.GetHash(), 0};
        draft.vout.emplace_back(6 * COIN - 2000, GetScriptForDestination(recipient));
        PartiallySignedTransaction psbt{draft};
        psbt.inputs[local_index].sighash_type = SIGHASH_ALL;
        psbt.inputs[pq_index].sighash_type = SIGHASH_DEFAULT;
        psbt.inputs[pq_index].non_witness_utxo = MakeTransactionRef(other);
        PSBTOperationsDialog dialog{nullptr, &model, &client};
        dialog.openWithPSBT(std::move(psbt));
        dialog.signTransaction();
        dialog.copyToClipboard();
        PartiallySignedTransaction result;
        std::string parse_error;
        QVERIFY(DecodeBase64PSBT(result, QApplication::clipboard()->text().toStdString(), parse_error));
        const auto data{PrecomputePSBTData(result)};
        QVERIFY(PSBTInputSignedAndVerified(result, local_index, &data));
        QVERIFY(!PSBTInputSigned(result.inputs[pq_index]));
        QVERIFY(result.inputs[pq_index].sighash_type == SIGHASH_DEFAULT);
    }

    for (const bool mixed : {false, true}) {
        SendCoinsDialog send{platform_style.get()};
        send.setModel(&model);
        const auto& pq{mixed ? second : first};
        auto* control{send.getCoinControl()};
        CoinControlDialog picker{*control, &model, platform_style.get(), recipients};
        auto* tree{picker.findChild<QTreeWidget*>("treeWidget")};
        QVERIFY(tree);
        picker.findChild<QRadioButton*>("radioListMode")->setChecked(true);
        unsigned selected{0};
        for (int row{0}; row < tree->topLevelItemCount(); ++row) {
            auto* item{tree->topLevelItem(row)};
            if (item->data(3, Qt::UserRole).toString().toStdString() != pq.hash.ToString()) continue;
            const unsigned index{item->data(3, Qt::UserRole + 1).toUInt()};
            if (index == pq.n || (mixed && index == legacy.n)) {
                item->setCheckState(0, Qt::Checked);
                ++selected;
            }
        }
        QCOMPARE(selected, mixed ? 2U : 1U);
        QVERIFY(control->IsSelected(pq));
        QCOMPARE(control->IsSelected(legacy), mixed);
        auto preview{model.wallet().estimateCoinControl(control->ListSelected(), recipients, *control)};
        QVERIFY(preview);
        QVERIFY(preview->fee > 0);
        QVERIFY(preview->change > 0);
        QVERIFY(picker.findChild<QLabel*>("labelCoinControlFee")->text().startsWith(ASYMP_UTF8));

        // Missing/unestimable selection must not throw or carry forward an old quote.
        const COutPoint missing{pq.hash, static_cast<uint32_t>((*funding)->vout.size())};
        control->Select(missing);
        CoinControlDialog::updateLabels(*control, &model, &picker, recipients);
        QCOMPARE(picker.findChild<QLabel*>("labelCoinControlFee")->text(), CoinControlDialog::tr("Unavailable"));
        control->UnSelect(missing);
        const CAmount selected_total{mixed ? 9 * COIN : 3 * COIN};
        const std::vector<wallet::CRecipient> near_change{{recipient, selected_total - preview->fee - 1, false}};
        QVERIFY(!model.wallet().estimateCoinControl(control->ListSelected(), near_change, *control));
        const std::vector<wallet::CRecipient> sweep{{recipient, selected_total, true}};
        const auto sweep_estimate{model.wallet().estimateCoinControl(control->ListSelected(), sweep, *control)};
        QVERIFY(sweep_estimate);
        QCOMPARE(sweep_estimate->change, CAmount{0});
        QVERIFY(sweep_estimate->vsize < preview->vsize);

        // Setting the address synchronously refreshes Coin Control before the amount is populated.
        auto* entry{send.findChild<SendCoinsEntry*>()};
        QVERIFY(entry && !entry->isHidden());
        entry->setAmount(2 * COIN);
        const SendCoinsRecipient request{QString::fromStdString(EncodeDestination(recipient)),
                                         mixed ? QStringLiteral("Mixed") : QStringLiteral("Payment"), COIN, {}};
        QVERIFY(send.handlePaymentRequest(request));
        const auto payment{entry->getValue()};
        QCOMPARE(payment.amount, request.amount);
        QCOMPARE(payment.label, request.label);

        QString review;
        const auto sent{SendCoins(*wallet, send, recipient, COIN, false, QMessageBox::Yes, &review)};
        QVERIFY(!sent.IsNull());
        const auto tx{model.wallet().getTx(sent)};
        QVERIFY(tx);
        // SHRINCS has a fixed witness here. The legacy input can sign shorter than its estimate.
        const auto signed_vsize{GetVirtualTransactionSize(*tx)};
        if (mixed) {
            QVERIFY(preview->vsize >= signed_vsize);
        } else {
            QCOMPARE(preview->vsize, signed_vsize);
        }
        QCOMPARE(tx->vin.size(), static_cast<size_t>(selected));
        for (const auto& in : tx->vin) {
            if (in.prevout == pq) {
                QVERIFY(!in.scriptWitness.IsNull());
            } else {
                QVERIFY(mixed && in.prevout == legacy);
                QVERIFY(!in.scriptSig.empty());
            }
        }
        QCOMPARE(tx->vout.size(), size_t{2});
        QVERIFY(std::any_of(tx->vout.begin(), tx->vout.end(), [&](const CTxOut& out) {
            return out.nValue == COIN && out.scriptPubKey == GetScriptForDestination(recipient);
        }));
        const auto actual_fee{selected_total - tx->GetValueOut()};
        QVERIFY(review.contains(SyscoinUnits::formatHtmlWithUnit(options.getDisplayUnit(), actual_fee)));
        QVERIFY(actual_fee <= preview->fee);
        QVERIFY(std::any_of(tx->vout.begin(), tx->vout.end(), [&](const CTxOut& out) {
            LOCK(wallet->cs_wallet);
            return p2mr::IsOutput(out.scriptPubKey) && wallet->IsPaymentP2MRScript(out.scriptPubKey);
        }));
        test.CreateAndProcessBlock({CMutableTransaction{*tx}}, mining_script);
        SyncWithValidationInterfaceQueue();
    }
}
