// Copyright (c) 2017-2020 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_QT_TEST_WALLETTESTS_H
#define SYSCOIN_QT_TEST_WALLETTESTS_H

#include <QObject>
#include <QTest>

namespace interfaces {
class Node;
} // namespace interfaces

class WalletTests : public QObject
{
 public:
    explicit WalletTests(interfaces::Node& node) : m_node(node) {}
    interfaces::Node& m_node;

    Q_OBJECT

private Q_SLOTS:
    void walletTests();
};

// SYSCOIN: Run payment recovery with its own QtTest watchdog.
class PQPaymentBalanceTests : public QObject
{
    Q_OBJECT
public:
    explicit PQPaymentBalanceTests(interfaces::Node& node) : m_node(node) {}

private Q_SLOTS:
    void blankPQReceive(); // SYSCOIN: P2MR does not require receive descriptors.
    void livePQPaymentBalance();

private:
    interfaces::Node& m_node;
};

class PQCoinControlTests : public QObject
{
    Q_OBJECT
public:
    explicit PQCoinControlTests(interfaces::Node& node) : m_node(node) {}

private Q_SLOTS:
    void pqCoinControlSend();

private:
    interfaces::Node& m_node;
};

#endif // SYSCOIN_QT_TEST_WALLETTESTS_H
