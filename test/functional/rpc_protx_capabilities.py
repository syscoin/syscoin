#!/usr/bin/env python3
# Copyright (c) 2026 The Syscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Public Sentry signing capabilities are coherent and wallet independent."""

from test_framework.test_framework import SyscoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal


class ProTxCapabilitiesTest(SyscoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.segwit = "-testactivationheight=segwit@5"
        self.extra_args = [["-mncollateral=100", self.segwit]]

    def check_capabilities(self, collateral):
        node = self.nodes[0]
        result = node.protx_capabilities()
        assert_equal(result["version"], 1)
        assert_equal(result["network"], "regtest")
        assert_equal(result["genesisHash"], node.getblockhash(0))
        assert_equal(result["height"], node.getblockcount())
        assert_equal(result["blockHash"], node.getbestblockhash())
        assert_equal(result["nextBlockHeight"], node.getblockcount() + 1)
        assert_equal(result["requiredCollateralSatoshis"], str(collateral * 100000000))
        assert_equal(result["pqActive"], False)
        assert_equal(result["preparationActive"], False)
        assert_equal(result["era"], "legacy-v3" if result["servicePayloadVersion"] == 3 else "legacy-v1")
        assert_equal(result["preparationHeight"], None)
        assert_equal(result["activationHeight"], None)
        return result

    def run_test(self):
        before = self.check_capabilities(100)
        self.generatetoaddress(self.nodes[0], 1, "mneYUmWYsuk7kySiURxCi3AGxrAqZxLgPZ")
        after = self.check_capabilities(100)
        assert_equal(after["height"], before["height"] + 1)
        self.restart_node(0, extra_args=["-mncollateral=200", self.segwit])
        self.check_capabilities(200)
        # A preparation-only profile deliberately has no activation height.
        # The disabled sentinel is not a scheduled activation date/height.
        preparation_args = [
            "-mncollateral=200", "-dip3params=1:1", "-pqpreparationheight=3",
            "-pqchainlockepochorigin=1440", "-pqregistrationcutoffblocks=288",
            "-pqrostersnapshotlag=288", "-pqfuturehorizonepochs=8",
            "-pqfinalitypreparation=1", "-testactivationheight=shrincs-payment@5",
            "-testactivationheight=shrincs-owner@6", "-reindex",
            self.segwit,
        ]
        self.restart_node(0, extra_args=preparation_args)
        node = self.nodes[0]
        self.wait_until(lambda: node.getblockcount() == 1)
        before_preparation = node.protx_capabilities()
        assert_equal(node.getblockchaininfo()["p2mr"]["shrincsPaymentActive"], False)
        assert_equal(before_preparation["nextBlockHeight"], 2)
        assert_equal(before_preparation["preparationHeight"], 3)
        assert_equal(before_preparation["preparationActive"], False)
        assert_equal(before_preparation["activationHeight"], None)
        assert_equal(before_preparation["pqActive"], False)
        self.generatetoaddress(node, 1, "mneYUmWYsuk7kySiURxCi3AGxrAqZxLgPZ")
        at_preparation = node.protx_capabilities()
        assert_equal(at_preparation["nextBlockHeight"], 3)
        assert_equal(at_preparation["preparationActive"], True)
        assert_equal(at_preparation["activationHeight"], None)
        assert_equal(at_preparation["pqActive"], False)
        # Preparation can precede the first block allowed to contain a signed witness.
        assert_equal(node.getblockchaininfo()["p2mr"]["shrincsPaymentActive"], False)
        self.generatetoaddress(node, 1, "mneYUmWYsuk7kySiURxCi3AGxrAqZxLgPZ")
        assert_equal(node.getblockchaininfo()["p2mr"]["shrincsPaymentActive"], False)
        self.generatetoaddress(node, 1, "mneYUmWYsuk7kySiURxCi3AGxrAqZxLgPZ")
        assert_equal(node.getblockchaininfo()["p2mr"]["nextBlockHeight"], 5)
        p2mr_profile = node.getblockchaininfo()["p2mr"]
        assert_equal(p2mr_profile["shrincsPaymentActive"], True)
        assert_equal(p2mr_profile["paymentSignatureSuite"], "shrincs-sha256-v1")
        assert_equal(p2mr_profile["genesisHash"], node.getblockhash(0))
        assert_equal(p2mr_profile["shrincsOwnerActive"], False)
        assert_equal(node.protx_capabilities()["shrincsOwnerActive"], False)
        self.generatetoaddress(node, 1, "mneYUmWYsuk7kySiURxCi3AGxrAqZxLgPZ")
        assert_equal(node.getblockchaininfo()["p2mr"]["shrincsOwnerActive"], True)
        assert_equal(node.protx_capabilities()["shrincsOwnerActive"], True)
        unchanged_args = [arg for arg in preparation_args if arg != "-reindex"]
        self.restart_node(0, extra_args=unchanged_args)
        assert_equal(node.getblockchaininfo()["p2mr"]["paymentSignatureSuite"], "shrincs-sha256-v1")
        disabled_args = [arg for arg in unchanged_args if "shrincs-" not in arg]
        self.stop_node(0)
        node.assert_start_raises_init_error(disabled_args, "SHRINCS schedule differs", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0, extra_args=[*disabled_args, "-reindex"])
        self.wait_until(lambda: node.getblockcount() == 5)
        assert_equal(node.getblockchaininfo()["p2mr"]["shrincsPaymentActive"], False)
        self.stop_node(0)
        node.assert_start_raises_init_error(unchanged_args, "SHRINCS schedule differs", match=ErrorMatch.PARTIAL_REGEX)
        node.assert_start_raises_init_error(
            [*disabled_args, "-testactivationheight=shrincs-owner@6"],
            "Invalid SHRINCS activation schedule",
            match=ErrorMatch.PARTIAL_REGEX,
        )
        self.start_node(0, extra_args=disabled_args)


if __name__ == "__main__":
    ProTxCapabilitiesTest().main()

