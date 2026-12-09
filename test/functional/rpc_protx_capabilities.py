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
        preparation_height = 5
        preparation_args = [
            "-mncollateral=200", "-dip3params=1:1", f"-pqpreparationheight={preparation_height}",
            "-pqchainlockepochorigin=1440", "-pqregistrationcutoffblocks=288",
            "-pqrostersnapshotlag=288", "-pqfuturehorizonepochs=8",
            "-pqfinalitypreparation=1", self.segwit,
        ]
        self.restart_node(0, extra_args=[*preparation_args, "-reindex"])
        node = self.nodes[0]
        self.wait_until(lambda: node.getblockcount() == 1)

        def check_preparation(next_height, ready):
            capabilities = node.protx_capabilities()
            p2mr_profile = node.getblockchaininfo()["p2mr"]
            for profile in (capabilities, p2mr_profile):
                assert_equal(profile["nextBlockHeight"], next_height)
                assert_equal(profile["preparationActive"], ready)
                assert_equal(profile["shrincsOwnerActive"], ready)
                assert_equal(profile["genesisHash"], node.getblockhash(0))
            assert_equal(capabilities["preparationHeight"], preparation_height)
            assert_equal(capabilities["activationHeight"], None)
            assert_equal(capabilities["pqActive"], False)
            assert_equal(p2mr_profile["shrincsPaymentActive"], ready)
            assert_equal(p2mr_profile.get("paymentSignatureSuite"), "shrincs-sha256-v1" if ready else None)

        self.generatetoaddress(node, preparation_height - 3, "mneYUmWYsuk7kySiURxCi3AGxrAqZxLgPZ")
        check_preparation(preparation_height - 1, False)
        self.generatetoaddress(node, 1, "mneYUmWYsuk7kySiURxCi3AGxrAqZxLgPZ")
        check_preparation(preparation_height, True)
        self.generatetoaddress(node, 1, "mneYUmWYsuk7kySiURxCi3AGxrAqZxLgPZ")
        self.restart_node(0, extra_args=preparation_args)
        check_preparation(preparation_height + 1, True)

        # Changing the effective preparation boundary is a DB migration,
        # not a runtime profile switch.
        changed_args = [arg.replace(f"-pqpreparationheight={preparation_height}", f"-pqpreparationheight={preparation_height + 1}")
                        for arg in preparation_args]
        disabled_args = ["-mncollateral=200", "-dip3params=1:1", self.segwit]
        self.stop_node(0)
        for args in (changed_args, disabled_args):
            node.assert_start_raises_init_error(args, "SHRINCS schedule differs", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0, extra_args=[*disabled_args, "-reindex"])
        self.wait_until(lambda: node.getblockcount() == preparation_height)
        assert_equal(node.getblockchaininfo()["p2mr"]["shrincsPaymentActive"], False)
        assert_equal(node.protx_capabilities()["shrincsOwnerActive"], False)
        self.stop_node(0)
        node.assert_start_raises_init_error(preparation_args, "SHRINCS schedule differs", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0, extra_args=disabled_args)


if __name__ == "__main__":
    ProTxCapabilitiesTest().main()

