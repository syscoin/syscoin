#!/usr/bin/env python3
# Copyright (c) 2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test logic for setting -maxtipage on command line.

Nodes don't consider themselves out of "initial block download" as long as
their best known block header time is more than -maxtipage in the past.
"""

import time

from test_framework.p2p import P2PInterface
from test_framework.test_framework import SyscoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


DEFAULT_MAX_TIP_AGE = 24 * 60 * 60


class MaxTipAgeTest(SyscoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2

    def test_maxtipage(self, maxtipage, set_parameter=True, test_deltas=True):
        node_miner = self.nodes[0]
        node_ibd = self.nodes[1]

        self.restart_node(1, [f'-maxtipage={maxtipage}'] if set_parameter else None)
        self.connect_nodes(0, 1)
        cur_time = int(time.time())

        if test_deltas:
            # tips older than maximum age -> stay in IBD
            node_ibd.setmocktime(cur_time)
            for delta in [5, 4, 3, 2, 1]:
                node_miner.setmocktime(cur_time - maxtipage - delta)
                self.generate(node_miner, 1)
                assert_equal(node_ibd.getblockchaininfo()['initialblockdownload'], True)

        # tip within maximum age -> leave IBD
        node_miner.setmocktime(max(cur_time - maxtipage, 0))
        self.generate(node_miner, 1)
        assert_equal(node_ibd.getblockchaininfo()['initialblockdownload'], False)

    def test_mining_recovery_parent(self):
        # SYSCOIN: pin one stale tip, then exercise the template guard even
        # after the one-way IBD latch and with a template already cached.
        source, miner = self.nodes
        now = int(time.time())
        source.setmocktime(now - DEFAULT_MAX_TIP_AGE - 600)
        parent = self.generate(source, 1)[0]
        self.restart_node(1, [f"-mocktime={now}"])
        miner.add_p2p_connection(P2PInterface())
        assert miner.getblockchaininfo()["initialblockdownload"]
        assert miner.startminingrecovery(parent)
        assert not miner.getblockchaininfo()["initialblockdownload"]
        template = {"rules": ["segwit"]}
        assert_equal(miner.getblocktemplate(template)["previousblockhash"], parent)
        child = self.generate(source, 1, sync_fun=self.no_op)[0]
        miner.submitheader(source.getblockheader(child, False))
        assert_equal(miner.getbestblockhash(), parent)
        assert_raises_rpc_error(-8, "exact stale", miner.startminingrecovery, parent)
        assert_raises_rpc_error(-10, "waiting", miner.getblocktemplate, template)
        assert_equal(miner.submitblock(source.getblock(child, 0)), None)
        assert_equal(miner.getbestblockhash(), child)
        assert_raises_rpc_error(-10, "waiting", miner.getblocktemplate, template)
        assert miner.startminingrecovery(child)
        assert_equal(miner.getblocktemplate(template)["previousblockhash"], child)
        self.restart_node(1, [f"-mocktime={now}"])
        assert miner.getblockchaininfo()["initialblockdownload"]

    def run_test(self):
        self.log.info("Test Syscoin recovery on one independently selected stale tip")
        self.test_mining_recovery_parent()
        self.log.info("Test IBD with maximum tip age of 24 hours (default).")
        self.test_maxtipage(DEFAULT_MAX_TIP_AGE, set_parameter=False)

        for hours in [20, 10, 5, 2, 1]:
            maxtipage = hours * 60 * 60
            self.log.info(f"Test IBD with maximum tip age of {hours} hours (-maxtipage={maxtipage}).")
            self.test_maxtipage(maxtipage)

        max_long_val = 9223372036854775807
        self.log.info(f"Test IBD with highest allowable maximum tip age ({max_long_val}).")
        self.test_maxtipage(max_long_val, test_deltas=False)


if __name__ == '__main__':
    MaxTipAgeTest().main()
