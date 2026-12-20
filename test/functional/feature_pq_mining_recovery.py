#!/usr/bin/env python3
# Copyright (c) 2026 The Syscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Restart the template provider and peers after a 25-hour PoW outage."""

import time

from feature_nevm_data import NEVMDataTest
from test_framework.auxpow_testing import createAuxBlockWithBTCPREVIfRequired, mineAuxpowBlockWithMethods
from test_framework.util import assert_equal, assert_raises_rpc_error


class MiningRecoveryTest(NEVMDataTest):
    def set_test_params(self):
        super().set_test_params()
        self.rpc_timeout = 420

    def run_test(self):
        with self.nevm_network():
            miner = self.nodes[0]
            payload = b"retained across a cold mining restart".hex()
            blob = miner.syscoincreatenevmblob(payload)
            self.wait_until(lambda: self.sync_mempools_helper(self.nodes))
            self.generate_helper(miner, 1)
            self.sync_without_finality()
            parent = miner.getbestblockhash()
            assert blob["txid"] in miner.getblock(parent)["tx"]
            assert_raises_rpc_error(-8, "exact stale", miner.startminingrecovery, parent)
            self.stop_nodes()

            self.log.info("Restart all five nodes on the stale tip with no signing quorum")
            self.mocktime += 25 * 3600
            self.start_nodes([[f"-mocktime={self.mocktime}", "-networkactive=0", *args]
                              for args in self.extra_args])
            assert_raises_rpc_error(-9, "connected peer", miner.startminingrecovery, parent)
            for node in self.nodes:
                node.setnetworkactive(True)
            for i in range(1, self.num_nodes):
                self.connect_nodes(i, 0)
            self.sync_blocks(timeout=60)
            assert all(n.getblockchaininfo()["initialblockdownload"] for n in self.nodes)
            self.assert_retained_unlocked_blobs(self.nodes, [(blob["versionhash"], payload)])
            assert_raises_rpc_error(-8, "exact stale", miner.startminingrecovery,
                                    miner.getblockhash(miner.getblockcount() - 1))
            assert_raises_rpc_error(-8, "non-Sentry", self.nodes[1].startminingrecovery, parent)
            assert miner.getblockchaininfo()["initialblockdownload"]

            self.log.info("Authorize just the independently identified parent on the miner")
            assert miner.startminingrecovery(parent)
            self.wait_until(lambda: not miner.getblockchaininfo()["initialblockdownload"])

            def synchronized():
                time.sleep(1)
                self.bump_mocktime(1)
                return miner.mnsync("status")["IsSynced"]

            self.wait_until(synchronized, timeout=90)
            assert all(n.getblockchaininfo()["initialblockdownload"] for n in self.nodes[1:])
            template = miner.getblocktemplate({"rules": ["segwit"]})
            assert_equal(template["previousblockhash"], parent)
            candidate = createAuxBlockWithBTCPREVIfRequired(miner, miner.get_deterministic_priv_key().address)
            assert_equal(candidate["previousblockhash"], parent)
            assert_equal(candidate["height"], template["height"])
            self.log.info("Mine the first fresh AuxPoW block at %d", candidate["height"])
            mined = mineAuxpowBlockWithMethods(lambda: candidate, miner.submitauxblock)
            self.sync_without_finality()
            for node in self.nodes:
                assert_equal(node.getbestblockhash(), mined)
                assert not node.getblockchaininfo()["initialblockdownload"]
            self.assert_retained_unlocked_blobs(self.nodes, [(blob["versionhash"], payload)])
            assert_raises_rpc_error(-8, "exact stale", miner.startminingrecovery, parent)


if __name__ == "__main__":
    MiningRecoveryTest().main()
