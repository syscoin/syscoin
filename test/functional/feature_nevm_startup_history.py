#!/usr/bin/env python3
# Copyright (c) 2026 The Syscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Restart a regular Core node with an empty NEVM engine before and after snapshot pruning."""

from feature_nevm_connect_after_consensus import FeatureNEVMConnectAfterConsensus
from test_framework.util import assert_equal, force_finish_mnsync, p2p_port


class NEVMStartupHistoryTest(FeatureNEVMConnectAfterConsensus):
    def set_test_params(self):
        super().set_test_params()
        self.extra_args = [[
            "-nevmstartheight=2", "-dip3params=1:1", "-mncollateral=100", "-par=2",
            "-sporkkey=cVpF924EspNh8KjYsfhgY96mmxvT6DgdWiTYMtMjuM74hJaU5psW",
        ]]

    def run_test(self):
        node = self.nodes[0]
        address = f"tcp://127.0.0.1:{p2p_port(self.num_nodes + 1)}"
        args = self.extra_args[0] + [f"-zmqpubnevm={address}"]
        self._start_zmq_responder(address)
        try:
            self.restart_node(0, args)
            force_finish_mnsync(node)
            assert_equal(node.spork("SPORK_9_SUPERBLOCKS_ENABLED", 4070908800), "success")
            self.generate(node, 4)
            retained = [int(node.getblockhash(height), 16) for height in range(2, 5)]
            assert_equal(self._applied_syshashes, retained)

            self.log.info("With retained history, an empty engine replays to the exact Core tip")
            self.stop_node(0)
            self._stop_zmq_responder()
            self._start_zmq_responder(address)
            self.start_node(0, args)
            self.wait_until(lambda: self._applied_syshashes == retained)
            assert_equal(int(node.getbestblockhash(), 16), retained[-1])
            force_finish_mnsync(node)

            # Advance beyond the three 576-block masternode snapshot retention periods.
            while node.getblockcount() < 1801:
                self.generate(node, min(50, 1801 - node.getblockcount()))
            tip = node.getbestblockhash()
            assert_equal(len(self._applied_syshashes), 1800)
            assert_equal(self._applied_syshashes[-1], int(tip, 16))
            first_block = node.getblockhash(2)
            parent = node.getblockhash(1)
            child = self._build_block(node)
            serialized_child = self._serialize_nevm_block(child, self._last_nevm_block_data).hex()

            self.log.info("An engine with the full prefix buffered keeps validating after restart")
            history = self._applied_syshashes.copy()
            self.stop_node(0)
            self._stop_zmq_responder()
            self._start_zmq_responder(address)
            self._buffered_syshashes = history.copy()
            self.start_node(0, args)
            self.wait_until(lambda: self._applied_syshashes == history)
            assert ("blockinfo", 0, 0) in self._nevm_events
            assert (
                b"durable-pair-v1:0:" + b"0" * 64,
                b"error:mock-durable-pair-buffered",
            ) in self._durable_pair_replies
            assert_equal(node.getbestblockhash(), tip)

            self.log.info("A missing historical snapshot lets the regular node continue Core-only")
            self.stop_node(0)
            self._stop_zmq_responder()
            self._start_zmq_responder(address)
            with node.assert_debug_log([
                "continuing in Core-only mode",
                f"missing deterministic masternode snapshot at height=1 block={parent}",
            ], timeout=60):
                self.start_node(0, args)
            assert ("blockinfo", 0, 0) in self._nevm_events
            assert_equal(node.getbestblockhash(), tip)
            assert_equal(node.getblock(first_block)["height"], 2)
            assert_equal(self._applied_syshashes, [])
            assert_equal(node.submitblock(serialized_child), None)
            assert_equal(node.getblockcount(), 1802)
            assert_equal(node.getbestblockhash(), child.hash)
            assert_equal(self._applied_syshashes, [])
        finally:
            self._stop_zmq_responder()


if __name__ == "__main__":
    NEVMStartupHistoryTest().main()
