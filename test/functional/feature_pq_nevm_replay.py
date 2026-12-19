#!/usr/bin/env python3
# Copyright (c) 2026 The Syscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""An empty NEVM engine must receive the authenticated BTC cursor after Core restarts."""

from feature_nevm_connect_after_consensus import FeatureNEVMConnectAfterConsensus
from feature_pq_chainlocks import (
    BTCC_NEVM_LAG,
    FIRST_ELIGIBLE_TARGET_HEIGHT,
    PQChainLocksTest,
    RECOVERY_FUTURE_BTC_HASH,
)
from test_framework.util import assert_equal, force_finish_mnsync, p2p_port


class PQNEVMReplayTest(PQChainLocksTest, FeatureNEVMConnectAfterConsensus):
    def set_test_params(self):
        super().set_test_params()
        self.carrier = FIRST_ELIGIBLE_TARGET_HEIGHT + BTCC_NEVM_LAG
        self.base_args.append(f"-nevmstartheight={self.carrier}")

    def skip_test_if_missing_module(self):
        super().skip_test_if_missing_module()
        self.skip_if_no_py3_zmq()
        self.skip_if_no_syscoind_zmq()

    def payment_btcprev(self, height):
        # The second candidate must also be present in the independent header fixture.
        return RECOVERY_FUTURE_BTC_HASH if height == self.carrier else super().payment_btcprev(height)

    def run_test(self):
        node = self.nodes[0]
        address = f"tcp://127.0.0.1:{p2p_port(self.num_nodes + 1)}"
        self.base_args.append(f"-zmqpubnevm={address}")
        self._start_zmq_responder(address)
        try:
            _, predecessor = self.configure_private_migration()
            target, args, artifact, _, _ = self.generate_full_dimension_fixture(predecessor)
            self.admit_chainlock_artifact(artifact, FIRST_ELIGIBLE_TARGET_HEIGHT, target, "pq-replay")
            self.mine_pq_to_height(self.carrier)
            tip = node.getbestblockhash()
            _, receipt = self.read_btcc_receipt(tip)
            cursor = int(self.payment_btcprev(FIRST_ELIGIBLE_TARGET_HEIGHT), 16)
            assert_equal(receipt["cursor_btc_hash"], cursor)
            assert_equal(self._applied_syshashes, [int(tip, 16)])

            # The carrier is newer than the last lock. Only the original
            # certificate can authorize replay after the in-memory check is lost.
            # SYSCOIN: Exercise the stored cursor and certificate with a fresh engine each time.
            for extra in ([], ['-reindex-chainstate'], ['-reindex']):
                self.log.info('Replay with %s', extra or 'ordinary restart')
                self.stop_node(0)
                self._stop_zmq_responder()
                self._start_zmq_responder(address)
                forwarded = []

                def record(request):
                    forwarded.append((request.sysblockhash, request.btcprevhash))
                    return b"connected"

                self._connect_response = record
                with node.assert_debug_log(["NEVM startup recovery wake"], timeout=60):
                    self.start_node(0, args + extra)
                force_finish_mnsync(node)
                self.wait_until(lambda: self._applied_syshashes == [int(tip, 16)], timeout=30)
                assert_equal(forwarded, [(int(tip, 16), cursor)])
                assert_equal(node.getbestchainlock()["blockhash"], target)
                assert_equal(node.getbestblockhash(), tip)
                _, restored = self.read_btcc_receipt(tip)
                assert_equal(restored['cursor_btc_hash'], cursor)
        finally:
            self._stop_zmq_responder()


if __name__ == "__main__":
    PQNEVMReplayTest().main()
