#!/usr/bin/env python3
# Copyright (c) 2026 The Syscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Revoke historical ChainLock coverage after IBD, then repair from archived blocks."""

from unittest.mock import patch

from feature_pq_chainlocks_cold_restart import ColdRestartTest
from test_framework.messages import CInv, MSG_BLOCK, MSG_WITNESS_FLAG, msg_block, msg_generic, msg_getdata
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.util import assert_equal, assert_raises_rpc_error


class ArchivePeer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.requests = []

    def on_getdata(self, message):
        self.requests.extend(request.hash for request in message.inv
                             if request.type == (MSG_BLOCK | MSG_WITNESS_FLAG))


class HistoricalCoverageTest(ColdRestartTest):
    def set_test_params(self):
        super().set_test_params()
        self.archive = {}

    def mine_blob(self, data):
        version = super().mine_blob(data)
        source = self.nodes[0]
        block_hash = source.getbestblockhash()

        # Retain the exact full network block before expiry. The ordinary
        # getblock RPC does not include sidecars.
        def read_wire(message, stream):
            message.block = stream.read()

        with patch.object(msg_block, "deserialize", read_wire):
            peer = source.add_p2p_connection(P2PInterface())
            peer.send_and_ping(msg_getdata([CInv(MSG_BLOCK | MSG_WITNESS_FLAG, int(block_hash, 16))]))
            with p2p_lock:
                full = peer.last_message["block"].block
            assert bytes.fromhex(data) in full
            source.disconnect_p2ps()
        self.archive[version] = (block_hash, full, data)
        return version

    def run_scenario(self):
        args, old, late, payload = self.build_history()
        self.add_nodes(1, offset=1, extra_args=[args])
        self.start_node(1)
        source, receiver = self.nodes
        receiver.spork("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.connect_nodes(1, 0)
        self.sync_blocks(self.nodes, timeout=480)
        self.wait_until(lambda: not receiver.getblockchaininfo()["initialblockdownload"], timeout=180)
        self.assert_unchanged_finality(receiver, None)
        assert_equal(receiver.getnevmblobdata(late, True)["data"], payload)
        assert_raises_rpc_error(-32602, "Could not find blob", receiver.getnevmblobdata, old, True)
        self.log.info("Verified history without a durable winner. Leave the branch containing the receipt")
        self.disconnect_nodes(1, 0)
        previous = receiver.getblockhash(2355)
        receiver.invalidateblock(previous)
        assert_equal(receiver.getblockcount(), 2354)
        assert not receiver.getblockchaininfo()["initialblockdownload"]
        self.assert_unchanged_finality(receiver, None)
        peer = receiver.add_outbound_p2p_connection(ArchivePeer(), p2p_idx=4)
        requests = {"rules": ["segwit"]}
        address = receiver.get_deterministic_priv_key().address
        # The request cursor can point at either carrier after the reorg.
        # Hold each response back until both mining RPCs have refused work.
        pending = {int(self.archive[v][0], 16): v for v in (self.middle, old)}
        assert_equal(len(pending), 2)
        while pending:
            peer.wait_until(lambda: any(h in pending for h in peer.requests), timeout=90)
            with p2p_lock:
                version = pending.pop(next(h for h in peer.requests if h in pending))
            block_hash, full, data = self.archive[version]
            self.log.info("Check repair at height %d", receiver.getblockheader(block_hash)["height"])
            assert_raises_rpc_error(-10, "waiting for execution recovery", receiver.getblocktemplate, requests)
            assert_raises_rpc_error(-10, "waiting for execution recovery", receiver.createauxblock,
                                    address, self.payment_btcprev(2355))
            peer.send_and_ping(msg_generic(b"block", full))
            assert_equal(receiver.getnevmblobdata(version, True)["data"], data)
        parent = receiver.getbestblockhash()
        # Scheduled BTCPREV heights require a committed parent and AuxPoW.
        replacement = self.mine_one_pq_block(receiver)
        assert_equal(receiver.getblocktemplate(requests)["previousblockhash"], replacement)
        assert replacement != previous
        assert_equal(receiver.getblockheader(replacement)["previousblockhash"], parent)
        self.assert_unchanged_finality(receiver, None)
        self.log.info("Repaired the sidecars and mined a new branch without a fresh certificate")

    def run_test(self):
        super().run_test()


if __name__ == "__main__":
    HistoricalCoverageTest().main()
