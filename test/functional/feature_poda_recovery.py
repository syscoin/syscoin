#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test PoDA sidecar handling during disk imports and recovery from a limited peer."""

from unittest.mock import patch

from feature_nevm_data import NEVMDataTest
from test_framework.authproxy import JSONRPCException
from test_framework.auxpow_testing import createAuxBlockWithBTCPREVIfRequired
from test_framework.messages import (
    CInv, MSG_BLOCK, MSG_WITNESS_BLOCK_NO_PODA, MSG_WITNESS_FLAG,
    NODE_NETWORK, NODE_NETWORK_LIMITED, msg_block, msg_generic, msg_getdata, msg_inv, ser_string,
)
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync


class PoDARecoveryTest(NEVMDataTest):
    def set_test_params(self):
        super().set_test_params()
        self.rpc_timeout = 600

    def check_sidecar_requests(self, source, tx, payload):
        carrier = tx["blockhash"]
        raw = bytes.fromhex(source.getblock(carrier, 0))
        assert raw.endswith(ser_string(b"nevmblock"))
        assert any(vin.get("txinwitness") for t in source.getblock(carrier, 2)["tx"] for vin in t["vin"])
        script, = [bytes.fromhex(out["scriptPubKey"]["hex"]) for out in tx["vout"]
                   if out["scriptPubKey"]["hex"].startswith("6a")]

        # RPC omits the vector entirely. P2P keeps its length even when empty.
        # The framework block decoder skips the NEVM tail and cannot read PoDA.
        prefix, suffix = raw.split(ser_string(script))
        prefix += ser_string(script)

        def read_wire(message, stream):
            message.block = stream.read()

        with patch.object(msg_block, "deserialize", read_wire):
            peer = source.add_p2p_connection(P2PInterface())
            for kind, command, data in [
                (MSG_WITNESS_BLOCK_NO_PODA, "blocknopoda", b""),
                (MSG_BLOCK | MSG_WITNESS_FLAG, "block", bytes.fromhex(payload)),
            ]:
                peer.send_and_ping(msg_getdata([CInv(kind, int(carrier, 16))]))
                with p2p_lock:
                    assert_equal(peer.last_message[command].block, prefix + ser_string(data) + suffix)
            source.disconnect_p2ps()
            return prefix + ser_string(bytes.fromhex(payload)) + suffix

    def mine_past_serving_window(self, source, carrier):
        # Outside the 288 + 2 serving window, but inside the mandatory two hours.
        carrier_height = source.getblockheader(carrier)["height"]
        assert_equal(source.getblockcount(), carrier_height + 1)
        target = carrier_height + 291
        try:
            self.generate(source, 290, sync_fun=self.no_op)
        except JSONRPCException as error:
            if (error.error["code"] != -1 or
                    error.error["message"] != "Could not fetch NEVM block nevm-response-not-found"):
                raise

            # A missed mock status reply gates mining after a possibly partial
            # batch. Wait for Core to verify the same parent before one retry.
            tip = source.getbestblockhash()
            height = source.getblockheader(tip)["height"]
            assert carrier_height < height < target
            self.log.warning("Waiting for NEVM recovery at height %d before mining to %d", height, target)

            def mining_ready():
                try:
                    # Recovery can finish on a scheduled BTCPREV height.
                    template = createAuxBlockWithBTCPREVIfRequired(
                        source, source.get_deterministic_priv_key().address)
                except JSONRPCException as pending:
                    if (pending.error["code"] == -10 and
                            pending.error["message"] == "NEVM block production is waiting for execution recovery"):
                        return False
                    raise
                assert_equal(template["previousblockhash"], tip)
                return True

            self.wait_until(mining_ready)
            assert_equal(source.getblockhash(carrier_height), carrier)
            assert_equal(len(self._zmq_applied_syshashes), height - self._nevm_start_height + 1)
            assert_equal(self._zmq_applied_syshashes[-1], int(tip, 16))
            self.generate(source, target - height, sync_fun=self.no_op)

    def run_test(self):
        self.extra_args[0].extend(["-prune=550", "-txindex=0"])
        with self.nevm_network():
            source, replay = self.nodes[:2]
            services = int(source.getnetworkinfo()["localservices"], 16)
            assert services & NODE_NETWORK_LIMITED and not services & NODE_NETWORK
            payload = b"retained PoDA".hex()
            blob = source.syscoincreatenevmblob(payload)
            self.wait_until(lambda: self.sync_mempools_helper(self.nodes))
            self.generate_helper(source, 1)
            tx = replay.getrawtransaction(blob["txid"], True)
            carrier = tx["blockhash"]
            self.check_sidecar_requests(source, tx, payload)
            self.generate_helper(source, 1)
            self.mine_past_serving_window(source, carrier)
            self.sync_without_finality(timeout=600)
            tip = source.getbestblockhash()
            assert_equal(source.getblockcount() - source.getblockheader(carrier)["height"], 291)
            assert_equal(replay.getnevmblobdata(blob["versionhash"], True)["data"], payload)

            for i in range(1, self.num_nodes):
                self.stop_node(i)

            # Only the miner is guaranteed to have written the blocks in order.
            # A fresh -loadblock import has neither future headers nor sidecars.
            self.log.info("Importing post-upgrade PoDA blocks on a fresh disconnected node")
            assert source.getblockheader(carrier)["height"] >= self.pq_activation_height()
            importer = self.nodes[4]
            importer.chain_path.rename(importer.chain_path.with_suffix(".held"))
            args = [arg for arg in self.extra_args[4] if not arg.startswith("-masternode")]
            args.extend(f"-loadblock={path}" for path in sorted(source.blocks_path.glob("blk*.dat")))
            self.start_node(4, extra_args=[f"-mocktime={self.mocktime}", "-networkactive=0", *args])
            assert_equal(importer.getbestblockhash(), tip)
            assert importer.getblockchaininfo()["initialblockdownload"]
            assert_raises_rpc_error(-32602, "Could not find", importer.getnevmblobdata, blob["versionhash"], True)
            self.stop_node(4)

            # Rebuild from the original block files with both sidecar stores absent.
            for name in ("nevmblobdata", "nevmdata"):
                (replay.chain_path / name).rename(replay.chain_path / (name + ".held"))
            self.start_node(1, extra_args=[f"-mocktime={self.mocktime}", "-reindex", *self.extra_args[1]])
            self.wait_until(lambda: replay.getbestblockhash() == tip, timeout=600)
            assert replay.getblockchaininfo()["initialblockdownload"]
            assert_raises_rpc_error(-32602, "Could not find", replay.getnevmblobdata, blob["versionhash"], True)

            self.log.info("Waiting for automatic PoDA recovery from the limited peer")
            self.connect_nodes(1, 0, wait_for_connect=False)
            self.wait_until(lambda: not replay.getblockchaininfo()["initialblockdownload"], timeout=120)
            assert_equal(replay.getnevmblobdata(blob["versionhash"], True)["data"], payload)
            assert_equal(replay.getbestblockhash(), tip)
            self.assert_no_pq_finality([source, replay])

            # A cold receiver has headers but no ChainLock yet. Fetch the
            # witness block first, then repair the still-uncovered carrier.
            self.log.info("Testing a historical download before finality is available")
            payload = b"cold PoDA".hex()
            blob = source.syscoincreatenevmblob(payload)
            carrier = self.generate(source, 1, sync_fun=self.no_op)[0]
            self.sync_without_finality([source, replay])
            assert blob["txid"] in source.getblock(carrier)["tx"]
            full = self.check_sidecar_requests(replay, replay.getrawtransaction(blob["txid"], True), payload)
            self.bump_mocktime(9 * 3600, [source, replay])
            force_finish_mnsync(source)
            tip = self.generate(source, 8, sync_fun=self.no_op)[-1]
            self.sync_without_finality([source, replay])
            assert source.getblockheader(tip)["mediantime"] - source.getblockheader(carrier)["mediantime"] > 8 * 3600
            cold = self.nodes[2]
            self.start_node(2, extra_args=[f"-mocktime={self.mocktime}", "-maxtipage=3600", "-debug=net", *self.extra_args[2]])
            assert cold.getblockchaininfo()["initialblockdownload"]
            with cold.assert_debug_log(["received: blocknopoda", f"Requesting pending PoDA block {carrier}"]):
                self.connect_nodes(2, 1, wait_for_connect=False)
                self.wait_until(lambda: cold.getbestblockhash() == tip and
                                not cold.getblockchaininfo()["initialblockdownload"], timeout=90)
            assert_equal(cold.getnevmblobdata(blob["versionhash"], True)["data"], payload)
            self.assert_no_pq_finality([cold])

            # A tagged reply makes the violation unambiguous even if the two
            # peers disagree about the finality or age of the block.
            self.log.info("Checking explicit no-PoDA reply enforcement")
            receiver = self.nodes[3]
            self.start_node(3, extra_args=[f"-mocktime={self.mocktime}", "-maxtipage=3600", "-debug=net", *self.extra_args[3]])
            for h in range(receiver.getblockcount() + 1, source.getblockcount() + 1):
                receiver.submitheader(source.getblockheader(source.getblockhash(h), False))
            peer = receiver.add_outbound_p2p_connection(P2PInterface(), p2p_idx=3)
            peer.send_message(msg_inv([CInv(MSG_BLOCK, int(tip, 16))]))
            peer.wait_until(lambda: "getdata" in peer.last_message and any(
                inv.hash == int(carrier, 16) and inv.type == MSG_WITNESS_BLOCK_NO_PODA
                for inv in peer.last_message["getdata"].inv), timeout=10)
            with receiver.assert_debug_log(["DISCOURAGE THRESHOLD EXCEEDED: blocknopoda contains PoDA"]):
                peer.send_message(msg_generic(b"blocknopoda", full))
                peer.wait_for_disconnect(timeout=10)
            assert receiver.getblockchaininfo()["initialblockdownload"]
            assert_raises_rpc_error(-32602, "Could not find", receiver.getnevmblobdata, blob["versionhash"], True)


if __name__ == "__main__":
    PoDARecoveryTest().main()
