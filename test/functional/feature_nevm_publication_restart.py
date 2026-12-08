#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Relay a saved PoDA transaction after a restart retains only its blob metadata."""
from decimal import Decimal

from test_framework.test_framework import SyscoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class PoDAPublicationRestartTest(SyscoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-persistmempool=0", "-nevmstartheight=1", "-btccstartheight=0"]]

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("source")
        source = node.get_wallet_rpc("source")
        node.createwallet("relay", disable_private_keys=True, load_on_startup=True)
        relay = node.get_wallet_rpc("relay")
        address = source.getnewaddress()
        self.generatetoaddress(node, 110, address)

        node.createwallet("mirror", disable_private_keys=True, load_on_startup=False)
        mirror = node.get_wallet_rpc("mirror")
        descriptor = node.getdescriptorinfo(f"addr({address})")["descriptor"]
        imported = mirror.importdescriptors([{"desc": descriptor, "timestamp": 0}])
        assert imported[0]["success"]

        data = b"PoDA publication recovery".hex()
        signed = source.syscoinpreparenevmblob(data, False)
        txid, blob = signed["txid"], signed["versionhash"]
        assert_equal(relay.syscoinrelaynevmblob(signed["hex"], txid, data), txid)
        assert_equal(source.syscoinpreparenevmblob(data, True), signed)
        assert_equal(mirror.gettransaction(txid)["txid"], txid)
        assert_raises_rpc_error(-4, "no matching transaction", mirror.syscoinpreparenevmblob, data, True)
        # Keep wallet rebroadcast separate from the publisher's own journal recovery.
        node.unloadwallet("source", load_on_startup=False)
        assert txid in node.getrawmempool()

        self.restart_node(0, self.extra_args[0])
        node = self.nodes[0]
        retained = node.getnevmblobdata(blob, True)
        assert_equal(retained["txid"], txid)
        assert_equal(retained["data"], data)
        assert "height" not in retained
        assert_raises_rpc_error(-5, "Transaction not in mempool", node.getmempoolentry, txid)

        relay = node.get_wallet_rpc("relay")
        assert_equal(relay.syscoincreatenevmblob(data, False, "blake2s"), {"versionhash": blob})
        assert txid not in node.getrawmempool()
        assert_equal(relay.syscoinrelaynevmblob(signed["hex"], txid, data), txid)
        assert txid in node.getrawmempool()
        block = self.generatetoaddress(node, 1, address)[0]
        mined = node.getnevmblobdata(blob, True)
        assert_equal(mined["txid"], txid)
        assert_equal(mined["data"], data)
        assert_equal(mined["blockhash"], block)
        assert txid in node.getblock(block)["tx"]

        node.loadwallet("source")
        source = node.get_wallet_rpc("source")
        assert_equal(relay.syscoinrelaynevmblob(signed["hex"], txid, data), txid)
        change, = [out for out in node.decoderawtransaction(signed["hex"])["vout"] if out["value"] > 0]
        raw = node.createrawtransaction([{"txid": txid, "vout": change["n"]}], {address: change["value"] - Decimal("0.0001")})
        child = node.sendrawtransaction(source.signrawtransactionwithwallet(raw)["hex"])
        self.generatetoaddress(node, 1, address)
        assert node.gettxout(txid, change["n"]) is None
        assert_equal(source.syscoinpreparenevmblob(data, True), signed)
        for wallet in (source, relay):
            assert_equal(wallet.syscoinrelaynevmblob(signed["hex"], txid, data), txid)
        assert child not in node.getrawmempool()
        legacy = source.syscoincreatenevmblob(data)
        assert_equal(source.syscoincreatenevmblob(data), {"versionhash": legacy["versionhash"]})
        assert_equal(node.getrawmempool(), [legacy["txid"]])


if __name__ == "__main__":
    PoDAPublicationRestartTest().main()
