#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Recover a missing PoDA sidecar from a limited peer after reindex."""

from feature_nevm_data import NEVMDataTest
from test_framework.messages import NODE_NETWORK, NODE_NETWORK_LIMITED
from test_framework.util import assert_equal, assert_raises_rpc_error


class PoDARecoveryTest(NEVMDataTest):
    def set_test_params(self):
        super().set_test_params()
        self.rpc_timeout = 600

    def run_test(self):
        self.extra_args[0].extend(["-prune=550", "-txindex=0"])
        with self.nevm_network():
            source, replay = self.nodes[:2]
            services = int(source.getnetworkinfo()["localservices"], 16)
            assert services & NODE_NETWORK_LIMITED and not services & NODE_NETWORK
            payload = b"retained PoDA".hex()
            blob = source.syscoincreatenevmblob(payload)
            self.wait_until(lambda: self.sync_mempools_helper(self.nodes))
            self.generate_helper(source, 2)
            carrier = replay.getrawtransaction(blob["txid"], True)["blockhash"]
            # Outside the 288 + 2 serving window, but inside the mandatory two hours.
            self.generate(source, 290, sync_fun=self.no_op)
            self.sync_without_finality(timeout=600)
            tip = source.getbestblockhash()
            assert_equal(source.getblockcount() - source.getblockheader(carrier)["height"], 291)
            assert_equal(replay.getnevmblobdata(blob["versionhash"], True)["data"], payload)

            # Leave only the limited source online. Rebuild from the original
            # block files with both sidecar stores absent.
            for i in range(1, self.num_nodes):
                self.stop_node(i)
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


if __name__ == "__main__":
    PoDARecoveryTest().main()
