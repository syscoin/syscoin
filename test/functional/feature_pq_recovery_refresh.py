#!/usr/bin/env python3
# Copyright (c) 2026 The Syscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise readiness funding and AuxPoW template assembly without an active quorum."""

from decimal import Decimal
from io import BytesIO
from struct import unpack_from

from feature_pq_chainlocks import PQChainLocksTest
from test_framework.auxpow_testing import mineAuxpowBlockWithMethods
from test_framework.messages import CBlock
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync


class RecoveryRefreshTest(PQChainLocksTest):
    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--fork-timing", action="store_true",
                            help="Exercise the PQ fork timing with AuxPoW outside the BTCC cadence")

    def set_test_params(self):
        super().set_test_params()
        # Regtest only auto-mines AuxPoW on BTCC candidates. The public
        # schedule needs the pool to merge-mine F and preserve the G template
        # even when neither height is a Bitcoin checkpoint.
        if self.options.fork_timing:
            self.refresh_arg = "-pqrecoveryrefresh=2315:144:60:60:5:60:5:128"
        else:
            self.refresh_arg = "-pqrecoveryrefresh=2315:142:3:10:8:1:1:24"

    def mine_merged(self, node, height):
        self.mine_pq_to_height(height - 1)
        if self.is_btcc_candidate(height):
            return self.mine_one_pq_block()
        address = node.get_deterministic_priv_key().address
        return mineAuxpowBlockWithMethods(lambda: node.createauxblock(address), node.submitauxblock)

    def check_carrier(self, node, height, group, entropy):
        block = CBlock()
        block.deserialize(BytesIO(bytes.fromhex(node.getblock(node.getblockhash(height), 0))))
        _, pushes = self.coinbase_commitment_data(block)
        extra = pushes[-1]
        offset = extra.index(b"pqrw") + 4
        size, version, q = unpack_from("<IHI", extra, offset)
        assert_equal(version, 1)
        assert_equal(q, group)
        assert_equal(extra[offset + 10:offset + 42][::-1].hex(), entropy)
        assert 70 < size <= len(extra) - offset - 4
        return extra[offset:offset + 4 + size]

    def run_test(self):
        self.configure_private_migration(extra_pq_args=[self.refresh_arg])
        node = self.nodes[0]
        force_finish_mnsync(node)
        group = 2
        snapshot, reference = (3600, 3472) if self.options.fork_timing else (3602, 3578)
        fee_source = node.getnewaddress(address_type="p2mr")
        tiny = node.getnewaddress()
        node.sendmany("", {fee_source: 1, tiny: Decimal("0.00002000")})

        def ready(source, submit=False):
            return node.protx_recovery_ready(self.payment_masternode_protx_hash,
                                             self.payment_masternode_operator_key, group, source, submit)

        self.log.info("Check the first eligible block and fund readiness from one address only")
        self.mine_pq_to_height(reference - 1)
        assert_raises_rpc_error(-8, "outside this group's readiness window", ready, self.mining_address)
        self.mine_one_pq_block()

        # Thousands of spendable rewards at a single fee address would
        # exceed the weight limit if every one were a mandatory input.
        def check_funding(tx, source):
            assert_equal(tx["version"], 87)
            assert tx["vin"]
            for prevout in tx["vin"]:
                coin = node.gettxout(prevout["txid"], prevout["vout"], False)
                assert_equal(coin["scriptPubKey"]["address"], source)

        rewards = node.listunspent(1, 9999999, [self.mining_address])
        assert len(rewards) > 1500
        for source in (self.mining_address, fee_source):
            draft = node.decoderawtransaction(ready(source))
            check_funding(draft, source)
            assert len(draft["vin"]) < len(rewards)
        assert_raises_rpc_error(-32603, "No funds at specified address", ready, node.getnewaddress())
        pending = node.getnewaddress()
        node.sendtoaddress(pending, 1)
        assert_raises_rpc_error(-32603, "No funds at specified address", ready, pending)
        # The rest of the wallet could easily pay, but the selected source cannot.
        assert node.settxfee(Decimal("0.00010000"))
        assert_raises_rpc_error(-6, "Insufficient funds", ready, tiny)
        txid = ready(self.mining_address, True)
        assert txid in node.getrawmempool()
        check_funding(node.getrawtransaction(txid, True), self.mining_address)
        mined = self.mine_one_pq_block()
        assert txid in node.getblock(mined)["tx"]
        self.mine_pq_to_height(snapshot)
        assert_raises_rpc_error(-8, "outside this group's readiness window", ready, self.mining_address)

        self.log.info("Mine the entropy and work carrier using createauxblock and submitauxblock")
        entropy_height, carrier_height = (3660, 3720) if self.options.fork_timing else (3605, 3615)
        for height in (entropy_height, carrier_height):
            assert self.is_btcc_candidate(height) != self.options.fork_timing
        entropy = self.mine_merged(node, entropy_height)
        carrier_block = self.mine_merged(node, carrier_height)
        assert_equal(node.getblockhash(entropy_height), entropy)
        assert_equal(node.getblockhash(carrier_height), carrier_block)
        carrier = self.check_carrier(node, carrier_height, group, entropy)
        self.mine_pq_to_height(carrier_height + 10)
        self.restart_node(0, extra_args=self.extra_args[0])
        assert_equal(node.getblockcount(), carrier_height + 10)
        assert_equal(self.check_carrier(node, carrier_height, group, entropy), carrier)
        assert_equal(node.getblockhash(reference + 1), mined)
        assert txid in node.getblock(mined)["tx"]


if __name__ == "__main__":
    RecoveryRefreshTest().main()
