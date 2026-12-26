#!/usr/bin/env python3
# Copyright (c) 2020 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
import time

from test_framework.messages import COIN, hash256
from test_framework.test_framework import DashTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    MASTERNODE_COLLATERAL,
    p2p_port,
)
'''
rpc_masternode.py

Test "masternode" rpc subcommands
'''

class RPCMasternodeTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(5, 3, fast_dip3_enforcement=True)
        self.extra_args[0].append("-txindex=1")
        self.extra_args[1].append("-txindex=0")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    @staticmethod
    def authenticated_peer(node, protx_hash, inbound):
        return next((
            peer for peer in node.getpeerinfo()
            if peer["masternode"]
            and peer["inbound"] == inbound
            and peer.get("verified_proregtx_hash") == protx_hash
        ), None)

    def test_wire_pq_mnauth(self):
        initiator = self.mninfo[0]
        responder = self.mninfo[1]
        initiator_node = initiator.node
        responder_node = responder.node
        initiator_stats_before = initiator_node.getnetworkinfo()["mnauth"]
        responder_stats_before = responder_node.getnetworkinfo()["mnauth"]
        unexpected_logs = [
            "deadline expired",
            "MNAUTH phase ",
            "missing MNAUTH state",
            "PQ verification admission failed",
            "MNAUTH signing admission failed",
            "pq mnauth signature verification failed",
        ]

        with initiator_node.assert_debug_log(
                [
                    "sending PQ MNAUTH, role=0",
                    "valid PQ MNAUTH for %s" % responder.proTxHash,
                ],
                unexpected_msgs=unexpected_logs,
                timeout=180):
            with responder_node.assert_debug_log(
                    [
                        "valid PQ MNAUTH for %s" % initiator.proTxHash,
                        "sending PQ MNAUTH, role=1",
                    ],
                    unexpected_msgs=unexpected_logs,
                    timeout=180):
                assert_equal(
                    initiator_node.masternode_connect(
                        "127.0.0.1:%d" % p2p_port(responder.nodeIdx)),
                    "successfully connected",
                )
                self.wait_until(
                    lambda: (
                        self.authenticated_peer(
                            initiator_node, responder.proTxHash, False)
                        is not None
                        and self.authenticated_peer(
                            responder_node, initiator.proTxHash, True)
                        is not None
                    ),
                    timeout=180,
                )

                initiator_peer = self.authenticated_peer(
                    initiator_node, responder.proTxHash, False)
                responder_peer = self.authenticated_peer(
                    responder_node, initiator.proTxHash, True)
                initiator_peer_id = initiator_peer["id"]
                responder_peer_id = responder_peer["id"]
                for peer in (initiator_peer, responder_peer):
                    assert peer["bytessent_per_msg"].get("mnauth", 0) > 0
                    assert peer["bytesrecv_per_msg"].get("mnauth", 0) > 0

                # Survive the former fixed five-second transport grace on the
                # same authenticated connection in both directions.
                time.sleep(6)
                assert_equal(
                    self.authenticated_peer(
                        initiator_node, responder.proTxHash, False)["id"],
                    initiator_peer_id,
                )
                assert_equal(
                    self.authenticated_peer(
                        responder_node, initiator.proTxHash, True)["id"],
                    responder_peer_id,
                )

        for node, before in (
                (initiator_node, initiator_stats_before),
                (responder_node, responder_stats_before)):
            after = node.getnetworkinfo()["mnauth"]
            assert after["verify_completed"] >= before["verify_completed"] + 1
            assert after["sign_completed"] >= before["sign_completed"] + 1
            assert after["verify_latency_max_us"] > 0
            assert after["sign_latency_max_us"] > 0
            for field in (
                    "verify_queue",
                    "sign_queue",
                    "initiator_sign_queue",
                    "responder_sign_queue",
                    "completion_queue",
                    "verify_inflight",
                    "sign_inflight"):
                assert_equal(after[field], 0)
            for field in (
                    "verify_failed",
                    "sign_failed",
                    "verify_saturation_drops",
                    "sign_saturation_drops",
                    "initiator_sign_saturation_drops",
                    "responder_sign_saturation_drops",
                    "verify_expired_before_execution",
                    "sign_expired_before_execution",
                    "preverify_rate_drops",
                    "sign_rate_drops",
                    "cancelled_jobs",
                    "stale_completions",
                    "completion_backpressure"):
                assert_equal(after[field], before[field])

    def test_ordinary_manual_connection_does_not_mnauth(self):
        initiator = self.mninfo[1]
        responder = self.mninfo[2]
        initiator_node = initiator.node
        responder_node = responder.node
        responder_service = "127.0.0.1:%d" % p2p_port(responder.nodeIdx)

        # Exercise the ordinary addnode path independently of any connection
        # the masternode connector might already have established.
        self.disconnect_nodes(initiator.nodeIdx, responder.nodeIdx)
        initiator_stats_before = initiator_node.getnetworkinfo()["mnauth"]
        responder_stats_before = responder_node.getnetworkinfo()["mnauth"]
        unexpected_logs = [
            "deadline expired",
            "MNAUTH phase ",
            "missing MNAUTH state",
            "claims an inbound PQ masternode connection",
            "sending PQ MNAUTH",
            "valid PQ MNAUTH",
            "PQ verification admission failed",
            "MNAUTH signing admission failed",
            "pq mnauth signature verification failed",
        ]

        def ordinary_manual_peer(node, remote_addr, inbound):
            return next((
                peer for peer in node.getpeerinfo()
                if peer["inbound"] == inbound
                and not peer["masternode"]
                and peer["connection_type"] == (
                    "inbound" if inbound else "manual")
                and peer["addr"] == remote_addr
            ), None)

        def exact_manual_pair():
            outbound = ordinary_manual_peer(
                initiator_node, responder_service, False)
            return (
                outbound,
                None if outbound is None else ordinary_manual_peer(
                    responder_node, outbound["addrbind"], True),
            )

        with initiator_node.assert_debug_log(
                ["New manual v1 peer connected"],
                unexpected_msgs=unexpected_logs,
                timeout=180):
            with responder_node.assert_debug_log(
                    ["New inbound v1 peer connected"],
                    unexpected_msgs=unexpected_logs,
                    timeout=180):
                initiator_node.addnode(responder_service, "onetry")
                self.wait_until(
                    lambda: all(peer is not None
                                for peer in exact_manual_pair()),
                    timeout=180,
                )

                initiator_peer, responder_peer = exact_manual_pair()
                assert_equal(initiator_peer["addr"], responder_service)
                initiator_addrbind = initiator_peer["addrbind"]
                assert_equal(responder_peer["addr"], initiator_addrbind)
                initiator_peer_id = initiator_peer["id"]
                responder_peer_id = responder_peer["id"]
                for peer in (initiator_peer, responder_peer):
                    assert_equal(peer["masternode"], False)
                    assert "verified_proregtx_hash" not in peer
                    assert_equal(
                        peer["bytessent_per_msg"].get("mnauth", 0), 0)
                    assert_equal(
                        peer["bytesrecv_per_msg"].get("mnauth", 0), 0)

                # The old identity leak put the inbound side into a 60-second
                # MNAUTH wait. Prove this ordinary socket is never enrolled.
                time.sleep(61)
                initiator_peer = ordinary_manual_peer(
                    initiator_node, responder_service, False)
                responder_peer = ordinary_manual_peer(
                    responder_node, initiator_addrbind, True)
                assert initiator_peer is not None
                assert responder_peer is not None
                assert_equal(initiator_peer["id"], initiator_peer_id)
                assert_equal(responder_peer["id"], responder_peer_id)
                for peer in (initiator_peer, responder_peer):
                    assert_equal(
                        peer["bytessent_per_msg"].get("mnauth", 0), 0)
                    assert_equal(
                        peer["bytesrecv_per_msg"].get("mnauth", 0), 0)

                assert_raises_rpc_error(
                    -32603,
                    "Existing ordinary connection",
                    initiator_node.masternode_connect,
                    responder_service,
                )
                initiator_peer = ordinary_manual_peer(
                    initiator_node, responder_service, False)
                responder_peer = ordinary_manual_peer(
                    responder_node, initiator_addrbind, True)
                assert initiator_peer is not None
                assert responder_peer is not None
                assert_equal(initiator_peer["id"], initiator_peer_id)
                assert_equal(responder_peer["id"], responder_peer_id)

        for node, before in (
                (initiator_node, initiator_stats_before),
                (responder_node, responder_stats_before)):
            assert_equal(node.getnetworkinfo()["mnauth"], before)

        initiator_node.disconnectnode(nodeid=initiator_peer_id)
        self.wait_until(
            lambda: (
                ordinary_manual_peer(
                    initiator_node, responder_service, False) is None
                and ordinary_manual_peer(
                    responder_node, initiator_addrbind, True) is None
            ),
            timeout=5,
        )

        dedicated_unexpected_logs = [
            "deadline expired",
            "MNAUTH phase ",
            "missing MNAUTH state",
            "PQ verification admission failed",
            "MNAUTH signing admission failed",
            "pq mnauth signature verification failed",
        ]
        with initiator_node.assert_debug_log(
                [
                    "sending PQ MNAUTH, role=0",
                    "valid PQ MNAUTH for %s" % responder.proTxHash,
                ],
                unexpected_msgs=dedicated_unexpected_logs,
                timeout=180):
            with responder_node.assert_debug_log(
                    [
                        "valid PQ MNAUTH for %s" % initiator.proTxHash,
                        "sending PQ MNAUTH, role=1",
                    ],
                    unexpected_msgs=dedicated_unexpected_logs,
                    timeout=180):
                assert_equal(
                    initiator_node.masternode_connect(responder_service),
                    "successfully connected",
                )
                self.wait_until(
                    lambda: (
                        self.authenticated_peer(
                            initiator_node, responder.proTxHash, False)
                        is not None
                        and self.authenticated_peer(
                            responder_node, initiator.proTxHash, True)
                        is not None
                    ),
                    timeout=180,
                )

                dedicated_initiator = self.authenticated_peer(
                    initiator_node, responder.proTxHash, False)
                dedicated_responder = self.authenticated_peer(
                    responder_node, initiator.proTxHash, True)
                assert_equal(dedicated_initiator["addr"], responder_service)
                assert dedicated_initiator["id"] != initiator_peer_id
                assert dedicated_responder["id"] != responder_peer_id
                for peer in (dedicated_initiator, dedicated_responder):
                    assert peer["bytessent_per_msg"].get("mnauth", 0) > 0
                    assert peer["bytesrecv_per_msg"].get("mnauth", 0) > 0

        for node, before in (
                (initiator_node, initiator_stats_before),
                (responder_node, responder_stats_before)):
            after = node.getnetworkinfo()["mnauth"]
            assert after["verify_completed"] >= before["verify_completed"] + 1
            assert after["sign_completed"] >= before["sign_completed"] + 1

    def test_operator_rotation(self):
        controller = self.nodes[0]
        observer, operator = self.mninfo[:2]
        registration = operator.proTxHash

        def verified_peer_id(record):
            peer = self.authenticated_peer(observer.node, registration, False)
            assert peer is not None
            assert_equal(peer["verified_global_key_version"], record["keyVersion"])
            assert_equal(peer["verified_global_pubkey_hash"],
                         hash256(bytes.fromhex(record["publicKey"]))[::-1].hex())
            return peer["id"]

        def mine_and_retire(txid, old_id):
            # The stale identity must leave while its process is still running.
            self.generate(controller, 1)
            assert txid in controller.getblock(controller.getbestblockhash())["tx"]
            self.wait_until(lambda: all(p["id"] != old_id for p in observer.node.getpeerinfo()))
            assert self.authenticated_peer(observer.node, registration, False) is None

        self.log.info("rotate the connected operator after activation")
        current = controller.protx_operator_key_info(registration)
        peer_id = verified_peer_id(current)
        # The outputs test may have consumed this operator's original fee change.
        controller.sendtoaddress(operator.collateral_address, 0.01)
        self.generate(controller, 1)
        new_key = controller.protx_generate_operator_keypair()["operatorKey"]
        rotation = controller.protx_rotate_operator_key(
            registration, operator.operatorKey, new_key, operator.collateral_address)
        mine_and_retire(rotation, peer_id)
        replacement = controller.protx_operator_key_info(registration)
        assert_equal(replacement["keyVersion"], current["keyVersion"] + 1)
        assert replacement["publicKey"] != current["publicKey"]
        assert_equal(replacement["childKeyCommitment"], current["childKeyCommitment"])

        # Exercise first activation of the new credential and an ordinary restart.
        idx = operator.nodeIdx
        self.extra_args[idx] = [arg for arg in self.extra_args[idx]
                                if not arg.startswith("-masternodeoperatorseed=")]
        operator.operatorKey = new_key
        for _ in range(2):
            self.stop_node(idx)
            self.start_masternode(operator)
            self.connect_nodes(0, idx)
            self.sync_blocks()
            self.test_wire_pq_mnauth()
            new_id = verified_peer_id(replacement)
            assert new_id != peer_id
            peer_id = new_id

        self.log.info("revoke the connected replacement operator")
        revoke = controller.protx_revoke(registration, new_key, 0, operator.collateral_address)
        mine_and_retire(revoke, peer_id)
        assert_raises_rpc_error(-8, "no active global key",
                                observer.node.protx_operator_key_info, registration)

    def assert_coinbase_payments(self, blockhash, expected=None):
        for node in self.nodes[:2]:
            block = node.getblock(blockhash, 2)
            result = node.masternode_payments(blockhash)[0]
            payments = result["masternodes"][0]["payees"]
            actual = [(payment["script"], payment["amount"]) for payment in payments]
            coinbase = [(out["scriptPubKey"]["hex"], int(out["value"] * COIN)) for out in block["tx"][0]["vout"]]
            self.log.info("node=%d height=%d reported=%d coinbase outputs=%s", node.index, block["height"],
                          result["amount"], [value for _, value in coinbase])
            assert_equal(result["blockhash"], blockhash)
            if expected is not None:
                assert_equal(actual, expected)
            else:
                assert actual
            for output in actual:
                assert output in coinbase, (output, coinbase)
                coinbase.remove(output)
            assert_equal(result["amount"], sum(amount for _, amount in actual))

    def activate_prepared_pq_masternodes(self):
        # SYSCOIN: Check the first subsidy reduction before the long PQ
        # preparation catch-up retires these historical payee snapshots.
        controller = self.nodes[0]
        self.generate(controller, 151 - controller.getblockcount())
        self.assert_coinbase_payments(controller.getblockhash(0), [])
        self.assert_coinbase_payments(controller.getblockhash(1), [])
        for height in (149, 150, 151):
            self.assert_coinbase_payments(controller.getblockhash(height))
        super().activate_prepared_pq_masternodes()

    def test_historical_payments(self):
        controller = self.nodes[0]
        # SYSCOIN: a confirmed input lives outside the spending block. Include
        # fees once, using the spending height's subsidy and parent payee.
        assert "txindex" in controller.getindexinfo()
        assert "txindex" not in self.nodes[1].getindexinfo()
        destination = controller.getnewaddress()
        txid = controller.sendtoaddress(destination, 1)
        outputs = controller.getrawtransaction(txid, True)["vout"]
        index = next(o["n"] for o in outputs if o["scriptPubKey"].get("address") == destination)
        # Also spend the new output in the same block with an odd fee.
        raw = controller.createrawtransaction([{"txid": txid, "vout": index}], {controller.getnewaddress(): 0.99989999})
        child = controller.sendrawtransaction(controller.signrawtransactionwithwallet(raw)["hex"])
        template = controller.getblocktemplate({"rules": ["segwit"]})
        assert {txid, child} <= {tx["txid"] for tx in template["transactions"]}
        fee_block = self.generate(controller, 1)[0]
        self.generate(controller, 1)
        total_fees = controller.getblockstats(fee_block, ["totalfee"])["totalfee"]
        assert total_fees > 10_001
        assert_equal(total_fees, sum(tx["fee"] for tx in template["transactions"]))
        expected = [(out["script"], out["amount"]) for out in template["masternode"]]
        assert expected
        self.assert_coinbase_payments(fee_block, expected)

    def run_test(self):
        self.test_historical_payments()
        self.test_wire_pq_mnauth()
        self.test_ordinary_manual_connection_does_not_mnauth()
        self.log.info("test that results from `winners` and `payments` RPCs match")
        blockhash = ""
        payments = []
        # we expect some masternodes to have 0 operator reward and some to have non-0 operator reward
        checked_0_operator_reward = False
        checked_non_0_operator_reward = False
        while not checked_0_operator_reward or not checked_non_0_operator_reward:
            self.generate(self.nodes[0], 1)
            bi = self.nodes[0].getblockchaininfo()
            height = bi["blocks"]
            blockhash = bi["bestblockhash"]
            winners_payee = self.nodes[0].masternode_winners()[str(height)]
            self.assert_coinbase_payments(blockhash)
            payments = self.nodes[0].masternode_payments(blockhash)
            assert_equal(len(payments), 1)
            payments_block = payments[0]
            payments_block_payees = payments_block["masternodes"][0]["payees"]
            payments_payee = ""
            for i in range(0, len(payments_block_payees)):
                payments_payee += payments_block_payees[i]["address"]
                if i < len(payments_block_payees) - 1:
                    payments_payee += ", "
            assert_equal(payments_block["height"], height)
            assert_equal(payments_block["blockhash"], blockhash)
            assert_equal(winners_payee, payments_payee)
            if len(payments_block_payees) == 1:
                checked_0_operator_reward = True
            if len(payments_block_payees) > 1:
                checked_non_0_operator_reward = True

        self.log.info("test various `payments` RPC options")
        payments1 = self.nodes[0].masternode_payments(blockhash, -1)
        assert_equal(payments, payments1)
        payments2_1 = self.nodes[0].masternode_payments(blockhash, 2)
        # using chaintip as a start block should return 1 block only
        assert_equal(len(payments2_1), 1)
        assert_equal(payments[0], payments2_1[0])
        payments2_2 = self.nodes[0].masternode_payments(blockhash, -2)
        # using chaintip as a start block should return 2 blocks now, with the tip being the last one
        assert_equal(len(payments2_2), 2)
        assert_equal(payments[0], payments2_2[-1])

        self.log.info("test that `masternode payments` results at chaintip match `getblocktemplate` results for that block")
        gbt_masternode = self.nodes[0].getblocktemplate({"rules": ["segwit"]})["masternode"]
        self.generate(self.nodes[0], 1)
        payments_masternode = self.nodes[0].masternode_payments()[0]["masternodes"][0]
        for i in range(0, len(gbt_masternode)):
            assert_equal(gbt_masternode[i]["payee"], payments_masternode["payees"][i]["address"])
            assert_equal(gbt_masternode[i]["script"], payments_masternode["payees"][i]["script"])
            assert_equal(gbt_masternode[i]["amount"], payments_masternode["payees"][i]["amount"])

        self.log.info("test that `masternode payments` results and `protx info` results match")
        # we expect some masternodes to have 0 operator reward and some to have non-0 operator reward
        checked_0_operator_reward = False
        checked_non_0_operator_reward = False
        while not checked_0_operator_reward or not checked_non_0_operator_reward:
            payments_masternode = self.nodes[0].masternode_payments()[0]["masternodes"][0]
            protx_info = self.nodes[0].protx_info(payments_masternode["proTxHash"])
            if len(payments_masternode["payees"]) == 1:
                assert_equal(protx_info["state"]["payoutAddress"], payments_masternode["payees"][0]["address"])
                checked_0_operator_reward = True
            else:
                assert_equal(len(payments_masternode["payees"]), 2)
                option1 = protx_info["state"]["payoutAddress"] == payments_masternode["payees"][0]["address"] and \
                    protx_info["state"]["operatorPayoutAddress"] == payments_masternode["payees"][1]["address"]
                option2 = protx_info["state"]["payoutAddress"] == payments_masternode["payees"][1]["address"] and \
                    protx_info["state"]["operatorPayoutAddress"] == payments_masternode["payees"][0]["address"]
                assert option1 or option2
                checked_non_0_operator_reward = True
            self.generate(self.nodes[0], 1)

        self.log.info("test that `masternode outputs` show correct list")
        addr1 = self.nodes[0].getnewaddress()
        addr2 = self.nodes[0].getnewaddress()
        # SYSCOIN
        self.nodes[0].sendmany('', {addr1: MASTERNODE_COLLATERAL, addr2: MASTERNODE_COLLATERAL})
        self.generate(self.nodes[0], 1)
        # we have 3 masternodes that are running already and 2 new outputs we just created
        assert_equal(len(self.nodes[0].masternode_outputs()), 5)
        self.test_operator_rotation()

if __name__ == '__main__':
    RPCMasternodeTest().main()
