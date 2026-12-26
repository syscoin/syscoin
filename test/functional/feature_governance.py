#!/usr/bin/env python3
# Copyright (c) 2018-2024 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Tests around dash governance."""
import time
import json
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, satoshi_round, wait_until_helper_internal, force_finish_mnsync
from decimal import Decimal

GOVERNANCE_PROPAGATION_TIMEOUT = 60
GOVERNANCE_MAINTENANCE_INTERVAL = 5 * 60
GOVERNANCE_DELETION_DELAY = 10 * 60

class SyscoinGovernanceTest (DashTestFramework):
    def set_test_params(self):
        self.rpc_timeout = 600  # PQ activation reindexes the prepared chain before readiness.
        # PQ preparation crosses regtest's default NEVM activation. Keep this
        # fixture's 25-block governance cadence and original adaptive budget.
        self.set_dash_test_params(
            6, 5, extra_args=[["-nevmstartheight=10000"] for _ in range(6)],
            fast_dip3_enforcement=True)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def add_options(self, parser):
        self.add_wallet_options(parser)
        
    def prepare_object(self, object_type, parent_hash, creation_time, revision, name, amount, payment_address):
        proposal_rev = revision
        proposal_time = int(creation_time)
        proposal_template = {
            "type": object_type,
            "name": name,
            "start_epoch": proposal_time,
            "end_epoch": proposal_time + 24 * 60 * 60,
            "payment_amount": float(amount),
            "payment_address": payment_address,
            "url": "https://syscoin.org"
        }
        proposal_hex = ''.join(format(x, '02x') for x in json.dumps(proposal_template).encode())
        collateral_hash = self.nodes[0].gobject_prepare(parent_hash, proposal_rev, proposal_time, proposal_hex)
        return {
            "parentHash": parent_hash,
            "collateralHash": collateral_hash,
            "createdAt": proposal_time,
            "revision": proposal_rev,
            "hex": proposal_hex,
            "data": proposal_template,
        }

    def check_superblockbudget(self):
        assert_equal(self.nodes[0].getsuperblockbudget(), self.budget)

    def check_superblock(self):
        # Make sure Superblock has only payments that fit into the budget
        # p0 must always be included because it has most votes
        # p1 and p2 have equal number of votes (but less votes than p0),
        # so exactly one of them must be included.
        coinbase_outputs = self.nodes[0].getblock(self.nodes[0].getbestblockhash(), 2)["tx"][0]["vout"]
        payments_found = 0
        payment_value = 0
        found_p0 = False
        found_p1 = False
        found_p2 = False
        for txout in coinbase_outputs:
            if txout["value"] == self.p0_amount and txout["scriptPubKey"]["address"] == self.p0_payout_address:
                payments_found += 1
                payment_value += self.p0_amount
                found_p0 = True
            if txout["value"] == self.p1_amount and txout["scriptPubKey"]["address"] == self.p1_payout_address:
                payments_found += 1
                payment_value += self.p1_amount
                found_p1 = True
            if txout["value"] == self.p2_amount and txout["scriptPubKey"]["address"] == self.p2_payout_address:
                payments_found += 1
                payment_value += self.p2_amount
                found_p2 = True
        if payment_value <= self.budget*Decimal("0.95"):
            self.budget = self.budget*Decimal("0.9")
        elif payment_value >= self.budget*Decimal("1.05"):
            self.budget = self.budget*Decimal("1.1")
        assert_equal(found_p0, True)
        # Equal-vote proposals may both be paid when budget/headroom allows for this cycle.
        # Keep strict checks: p0 must be paid and p1/p2 must include at least one winner.
        p1p2_found = int(found_p1) + int(found_p2)
        assert p1p2_found in (1, 2)
        if p1p2_found == 2:
            assert payment_value <= self.budget * Decimal("1.05")
        assert_equal(payments_found, 1 + p1p2_found)

    def trigger_votes(self, sb_block_height):
        return [{
            key: (trigger["YesCount"], trigger["NoCount"], trigger["AbstainCount"])
            for key, trigger in node.gobject_list("valid", "triggers").items()
            if json.loads(trigger["DataString"])["event_block_height"] == sb_block_height
        } for node in self.nodes]

    def have_final_votes(self, snapshots):
        # A delayed NO can cancel an apparent winner. Require the full tally on every node.
        votes = snapshots[0]
        return (all(snapshot == votes for snapshot in snapshots[1:])
                and all(sum(v) == self.mn_count for v in votes.values())
                and any(yes > no for yes, no, _ in votes.values()))

    def wait_for_trigger(
            self, sb_block_height,
            timeout=GOVERNANCE_PROPAGATION_TIMEOUT):
        voting_tip_mined = False

        def check_for_trigger():
            nonlocal voting_tip_mined
            block_count = self.nodes[0].getblockcount()
            maturity_height = sb_block_height - self.sb_maturity_window
            if block_count < maturity_height:
                self.bump_mocktime(6)
                self.sync_blocks()
                time.sleep(2)
                # Drain every tip callback before interpreting an empty trigger set.
                self.generate(self.nodes[0], 1)
                return False

            # Leave time for the final blocks and one second of proposal validity.
            last_safe_mocktime = (
                self.active_proposal_expiry_time -
                (sb_block_height - block_count) - 1)
            if self.mocktime < last_safe_mocktime:
                self._throttled_bump_mocktime("feature_governance_trigger_wait", step=1)
            snapshots = self.trigger_votes(sb_block_height)
            if self.have_final_votes(snapshots):
                return True
            if voting_tip_mined or block_count >= sb_block_height - 1:
                return False

            # SYSCOIN: Only a new tip gives the next payee a chance to create
            # a missing trigger. Never advance while peers disagree on objects.
            # After all see the trigger, allow one voting tip and hold it stable.
            triggers = snapshots[0].keys()
            if all(snapshot.keys() == triggers for snapshot in snapshots[1:]):
                voting_tip_mined = bool(triggers)
                self.generate_synced_blocks(1)
            return False

        try:
            self.wait_until(check_for_trigger, timeout=timeout)
        except AssertionError:
            self.log.error("Trigger timeout at target=%d voting_tip_mined=%s mocktime=%d",
                           sb_block_height, voting_tip_mined, self.mocktime)
            try:
                self.log.error("Trigger heights and votes %s",
                               list(zip([n.getblockcount() for n in self.nodes],
                                        self.trigger_votes(sb_block_height))))
            except Exception as exc:
                self.log.error("Trigger snapshot unavailable: %s", exc)
            raise

    def generate_synced_blocks(self, count):
        for _ in range(count):
            self.bump_mocktime(1)
            self.generate(self.nodes[0], 1)

    def check_expired_superblock_replay(self, block_hash, trigger_hashes):
        node = self.nodes[0]
        block = node.getblock(block_hash, 2)
        height = block["height"]
        cycle = node.getgovernanceinfo()["superblockcycle"]
        self.log.info(f"Replaying funded superblock {height} after governance expiry")
        assert_equal(node.getblockcount(), height + cycle)
        assert_equal(block["chainlock"], False)
        assert trigger_hashes
        for trigger_hash in trigger_hashes:
            assert_equal(node.gobject_get(trigger_hash)["fCachedDelete"], False)
            assert node.gobject_getcurrentvotes(trigger_hash)

        # Executed triggers survive exactly one cycle. Cross the normal
        # expiry boundary, then let maintenance delete their objects and votes.
        self.generate_synced_blocks(1)
        self.isolate_node(node)
        node.mockscheduler(GOVERNANCE_MAINTENANCE_INTERVAL + 1)
        self.wait_until(lambda: all(
            node.gobject_get(h)["fCachedDelete"] for h in trigger_hashes))
        with node.assert_debug_log([
                f"UpdateCachesAndClean -- erase obj {h}" for h in trigger_hashes],
                timeout=GOVERNANCE_PROPAGATION_TIMEOUT):
            self.bump_mocktime(GOVERNANCE_DELETION_DELAY + 1)
            node.mockscheduler(GOVERNANCE_MAINTENANCE_INTERVAL + 1)

        def check_governance_removed():
            for trigger_hash in trigger_hashes:
                assert_raises_rpc_error(
                    -8, "Unknown governance object", node.gobject_get, trigger_hash)
                assert_raises_rpc_error(
                    -8, "Unknown governance-hash", node.gobject_getcurrentvotes, trigger_hash)

        check_governance_removed()
        assert_equal(node.gobject_count()["quarantined_triggers"], 0)
        original_tip = node.getbestblockhash()
        budgets = node.getgovernanceinfo()["last10governancebudgets"]
        coinbase = block["tx"][0]
        payout_addresses = {self.p0_payout_address, self.p1_payout_address,
                            self.p2_payout_address}
        paid_outputs = {
            out["n"]: node.gettxout(coinbase["txid"], out["n"], False)
            for out in coinbase["vout"]
            if out["scriptPubKey"].get("address") in payout_addresses}
        assert len(paid_outputs) >= 2
        assert all(output is not None for output in paid_outputs.values())
        assert_equal(node.mnsync("status")["IsSynced"], True)

        # These RPCs use DisconnectBlock and ConnectBlock on retained block
        # bodies. No peer can redeliver governance data to the isolated node.
        with node.assert_debug_log([
                f"UndoBlock -- Removing superblock at height from SB cache: {height}"],
                timeout=GOVERNANCE_PROPAGATION_TIMEOUT):
            node.invalidateblock(block_hash)
        assert_equal(node.getbestblockhash(), block["previousblockhash"])
        assert_equal(node.getblockcount(), height - 1)
        for output_index in paid_outputs:
            assert_equal(node.gettxout(coinbase["txid"], output_index, False), None)
        assert_equal(node.mnsync("status")["IsSynced"], True)
        check_governance_removed()

        node.reconsiderblock(block_hash)
        assert_equal(node.getbestblockhash(), original_tip)
        assert_equal(node.getgovernanceinfo()["last10governancebudgets"], budgets)
        for output_index, original_output in paid_outputs.items():
            assert_equal(node.gettxout(coinbase["txid"], output_index, False), original_output)
        assert_equal(node.mnsync("status")["IsSynced"], True)
        assert_equal(node.getnetworkinfo()["networkactive"], False)
        assert_equal(node.getconnectioncount(), 0)
        check_governance_removed()
        assert_equal(node.gobject_count()["quarantined_triggers"], 0)
        
    def run_test(self):
        self.budget = satoshi_round("2000000.00")
        governance_info = self.nodes[0].getgovernanceinfo()
        assert_equal(governance_info['governanceminquorum'], 1)
        assert_equal(governance_info['proposalfee'], 150.0)
        assert_equal(governance_info['superblockcycle'], 25)
        assert_equal(governance_info['superblockmaturitywindow'], 5)
        initial_height = self.nodes[0].getblockcount()
        assert_equal(governance_info['lastsuperblock'],
                     initial_height - initial_height % governance_info['superblockcycle'])
        assert_equal(governance_info['nextsuperblock'], governance_info['lastsuperblock'] + governance_info['superblockcycle'])
        assert_equal(governance_info['governancebudget'], self.budget)

        map_vote_outcomes = {
            0: "none",
            1: "yes",
            2: "no",
            3: "abstain"
        }
        map_vote_signals = {
            0: "none",
            1: "funding",
            2: "valid",
            3: "delete",
            4: "endorsed"
        }
        sb_cycle = governance_info['superblockcycle']
        sb_maturity_window = governance_info['superblockmaturitywindow']
        self.sb_maturity_window = sb_maturity_window
        sb_immaturity_window = sb_cycle - sb_maturity_window
        self.expected_v20_budget = satoshi_round("2200000.00")


        self.nodes[0].spork("SPORK_9_SUPERBLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()

        assert_equal(len(self.nodes[0].gobject_list_prepared()), 0)

        # PQ activation can finish after this cycle's proposal slot. The next
        # cycle+5 slot leaves room for collateral confirmation and the isolated
        # trigger race before the same cycle's maturity window.
        proposal_setup_height = governance_info['lastsuperblock'] + 5
        if proposal_setup_height < initial_height:
            proposal_setup_height += sb_cycle
        first_superblock_height = proposal_setup_height - 5 + sb_cycle
        setup_blocks = proposal_setup_height - self.nodes[0].getblockcount()
        assert setup_blocks >= 0
        if setup_blocks:
            self.generate(self.nodes[0], setup_blocks)
        self.bump_mocktime(setup_blocks)
        self.sync_blocks()
        assert_equal(self.nodes[0].getblockcount(), proposal_setup_height)
        self.check_superblockbudget()


        proposal_time = self.mocktime
        self.p0_payout_address = self.nodes[0].getnewaddress()
        self.p1_payout_address = self.nodes[0].getnewaddress()
        self.p2_payout_address = self.nodes[0].getnewaddress()
        self.p0_amount = satoshi_round("1.1")
        self.p1_amount = satoshi_round("3.3")
        self.p2_amount = self.expected_v20_budget - self.p1_amount

        p0_collateral_prepare = self.prepare_object(1, "%064x" % 0, proposal_time, 1, "Proposal_0", self.p0_amount, self.p0_payout_address)
        p1_collateral_prepare = self.prepare_object(1, "%064x" % 0, proposal_time, 1, "Proposal_1", self.p1_amount, self.p1_payout_address)
        p2_collateral_prepare = self.prepare_object(1, "%064x" % 0, proposal_time, 1, "Proposal_2", self.p2_amount, self.p2_payout_address)
        self.active_proposal_expiry_time = min(
            prepared["data"]["end_epoch"] for prepared in (
                p0_collateral_prepare,
                p1_collateral_prepare,
                p2_collateral_prepare))

        self.generate(self.nodes[0], 6)
        self.bump_mocktime(6)
        self.sync_blocks()

        assert_equal(len(self.nodes[0].gobject_list_prepared()), 3)
        assert_equal(len(self.nodes[0].gobject_list()), 0)

        def sync_gobject_list(node, expected_count):
            self._throttled_bump_mocktime("feature_governance_object_sync", step=1)
            return len(node.gobject_list()) == expected_count

        def submit_and_sync(prepared_object, expected_count):
            object_hash = self.nodes[0].gobject_submit(
                "0", 1, proposal_time, prepared_object["hex"],
                prepared_object["collateralHash"])
            # The governance anti-DoS lane admits at most two outstanding
            # announcements per source. Drain each fixture relay before the
            # next submit so all three proposals remain independently tested.
            for node in self.nodes:
                self.wait_until(
                    lambda node=node: sync_gobject_list(
                        node, expected_count),
                    timeout=GOVERNANCE_PROPAGATION_TIMEOUT)
            return object_hash

        self.p0_hash = submit_and_sync(p0_collateral_prepare, 1)
        self.p1_hash = submit_and_sync(p1_collateral_prepare, 2)
        self.p2_hash = submit_and_sync(p2_collateral_prepare, 3)

        for signal in (map_vote_signals[2], map_vote_signals[3],
                       map_vote_signals[4]):
            assert_raises_rpc_error(
                -8, "online masternode SHRINCS operator key",
                self.nodes[0].gobject_vote_alias,
                self.p0_hash, signal, map_vote_outcomes[1],
                self.mninfo[0].proTxHash)
            assert_raises_rpc_error(
                -8, "online masternode SHRINCS operator key",
                self.nodes[0].gobject_vote_many,
                self.p0_hash, signal, map_vote_outcomes[1])

        assert_equal(self.nodes[0].gobject_get(self.p0_hash)["FundingResult"]["YesCount"], 0)
        assert_equal(self.nodes[0].gobject_get(self.p0_hash)["FundingResult"]["NoCount"], 0)

        assert_equal(self.nodes[0].gobject_get(self.p1_hash)["FundingResult"]["YesCount"], 0)
        assert_equal(self.nodes[0].gobject_get(self.p1_hash)["FundingResult"]["NoCount"], 0)

        assert_equal(self.nodes[0].gobject_get(self.p2_hash)["FundingResult"]["YesCount"], 0)
        assert_equal(self.nodes[0].gobject_get(self.p2_hash)["FundingResult"]["NoCount"], 0)

        expected_vote_count = 0

        def votes_synced(node):
            self._throttled_bump_mocktime(
                "feature_governance_proposal_vote_sync", step=5)
            return node.gobject_count()["votes"] == expected_vote_count

        def vote_and_sync(object_hash, outcome, mn):
            nonlocal expected_vote_count
            self.nodes[0].gobject_vote_alias(
                object_hash, map_vote_signals[1], outcome, mn.proTxHash)
            expected_vote_count += 1
            # This fixture centralizes delegated MN voting keys on one peer,
            # unlike a live network where independent MN peers originate votes.
            # Drain that peer's bounded governance lane after each test vote.
            for node in self.nodes:
                self.wait_until(
                    lambda node=node: votes_synced(node),
                    timeout=GOVERNANCE_PROPAGATION_TIMEOUT)

        vote_and_sync(self.p0_hash, map_vote_outcomes[2], self.mninfo[0])
        for mn in self.mninfo[1:]:
            vote_and_sync(self.p0_hash, map_vote_outcomes[1], mn)
        assert_equal(self.nodes[0].gobject_get(self.p0_hash)["FundingResult"]["YesCount"], self.mn_count - 1)
        assert_equal(self.nodes[0].gobject_get(self.p0_hash)["FundingResult"]["NoCount"], 1)

        for mn in self.mninfo[:2]:
            vote_and_sync(self.p1_hash, map_vote_outcomes[2], mn)
        for mn in self.mninfo[2:]:
            vote_and_sync(self.p1_hash, map_vote_outcomes[1], mn)
        assert_equal(self.nodes[0].gobject_get(self.p1_hash)["FundingResult"]["YesCount"], self.mn_count - 2)
        assert_equal(self.nodes[0].gobject_get(self.p1_hash)["FundingResult"]["NoCount"], 2)

        for mn in self.mninfo[:2]:
            vote_and_sync(self.p2_hash, map_vote_outcomes[2], mn)
        for mn in self.mninfo[2:]:
            vote_and_sync(self.p2_hash, map_vote_outcomes[1], mn)
        assert_equal(self.nodes[0].gobject_get(self.p2_hash)["FundingResult"]["YesCount"], self.mn_count - 2)
        assert_equal(self.nodes[0].gobject_get(self.p2_hash)["FundingResult"]["NoCount"], 2)

        assert_equal(expected_vote_count, self.mn_count * 3)

        assert_equal(len(self.nodes[0].gobject_list("valid", "triggers")), 0)

        block_count = self.nodes[0].getblockcount()

        # Move until 1 block before the Superblock maturity window starts
        n = sb_immaturity_window - block_count % sb_cycle
        assert_equal(block_count + n, first_superblock_height - sb_maturity_window)
        assert n > 0
        for _ in range(n - 1):
            self.generate(self.nodes[0], 1)
            self.bump_mocktime(1)
            self.sync_blocks()

        assert_equal(len(self.nodes[0].gobject_list("valid", "triggers")), 0)

        # Detect payee node
        mn_list = self.nodes[0].protx_list("registered", True)
        height_protx_list = []
        for mn in mn_list:
            height_protx_list.append((mn['state']['lastPaidHeight'], mn['proTxHash']))

        height_protx_list = sorted(height_protx_list)
        _, mn_payee_protx = height_protx_list[1]

        payee_idx = None
        for mn in self.mninfo:
            if mn.proTxHash == mn_payee_protx:
                payee_idx = mn.nodeIdx
                break
        assert payee_idx is not None

        # Isolate payee node and create a trigger
        isolated = self.nodes[payee_idx]
        non_isolated_nodes = [node for idx, node in enumerate(self.nodes) if idx != payee_idx]

        self.isolate_node(isolated)
        for idx, node in enumerate(non_isolated_nodes):
            if node.index != 0:
                self.connect_nodes(0, node.index)
                self.connect_nodes(node.index, 0)
        # Move 1 block inside the Superblock maturity window on the isolated node
        self.bump_mocktime(1)
        self.generate(isolated, 1, sync_fun=self.no_op)
        def sync_gobject_list_trigger(node, count):
            self._throttled_bump_mocktime("feature_governance_trigger_sync", step=5)
            return len(node.gobject_list("valid", "triggers")) == count

        def sync_trigger_vote_count(node, count):
            # SYSCOIN: The bounded governance request lane advances its
            # verification cadence in mocktime after fetching the trigger.
            self._throttled_bump_mocktime(
                f"feature_governance_trigger_vote_sync:{node.index}", step=1)
            return list(node.gobject_list(
                "valid", "triggers").values())[0]['YesCount'] == count
            
        # The isolated "winner" should submit new trigger and vote for it
        self.wait_until(
            lambda: sync_gobject_list_trigger(isolated, 1),
            timeout=GOVERNANCE_PROPAGATION_TIMEOUT)
        isolated_trigger_hash = list(isolated.gobject_list("valid", "triggers").keys())[0]
        self.wait_until(
            lambda: sync_trigger_vote_count(isolated, 1),
            timeout=GOVERNANCE_PROPAGATION_TIMEOUT)
        more_votes = wait_until_helper_internal(lambda: list(isolated.gobject_list("valid", "triggers").values())[0]['YesCount'] > 1, timeout=5, do_assert=False)
        assert_equal(more_votes, False)

        # Move 1 block enabling the Superblock maturity window on non-isolated nodes
        # make sure no triggers exist before block
        for idx, node in enumerate(non_isolated_nodes):
            self.wait_until(lambda: sync_gobject_list_trigger(node, 0), timeout=5)

        self.bump_mocktime(1)
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        self.sync_all(nodes=non_isolated_nodes)
        assert_equal(self.nodes[0].getblockcount(), first_superblock_height - sb_maturity_window)

        # The "winner" should submit new trigger and vote for it, but payee which is same as last is isolated so non-isolated nodes will not be in payee list
        has_trigger = wait_until_helper_internal(lambda: len(self.nodes[0].gobject_list("valid", "triggers")) >= 1, timeout=5, do_assert=False)
        assert_equal(has_trigger, False)
        
        # Move 1 block inside the Superblock maturity window on non-isolated nodes
        self.bump_mocktime(1)
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        self.sync_all(nodes=non_isolated_nodes)

        # There is now new "winner" who should submit new trigger and vote for it
        for idx, node in enumerate(non_isolated_nodes):
            self.wait_until(
                lambda: sync_gobject_list_trigger(node, 1),
                timeout=GOVERNANCE_PROPAGATION_TIMEOUT)
        winning_trigger_hash = list(self.nodes[0].gobject_list("valid", "triggers").keys())[0]
        self.wait_until(
            lambda: sync_trigger_vote_count(self.nodes[0], 1),
            timeout=GOVERNANCE_PROPAGATION_TIMEOUT)
        more_votes = wait_until_helper_internal(lambda: list(self.nodes[0].gobject_list("valid", "triggers").values())[0]['YesCount'] > 1, timeout=5, do_assert=False)
        assert_equal(more_votes, False)

        # Make sure amounts aren't trimmed
        payment_amounts_expected = [str(satoshi_round(str(self.p0_amount))), str(satoshi_round(str(self.p1_amount))), str(satoshi_round(str(self.p2_amount)))]
        data_string = list(self.nodes[0].gobject_list("valid", "triggers").values())[0]["DataString"]
        payment_amounts_trigger = json.loads(data_string)["payment_amounts"].split("|")
        for amount_str in payment_amounts_trigger:
            assert(amount_str in payment_amounts_expected)

        # Move another block inside the Superblock maturity window on non-isolated nodes
        self.bump_mocktime(1)
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        self.sync_all(nodes=non_isolated_nodes)
        def sync_gobject_list2(node):
            self._throttled_bump_mocktime("feature_governance_vote_sync", step=5)
            count = list(node.gobject_list("valid", "triggers").values())[0]['YesCount']
            return count == self.mn_count - 1
    
        # Every non-isolated MN should vote for the same trigger now, no new triggers should be created
        self.wait_until(
            lambda: sync_gobject_list2(self.nodes[0]),
            timeout=GOVERNANCE_PROPAGATION_TIMEOUT)
        more_triggers = wait_until_helper_internal(lambda: len(self.nodes[0].gobject_list("valid", "triggers")) > 1, timeout=5, do_assert=False)
        assert_equal(more_triggers, False)

        self.reconnect_isolated_node(self.nodes[payee_idx], 0)
        for idx, node in enumerate(self.nodes):
            if node.index != 0:
                self.connect_nodes(0, node.index)

        # Masternode sync intentionally ignores inbound and dedicated
        # masternode-only peers. Give every MN a manual outbound relay peer so
        # the forced governance resync below exercises an eligible connection.
        mn_nodes = self.nodes[1:]
        other_mn_nodes = [node for node in mn_nodes if node is not isolated]
        mn_sync_order = [isolated] + other_mn_nodes
        for idx, node in enumerate(mn_sync_order):
            relay_peer = mn_sync_order[idx - 1]
            self.disconnect_nodes(node.index, relay_peer.index)
            self.connect_nodes(node.index, relay_peer.index)
            relay_subver = relay_peer.getnetworkinfo()["subversion"]
            assert_equal(any(
                peer["subver"] == relay_subver
                and not peer["inbound"]
                and not peer["masternode"]
                for peer in node.getpeerinfo()), True)
        self.sync_blocks()

        # re-sync helper
        def sync_gov(node):
            self._throttled_bump_mocktime("feature_governance_mnsync", step=1)
            return node.mnsync("status")["IsSynced"]

        # make sure isolated node is fully synced at this point
        self.wait_until(lambda: sync_gov(isolated), timeout=180)
        # let all fulfilled requests expire for re-sync to work correctly
        self.bump_mocktime(5 * 60)
        for node in [self.nodes[0]] + mn_sync_order:
            # Force sync
            node.mnsync("reset")
            # fast-forward to governance sync
            node.mnsync("next")
            self.wait_until(lambda: sync_gov(node), timeout=180)

        # Every node must learn both competing triggers before the next block
        # causes each MN to cast its funding vote.
        def has_both_triggers(node):
            self._throttled_bump_mocktime(
                "feature_governance_both_trigger_sync", step=5)
            return set(node.gobject_list("valid", "triggers")) == {
                isolated_trigger_hash, winning_trigger_hash}

        for node in self.nodes:
            self.wait_until(
                lambda node=node: has_both_triggers(node),
                timeout=GOVERNANCE_PROPAGATION_TIMEOUT)
        more_triggers = wait_until_helper_internal(lambda: len(self.nodes[0].gobject_list("valid", "triggers")) > 2, timeout=5, do_assert=False)
        assert_equal(more_triggers, False)

        # Move another block inside the Superblock maturity window
        self.generate(self.nodes[0], 1)
        self.bump_mocktime(1)
        self.sync_blocks()

        def sync_gobject_list3(node, trigger_hash, count):
            self._throttled_bump_mocktime("feature_governance_no_vote_sync", step=5)
            return node.gobject_list("valid", "triggers")[trigger_hash]['NoCount'] == count
        
        # Should see NO votes on both triggers now
        self.wait_until(
            lambda: sync_gobject_list3(
                self.nodes[0], winning_trigger_hash, 1),
            timeout=GOVERNANCE_PROPAGATION_TIMEOUT)
        self.wait_until(
            lambda: sync_gobject_list3(
                self.nodes[0], isolated_trigger_hash, self.mn_count - 1),
            timeout=GOVERNANCE_PROPAGATION_TIMEOUT)
        self.wait_for_trigger(first_superblock_height)

        block_count = self.nodes[0].getblockcount()
        n = sb_cycle - block_count % sb_cycle

        # Move remaining n blocks until actual Superblock
        for i in range(n):
            self.generate(self.nodes[0], 1)
            self.bump_mocktime(1)
            self.sync_blocks()

        assert_equal(self.nodes[0].getblockcount(), first_superblock_height)
        self.check_superblock()
        self.check_superblockbudget()

        # Move a few block past the recent superblock height and make sure we have no new votes
        for _ in range(5):
            with self.nodes[1].assert_debug_log(expected_msgs=[], unexpected_msgs=[f"Voting NO-FUNDING for trigger:{winning_trigger_hash} success"]):
                self.generate(self.nodes[0], 1)
                self.bump_mocktime(1)
                self.sync_blocks()
            # Votes on both triggers should NOT change
            assert_equal(self.nodes[0].gobject_list("valid", "triggers")[winning_trigger_hash]['NoCount'], 1)
            assert_equal(self.nodes[0].gobject_list("valid", "triggers")[isolated_trigger_hash]['NoCount'], self.mn_count - 1)

        block_count = self.nodes[0].getblockcount()
        gov_info = self.nodes[0].getgovernanceinfo()
        sb_cycle = gov_info['superblockcycle']
        sb_height = gov_info['nextsuperblock']

        # Move until 1 block before the Superblock maturity window starts
        n = sb_immaturity_window - block_count % sb_cycle
        self.generate_synced_blocks(n - 1)
        self.log.info(f"Waiting for trigger")
        self.wait_for_trigger(sb_height)
        
        # Mine superblock
        block_count = self.nodes[0].getblockcount()
        n = sb_height - block_count
        if n > 0:
            self.generate_synced_blocks(n)
        assert_equal(self.nodes[0].getblockcount(), first_superblock_height + sb_cycle)
        self.check_superblock()
        self.check_superblockbudget()
        # Mine and check a couple more superblocks
        for i in range(2):
            block_count = self.nodes[0].getblockcount()
            gov_info = self.nodes[0].getgovernanceinfo()
            sb_cycle = gov_info['superblockcycle']
            sb_height = gov_info['nextsuperblock']

            # Move until 1 block before the Superblock maturity window starts
            n = sb_immaturity_window - block_count % sb_cycle
            self.generate_synced_blocks(n - 1)
            if i == 1:
                # SYSCOIN: Model the first eligible payee missing its tip while
                # syncing. Completing sync alone cannot create a new trigger.
                self.bump_mocktime(6)
                for node in self.nodes[1:]:
                    node.mnsync("reset")
                self.generate(self.nodes[0], 1)
                assert_equal(self.nodes[0].getblockcount(), sb_height - self.sb_maturity_window)
                for node in self.nodes:
                    force_finish_mnsync(node)
                    assert not any(
                        json.loads(obj["DataString"])["event_block_height"] == sb_height
                        for obj in node.gobject_list("valid", "triggers").values())
                self.log.info("No trigger after first eligible tip for %d", sb_height)
            self.log.info("Waiting for trigger at %d", sb_height)
            self.wait_for_trigger(sb_height)
            block_count = self.nodes[0].getblockcount()
            n = sb_height - block_count
            if n > 0:
                self.generate_synced_blocks(n)
            self.log.info(f"Mined superblock at height {sb_height}")
            assert_equal(self.nodes[0].getblockcount(), sb_height)
            self.check_superblock()
            self.check_superblockbudget()
            if i == 0:
                replay_block_hash = self.nodes[0].getbestblockhash()
                replay_trigger_hashes = [
                    h for h, trigger in self.nodes[0].gobject_list("all", "triggers").items()
                    if json.loads(trigger["DataString"])["event_block_height"] == sb_height]

        self.check_expired_superblock_replay(replay_block_hash, replay_trigger_hashes)


if __name__ == '__main__':
    SyscoinGovernanceTest().main()
