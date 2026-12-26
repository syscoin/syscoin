#!/usr/bin/env python3
# Copyright (c) 2018-2024 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Tests around Syscoin governance."""

import json
import time
import shutil
from decimal import Decimal
from collections import defaultdict
from test_framework.test_framework import DashTestFramework, initialize_datadir
from test_framework.util import assert_equal, satoshi_round, force_finish_mnsync
GOVERNANCE_DELETION_DELAY = 10 * 60
SUPERBLOCK_PAYMENT_LIMIT_UP = Decimal('10')
SUPERBLOCK_PAYMENT_LIMIT_DOWN = Decimal('-10')
SUPERBLOCK_PAYMENT_LIMIT_SAME = Decimal('0')
GOVERNANCE_FEE_CONFIRMATIONS = 6
MASTERNODE_SYNC_TICK_SECONDS = 6
GOVERNANCE_PROPAGATION_TIMEOUT = 60
# A 300-second mocktime cooldown at two mock seconds/second, plus relay time.
GOVERNANCE_POST_JUMP_PROPAGATION_TIMEOUT = 150 + GOVERNANCE_PROPAGATION_TIMEOUT
MAX_GOVERNANCE_BUDGET = Decimal('5000000.00000000') 
PROPOSAL_END_EPOCH = 600
class SyscoinGovernanceTest(DashTestFramework):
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

    def prepare_object(self, object_type, parent_hash, creation_time, expiry_time, revision, name, amount, payment_address):
        proposal_rev = revision
        proposal_time = int(creation_time)
        proposal_template = {
            "type": object_type,
            "name": name,
            "start_epoch": proposal_time,
            "end_epoch": expiry_time,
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
        assert_equal(self.nodes[0].getsuperblockbudget(), satoshi_round(self.expected_budget))

    def have_trigger_for_height(self, sb_block_height):
        common_winner = None
        for node in self.nodes:
            valid_triggers = node.gobject_list("valid", "triggers")
            matching_triggers = {
                trigger_hash: trigger
                for trigger_hash, trigger in valid_triggers.items()
                if (json.loads(trigger["DataString"])["event_block_height"] ==
                    sb_block_height and trigger['AbsoluteYesCount'] > 0)
            }
            if not matching_triggers:
                return False
            max_yes_count = max(
                trigger['AbsoluteYesCount']
                for trigger in matching_triggers.values())
            winners = [
                (trigger_hash, trigger["DataString"])
                for trigger_hash, trigger in matching_triggers.items()
                if trigger['AbsoluteYesCount'] == max_yes_count
            ]
            if len(winners) != 1:
                return False
            if common_winner is None:
                common_winner = winners[0]
            elif winners[0] != common_winner:
                return False
        return common_winner is not None

    def common_trigger_objects(self, sb_block_height):
        """Return the agreed trigger set, or None while nodes disagree."""
        expected_triggers = None
        for node in self.nodes:
            triggers = {
                (trigger_hash, trigger["DataString"])
                for trigger_hash, trigger in
                node.gobject_list("valid", "triggers").items()
                if json.loads(trigger["DataString"])["event_block_height"] ==
                sb_block_height
            }
            if expected_triggers is None:
                expected_triggers = triggers
            elif triggers != expected_triggers:
                return None
        return expected_triggers

    def run_test(self):
        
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
        governance_info = self.nodes[0].getgovernanceinfo()
        sb_cycle = governance_info['superblockcycle']
        assert_equal(sb_cycle, 25)
        self.sb_maturity_window = governance_info['superblockmaturitywindow']
        self.sb_immaturity_window = sb_cycle - self.sb_maturity_window
        self.p0_payout_address = self.nodes[0].getnewaddress()
        self.p1_payout_address = self.nodes[0].getnewaddress()
        self.p2_payout_address = self.nodes[0].getnewaddress()
        self.p3_payout_address = self.nodes[0].getnewaddress()
        self.initial_budget = Decimal('2000000.00000000')
        self.expected_budget = self.initial_budget
        self.check_superblockbudget()

        # Keep the framework's controller-to-MN topology. Redundant MN links
        # advertise votes already delivered by the controller, occupying the
        # bounded upload lanes until their unused announcements expire.
        self.connect_governance_nodes()

        # Step 1: SB1 - Proposals to push budget up by 10%
        self.log.info("SB1 - Proposals to increase budget by 10%")
        proposals_data = [
            {"amount": self.expected_budget * Decimal(0.5), "address": self.p0_payout_address},
            {"amount": self.expected_budget * Decimal(0.3), "address": self.p1_payout_address},
            {"amount": self.expected_budget * Decimal(0.3), "address": self.p2_payout_address}  # Total: 1.1 times the budget
        ]
        proposals_data = self.prepare_and_submit_proposals(proposals_data)
        
        self.vote_on_proposals([p["hash"] for p in proposals_data], map_vote_signals, map_vote_outcomes)
        self.mine_superblock_and_check_budget(proposals_data)

        # Step 1: SB2 - Proposals to push budget up by 5%
        self.log.info("SB2 - Proposals to increase budget by 5%")
        # expire previous proposals
        self.bump_mocktime(int(PROPOSAL_END_EPOCH))
        self.generate(self.nodes[0], 5)
        self.bump_mocktime(int(GOVERNANCE_DELETION_DELAY + MASTERNODE_SYNC_TICK_SECONDS))  # delete prev proposals and advance ProcessTick
        for i in range(len(self.nodes)):
            force_finish_mnsync(self.nodes[i])
        proposals_data = [
            {"amount": self.expected_budget * Decimal('0.51'), "address": self.p0_payout_address},
            {"amount": self.expected_budget * Decimal('0.32'), "address": self.p1_payout_address},
            {"amount": self.expected_budget * Decimal('0.22'), "address": self.p2_payout_address}  # Total: 1.05 times the budget
        ]
        proposals_data = self.prepare_and_submit_proposals(proposals_data)
        self.vote_on_proposals([p["hash"] for p in proposals_data], map_vote_signals, map_vote_outcomes)
        self.mine_superblock_and_check_budget(proposals_data)
        
        # Step 3: SB3 - Proposals to change proposals budget up by 4% and not see a change in the limit 
        self.log.info("SB3 - Proposals to increase budget by 4%")
        # expire previous proposals
        self.bump_mocktime(int(PROPOSAL_END_EPOCH))
        self.generate(self.nodes[0], 5)
        self.bump_mocktime(int(GOVERNANCE_DELETION_DELAY + MASTERNODE_SYNC_TICK_SECONDS))  # delete prev proposals and advance ProcessTick
        for i in range(len(self.nodes)):
            force_finish_mnsync(self.nodes[i])
        proposals_data = [
            {"amount": self.expected_budget * Decimal('0.52'), "address": self.p0_payout_address},
            {"amount": self.expected_budget * Decimal('0.29'), "address": self.p1_payout_address},
            {"amount": self.expected_budget * Decimal('0.23'), "address": self.p2_payout_address}  # Total: 1.04 times the budget
        ]   
        proposals_data = self.prepare_and_submit_proposals(proposals_data)
        self.vote_on_proposals([p["hash"] for p in proposals_data], map_vote_signals, map_vote_outcomes)
        self.mine_superblock_and_check_budget(proposals_data)
        
        # Step 4: SB4 - Proposals to decrease budget by 10%
        self.log.info("SB4 - Proposals to decrease budget by 10%")
        # expire previous proposals
        self.bump_mocktime(int(PROPOSAL_END_EPOCH))
        self.generate(self.nodes[0], 5)
        self.bump_mocktime(int(GOVERNANCE_DELETION_DELAY + MASTERNODE_SYNC_TICK_SECONDS))  # delete prev proposals and advance ProcessTick
        for i in range(len(self.nodes)):
            force_finish_mnsync(self.nodes[i])   
        proposals_data = [
            {"amount": self.expected_budget * Decimal('0.5'), "address": self.p0_payout_address},
            {"amount": self.expected_budget * Decimal('0.2'), "address": self.p1_payout_address},
            {"amount": self.expected_budget * Decimal('0.24'), "address": self.p2_payout_address}  # Total: 0.94 times the budget
        ]   
        proposals_data = self.prepare_and_submit_proposals(proposals_data)
        self.vote_on_proposals([p["hash"] for p in proposals_data], map_vote_signals, map_vote_outcomes)
        
        self.mine_superblock_and_check_budget(proposals_data)

        # Step 5: SB5 - Proposals to change proposals budget down by 4% and not see a change in the limit
        self.log.info("SB5 - Proposals to decrease budget by 4%")
        # expire previous proposals
        self.bump_mocktime(int(PROPOSAL_END_EPOCH))
        self.generate(self.nodes[0], 5)
        self.bump_mocktime(int(GOVERNANCE_DELETION_DELAY + MASTERNODE_SYNC_TICK_SECONDS))  # delete prev proposals and advance ProcessTick
        for i in range(len(self.nodes)):
            force_finish_mnsync(self.nodes[i])
        proposals_data = [
            {"amount": self.expected_budget * Decimal('0.43'), "address": self.p0_payout_address},
            {"amount": self.expected_budget * Decimal('0.53'), "address": self.p1_payout_address}  # Total: 0.96 times the budget
        ]
        proposals_data = self.prepare_and_submit_proposals(proposals_data)
        self.vote_on_proposals([p["hash"] for p in proposals_data], map_vote_signals, map_vote_outcomes)
        self.mine_superblock_and_check_budget(proposals_data)

        # Step 6: SB6 - Proposals to decrease budget by 5%
        self.log.info("SB6 - Proposals to decrease budget by 5%")
        # expire previous proposals
        self.bump_mocktime(int(PROPOSAL_END_EPOCH))
        self.generate(self.nodes[0], 5)
        self.bump_mocktime(int(GOVERNANCE_DELETION_DELAY + MASTERNODE_SYNC_TICK_SECONDS))  # delete prev proposals and advance ProcessTick
        for i in range(len(self.nodes)):
            force_finish_mnsync(self.nodes[i])
        # empty SB shouldn't reset the budget
        # Expire previous proposals
        self.bump_mocktime(int(PROPOSAL_END_EPOCH))
        self.generate(self.nodes[0], 5)
        self.bump_mocktime(int(GOVERNANCE_DELETION_DELAY + MASTERNODE_SYNC_TICK_SECONDS))
        for node in self.nodes:
            force_finish_mnsync(node)
        self.mine_superblock_and_check_budget([])
        # Step 7: SB7 - Reindex and verify budget after reindex
        self.log.info(f"SB7 - Reindex and check budget {satoshi_round(self.expected_budget)}")
        proposals_data = [
            {"amount": self.expected_budget * Decimal('0.1'), "address": self.p0_payout_address},
            {"amount": self.expected_budget * Decimal('0.7'), "address": self.p1_payout_address},
            {"amount": self.expected_budget * Decimal('0.15'), "address": self.p3_payout_address}  # Total: 0.95 times the budget
        ]
        proposals_data = self.prepare_and_submit_proposals(proposals_data)
        self.vote_on_proposals([p["hash"] for p in proposals_data], map_vote_signals, map_vote_outcomes)
        self.mine_superblock_and_check_budget(proposals_data)
        # previous proposals were against the higher budget so the limit should increase again with the same proposals
        self.reindex_node_and_check_budget(proposals_data)

        # Step 8: Push budget up to the max cap of 5M
        self.log.info("Pushing budget up to max 5M")
        count = 0
        while count < 7:
            count = count + 1
            proposals_data = [
                {"amount": self.expected_budget * Decimal('0.5'), "address": self.p0_payout_address},
                {"amount": self.expected_budget * Decimal('0.3'), "address": self.p1_payout_address},
                {"amount": self.expected_budget * Decimal('0.3'), "address": self.p2_payout_address}
            ]
            proposals_data = self.prepare_and_submit_proposals(proposals_data)
            if count == 1:
                # Exercise a funding quorum reached just after the first
                # eligible payee has processed its tip without a candidate.
                target = self.nodes[0].getgovernanceinfo()["nextsuperblock"]
                maturity = target - self.sb_maturity_window
                self.generate_synced_blocks(maturity - self.nodes[0].getblockcount())
                assert_equal(self.nodes[0].getblockcount(), maturity)
                assert_equal(self.common_trigger_objects(target), set())
            self.vote_on_proposals([p["hash"] for p in proposals_data], map_vote_signals, map_vote_outcomes)
            self.mine_superblock_and_check_budget(proposals_data)
            if count == 1:
                assert_equal(self.verify_proposals_in_superblock(proposals_data),
                             sum(proposal["amount"] for proposal in proposals_data))

        # Step 9: Verify budget cannot exceed max 5M
        self.log.info("Ensuring budget does not exceed 5M")
        proposals_data = [
            {"amount": self.expected_budget * Decimal('0.5'), "address": self.p0_payout_address},
            {"amount": self.expected_budget * Decimal('0.3'), "address": self.p1_payout_address},
            {"amount": self.expected_budget * Decimal('0.3'), "address": self.p2_payout_address}
        ]
        proposals_data = self.prepare_and_submit_proposals(proposals_data)
        self.vote_on_proposals([p["hash"] for p in proposals_data], map_vote_signals, map_vote_outcomes)
        self.mine_superblock_and_check_budget(proposals_data)  # Should still be 5M

        # Step 10: Reduce budget by 10%
        self.log.info("Reducing budget by 10%")
        proposals_data = [
            {"amount": self.expected_budget * Decimal('0.4'), "address": self.p0_payout_address},
            {"amount": self.expected_budget * Decimal('0.4'), "address": self.p1_payout_address}
        ]
        proposals_data = self.prepare_and_submit_proposals(proposals_data)
        self.vote_on_proposals([p["hash"] for p in proposals_data], map_vote_signals, map_vote_outcomes)
        self.mine_superblock_and_check_budget(proposals_data)

        # Step 11: Verify budget cannot go back over 5M
        self.log.info("Ensuring budget does not exceed 5M after decrease")
        proposals_data = [
            {"amount": self.expected_budget * Decimal('0.7'), "address": self.p0_payout_address},
            {"amount": self.expected_budget * Decimal('0.4'), "address": self.p1_payout_address}
        ]
        proposals_data = self.prepare_and_submit_proposals(proposals_data)
        self.vote_on_proposals([p["hash"] for p in proposals_data], map_vote_signals, map_vote_outcomes)
        self.mine_superblock_and_check_budget(proposals_data)
        proposals_data = [
            {"amount": self.expected_budget * Decimal('0.7'), "address": self.p0_payout_address},
            {"amount": self.expected_budget * Decimal('0.4'), "address": self.p1_payout_address}
        ]
        proposals_data = self.prepare_and_submit_proposals(proposals_data)
        self.vote_on_proposals([p["hash"] for p in proposals_data], map_vote_signals, map_vote_outcomes)
        self.mine_superblock_and_check_budget(proposals_data)
        proposals_data = [
            {"amount": self.expected_budget, "address": self.p0_payout_address},
            {"amount": Decimal('1'), "address": self.p1_payout_address}
        ]
        proposals_data = self.prepare_and_submit_proposals(proposals_data)
        self.vote_on_proposals([p["hash"] for p in proposals_data], map_vote_signals, map_vote_outcomes)
        self.mine_superblock_and_check_budget(proposals_data)
        # Step 12: Final verification, resync and check budget
        self.log.info(f"Resync and ensure budget consistency {satoshi_round(self.expected_budget)}")
        self.resync_node_and_check_budget(proposals_data)

    def prepare_and_submit_proposals(self, proposals):
        # Expire previous proposals
        self.bump_mocktime(int(PROPOSAL_END_EPOCH))
        self.generate(self.nodes[0], 5)
        self.bump_mocktime(int(GOVERNANCE_DELETION_DELAY + MASTERNODE_SYNC_TICK_SECONDS))
        for node in self.nodes:
            force_finish_mnsync(node)

        proposal_time = self.mocktime
        self.active_proposal_expiry_time = proposal_time + PROPOSAL_END_EPOCH
        proposals_data = []

        # Prepare proposals first
        for i, proposal in enumerate(proposals):
            amount = satoshi_round(proposal["amount"])
            address = proposal["address"]
            expiry_time = proposal_time + PROPOSAL_END_EPOCH
            proposal_data = self.prepare_object(1, "%064x" % 0, proposal_time, expiry_time, 1, f"Proposal_{i}", amount, address)
            proposals_data.append({
                "amount": amount,
                "address": address,
                "hex": proposal_data["hex"],
                "collateralHash": proposal_data["collateralHash"],
                "expiry_time": proposal.get("expiry_time")
            })

        self.generate(self.nodes[0], GOVERNANCE_FEE_CONFIRMATIONS, sync_fun=self.no_op)
        self.sync_blocks()
        # The large mocktime jumps used to exercise trigger-rate limits can
        # restart the submitting node's mnsync while confirmations connect.
        # Refreshing every relay here would also flood their bounded request
        # lanes with stale inventory immediately before the new proposal.
        force_finish_mnsync(self.nodes[0])

        # Submit proposals and store returned hashes explicitly
        for i, proposal in enumerate(proposals_data):
            proposal_hash = self.nodes[0].gobject_submit("0", 1, proposal_time, proposal["hex"], proposal["collateralHash"])
            proposal["hash"] = proposal_hash
            self.log.info(f"Submitted proposal {i} with hash {proposal_hash}")
            # This fixture originates every proposal from one peer. Drain its
            # bounded governance lane before announcing the next object.
            # Expiry jumps can time out an in-flight trigger vote, putting all
            # localhost peers in a 300-second mocktime cooldown. The first
            # object needs time to cross it before its ordinary relay wait.
            self.sync_gobject_list(
                i + 1, timeout=GOVERNANCE_POST_JUMP_PROPAGATION_TIMEOUT
                if i == 0 else GOVERNANCE_PROPAGATION_TIMEOUT)

        return proposals_data


    def vote_on_proposals(self, proposal_hashes, map_vote_signals, map_vote_outcomes):
        self.log.info(f"Voting on proposals: {proposal_hashes}")  # Debug statement
        self.sync_gobject_list(len(proposal_hashes))  # Ensure all nodes have the proposals
        for proposal_hash in proposal_hashes:
            for expected_yes_count, mn in enumerate(self.mninfo, start=1):
                self.nodes[0].gobject_vote_alias(
                    proposal_hash, map_vote_signals[1],
                    map_vote_outcomes[1], mn.proTxHash)
                # Node 0 owns every fixture MN voting key. Drain each vote
                # across the five relay links before originating another.
                self.sync_proposal_votes(proposal_hash, expected_yes_count)

    def connect_governance_nodes(self, recovering_node=None):
        for node in self.nodes[1:]:
            if node.index == recovering_node:
                # MN governance recovery requires an outbound relay peer.
                # Reverse its single controller link instead of adding a
                # second connection that would duplicate announcements.
                self.connect_nodes(node.index, 0)
                controller_subver = self.nodes[0].getnetworkinfo()["subversion"]
                assert_equal(any(
                    peer["subver"] == controller_subver
                    and not peer["inbound"]
                    and not peer["masternode"]
                    for peer in node.getpeerinfo()), True)
            else:
                self.connect_nodes(0, node.index, wait_for_connect=False)

    def sync_gobject_list(self, expected_count, timeout=GOVERNANCE_PROPAGATION_TIMEOUT):
        sb_block_height = self.nodes[0].getgovernanceinfo()["nextsuperblock"]
        sync_clock = {}

        def all_nodes_have_exact_count():
            self.bump_governance_sync_mocktime(
                sync_clock, sb_block_height)
            return all(
                len(node.gobject_list("valid", "proposals")) == expected_count
                for node in self.nodes)

        self.wait_until(
            all_nodes_have_exact_count,
            timeout=timeout)

    def capture_proposal_vote_hashes(self, proposal_hashes):
        expected_vote_count = len(self.mninfo)
        assert_equal(expected_vote_count, 5)
        expected_vote_hashes = {}
        for proposal_hash in proposal_hashes:
            vote_hashes = set(
                self.nodes[0].gobject_getcurrentvotes(proposal_hash))
            assert_equal(len(vote_hashes), expected_vote_count)
            funding_result = self.nodes[0].gobject_get(
                proposal_hash)["FundingResult"]
            assert_equal(funding_result["YesCount"], expected_vote_count)
            assert_equal(funding_result["NoCount"], 0)
            assert_equal(funding_result["AbstainCount"], 0)
            expected_vote_hashes[proposal_hash] = vote_hashes
        return expected_vote_hashes

    def bump_governance_sync_mocktime(self, sync_clock, sb_block_height):
        # Mining uses one second per block except the six-second transition
        # into maturity. Reserve that time plus one second of validity even
        # when a larger timeout factor permits a longer relay wait.
        block_count = self.nodes[0].getblockcount()
        remaining_blocks = max(0, sb_block_height - block_count)
        maturity_margin = (
            MASTERNODE_SYNC_TICK_SECONDS - 1
            if block_count < sb_block_height - self.sb_maturity_window else 0)
        last_safe_mocktime = (
            self.active_proposal_expiry_time -
            remaining_blocks - maturity_margin - 1)
        assert self.mocktime <= last_safe_mocktime, (
            f"Governance synchronization exceeded proposal validity budget: "
            f"mocktime={self.mocktime}, latest_safe={last_safe_mocktime}, "
            f"expiry={self.active_proposal_expiry_time}, height={block_count}")
        # Keep the intended two mock seconds per real second even when a
        # predicate's RPCs take longer than the half-second pacing interval.
        # Each wait owns its clock, so mining/signing between waits cannot
        # consume the proposal's validity budget as a catch-up jump.
        now = time.monotonic()
        next_tick = sync_clock.setdefault("next_tick", now)
        if now >= next_tick and self.mocktime < last_safe_mocktime:
            ticks = int((now - next_tick) / 0.5) + 1
            self.bump_mocktime(min(ticks, last_safe_mocktime - self.mocktime))
            sync_clock["next_tick"] = next_tick + ticks * 0.5

    def wait_for_recovery_sync(self, sb_block_height):
        # Block validation can take minutes under sanitizers. Governance
        # paging waits for that chain, so preserve proposal time until then.
        self.log.info("Recovery: waiting for block synchronization")
        block_sync_mocktime = self.mocktime
        self.sync_blocks(timeout=180)
        assert_equal(self.mocktime, block_sync_mocktime)
        self.log.info(
            "Recovery: block synchronization complete; waiting for governance")
        sync_clock = {}

        def all_nodes_synced():
            # Once the chain is current, advance every serving peer's page
            # budgets while reserving time for the trigger and superblock.
            self.bump_governance_sync_mocktime(
                sync_clock, sb_block_height)
            return all(node.mnsync("status")["IsSynced"] for node in self.nodes)

        self.wait_until(all_nodes_synced, timeout=180)
        self.log.info(
            "Recovery: governance synchronized with %d seconds of proposal validity remaining",
            self.active_proposal_expiry_time - self.mocktime)

    def wait_for_governance_recovery(
            self, proposal_hashes, expected_vote_hashes, sb_block_height):
        expected_proposal_hashes = set(proposal_hashes)
        assert_equal(set(expected_vote_hashes), expected_proposal_hashes)
        expected_vote_count = len(self.mninfo)
        sync_clock = {}

        def all_nodes_have_exact_governance():
            self.bump_governance_sync_mocktime(
                sync_clock, sb_block_height)

            for node in self.nodes:
                if (set(node.gobject_list("valid", "proposals")) !=
                        expected_proposal_hashes):
                    return False
                for proposal_hash in proposal_hashes:
                    if (set(node.gobject_getcurrentvotes(proposal_hash)) !=
                            expected_vote_hashes[proposal_hash]):
                        return False
                    funding_result = node.gobject_get(
                        proposal_hash)["FundingResult"]
                    if (funding_result["YesCount"] != expected_vote_count or
                            funding_result["NoCount"] != 0 or
                            funding_result["AbstainCount"] != 0):
                        return False
            return True

        self.wait_until(
            all_nodes_have_exact_governance,
            timeout=GOVERNANCE_PROPAGATION_TIMEOUT)

    def sync_proposal_votes(self, proposal_hash, expected_yes_count):
        sb_block_height = self.nodes[0].getgovernanceinfo()["nextsuperblock"]
        sync_clock = {}

        def all_nodes_have_exact_count():
            self.bump_governance_sync_mocktime(
                sync_clock, sb_block_height)
            expected_hashes = None
            for node in self.nodes:
                funding_result = node.gobject_get(
                    proposal_hash)["FundingResult"]
                if (funding_result["YesCount"] != expected_yes_count or
                        funding_result["NoCount"] != 0 or
                        funding_result["AbstainCount"] != 0):
                    return False
                vote_hashes = set(node.gobject_getcurrentvotes(proposal_hash))
                if len(vote_hashes) != expected_yes_count:
                    return False
                if expected_hashes is None:
                    expected_hashes = vote_hashes
                elif vote_hashes != expected_hashes:
                    return False
            return True

        self.wait_until(
            all_nodes_have_exact_count,
            timeout=GOVERNANCE_PROPAGATION_TIMEOUT)

    def wait_for_trigger(
            self, sb_block_height,
            timeout=GOVERNANCE_PROPAGATION_TIMEOUT):
        sync_clock = {}
        voting_tip_mined = False

        def check_for_trigger():
            nonlocal voting_tip_mined
            block_count = self.nodes[0].getblockcount()
            maturity_height = sb_block_height - self.sb_maturity_window
            if block_count >= maturity_height:
                # PQ trigger signing needs a stable tip, while the bounded
                # governance request lane needs mocktime to refill.
                self.bump_governance_sync_mocktime(
                    sync_clock, sb_block_height)
                if self.have_trigger_for_height(sb_block_height):
                    return True
                if voting_tip_mined or block_count >= sb_block_height - 1:
                    return False
                # Candidates are created on tip changes. If all callbacks
                # finished without one, the next payee needs another block.
                # Once the same trigger reaches everyone, allow one voting
                # tip and hold it stable while signatures propagate.
                triggers = self.common_trigger_objects(sb_block_height)
                if triggers is None or len(triggers) > 1:
                    return False
                voting_tip_mined = bool(triggers)
                if not triggers:
                    self.log.info("No trigger for %d at height %d, advancing to the next payee",
                                  sb_block_height, block_count)
                self.generate_synced_blocks(1)
                # Time spent validating the new block is not relay time.
                sync_clock.clear()
                return False
            self.bump_mocktime(MASTERNODE_SYNC_TICK_SECONDS)
            self.sync_blocks()
            time.sleep(2)
            # The normal sync also drains each validation callback queue.
            self.generate(self.nodes[0], 1)
            return self.have_trigger_for_height(sb_block_height)
        try:
            self.wait_until(check_for_trigger, timeout=timeout)
        except AssertionError:
            # Record only the observed state. Leave the trigger criteria and time budgets intact.
            self.log.error(
                "Trigger wait failed: target=%d voting_tip_mined=%s mocktime=%s expiry=%s",
                sb_block_height, voting_tip_mined, self.mocktime,
                getattr(self, "active_proposal_expiry_time", None))
            for i, node in enumerate(self.nodes):
                try:
                    triggers = node.gobject_list("valid", "triggers")
                    votes = {
                        h: obj.get("AbsoluteYesCount")
                        for h, obj in triggers.items()
                        if json.loads(obj["DataString"]).get("event_block_height") == sb_block_height
                    }
                    self.log.error(
                        "Trigger snapshot: node=%d height=%d synced=%s target_votes=%s",
                        i, node.getblockcount(), node.mnsync("status").get("IsSynced"), votes)
                except Exception as exc:
                    self.log.error("Trigger snapshot unavailable on node %d: %s", i, exc)
            raise

    def mine_superblock_with_trigger_recheck(self, sb_block_height):
        remaining_blocks = sb_block_height - self.nodes[0].getblockcount()
        assert remaining_blocks > 0
        if remaining_blocks > 1:
            self.generate_synced_blocks(remaining_blocks - 1)
        assert_equal(self.nodes[0].getblockcount(), sb_block_height - 1)
        assert self.have_trigger_for_height(sb_block_height)
        self.generate_synced_blocks(1)

    def generate_synced_blocks(self, count):
        for _ in range(count):
            self.bump_mocktime(1)
            self.generate(self.nodes[0], 1)
        
    def mine_superblock_and_check_budget(self, proposals_data):
        # Check expected budget before mining
        actual_budget = self.nodes[0].getsuperblockbudget()
        block_count = self.nodes[0].getblockcount()
        sb_height = self.nodes[0].getgovernanceinfo()['nextsuperblock']

        # Late funding can put us inside the maturity window already.
        before_maturity = sb_height - self.sb_maturity_window - 1
        if block_count < before_maturity:
            self.generate_synced_blocks(before_maturity - block_count)
        self.log.info(f"Waiting for trigger")
        if len(proposals_data) > 0:
            self.wait_for_trigger(sb_height)
            self.mine_superblock_with_trigger_recheck(sb_height)
        else:
            self.generate_synced_blocks(sb_height - self.nodes[0].getblockcount())

        self.log.info(f"Mined superblock at height {sb_height}")

        total_funded_amount = self.verify_proposals_in_superblock(proposals_data)
        funded_percentage = (total_funded_amount / actual_budget) * Decimal('100.0')

        if funded_percentage >= Decimal('100') + SUPERBLOCK_PAYMENT_LIMIT_UP / Decimal('2'):
            self.expected_budget = min(
                actual_budget * (Decimal('1') + SUPERBLOCK_PAYMENT_LIMIT_UP / Decimal('100')), MAX_GOVERNANCE_BUDGET
            )
        elif funded_percentage > Decimal('0') and funded_percentage <= Decimal('100') + SUPERBLOCK_PAYMENT_LIMIT_DOWN / Decimal('2'):
            self.expected_budget = actual_budget * (Decimal('1') + SUPERBLOCK_PAYMENT_LIMIT_DOWN / Decimal('100'))
        else:
            self.expected_budget = actual_budget
        self.expected_budget = satoshi_round(self.expected_budget)

        self.log.info(
            f"Next expected budget updated to: {self.expected_budget} based on funded_percentage: {funded_percentage}%"
        )
        self.check_superblockbudget()

    def verify_proposals_in_superblock(self, proposals_data):
        if len(proposals_data) == 0:
            return Decimal('0')
        coinbase_outputs = self.nodes[0].getblock(self.nodes[0].getbestblockhash(), 2)["tx"][0]["vout"]

        # Create a set of addresses used in expected proposals
        proposal_addresses = {p["address"] for p in proposals_data}

        # Only count outputs that go to proposal addresses
        included_payments = defaultdict(Decimal)
        for output in coinbase_outputs:
            address = output["scriptPubKey"].get("address")
            if address in proposal_addresses:
                included_payments[address] += Decimal(output["value"])


        total_payment = sum(included_payments.values())
        assert total_payment <= MAX_GOVERNANCE_BUDGET, "Total proposal payments exceed MAX superblock budget"
        return total_payment


    def reindex_node_and_check_budget(self, proposals_data):
        # Check expected budget before mining
        actual_budget = self.nodes[0].getsuperblockbudget()
        block_count = self.nodes[0].getblockcount()
        gov_info = self.nodes[0].getgovernanceinfo()
        sb_cycle = gov_info['superblockcycle']
        sb_height = gov_info['nextsuperblock']
        proposal_hashes = [proposal["hash"] for proposal in proposals_data]
        expected_vote_hashes = self.capture_proposal_vote_hashes(
            proposal_hashes)

        # Move until 1 block before the Superblock maturity window starts
        n = self.sb_immaturity_window - block_count % sb_cycle
        self.generate_synced_blocks(n - 1)
        self.sync_blocks()
        self.stop_node(1)
        self.start_node(1, extra_args=["-mocktime=" + str(self.mocktime), '-reindex', *self.extra_args[1]])
        self.nodes[1].setnetworkactive(True)
        self.connect_governance_nodes(recovering_node=1)

        self.wait_for_recovery_sync(sb_height)
        self.wait_for_governance_recovery(
            proposal_hashes, expected_vote_hashes, sb_height)
        self.log.info(f"Waiting for trigger")
        self.wait_for_trigger(sb_height)
        self.mine_superblock_with_trigger_recheck(sb_height)
        self.log.info(f"Mined superblock at height {sb_height}")
        total_funded_amount = self.verify_proposals_in_superblock(proposals_data)

        funded_percentage = (total_funded_amount / actual_budget) * Decimal('100.0')

        if funded_percentage >= Decimal('100') + SUPERBLOCK_PAYMENT_LIMIT_UP / Decimal('2'):
            self.expected_budget = min(
                actual_budget * (Decimal('1') + SUPERBLOCK_PAYMENT_LIMIT_UP / Decimal('100')), MAX_GOVERNANCE_BUDGET
            )
        elif funded_percentage > Decimal('0') and funded_percentage <= Decimal('100') + SUPERBLOCK_PAYMENT_LIMIT_DOWN / Decimal('2'):
            self.expected_budget = actual_budget * (Decimal('1') + SUPERBLOCK_PAYMENT_LIMIT_DOWN / Decimal('100'))
        else:
            self.expected_budget = actual_budget
        self.expected_budget = satoshi_round(self.expected_budget)
        self.log.info(
            f"Next expected budget updated to: {self.expected_budget} based on funded_percentage: {funded_percentage}%"
        )
        self.check_superblockbudget()

    def resync_node_and_check_budget(self, proposals_data):
        # Check expected budget before mining
        actual_budget = self.nodes[0].getsuperblockbudget()
        block_count = self.nodes[0].getblockcount()
        gov_info = self.nodes[0].getgovernanceinfo()
        sb_cycle = gov_info['superblockcycle']
        sb_height = gov_info['nextsuperblock']
        proposal_hashes = [proposal["hash"] for proposal in proposals_data]
        expected_vote_hashes = self.capture_proposal_vote_hashes(
            proposal_hashes)

        # Move until 1 block before the Superblock maturity window starts
        n = self.sb_immaturity_window - block_count % sb_cycle
        self.generate_synced_blocks(n - 1)
        self.sync_blocks()
        self.stop_node(1)
        shutil.rmtree(self.nodes[1].datadir_path)
        initialize_datadir(self.options.tmpdir, 1, self.chain)
        self.start_node(1, extra_args=["-mocktime=" + str(self.mocktime), '-networkactive=0', *self.extra_args[1]])
        self.nodes[1].setnetworkactive(True)
        self.connect_governance_nodes(recovering_node=1)

        self.wait_for_recovery_sync(sb_height)
        self.wait_for_governance_recovery(
            proposal_hashes, expected_vote_hashes, sb_height)
        self.log.info(f"Waiting for trigger")
        self.wait_for_trigger(sb_height)
        self.mine_superblock_with_trigger_recheck(sb_height)
        self.log.info(f"Mined superblock at height {sb_height}")
        total_funded_amount = self.verify_proposals_in_superblock(proposals_data)

        funded_percentage = (total_funded_amount / actual_budget) * Decimal('100.0')

        if funded_percentage >= Decimal('100') + SUPERBLOCK_PAYMENT_LIMIT_UP / Decimal('2'):
            self.expected_budget = min(
                actual_budget * (Decimal('1') + SUPERBLOCK_PAYMENT_LIMIT_UP / Decimal('100')), MAX_GOVERNANCE_BUDGET
            )
        elif funded_percentage > Decimal('0') and funded_percentage <= Decimal('100') + SUPERBLOCK_PAYMENT_LIMIT_DOWN / Decimal('2'):
            self.expected_budget = actual_budget * (Decimal('1') + SUPERBLOCK_PAYMENT_LIMIT_DOWN / Decimal('100'))
        else:
            self.expected_budget = actual_budget
        self.expected_budget = satoshi_round(self.expected_budget)
        self.log.info(
            f"Next expected budget updated to: {self.expected_budget} based on funded_percentage: {funded_percentage}%"
        )
        self.check_superblockbudget()
if __name__ == '__main__':
    SyscoinGovernanceTest().main()
