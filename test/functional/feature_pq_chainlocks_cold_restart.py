#!/usr/bin/env python3
# Copyright (c) 2026 The Syscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Recover with an empty Sentry and an ordinary peer that has expired PoDA.

No Sentry runs while the peer builds history and then mines through the outage.
As in the pruned-sync test, the fixture supplies the test population and completes
each certificate with real signatures around the live daemon's four shares.
"""

import json
import shutil
import signal
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

from feature_pq_chainlocks import BTCC_CANDIDATE_ORIGIN, FIRST_ELIGIBLE_TARGET_HEIGHT, SIGN_LAG
from feature_pq_chainlocks_pruned_sync import (
    OUTAGE_RECOVERY_TARGET,
    OUTAGE_STARTUP_HEIGHT,
    POST_RECOVERY_NORMAL_TARGET,
    PQPrunedSyncTest,
    ROSTER_TRANSITION_OFFSET,
)
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync


BETWEEN_WINNERS = b"between receipted and bare winner".hex()


class ColdRestartTest(PQPrunedSyncTest):
    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--managed", action="store_true",
                            help="Replace the Sentry after recovery using the provider's saved ceiling")
        parser.add_argument("--missed-recovery", action="store_true",
                            help="Lose a managed host just before recovery and miss a whole signing window")
        parser.add_argument("--lost-grant", action="store_true",
                            help="Stop the managed signer after a durable but undelivered extension")
        parser.add_argument("--rebuild-tree", action="store_true",
                            help="Regenerate all 65536 public leaves from seed on a cold start (slow)")

    def set_test_params(self):
        super().set_test_params()
        # Cold hosts share the donor's ordinary network-group rate limit.
        self.base_args.remove("-whitelist=download@127.0.0.1")
        self.num_nodes = 2
        if self.options.lost_grant or self.options.missed_recovery:
            self.options.managed = True
        self.tick_offset = 180
        self.recovery_target = OUTAGE_RECOVERY_TARGET
        self.normal_target = POST_RECOVERY_NORMAL_TARGET
        self.outage_hours = 26 if self.options.managed else 0
        self.base_args.append(f"-mocktime={int(time.time()) - (21 + self.outage_hours) * 3600}")
        self.extra_args = [list(self.base_args) for _ in range(self.num_nodes)]

    def tick_receivers(self, receivers):
        now = int(time.time()) + self.tick_offset
        for node in receivers:
            node.setmocktime(now)

    def refill_donor(self, nodes):
        # Compressing a whole signing interval into seconds also compresses
        # the donor's two five-minute upload refills. Keep the normal limit
        # and move the test clock forward, including across donor restarts.
        self.tick_offset += 2 * 5 * 60 + 1
        self.tick_receivers(nodes)
        args = [arg for arg in self.extra_args[0] if not arg.startswith("-mocktime=")]
        self.extra_args[0] = args + [f"-mocktime={int(time.time()) + self.tick_offset}"]

    def advance_source(self, age_hours):
        age_hours += self.outage_hours
        now = int(time.time()) - age_hours * 3600
        self.nodes[0].setmocktime(now)
        self.extra_args[0] = [arg for arg in self.extra_args[0] if not arg.startswith("-mocktime=")]
        if age_hours:
            self.extra_args[0].append(f"-mocktime={now}")

    def age_fixture(self, age_hours):
        # The isolated donor resets governance sync on its first tick after a
        # multi-hour clock jump. Mining a superblock during that reset leaves
        # only bounds checks on record, so its next certificate cannot validate.
        source = self.nodes[0]
        with source.assert_debug_log(["CMasternodeSync::ProcessTick -- WARNING: no actions for too long"], timeout=30):
            self.advance_source(age_hours)
        self.wait_until(lambda: not source.mnsync("status")["IsSynced"])
        force_finish_mnsync(source)

    def mine_blob(self, data):
        node = self.nodes[0]
        blob = node.syscoincreatenevmblob(data)
        block = self.mine_one_pq_block()
        assert blob["txid"] in node.getblock(block)["tx"]
        assert_equal(node.getnevmblobdata(blob["versionhash"], True)["data"], data)
        return blob["versionhash"]

    def assert_pre_recovery_finality(self, receiver):
        # A queued INITIALIZE can arrive independently when the node leaves
        # IBD mid-download. Only this exact live winner can precede recovery.
        # Once observed it must survive until the datadir is replaced.
        if not self.initial_seen and self.best_id(receiver) is None:
            return
        initial = self.initial_certificate
        self.assert_exact_winner(receiver, initial, FIRST_ELIGIBLE_TARGET_HEIGHT)
        if not self.initial_seen:
            request = "Requesting PQ ChainLock %064x peer=" % initial["logical_hash"]
            accepted = "ProcessNewChainLockInternal accepted PQ ChainLock %064x at height %d" % (
                initial["witness_hash"], FIRST_ELIGIBLE_TARGET_HEIGHT)
            # The durable winner is visible to RPC before acceptance is logged.
            self.wait_until(lambda: accepted in receiver.debug_log_path.read_text(encoding="utf8"), timeout=10)
            log = receiver.debug_log_path.read_text(encoding="utf8")
            assert request in log[:log.index(accepted)]
            self.initial_seen = True
            self.log.info("Verified independent relay of the initial ChainLock before recovery")

    def build_history(self):
        _, predecessor = self.configure_private_migration()
        source = self.nodes[0]
        old = self.mine_blob(b"before historical target".hex())
        self.age_fixture(10)
        self.initial_certificate = self.generate_initial(predecessor)
        self.initial_seen = False
        # Let the ordinary peer save an independently servable receipt before
        # the next durable winner makes the original carrier eligible for expiry.
        for height in (2330, 2335):
            assert self.generate_step(height) is not None
        # A later durable winner cannot by itself authorize expiry. This
        # payload will be older than the mandatory window at height 2355.
        self.middle = self.mine_blob(BETWEEN_WINNERS)
        self.age_fixture(2)
        self.mine_pq_to_height(2355)
        marker = "Retained historical ChainLock target=2335 carrier=2345"
        self.wait_until(lambda: marker in source.debug_log_path.read_text(encoding="utf8"), timeout=90)
        assert self.generate_step(2355) is not None
        self.mine_pq_to_height(2375)
        assert_raises_rpc_error(-32602, "Could not find blob", source.getnevmblobdata, old, True)

        assert_equal(source.getnevmblobdata(self.middle, True)["data"], BETWEEN_WINNERS)
        payload = b"after last ChainLock".hex()
        late = self.mine_blob(payload)
        self.advance_source(0)
        self.log.info("Mine through the outage with the old blob expired and the later blob retained")
        args = self.generate_outage_snapshots(finish_mnsync=False, full_tree=self.options.rebuild_tree)
        self.wait_until(lambda: self.best_id(source) is not None, timeout=90)
        assert_equal(source.getbestchainlock()["height"], 2355)
        assert_equal(source.getnevmblobdata(late, True)["data"], payload)
        if self.outage_hours:
            self.log.info("Restart the only ordinary node after a 26-hour mining outage")
            args = [arg for arg in args if not arg.startswith("-mocktime=")]
            self.extra_args[0] = args
            self.restart_node(0, extra_args=args)
            source.spork("SPORK_19_CHAINLOCKS_ENABLED", 0)
            assert source.getblockchaininfo()["initialblockdownload"]
        return args, old, late, payload

    def commit_ceiling(self, state, through):
        assert_equal(state["genesis"], self.nodes[0].getblockhash(0))
        assert_equal(state["protxhash"], self.operator["pro_tx_hash"])
        # The test provider stores one ceiling outside both node directories.
        # Commit first, release the grant to the exact process second.
        with closing(sqlite3.connect(self.root / "provider.db")) as db:
            with db:
                db.execute("BEGIN IMMEDIATE")
                previous, = db.execute("SELECT height FROM grants").fetchone()
                assert previous >= state["reservedThroughHeight"]
                assert through > previous
                db.execute("UPDATE grants SET height = ?", (through,))
            # A provider may release this range only after its failover
            # target also holds the committed ceiling.
            with closing(sqlite3.connect(self.root / "standby.db")) as standby:
                db.backup(standby)
                assert_equal(standby.execute("SELECT height FROM grants").fetchone(), (through,))
        return previous

    def reserve(self, through):
        receiver = self.nodes[1]
        state = receiver.getpqsignerreservation()
        previous = self.commit_ceiling(state, through)
        args = (state["session"], state["genesis"], state["protxhash"], previous, through)
        # A lost response must be resolved by reading this session. A
        # duplicate submission must not open or advance another interval.
        receiver.setpqsignerreservation(*args)
        updated = receiver.getpqsignerreservation()
        assert_equal(updated["session"], state["session"])
        assert_raises_rpc_error(-8, "Signing reservation refused", receiver.setpqsignerreservation, *args)
        assert_equal(receiver.getpqsignerreservation(), updated)
        assert_equal(updated["reservedThroughHeight"], through)
        assert_equal(updated["skipThroughHeight"], previous if state["reservedThroughHeight"] == 0
                     else state["skipThroughHeight"])
        assert_equal(receiver.masternode_status()["signingReservation"], "GRANTED")
        self.log.info("Provider granted session heights %d through %d", updated["skipThroughHeight"] + 1, through)
        return updated

    def prepare_tree(self):
        root = self.nodes[1].chain_path / "llmq"
        self.cache = root / "pq-child-key-trees" / self.operator["cache_filename"]
        assert not self.cache.exists()
        assert not (root / "pq-signer-journal").exists()
        if self.options.rebuild_tree:
            self.log.info("Start with neither a public tree cache nor a journal")
            return
        self.cache.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.operator["cache_path"], self.cache)

    def check_rebuilt_tree(self):
        self.wait_until(self.cache.is_file, timeout=1200)
        log = self.nodes[1].debug_log_path.read_text(encoding="utf8")
        assert "PQ child-key tree cache miss" in log
        data = self.cache.read_bytes()
        assert data == Path(self.operator["cache_path"]).read_bytes()
        self.log.info("Rebuilt public tree matches the full registration (%d bytes)", len(data))

    def stop_after_lost_grant(self, receiver):
        # Fence this process after the database commits but before the RPC.
        # Its replacement must skip the unused height without the old journal.
        ceiling = self.normal_target - 1
        assert_equal(self.commit_ceiling(self.old_grant, ceiling), ceiling - 1)
        assert_equal(receiver.getpqsignerreservation()["reservedThroughHeight"], ceiling - 1)
        self.fence(receiver)
        self.log.info("Sentry stopped before delivery of committed ceiling %d", ceiling)

    def fence(self, receiver):
        assert receiver.running and receiver.process.poll() is None
        receiver.process.kill()
        code = 1 if sys.platform == "win32" else -signal.SIGKILL
        self.wait_until(lambda: receiver.is_node_stopped(expected_ret_code=code), timeout=30)

    def run_scenario(self):
        args, old, late, payload = self.build_history()
        source = self.nodes[0]
        base, _, _, _ = self.selected_historical_base(OUTAGE_STARTUP_HEIGHT)
        assert_equal(self.certificate_height(base), 2355)
        self.add_nodes(1, offset=1, extra_args=[args])
        receiver = self.nodes[1]
        self.prepare_tree()
        signer_args = self.btc_backend_args + [
            "-masternodeoperatorseed=%s" % self.operator["global_seed"],
            "-masternodechainlockseed=%s" % self.operator["chainlock_seed"],
        ]
        if self.options.managed:
            signer_args.append("-pqsignerreservations=1")
            with closing(sqlite3.connect(self.root / "provider.db")) as db:
                with db:
                    db.execute("CREATE TABLE grants(height INTEGER NOT NULL)")
                    db.execute("INSERT INTO grants VALUES (0)")
        self.log.info("Sync a new Sentry from the ordinary peer without forcing masternode sync")
        self.start_node(1, extra_args=args + signer_args)
        receiver.spork("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.connect_nodes(1, 0)
        assert all("download" not in peer["permissions"] for peer in source.getpeerinfo())
        self.sync_blocks([source, receiver], timeout=480)
        if self.outage_hours:
            assert receiver.getblockchaininfo()["initialblockdownload"]
            parent = receiver.getbestblockhash()
            assert_equal(source.getbestblockhash(), parent)
            # Let the listener finish governance sync and retry past the source
            # cooldown while the tip is still stale. A targeted replay download
            # here would spend the donor's last copy before it can be verified.
            retry = "CMasternodeSync::ProcessTick -- re-requested CLSIG"
            self.wait_until(lambda: retry in receiver.debug_log_path.read_text(encoding="utf8"), timeout=90)
            with receiver.assert_debug_log([retry], timeout=90):
                receiver.setmocktime(int(time.time()) + 150)
            assert receiver.getblockchaininfo()["initialblockdownload"]
            request = "requesting receipt CLSIG %064x" % base["logical_hash"]
            assert request not in receiver.debug_log_path.read_text(encoding="utf8")
            assert source.startminingrecovery(parent)

            def miner_ready():
                self.tick_receivers([source])
                return not source.getblockchaininfo()["initialblockdownload"] and source.mnsync("status")["IsSynced"]

            self.wait_until(miner_ready, timeout=150)
            template = source.getblocktemplate({"rules": ["segwit"]})
            assert_equal(template["previousblockhash"], parent)
            self.log.info("Resume mining with historical PoDA and no live Sentry quorum")
            self.mine_one_pq_block()
            self.sync_blocks([source, receiver], timeout=120)
            assert_equal(receiver.getblockcount(), OUTAGE_STARTUP_HEIGHT + 1)
        self.wait_until(lambda: not receiver.getblockchaininfo()["initialblockdownload"], timeout=180)
        self.assert_pre_recovery_finality(receiver)
        # Historical authentication can finish before initial sync. Check
        # the receipt-selected certificate independently of the replay tip.
        marker = "imported PoW historical authority %064x through " % base["logical_hash"]
        assert marker in receiver.debug_log_path.read_text(encoding="utf8")
        assert_raises_rpc_error(-32602, "Could not find blob", receiver.getnevmblobdata, old, True)
        # The peer still owes the middle payload until a durable winner
        # covers the 2355 receipt carrier. The receiver already verified
        # that receipt, so it only needs the bytes after its signed target.
        assert_equal(source.getnevmblobdata(self.middle, True)["data"], BETWEEN_WINNERS)
        assert_equal(receiver.getnevmblobdata(late, True)["data"], payload)
        if self.options.missed_recovery:
            self.miss_first_window(signer_args)
        recovery = self.sign_and_finalize(self.recovery_target)

        # The fixture's next roster snapshot depends on the new receipt.
        if self.options.managed:
            self.old_grant = receiver.getpqsignerreservation()
        if self.options.lost_grant:
            self.stop_after_lost_grant(receiver)
        else:
            self.stop_node(1)
        if self.options.managed:
            self.log.info("Retire the server and replace its entire data directory")
            receiver.chain_path.rename(self.root / "retired")
            self.prepare_tree()
        height = self.normal_target - SIGN_LAG
        self.mine_pq_to_height(height)
        carrier = source.getblockhash(height)
        _, receipt = self.read_btcc_receipt(carrier)
        assert_equal(receipt["logical_hash"], recovery["logical_hash"])
        self.log.info("Confirmed recovery receipt in the block at height %d", height)
        snapshot = self.root / "snapshots-post-recovery.dat"
        self.fixture_command(["catchup-extend", snapshot, self.normal_target + SIGN_LAG, carrier])
        self.install_snapshot(snapshot, finish_mnsync=False)
        self.start_node(1, extra_args=self.extra_args[0] + signer_args)
        receiver.spork("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.connect_nodes(1, 0)

        # During replay the Sentry can start paging governance before it
        # has the durable winner. Both peers need advancing clocks for the
        # donor's normal per-source allowance to refill between pages.
        def recovery_installed():
            self.tick_receivers(self.nodes)
            return (receiver.getbestblockhash() == carrier and
                    self.best_id(receiver) == "%064x" % recovery["logical_hash"])

        self.wait_until(recovery_installed, timeout=360)
        self.sign_and_finalize(self.normal_target)
        if self.options.managed:
            self.check_journal_loss(signer_args)

    def check_journal_loss(self, signer_args):
        source, receiver = self.nodes
        state = receiver.getpqsignerreservation()
        args = self.extra_args[0] + signer_args
        self.restart_node(1, extra_args=args)
        restarted = receiver.getpqsignerreservation()
        assert restarted["session"] != state["session"]
        assert_equal(restarted["skipThroughHeight"], restarted["reservedThroughHeight"], state["reservedThroughHeight"])
        assert_equal(receiver.masternode_status()["signingReservation"], "AWAITING_GRANT")
        self.stop_node(1)
        (receiver.chain_path / "llmq" / "pq-signer-journal").rename(self.root / "unavailable-journal")
        self.start_node(1, extra_args=args)
        assert_equal(receiver.masternode_status()["signingReservation"], "JOURNAL_FAILED")
        assert_raises_rpc_error(-1, "healthy matching journal", receiver.getpqsignerreservation)
        self.connect_nodes(1, 0)
        self.mine_one_pq_block()
        self.sync_blocks([source, receiver], timeout=120)
        assert_equal(self.best_id(receiver), self.best_id(source))
        self.log.info("Managed signer with a missing journal remains online for validation only")

    def miss_first_window(self, signer_args):
        source, receiver = self.nodes
        self.wait_for_signer(OUTAGE_RECOVERY_TARGET)
        old = self.reserve(OUTAGE_RECOVERY_TARGET)
        assert receiver.getblockcount() < OUTAGE_RECOVERY_TARGET
        self.fence(receiver)
        receiver.chain_path.rename(self.root / "lost-before-recovery")
        self.initial_seen = False

        # Lose the primary with the old host. No post-failure copy is possible.
        primary = self.root / "provider.db"
        primary.rename(self.root / "retired-provider.db")
        (self.root / "standby.db").rename(primary)
        self.log.info("Promoted the standby saved before granting height %d", old["reservedThroughHeight"])

        self.refill_donor([source])
        self.prepare_tree()
        self.start_node(1, extra_args=self.extra_args[0] + signer_args)
        receiver.spork("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.connect_nodes(1, 0)
        self.sync_blocks(self.nodes, timeout=180)
        self.wait_for_signer(OUTAGE_RECOVERY_TARGET)
        grant = self.reserve(OUTAGE_RECOVERY_TARGET + SIGN_LAG)
        assert grant["session"] != old["session"]
        assert_equal(grant["skipThroughHeight"], OUTAGE_RECOVERY_TARGET)
        if self.options.rebuild_tree:
            self.check_rebuilt_tree()
        offset = receiver.debug_log_size(encoding="utf8")
        self.mine_pq_to_height(OUTAGE_RECOVERY_TARGET + SIGN_LAG)
        self.sync_blocks(self.nodes, timeout=180)
        self.assert_abstained(OUTAGE_RECOVERY_TARGET, offset)
        self.assert_pre_recovery_finality(receiver)
        assert_equal(source.getbestchainlock()["height"], 2355)
        self.log.info("The replacement skipped the lost host's 4615 grant at height 4620")

        # Preserve the registration and journal. Only the branch-bound
        # fixture needs to advance to the next four active epochs.
        self.stop_node(1)
        self.recovery_target = 5765
        self.normal_target = 5780
        identity = self.operator
        self.generate_outage_snapshots(finish_mnsync=False, full_tree=self.options.rebuild_tree,
                                       target=self.recovery_target)
        for field in ("genesis_hash", "pro_tx_hash", "global_public_key", "tree_root"):
            assert_equal(self.operator[field], identity[field])
        self.start_node(1, extra_args=self.extra_args[0] + signer_args)
        receiver.spork("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.connect_nodes(1, 0)
        self.sync_blocks(self.nodes, timeout=180)
        assert_equal(receiver.getblockcount(), 5760)
        assert_equal(source.getbestchainlock()["height"], 2355)
        assert_equal(receiver.getpqsignerreservation()["skipThroughHeight"], grant["reservedThroughHeight"])

    def wait_for_signer(self, target):
        receiver = self.nodes[1]
        startup_heights = {receiver.getblockcount()}
        if self.outage_hours and target == OUTAGE_RECOVERY_TARGET:
            # The startup tip is captured once. Governance can finish before
            # the first post-outage block, while signing is still gated.
            startup_heights.add(OUTAGE_STARTUP_HEIGHT)
        markers = ["captured PQ signer startup tip height=%d proTxHash=%s" % (
            height, self.operator["pro_tx_hash"]) for height in startup_heights]

        def ready():
            self.tick_receivers(self.nodes)
            if not all(node.mnsync("status")["IsSynced"] for node in self.nodes):
                return False
            log = receiver.debug_log_path.read_text(encoding="utf8")
            return any(marker in log for marker in markers)

        self.wait_until(ready, timeout=180)
        assert_equal(receiver.masternode_status()["state"], "READY")

    def assert_abstained(self, target, offset):
        receiver = self.nodes[1]
        marker = f"PQ fixture skipped unreserved target height={target}"

        def skipped():
            self.tick_receivers([receiver])
            with receiver.debug_log_path.open(encoding="utf8") as log:
                log.seek(offset)
                observed = log.read()
            assert "PQ fixture collected local share=" not in observed
            return marker in observed

        self.wait_until(skipped, timeout=180)
        self.log.info("No shares for excluded target %d despite a live recovery context", target)

    def sign_and_finalize(self, target):
        source, receiver = self.nodes
        self.wait_for_signer(target)
        if self.options.managed:
            assert_equal(receiver.masternode_status()["signingReservation"], "AWAITING_GRANT")
            state = receiver.getpqsignerreservation()
            previous = OUTAGE_RECOVERY_TARGET + SIGN_LAG if (
                target == self.recovery_target and self.options.missed_recovery) else 0
            assert_equal(state["skipThroughHeight"], state["reservedThroughHeight"], previous)
            if target == self.recovery_target:
                self.reserve(target - 1)
            else:
                assert state["session"] != self.old_grant["session"]
                assert_equal(self.old_grant["reservedThroughHeight"], target - 1 - int(self.options.lost_grant))
                for field in ("session", "genesis", "protxhash"):
                    wrong = {**state, field: self.old_grant["session"] if field == "session" else "01" * 32}
                    assert_raises_rpc_error(-8, "Signing reservation refused", receiver.setpqsignerreservation,
                                            wrong["session"], wrong["genesis"], wrong["protxhash"], target - 1, target)
                current = self.reserve(target)
                assert_equal(current["skipThroughHeight"], target - 1)
                self.log.info("Replacement skipped through %d and can sign at %d", target - 1, target)
        if self.options.rebuild_tree:
            self.check_rebuilt_tree()
        authorizer, _ = self.receipt_at(target - SIGN_LAG)
        offset = receiver.debug_log_size(encoding="utf8")
        self.refill_donor(self.nodes)
        self.log.info("Open the next signing window at target %d", target)
        self.mine_pq_to_height(target + SIGN_LAG)
        self.sync_blocks([source, receiver], timeout=180)
        if self.options.managed and target == self.recovery_target:
            self.assert_abstained(target, offset)
            self.reserve(self.normal_target - 1 - int(self.options.lost_grant))
        shares = self.collect_outage_shares(receiver, target, offset, [receiver],
                                            recovery_target=self.recovery_target)
        shares_path = self.root / f"shares-{target}.json"
        shares_path.write_text(json.dumps(list(shares.values())), encoding="utf8")
        bundle = self.root / f"complete-{target}.dat"
        self.fixture_command(["catchup-complete", shares_path, authorizer, BTCC_CANDIDATE_ORIGIN, bundle])
        result = self.read_full_dimension_bundle(bundle)
        transition = result["certificate"][ROSTER_TRANSITION_OFFSET]
        if target == self.recovery_target:
            assert_equal(transition, 5)
            self.assert_pre_recovery_finality(receiver)
        else:
            assert transition not in (0, 5)
        self.assert_captured_shares_preserved(result, shares_path)
        self.log.info("Captured four daemon shares. The certificate contains three plus 798 fixture shares")
        self.remember(result, target)
        self.wait_until(lambda: self.best_id(receiver) == "%064x" % result["logical_hash"], timeout=180)
        for node in self.nodes:
            self.assert_exact_winner(node, result, target)
        self.log.info("Both nodes accepted the same certificate at %d", target)
        return result

    def run_test(self):
        super().run_test()


if __name__ == "__main__":
    ColdRestartTest().main()
