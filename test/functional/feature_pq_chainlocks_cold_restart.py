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
import sqlite3
import time
from contextlib import closing

from feature_pq_chainlocks import BTCC_CANDIDATE_ORIGIN, SIGN_LAG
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

    def set_test_params(self):
        super().set_test_params()
        self.num_nodes = 2
        self.outage_hours = 26 if self.options.managed else 0
        self.base_args.append(f"-mocktime={int(time.time()) - (21 + self.outage_hours) * 3600}")
        self.extra_args = [list(self.base_args) for _ in range(self.num_nodes)]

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

    def build_history(self):
        _, predecessor = self.configure_private_migration()
        source = self.nodes[0]
        old = self.mine_blob(b"before historical target".hex())
        self.age_fixture(10)
        self.generate_initial(predecessor)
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
        args = self.generate_outage_snapshots(finish_mnsync=False)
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

    def reserve(self, through):
        receiver = self.nodes[1]
        state = receiver.getpqsignerreservation()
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
        assert receiver.setpqsignerreservation(
            state["session"], state["genesis"], state["protxhash"], previous, through)
        updated = receiver.getpqsignerreservation()
        assert_equal(updated["reservedThroughHeight"], through)
        assert_equal(updated["skipThroughHeight"], previous if state["reservedThroughHeight"] == 0
                     else state["skipThroughHeight"])
        assert_equal(receiver.masternode_status()["signingReservation"], "GRANTED")
        self.log.info("Provider granted session heights %d through %d", updated["skipThroughHeight"] + 1, through)
        return updated

    def install_tree_cache(self):
        cache_dir = self.nodes[1].chain_path / "llmq" / "pq-child-key-trees"
        cache_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.operator["cache_path"], cache_dir / self.operator["cache_filename"])

    def run_scenario(self):
        args, old, late, payload = self.build_history()
        source = self.nodes[0]
        base, _, _, _ = self.selected_historical_base(OUTAGE_STARTUP_HEIGHT)
        assert_equal(self.certificate_height(base), 2355)
        self.add_nodes(1, offset=1, extra_args=[args])
        receiver = self.nodes[1]
        # Only the deterministic regtest tree cache is precomputed. No blocks,
        # signed shares, journal, accepted winner or history DB are copied.
        self.install_tree_cache()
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
        self.assert_unchanged_finality(receiver, None)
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
        recovery = self.sign_and_finalize(OUTAGE_RECOVERY_TARGET)

        # The fixture's next roster snapshot depends on the new receipt.
        if self.options.managed:
            self.old_grant = receiver.getpqsignerreservation()
        self.stop_node(1)
        if self.options.managed:
            self.log.info("Retire the server and replace its entire data directory")
            receiver.chain_path.rename(self.root / "retired")
            self.install_tree_cache()
        height = POST_RECOVERY_NORMAL_TARGET - SIGN_LAG
        self.mine_pq_to_height(height)
        carrier = source.getblockhash(height)
        _, receipt = self.read_btcc_receipt(carrier)
        assert_equal(receipt["logical_hash"], recovery["logical_hash"])
        snapshot = self.root / "snapshots-post-recovery.dat"
        self.fixture_command(["catchup-extend", snapshot, POST_RECOVERY_NORMAL_TARGET + SIGN_LAG, carrier])
        self.install_snapshot(snapshot, finish_mnsync=False)
        self.start_node(1, extra_args=self.extra_args[0] + signer_args)
        receiver.spork("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.connect_nodes(1, 0)
        self.sync_blocks([source, receiver], timeout=180)

        def recovery_installed():
            self.tick_receivers([receiver])
            return self.best_id(receiver) == "%064x" % recovery["logical_hash"]

        self.wait_until(recovery_installed, timeout=180)
        self.sign_and_finalize(POST_RECOVERY_NORMAL_TARGET)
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

    def sign_and_finalize(self, target):
        source, receiver = self.nodes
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
        if self.options.managed:
            assert_equal(receiver.masternode_status()["signingReservation"], "AWAITING_GRANT")
            state = receiver.getpqsignerreservation()
            assert_equal(state["skipThroughHeight"], state["reservedThroughHeight"], 0)
            if target == OUTAGE_RECOVERY_TARGET:
                self.reserve(target - 1)
            else:
                assert state["session"] != self.old_grant["session"]
                assert_equal(self.old_grant["reservedThroughHeight"], target - 1)
                for field in ("session", "genesis", "protxhash"):
                    wrong = {**state, field: self.old_grant["session"] if field == "session" else "01" * 32}
                    assert_raises_rpc_error(-8, "Signing reservation refused", receiver.setpqsignerreservation,
                                            wrong["session"], wrong["genesis"], wrong["protxhash"], target - 1, target)
                self.reserve(target)
        authorizer, _ = self.receipt_at(target - SIGN_LAG)
        offset = receiver.debug_log_size(encoding="utf8")
        self.log.info("Open the next signing window at target %d", target)
        self.mine_pq_to_height(target + SIGN_LAG)
        self.sync_blocks([source, receiver], timeout=180)
        if self.options.managed and target == OUTAGE_RECOVERY_TARGET:
            marker = f"PQ fixture skipped unreserved target height={target}"

            def skipped():
                self.tick_receivers([receiver])
                with receiver.debug_log_path.open(encoding="utf8") as log:
                    log.seek(offset)
                    observed = log.read()
                assert "PQ fixture collected local share=" not in observed
                return marker in observed

            self.wait_until(skipped, timeout=180)
            self.log.info("No shares at the first unreserved height despite a live recovery context")
            self.reserve(POST_RECOVERY_NORMAL_TARGET - 1)
        shares = self.collect_outage_shares(receiver, target, offset, [receiver])
        shares_path = self.root / f"shares-{target}.json"
        shares_path.write_text(json.dumps(list(shares.values())), encoding="utf8")
        bundle = self.root / f"complete-{target}.dat"
        self.fixture_command(["catchup-complete", shares_path, authorizer, BTCC_CANDIDATE_ORIGIN, bundle])
        result = self.read_full_dimension_bundle(bundle)
        transition = result["certificate"][ROSTER_TRANSITION_OFFSET]
        if target == OUTAGE_RECOVERY_TARGET:
            assert_equal(transition, 5)
            self.assert_unchanged_finality(receiver, None)
        else:
            assert transition not in (0, 5)
        self.assert_captured_shares_preserved(result, shares_path)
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
