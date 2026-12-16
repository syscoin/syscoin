#!/usr/bin/env python3
# Copyright (c) 2026 The Syscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Selective PQ key backup/import, public inventory, and role preservation."""

from decimal import Decimal
import hashlib

from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import SyscoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


PQ_PREPARATION_HEIGHT = 103


class WalletPQKeysTest(SyscoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.wallet_names = []
        self.extra_args = [[
            "-dip3params=1:1", "-mncollateral=100", "-blockfilterindex=1",
            f"-pqpreparationheight={PQ_PREPARATION_HEIGHT}", "-pqchainlockepochorigin=1440",
            "-pqregistrationcutoffblocks=288", "-pqrostersnapshotlag=288",
            "-pqfuturehorizonepochs=8", "-pqfinalitypreparation=1",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    @staticmethod
    def inventory(wallet):
        result = wallet.listpqkeys()
        public_keys = [entry["address"] for entry in result]
        assert_equal(len(public_keys), len(set(public_keys)))
        for entry in result:
            fields = {"address", "algorithm", "roles", "has_private_key", "associations"}
            if entry["roles"] == ["collateral"]:
                fields.add("key_commitment")
                if "bootstrap_owner_address" in entry:
                    fields.update({"bootstrap_owner_address", "bootstrap_owner_root"})
                    assert_equal(wallet.validateaddress(entry["bootstrap_owner_address"])["witness_program"], entry["bootstrap_owner_root"])
            assert_equal(set(entry), fields)
            info = wallet.validateaddress(entry["address"])
            assert_equal(info["witness_version"], 2)
            assert_equal(info["scriptPubKey"], "5220" + info["witness_program"])
            assert_equal(len(info["witness_program"]), 64)
            address_info = wallet.getaddressinfo(entry["address"])
            assert address_info["ismine"] and address_info["solvable"]
            if entry["roles"] != ["payment"]:
                assert not address_info["ischange"]
            assert_equal(entry["algorithm"], "SHRINCS-SHA256")
            assert_equal(entry["has_private_key"], True)
            assert set(entry["roles"]).issubset({"owner", "voting", "collateral", "payment"})
            assert entry["roles"]
        return dict(zip(public_keys, result))

    def test_early_payment_backup(self, source, mining_address, loose_record):
        self.log.info("An early encrypted backup recovers P2MR receives and transaction change")
        node = self.nodes[0]
        passphrase = "early-pq-backup-passphrase"
        node.createwallet("early-payment", passphrase=passphrase, descriptors=self.options.descriptors)
        wallet = node.get_wallet_rpc("early-payment")
        backup = node.datadir_path / "early-payment.bak"
        wallet.backupwallet(str(backup))
        wallet.walletpassphrase(passphrase, 3600)
        node.restorewallet("early-payment-live", str(backup))
        live = node.get_wallet_rpc("early-payment-live")
        live.walletpassphrase(passphrase, 3600)

        owner = wallet.protx_generate_owner_key()
        loose_address = wallet.importpqkey(loose_record)["address"]
        assert_equal(wallet.dumppqkey(loose_address), loose_record)
        # Index 20 is just outside the saved window. After a receipt at index 19
        # it would be the next address issued unless recovery finds its earlier payment.
        # Index 43 still requires the larger lookahead requested below.
        addresses = [wallet.getnewaddress(address_type="p2mr") for _ in range(44)]
        first, receive = addresses[0], addresses[19]
        near, far = addresses[20], addresses[43]
        first_change = wallet.getrawchangeaddress("p2mr")  # Unused child before transaction change.
        # Confirm the higher-index receipts first, so discovery must revisit an earlier block.
        early_txid = source.sendmany("", {near: Decimal("1.5"), far: Decimal("0.5")})
        [early_block] = self.generatetoaddress(node, 1, mining_address)
        [near_coin] = wallet.listunspent(addresses=[near])
        [far_coin] = wallet.listunspent(addresses=[far])
        assert_equal(live.getbalance(), 0)
        funding_txid = source.sendmany("", {first: Decimal("3"), receive: Decimal("2")})
        self.generatetoaddress(node, 1, mining_address, sync_fun=self.no_op)
        pending = f"P2MR payment recovery is pending from height {PQ_PREPARATION_HEIGHT}"
        assert_raises_rpc_error(-4, pending, live.getnewaddress, address_type="p2mr")
        assert_raises_rpc_error(-4, pending, live.getrawchangeaddress, "p2mr")
        assert_equal(live.getwalletinfo()["pq_payment_rescan_height"], PQ_PREPARATION_HEIGHT)
        tip_height = node.getblockcount()
        live.rescanblockchain(tip_height, tip_height)
        assert_raises_rpc_error(-4, pending, live.getnewaddress, address_type="p2mr")
        assert_equal(live.getbalance(), Decimal("6.5"))
        assert "pq_payment_rescan_height" not in live.getwalletinfo()
        assert_equal(live.gettransaction(early_txid)["blockhash"], early_block)
        assert_equal(live.getnewaddress(address_type="p2mr"), addresses[21])
        assert_equal(live.getrawchangeaddress("p2mr"), first_change)
        node.unloadwallet("early-payment-live")
        [funding_coin] = wallet.listunspent(addresses=[first])
        [receive_coin] = wallet.listunspent(addresses=[receive])
        spend_txid = wallet.send([{mining_address: Decimal("1")}], fee_rate=2, options={
            "inputs": [{"txid": funding_txid, "vout": funding_coin["vout"]}],
            "add_inputs": False, "change_type": "p2mr",
        })["txid"]
        self.generatetoaddress(node, 1, mining_address)
        outputs = wallet.gettransaction(spend_txid, verbose=True)["decoded"]["vout"]
        [change] = [out for out in outputs if out["scriptPubKey"]["address"] != mining_address]
        change_address = change["scriptPubKey"]["address"]
        assert_equal(node.validateaddress(change_address)["witness_version"], 2)
        expected_coins = {
            (funding_txid, receive_coin["vout"]): (receive, Decimal("2")),
            (spend_txid, change["n"]): (change_address, change["value"]),
        }
        next_receive = wallet.getnewaddress(address_type="p2mr")
        next_change = wallet.getrawchangeaddress("p2mr")
        imported_change = wallet.getrawchangeaddress("p2mr")
        imported_change_record = wallet.dumppqkey(imported_change)
        reserved = wallet.getnewaddress(address_type="p2mr")
        reserved_record = wallet.dumppqkey(reserved)
        after_import = wallet.getnewaddress(address_type="p2mr")
        node.unloadwallet("early-payment")

        scan_variant = "fast variant using block filters" if self.options.descriptors else "slow variant inspecting all blocks"
        with node.assert_debug_log([scan_variant]):
            node.restorewallet("early-payment-restore", str(backup))
        recovered = node.get_wallet_rpc("early-payment-restore")
        assert_equal(recovered.getwalletinfo()["unlocked_until"], 0)

        def unspent():
            return {(coin["txid"], coin["vout"]): (coin["address"], coin["amount"])
                    for coin in recovered.listunspent()}

        assert_equal(unspent(), expected_coins)
        assert not recovered.getaddressinfo(owner)["ismine"]
        assert not recovered.getaddressinfo(loose_address)["ismine"]
        assert not recovered.getaddressinfo(receive)["ischange"]
        assert recovered.getaddressinfo(change_address)["ischange"]
        [receipt] = recovered.listreceivedbyaddress(address_filter=receive)
        assert_equal(receipt["amount"], Decimal("2"))
        assert_equal(receipt["txids"], [funding_txid])
        assert_equal(receipt["label"], "")
        assert_equal(recovered.listreceivedbyaddress(address_filter=change_address), [])
        recovered.setlabel(receive, "recovered receive")
        node.unloadwallet("early-payment-restore")
        node.loadwallet("early-payment-restore")
        recovered.walletpassphrase(passphrase, 3600)
        expected_coins[(early_txid, near_coin["vout"])] = (near, Decimal("1.5"))
        assert_equal(unspent(), expected_coins)
        assert_equal(recovered.gettransaction(early_txid)["blockhash"], early_block)
        [receipt] = recovered.listreceivedbyaddress(address_filter=receive)
        assert_equal(receipt["label"], "recovered receive")
        [label] = [row for row in recovered.listreceivedbylabel() if row["label"] == "recovered receive"]
        assert_equal(label["amount"], Decimal("2"))

        recovered.keypoolrefill(0, 24)
        recovered.rescanblockchain(node.getblockheader(early_block)["height"])
        expected_coins[(early_txid, far_coin["vout"])] = (far, Decimal("0.5"))
        assert_equal(unspent(), expected_coins)
        assert_equal(recovered.getnewaddress(address_type="p2mr"), next_receive)
        assert_equal(recovered.getrawchangeaddress("p2mr"), next_change)
        recovered.setlabel(imported_change, "local change label")
        recovered.importpqkey(imported_change_record)
        assert_equal(recovered.getaddressesbylabel("local change label")[imported_change]["purpose"], "receive")
        assert_equal(recovered.importpqkey(reserved_record)["address"], reserved)
        assert reserved in [entry["address"] for entry in recovered.listpqkeys()]
        assert_equal(recovered.getnewaddress(address_type="p2mr"), after_import)

        sweep = recovered.sendall([mining_address], options={
            "inputs": [{"txid": txid, "vout": vout} for txid, vout in expected_coins],
        })["txid"]
        [block] = self.generatetoaddress(node, 1, mining_address)
        assert_equal(recovered.gettransaction(sweep)["blockhash"], block)
        assert_equal(recovered.listunspent(), [])

    def test_payment_catchup(self, source, mining_address, encrypted):
        self.log.info(f"Recover payments preceding a restored wallet's saved locator (encrypted={encrypted})")
        node = self.nodes[0]
        name = "encrypted-catchup" if encrypted else "plain-catchup"
        restored_name = name + "-restore"
        passphrase = "catchup-passphrase" if encrypted else ""
        node.createwallet(name, descriptors=self.options.descriptors, passphrase=passphrase)
        wallet = node.get_wallet_rpc(name)
        backup = node.datadir_path / (name + ".bak")
        wallet.backupwallet(str(backup))
        if encrypted:
            wallet.walletpassphrase(passphrase, 3600)
        addresses = [wallet.getnewaddress(address_type="p2mr") for _ in range(22)]

        # Index 20 is outside the backup's lookahead. Save a locator strictly after its receipt.
        early_txid = source.sendtoaddress(addresses[20], Decimal("1.5"))
        [early_block] = self.generatetoaddress(node, 1, mining_address)
        [locator] = self.generatetoaddress(node, 1, mining_address)
        node.restorewallet(restored_name, str(backup))
        recovered = node.get_wallet_rpc(restored_name)
        assert_equal(recovered.getbalance(), 0)
        assert_equal(recovered.getwalletinfo()["lastprocessedblock"]["hash"], locator)
        node.unloadwallet(restored_name)

        # Catch-up sees index 19, exposing index 20 in a block before the locator.
        source.sendtoaddress(addresses[19], Decimal("2"))
        self.generatetoaddress(node, 1, mining_address)
        node.loadwallet(restored_name)
        if encrypted:
            assert_equal(recovered.getwalletinfo()["pq_payment_rescan_height"], PQ_PREPARATION_HEIGHT)
            recovered.walletpassphrase(passphrase, 3600)
        # Check issuance before a balance RPC can initiate payment recovery.
        assert_equal(recovered.getnewaddress(address_type="p2mr"), addresses[21])
        assert_equal(recovered.getbalance(), Decimal("3.5"))
        assert_equal(recovered.gettransaction(early_txid)["blockhash"], early_block)
        assert "pq_payment_rescan_height" not in recovered.getwalletinfo()
        node.unloadwallet(restored_name)
        node.unloadwallet(name)

    def test_payment_seed_rotation(self, source, mining_address):
        self.log.info("Wallet encryption rotates the seed for future P2MR receives")
        node = self.nodes[0]
        node.createwallet("rotating-payment", descriptors=self.options.descriptors)
        wallet = node.get_wallet_rpc("rotating-payment")
        plaintext_backup = node.datadir_path / "before-encryption.bak"
        wallet.backupwallet(str(plaintext_backup))
        before = wallet.getnewaddress(address_type="p2mr")
        before_txid = source.sendtoaddress(before, Decimal("1"))
        [before_block] = self.generatetoaddress(node, 1, mining_address)

        passphrase = "payment-seed-rotation-passphrase"
        wallet.encryptwallet(passphrase)
        encrypted_backup = node.datadir_path / "after-encryption.bak"
        wallet.backupwallet(str(encrypted_backup))
        wallet.walletpassphrase(passphrase, 3600)
        after = wallet.getnewaddress(address_type="p2mr")
        after_txid = source.sendtoaddress(after, Decimal("2"))
        [after_block] = self.generatetoaddress(node, 1, mining_address)
        node.unloadwallet("rotating-payment")

        node.restorewallet("plaintext-restore", str(plaintext_backup))
        plaintext = node.get_wallet_rpc("plaintext-restore")
        assert_equal(plaintext.gettransaction(before_txid)["blockhash"], before_block)
        assert_equal(plaintext.getbalance(), Decimal("1"))
        assert not plaintext.getaddressinfo(after)["ismine"]
        assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", plaintext.gettransaction, after_txid)

        node.restorewallet("rotated-restore", str(encrypted_backup))
        rotated = node.get_wallet_rpc("rotated-restore")
        assert_equal(rotated.gettransaction(before_txid)["blockhash"], before_block)
        assert_equal(rotated.gettransaction(after_txid)["blockhash"], after_block)
        assert_equal(rotated.getbalance(), Decimal("3"))
        rotated.walletpassphrase(passphrase, 3600)
        sweep = rotated.sendall([mining_address])["txid"]
        [block] = self.generatetoaddress(node, 1, mining_address)
        assert_equal(rotated.gettransaction(sweep)["blockhash"], block)
        assert_equal(rotated.getbalance(), 0)

    def run_test(self):
        node = self.nodes[0]
        for name in ("source", "selected", "encrypted"):
            node.createwallet(name, descriptors=self.options.descriptors)
        node.createwallet(
            "watchonly", disable_private_keys=True, blank=True,
            descriptors=self.options.descriptors)
        source = node.get_wallet_rpc("source")
        selected = node.get_wallet_rpc("selected")
        encrypted = node.get_wallet_rpc("encrypted")
        watchonly = node.get_wallet_rpc("watchonly")

        assert_equal(source.listpqkeys(), [])
        owner_public = source.protx_generate_owner_key()
        if self.options.descriptors:
            descriptor = node.getdescriptorinfo(f"addr({owner_public})")["descriptor"]
            assert watchonly.importdescriptors([{"desc": descriptor, "timestamp": "now"}])[0]["success"]
            watched = watchonly.getaddressinfo(owner_public)
            assert watched["ismine"] and not watched["solvable"]
        voting_public = source.protx_generate_voting_key()
        extra_owner = source.protx_generate_owner_key()
        ordinary_address = source.getnewaddress()
        cold = source.protx_generate_collateral_key()
        assert_equal(set(cold), {"key_commitment", "address"})
        cold_id = cold["address"]
        assert source.getaddressinfo(cold["address"])["ismine"]
        assert_raises_rpc_error(-4, "cannot store private", watchonly.protx_generate_collateral_key)
        for invalid in (encode_segwit_address("sys", 2, bytes(32)),
                        encode_segwit_address("bcrt", 2, bytes(33)),
                        encode_segwit_address("bcrt", 1, bytes(32)),
                        source.validateaddress(owner_public)["witness_program"]):
            assert_raises_rpc_error(-8, "P2MR address", source.dumppqkey, invalid)
        initial = self.inventory(source)
        assert_equal(set(initial), {owner_public, voting_public, extra_owner, cold_id})
        assert_equal(initial[owner_public]["roles"], ["owner"])
        assert_equal(initial[voting_public]["roles"], ["voting"])
        assert all(entry["associations"] == [] for entry in initial.values())

        self.log.info("Selective backups preserve PQ roles without exporting other wallet keys")
        cold_record = source.dumppqkey(cold_id)
        assert_equal(initial[cold_id]["roles"], ["collateral"])
        owner_record = source.dumppqkey(owner_public)
        voting_record = source.dumppqkey(voting_public)
        assert owner_record.startswith("syspqkey2:")
        assert voting_record.startswith("syspqkey2:")
        assert owner_record != voting_record
        assert_equal(selected.importpqkey(owner_record), {
            "address": owner_public, "roles": ["owner"]})
        selected_inventory = self.inventory(selected)
        assert_equal(set(selected_inventory), {owner_public})
        assert_equal(selected_inventory[owner_public], initial[owner_public])
        assert_equal(selected.getaddressinfo(ordinary_address)["ismine"], False)
        assert_raises_rpc_error(None, None, selected.dumppqkey, voting_public)
        assert_equal(selected.importpqkey(voting_record), {
            "address": voting_public, "roles": ["voting"]})
        # Repeated imports are idempotent and retain each independent role.
        assert_equal(selected.importpqkey(owner_record), {
            "address": owner_public, "roles": ["owner"]})
        assert_equal(set(self.inventory(selected)), {owner_public, voting_public})
        assert_equal(selected.dumppqkey(owner_public), owner_record)
        assert_equal(selected.dumppqkey(voting_public), voting_record)
        assert all(entry["associations"] == [] for entry in self.inventory(selected).values())
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.getblockcount(), 0)

        self.log.info("Malformed exports fail atomically, and public-only wallets cannot import secrets")
        before = self.inventory(selected)
        corrupt = owner_record[:-1] + ("1" if owner_record[-1] != "1" else "2")
        for malformed in ("", owner_public, "00" * 64, "syspqkey1:0OIl", corrupt,
                          "syspqkey1:" + owner_record.split(":", 1)[1],
                          owner_record + "extra"):
            assert_raises_rpc_error(None, None, selected.importpqkey, malformed)
            assert_equal(self.inventory(selected), before)
        assert_raises_rpc_error(None, None, watchonly.importpqkey, owner_record)
        assert_raises_rpc_error(None, None, watchonly.importpqkey, voting_record)
        assert_equal(watchonly.listpqkeys(), [])

        self.log.info("Locked inventory remains public while secret export and import require unlock")
        passphrase = "pq-selective-backup-passphrase"
        source.encryptwallet(passphrase)
        assert_equal(self.inventory(source), initial)
        assert_raises_rpc_error(-13, "walletpassphrase", source.dumppqkey, owner_public)
        assert_raises_rpc_error(-13, "walletpassphrase", source.dumppqkey, voting_public)
        assert_raises_rpc_error(-13, "walletpassphrase", source.dumppqkey, cold_id)
        source.walletpassphrase(passphrase, 120)
        assert_equal(source.dumppqkey(owner_public), owner_record)
        source.walletlock()

        encrypted.encryptwallet(passphrase)
        assert_raises_rpc_error(-13, "walletpassphrase", encrypted.importpqkey, owner_record)
        assert_equal(encrypted.listpqkeys(), [])
        encrypted.walletpassphrase(passphrase, 120)
        encrypted.importpqkey(owner_record)
        encrypted.importpqkey(voting_record)
        encrypted.walletlock()
        expected = self.inventory(encrypted)
        node.unloadwallet("encrypted")
        node.loadwallet("encrypted")
        encrypted = node.get_wallet_rpc("encrypted")
        assert_equal(self.inventory(encrypted), expected)
        assert_raises_rpc_error(-13, "walletpassphrase", encrypted.dumppqkey, owner_public)
        encrypted.walletpassphrase(passphrase, 120)
        assert_equal(encrypted.dumppqkey(owner_public), owner_record)
        assert_equal(encrypted.dumppqkey(voting_public), voting_record)

        self.log.info("Console and CLI accept public keys and opaque backups as string arguments")
        if self.is_cli_compiled():
            cli = node.cli("-rpcwallet=selected")
            assert_equal(cli.dumppqkey(owner_public), owner_record)
            assert_equal(cli.importpqkey(voting_record), {
                "address": voting_public, "roles": ["voting"]})
            assert_equal(cli.listpqkeys(), selected.listpqkeys())

        self.restart_node(0)
        if "source" not in node.listwallets():
            node.loadwallet("source")
        if "selected" not in node.listwallets():
            node.loadwallet("selected")
        if "watchonly" not in node.listwallets():
            node.loadwallet("watchonly")
        source = node.get_wallet_rpc("source")
        selected = node.get_wallet_rpc("selected")
        watchonly = node.get_wallet_rpc("watchonly")
        assert_equal(self.inventory(source), initial)
        assert_raises_rpc_error(-13, "walletpassphrase", source.dumppqkey, owner_public)
        source.walletpassphrase(passphrase, 120)
        assert_equal(source.dumppqkey(owner_public), owner_record)

        self.log.info("Cold collateral survives encrypted restart, selective restore and complete wallet backup")
        assert_equal(source.dumppqkey(cold_id), cold_record)
        if "encrypted" not in node.listwallets():
            node.loadwallet("encrypted")
        encrypted = node.get_wallet_rpc("encrypted")
        encrypted.walletpassphrase(passphrase, 120)
        assert_equal(encrypted.importpqkey(cold_record), {**cold, "roles": ["collateral"]})
        assert encrypted.getaddressinfo(cold["address"])["ismine"]
        backup = node.datadir_path / "cold-pq-wallet.bak"
        source.backupwallet(backup)
        node.restorewallet("cold-restore", str(backup))
        restored = node.get_wallet_rpc("cold-restore")
        restored.walletpassphrase(passphrase, 120)
        assert_equal(restored.dumppqkey(cold_id), cold_record)
        assert restored.getaddressinfo(cold["address"])["ismine"]

        self.generatetoaddress(node, PQ_PREPARATION_HEIGHT - 2, ordinary_address)
        # Inactive next-block rules are not keypool exhaustion. Classical
        # receiving/change addresses remain available at this same height.
        for get_address in (selected.getnewaddress, selected.getrawchangeaddress):
            assert_raises_rpc_error(-4, "P2MR payment addresses are not active yet", get_address, address_type="p2mr")
            classical = selected.validateaddress(get_address(address_type="bech32"))
            assert classical["isvalid"]
            assert_equal(classical["witness_version"], 0)
        # Keep the funding wallet unlocked for this spend section on instrumented builds.
        source.walletpassphrase(passphrase, 60 * 60)
        if not self.options.descriptors:
            node.createwallet("mixed-receipts", descriptors=False)
            mixed = node.get_wallet_rpc("mixed-receipts")
            legacy_receipt = source.sendtoaddress(mixed.getnewaddress(address_type="legacy"), Decimal("2"))
        [legacy_block] = self.generatetoaddress(node, 1, ordinary_address)

        self.log.info("Ordinary P2MR payment addresses use a distinct key and survive selective backup")
        chain_info = node.getblockchaininfo()
        assert_equal(chain_info["p2mr"], {"genesisHash": node.getblockhash(0),
                     "nextBlockHeight": chain_info["blocks"] + 1, "preparationActive": True,
                     "shrincsPaymentActive": True, "shrincsOwnerActive": True,
                     "paymentSignatureSuite": "shrincs-sha256-v1",
                     "bridgeRequiresP2MR": False, "bridgeActivationHeight": 0, "nevmStartHeight": 2050})
        payment_label = "invoice #7 % café\tpaid"
        payment_address = selected.getnewaddress(label=payment_label, address_type="p2mr")
        raw_change = selected.getrawchangeaddress("p2mr")
        assert payment_address != raw_change
        assert selected.getaddressinfo(payment_address)["ismine"]
        assert selected.getaddressinfo(raw_change)["ismine"]
        assert not selected.getaddressinfo(payment_address)["ischange"]
        assert selected.getaddressinfo(raw_change)["ischange"]
        if self.options.descriptors:
            descriptor = node.getdescriptorinfo(f"addr({payment_address})")["descriptor"]
            assert watchonly.importdescriptors([{"desc": descriptor, "timestamp": "now"}])[0]["success"]
            watched = watchonly.getaddressinfo(payment_address)
            assert watched["ismine"] and not watched["solvable"]
        assert_equal(self.inventory(selected)[payment_address]["roles"], ["payment"])
        payment_record = selected.dumppqkey(payment_address)
        restored.walletpassphrase(passphrase, 120)
        assert_equal(restored.importpqkey(payment_record), {
            "address": payment_address, "roles": ["payment"]})
        assert_equal(restored.dumppqkey(payment_address), payment_record)
        assert_raises_rpc_error(-8, "P2MR address", selected.dumppqkey, ordinary_address)
        # Payment keys derived independently with Pali's SHRINCS WASM signer.
        assert_equal(node.getblockhash(0),
                     "28a2c2d251f46fac05ade79085cbcb2ae4ec67ea24f1f1c7b40a348c00521194")
        known_payment_record = (
            "syspqkey2:5350514b020208"
            "c4ad0efb83fc556a191ceb15c5dd816014af7adef512acf90eb30d7b8ae40725"
            "14a655445d3b889ab15d9253db1ad5c0000102030405060708090a0b0c0d0e0f"
            "101112131415161718191a1b1c1d1e1f941152008c340ab4c7f1f124ea67ece4"
            "2acbcb8590e7ad05ac6ff451d2c2a228651197e8")
        assert_equal(selected.importpqkey(known_payment_record)["address"],
                     "bcrt1zsadu938qehpzawkptzmdtnnn8kdtpjpvrvfyawuah9txffpuujuqnlz4a4")
        sdk_payment_record = (
            "syspqkey2:5350514b020208"
            "4dd54da662a96f1532162998a5bb1d26c0a61a8b828d2bc0a519300bb82e314c"
            "44111ce182b4bd777bea0427214bd92866786572434a212c3dfb8c5e80895761"
            "92b18c94c69f839bd717c3a22abeeebb941152008c340ab4c7f1f124ea67ece4"
            "2acbcb8590e7ad05ac6ff451d2c2a22804c6a3b9")
        sdk_address = "bcrt1z8s6a2xkcpfcsmn7827m6cu9066d6mhrcxeg8uz7qgv2mg0ys5r9s8hzvm9"
        assert_equal(selected.importpqkey(sdk_payment_record)["address"], sdk_address)
        assert_equal(selected.validateaddress(sdk_address)["witness_program"],
                     "3c35d51ad80a710dcfc757b7ac70afd69baddc7836507e0bc04315b43c90a0cb")
        reused = bytearray.fromhex(known_payment_record.split(":", 1)[1])
        reused[6] = 4  # Changing the role cannot preserve the authenticated opening.
        reused[-4:] = hashlib.sha256(hashlib.sha256(reused[:-4]).digest()).digest()[:4]
        assert_raises_rpc_error(-8, "Invalid PQ key encoding", selected.importpqkey,
                                "syspqkey2:" + reused.hex())

        self.log.info("Normal sends and PSBTs spend P2MR payment outputs")
        payment_receipt = source.sendtoaddress(payment_address, Decimal("3"))
        source.sendtoaddress(raw_change, Decimal("3"))
        if not self.options.descriptors:
            boundary_address = mixed.getnewaddress(address_type="p2mr")
            boundary_key = mixed.dumppqkey(boundary_address)
            boundary_receipt = source.sendtoaddress(boundary_address, Decimal("1"))
            mixed_dump = node.datadir_path / "mixed-receipts.dump"
            mixed.dumpwallet(str(mixed_dump))

            self.log.info("A PQ-only dump finds the pending payment before the preparation block exists")
            [payment_line] = [line for line in mixed_dump.read_text(encoding="utf-8").splitlines()
                              if line.startswith("pqpaymentkey=")]
            pq_dump = node.datadir_path / "pq-only.dump"
            pq_dump.write_text(payment_line + "\n", encoding="utf-8")
            node.createwallet("pending-restore", blank=True, descriptors=False)
            pending = node.get_wallet_rpc("pending-restore")
            [payment_metadata] = [line for line in mixed_dump.read_text(encoding="utf-8").splitlines()
                                  if line.startswith("pqpaymentaddress=")]
            metadata_dump = node.datadir_path / "payment-metadata.dump"
            metadata_dump.write_text(payment_metadata + "\n", encoding="utf-8")
            assert_raises_rpc_error(-4, "no backed-up payment key", pending.importwallet, str(metadata_dump))
            conflicting_metadata = payment_metadata.split(" ", 1)[0] + " change="
            metadata_dump.write_text("\n".join([payment_metadata, payment_line, conflicting_metadata]), encoding="utf-8")
            assert_raises_rpc_error(-8, "Conflicting PQ payment address records", pending.importwallet, str(metadata_dump))
            assert_equal(pending.listpqkeys(), [])
            node.syncwithvalidationinterfacequeue()
            assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", pending.gettransaction, boundary_receipt)
            with node.assert_debug_log([], unexpected_msgs=["Rescan started from block"]):
                pending.importwallet(str(pq_dump))
            pending_tx = pending.gettransaction(boundary_receipt)
            assert_equal(pending_tx["amount"], Decimal("1"))
            assert_equal(pending_tx["confirmations"], 0)
        [boundary_block] = self.generatetoaddress(node, 1, ordinary_address)
        assert_equal(boundary_block, node.getblockhash(PQ_PREPARATION_HEIGHT))
        if self.options.descriptors:
            self.log.info("A blank descriptor wallet confirms its first P2MR receive while loaded")
            node.createwallet("blank-payment", blank=True, descriptors=True)
            blank = node.get_wallet_rpc("blank-payment")
            address = blank.getnewaddress(address_type="p2mr")
            first_payment = source.sendtoaddress(address, Decimal("1"))
            [payment_block] = self.generatetoaddress(node, 1, ordinary_address)
            node.syncwithvalidationinterfacequeue()
            payment = blank.gettransaction(first_payment)
            assert_equal(payment["confirmations"], 1)
            assert_equal(payment["blockhash"], payment_block)
            node.unloadwallet("blank-payment")
        if not self.options.descriptors:
            self.log.info("A mixed dump recovers both a pre-preparation legacy receipt and the first supported PQ receipt")
            node.createwallet("mixed-restore", blank=True, descriptors=False)
            mixed_restore = node.get_wallet_rpc("mixed-restore")
            mixed_restore.importwallet(str(mixed_dump))
            assert_equal(mixed_restore.gettransaction(legacy_receipt)["blockhash"], legacy_block)
            assert_equal(mixed_restore.gettransaction(boundary_receipt)["blockhash"], boundary_block)
            assert_equal(mixed_restore.getbalance(), Decimal("3"))
            [unlabeled] = mixed_restore.listreceivedbyaddress(address_filter=boundary_address)
            assert_equal(unlabeled["label"], "")
            assert_equal(unlabeled["txids"], [boundary_receipt])
        coin = selected.listunspent(1, 9999999, [payment_address])[0]
        destination = source.getnewaddress()
        pq_input = {"txid": coin["txid"], "vout": coin["vout"]}
        ordinary_change = selected.getrawchangeaddress("bech32")
        output = [{destination: Decimal("1")}]
        fee_options = {"add_inputs": False, "fee_rate": 2}
        explicit_error = "This transaction spends P2MR funds"
        for unsafe_change in ({"change_type": "bech32"}, {"changeAddress": ordinary_change}):
            assert_raises_rpc_error(-4, explicit_error, selected.walletcreatefundedpsbt,
                                    [pq_input], output, 0, {**fee_options, **unsafe_change})
        # A custom P2MR payment address owned by the selected wallet is allowed.
        explicit = selected.walletcreatefundedpsbt(
            [pq_input], output, 0, {**fee_options, "changeAddress": raw_change})
        explicit_tx = node.decodepsbt(explicit["psbt"])["tx"]
        assert_equal(explicit_tx["vout"][explicit["changepos"]]["scriptPubKey"]["address"], raw_change)

        # The same explicitly classical type is harmless for a genuine sweep:
        # there is no wallet change, and the single output pays the stated fee.
        sweep = selected.walletcreatefundedpsbt(
            [pq_input], [{destination: coin["amount"]}], 0,
            {**fee_options, "subtractFeeFromOutputs": [0], "change_type": "bech32"})
        assert_equal(sweep["changepos"], -1)
        [sweep_output] = node.decodepsbt(sweep["psbt"])["tx"]["vout"]
        assert_equal(sweep_output["value"] + sweep["fee"], coin["amount"])

        subtract = selected.walletcreatefundedpsbt(
            [pq_input], output, 0, {**fee_options, "subtractFeeFromOutputs": [0]})
        subtract_tx = node.decodepsbt(subtract["psbt"])["tx"]
        subtract_change = subtract_tx["vout"][subtract["changepos"]]
        assert_equal(subtract_change["scriptPubKey"]["type"], "witness_unknown")
        assert_equal(subtract_change["value"], coin["amount"] - Decimal("1"))
        [subtract_recipient] = [v for v in subtract_tx["vout"] if v["n"] != subtract["changepos"]]
        assert_equal(subtract_recipient["scriptPubKey"]["address"], destination)
        assert_equal(subtract_recipient["value"] + subtract["fee"], Decimal("1"))

        # SYSCOIN: Data and proof publications share a version outside the ordinary spend range.
        publication = selected.syscoinpreparenevmblob(b"PoDA change".hex(), False)
        carrier = node.decoderawtransaction(publication["hex"])
        [change] = [out for out in carrier["vout"] if out["value"] > 0]
        assert change["scriptPubKey"]["hex"].startswith("5220")
        assert selected.getaddressinfo(change["scriptPubKey"]["address"])["ischange"]

        # Both a mixed quote and an automatically selected payment retain
        # P2MR change. A purely classical selection still follows its normal type.
        classical_address = selected.getnewaddress(address_type="bech32")
        source.sendtoaddress(classical_address, Decimal("0.25"))
        self.generatetoaddress(node, 1, ordinary_address)
        [classical_coin] = selected.listunspent(1, 9999999, [classical_address])
        classical_input = {"txid": classical_coin["txid"], "vout": classical_coin["vout"]}
        mixed = selected.walletcreatefundedpsbt([pq_input, classical_input], output, 0, fee_options)
        mixed_tx = node.decodepsbt(mixed["psbt"])["tx"]
        assert_equal(
            {(item["txid"], item["vout"]) for item in mixed_tx["vin"]},
            {(coin["txid"], coin["vout"]), (classical_coin["txid"], classical_coin["vout"])},
        )
        assert_equal(mixed_tx["vout"][mixed["changepos"]]["scriptPubKey"]["type"], "witness_unknown")

        # Another equal-value P2MR receipt can otherwise win the randomized
        # selection. Hold it aside without preselecting the tested payment.
        [other_coin] = selected.listunspent(1, 9999999, [raw_change])
        other_input = {"txid": other_coin["txid"], "vout": other_coin["vout"]}
        assert selected.lockunspent(False, [other_input])
        try:
            automatic = selected.walletcreatefundedpsbt(
                [], output, 0, {**fee_options, "add_inputs": True})
            automatic_tx = node.decodepsbt(automatic["psbt"])["tx"]
            assert any(
                item["txid"] == pq_input["txid"] and item["vout"] == pq_input["vout"]
                for item in automatic_tx["vin"]
            )
            assert_equal(automatic_tx["vout"][automatic["changepos"]]["scriptPubKey"]["type"], "witness_unknown")
        finally:
            assert selected.lockunspent(True, [other_input])
        classical = selected.walletcreatefundedpsbt(
            [classical_input], [{destination: Decimal("0.1")}], 0, {**fee_options, "change_type": "bech32"})
        classical_tx = node.decodepsbt(classical["psbt"])["tx"]
        assert_equal(classical_tx["vout"][classical["changepos"]]["scriptPubKey"]["type"], "witness_v0_keyhash")

        funded = selected.walletcreatefundedpsbt(
            [pq_input], output, 0, fee_options)
        unsigned = node.decodepsbt(funded["psbt"])["tx"]
        assert funded["changepos"] >= 0
        assert_equal(unsigned["vout"][funded["changepos"]]["scriptPubKey"]["type"], "witness_unknown")
        change_address = unsigned["vout"][funded["changepos"]]["scriptPubKey"]["address"]
        assert selected.getaddressinfo(change_address)["ischange"]
        signed = selected.walletprocesspsbt(funded["psbt"])
        assert signed["complete"]
        finished = selected.finalizepsbt(signed["psbt"])
        assert finished["complete"]
        final = node.decoderawtransaction(finished["hex"])
        assert_equal(final["vout"], unsigned["vout"])
        assert_equal({v["scriptPubKey"]["address"]: v["value"] for v in final["vout"]},
                     {destination: Decimal("1"), change_address: coin["amount"] - Decimal("1") - funded["fee"]})
        node.sendrawtransaction(finished["hex"])
        self.generatetoaddress(node, 1, ordinary_address)
        send_recipient = source.getnewaddress()
        txid = selected.sendtoaddress(send_recipient, Decimal("1"))
        assert txid in node.getrawmempool()
        sent = node.getrawtransaction(txid, True)
        [sent_change] = [v for v in sent["vout"] if v["scriptPubKey"]["address"] != send_recipient]
        assert_equal(sent_change["scriptPubKey"]["type"], "witness_unknown")
        assert selected.getaddressinfo(sent_change["scriptPubKey"]["address"])["ischange"]

        self.log.info("Sentry authority and collateral outputs stay out of ordinary coin selection")
        collateral = selected.protx_generate_collateral_key()["address"]
        for protected in (owner_public, voting_public, collateral):
            source.sendtoaddress(protected, Decimal("10"))
        self.generatetoaddress(node, 1, ordinary_address)
        assert_raises_rpc_error(-6, "Insufficient funds", selected.sendtoaddress,
                                source.getnewaddress(), Decimal("9"))
        source.walletlock()

        self.log.info("Payment keys survive complete wallet backup and encryption")
        bound = selected.protx_generate_collateral_key(selected.protx_generate_owner_key())
        bound_record = selected.dumppqkey(bound["address"])
        assert_equal(self.inventory(selected)[bound["address"]]["bootstrap_owner_root"], bound["bootstrap_owner_root"])
        payment_backup = node.datadir_path / "payment-pq-wallet.bak"
        selected.backupwallet(payment_backup)
        node.restorewallet("payment-restore", str(payment_backup))
        payment_restored = node.get_wallet_rpc("payment-restore")
        assert_equal(payment_restored.dumppqkey(payment_address), payment_record)
        assert_equal(payment_restored.dumppqkey(bound["address"]), bound_record)
        assert payment_restored.getaddressinfo(raw_change)["ischange"]
        change_record = payment_restored.dumppqkey(raw_change)
        selected.encryptwallet(passphrase)
        assert_raises_rpc_error(-13, "walletpassphrase", selected.dumppqkey, payment_address)
        assert_raises_rpc_error(-13, "walletpassphrase", selected.getnewaddress,
                                address_type="p2mr")
        assert_raises_rpc_error(-4, "Could not create P2MR change. Wallet is locked",
                                selected.walletcreatefundedpsbt, [{"txid": txid, "vout": sent_change["n"]}],
                                [{destination: Decimal("0.1")}], 0, fee_options)
        selected.walletpassphrase(passphrase, 120)
        assert_equal(selected.dumppqkey(payment_address), payment_record)
        if not self.options.descriptors:
            dump = node.datadir_path / "payment-pq-wallet.dump"
            selected.dumpwallet(str(dump))
            node.createwallet("payment-dump-restore", descriptors=False)
            imported = node.get_wallet_rpc("payment-dump-restore")
            imported.importwallet(str(dump))
            node.unloadwallet("payment-dump-restore")
            node.loadwallet("payment-dump-restore")
            assert_equal(imported.dumppqkey(payment_address), payment_record)
            assert_equal(imported.dumppqkey(bound["address"]), bound_record)
            assert imported.getaddressinfo(bound["address"])["ismine"]
            [received] = imported.listreceivedbyaddress(address_filter=payment_address)
            assert_equal(received["label"], payment_label)
            assert_equal(received["txids"], [payment_receipt])
            assert_equal(received["amount"], Decimal("3"))
            assert_equal(imported.getaddressesbylabel(payment_label)[payment_address]["purpose"], "receive")
            assert imported.getaddressinfo(raw_change)["ischange"]
            assert_equal(imported.listreceivedbyaddress(address_filter=raw_change), [])

            imported.setlabel(payment_address, "updated after restore")
            imported.importwallet(str(dump))
            assert_equal(imported.getaddressinfo(payment_address)["labels"], ["updated after restore"])

        self.log.info("P2MR can be the wallet's default receive and change type")
        self.restart_node(0, extra_args=self.extra_args[0] + ["-addresstype=p2mr"])
        node.createwallet("pq-default", descriptors=self.options.descriptors)
        default_wallet = node.get_wallet_rpc("pq-default")
        funding = default_wallet.getnewaddress()
        relabeled = default_wallet.getrawchangeaddress()
        for address in (funding, relabeled):
            assert_equal(default_wallet.validateaddress(address)["witness_version"], 2)
            assert default_wallet.getaddressinfo(address)["ismine"]
        assert default_wallet.getaddressinfo(relabeled)["ischange"]
        default_wallet.setlabel(relabeled, "receive")
        assert not default_wallet.getaddressinfo(relabeled)["ischange"]

        self.log.info("P2MR change pays for a fee bump while imported payment outputs keep their amounts")
        if "source" not in node.listwallets():
            node.loadwallet("source")
        source = node.get_wallet_rpc("source")
        source.walletpassphrase(passphrase, 60 * 60)
        source.sendtoaddress(funding, Decimal("4"))
        self.generatetoaddress(node, 1, ordinary_address)
        [original_coin] = default_wallet.listunspent()
        # A selective record has no address-book metadata, even when the exporting wallet used it for change.
        imported_payment = default_wallet.importpqkey(change_record)["address"]
        assert not default_wallet.getaddressinfo(imported_payment)["ischange"]
        destination = source.getnewaddress()
        explicit_change_address = default_wallet.getrawchangeaddress()
        txid = default_wallet.send([{destination: 1}, {imported_payment: 1}, {explicit_change_address: Decimal("0.5")}], fee_rate=2,
                                   options={"replaceable": True})["txid"]
        tx = node.getrawtransaction(txid, True)
        change = next(out["scriptPubKey"]["address"] for out in tx["vout"]
                      if out["scriptPubKey"]["address"] not in (destination, imported_payment, explicit_change_address))
        node.unloadwallet("pq-default")
        node.loadwallet("pq-default")
        assert default_wallet.getaddressinfo(change)["ischange"]
        assert not default_wallet.getaddressinfo(funding)["ischange"]
        assert not default_wallet.getaddressinfo(relabeled)["ischange"]
        assert not default_wallet.getaddressinfo(imported_payment)["ischange"]
        bumped = default_wallet.bumpfee(txid, fee_rate=10)
        assert_equal(bumped["errors"], [])
        assert bumped["fee"] > bumped["origfee"]
        node.unloadwallet("pq-default")
        node.loadwallet("pq-default")
        bumped_again = default_wallet.bumpfee(bumped["txid"], fee_rate=20)
        assert_equal(bumped_again["errors"], [])
        assert bumped_again["fee"] > bumped["fee"]
        for spend_id, fee in ((txid, bumped["origfee"]), (bumped["txid"], bumped["fee"]), (bumped_again["txid"], bumped_again["fee"])):
            info = default_wallet.gettransaction(spend_id)
            decoded = node.decoderawtransaction(info["hex"])
            assert_equal([(i["txid"], i["vout"]) for i in decoded["vin"]],
                         [(original_coin["txid"], original_coin["vout"])])
            assert_equal({o["scriptPubKey"]["address"]: o["value"] for o in decoded["vout"]},
                         {destination: 1, imported_payment: 1, explicit_change_address: Decimal("0.5"), change: Decimal("1.5") - fee})
            assert_equal(sorted((d["address"], d["category"]) for d in info["details"]),
                         sorted([(destination, "send"), (imported_payment, "send"), (imported_payment, "receive"),
                                 (explicit_change_address, "send"), (explicit_change_address, "receive")]))

        self.log.info("An externally constructed transaction keeps payments to a previously used change address")
        self.generatetoaddress(node, 1, ordinary_address)
        raw_funding = source.sendtoaddress(funding, Decimal("1"))
        self.generatetoaddress(node, 1, ordinary_address)
        coin = next(utxo for utxo in default_wallet.listunspent() if utxo["txid"] == raw_funding)
        raw = node.createrawtransaction([{"txid": raw_funding, "vout": coin["vout"], "sequence": 0xfffffffd}],
                                        [{change: Decimal("0.40")}, {explicit_change_address: Decimal("0.5999")}])
        raw_id = node.sendrawtransaction(default_wallet.signrawtransactionwithwallet(raw)["hex"])
        node.syncwithvalidationinterfacequeue()
        # The caller may explicitly designate an index for a transaction whose change intent the wallet never saw.
        designated = default_wallet.psbtbumpfee(raw_id, fee_rate=20, original_change_index=1)
        new_outputs = node.decodepsbt(designated["psbt"])["tx"]["vout"]
        amounts = {out["scriptPubKey"]["address"]: out["value"] for out in new_outputs}
        assert_equal(amounts[change], Decimal("0.40"))
        assert amounts[explicit_change_address] < Decimal("0.5999")
        # Automatic bump must fund the increase separately and preserve both explicit amounts.
        automatic = default_wallet.bumpfee(raw_id, fee_rate=20)
        replacement = node.decoderawtransaction(default_wallet.gettransaction(automatic["txid"])["hex"])
        amounts = {out["scriptPubKey"]["address"]: out["value"] for out in replacement["vout"]}
        assert_equal(amounts[change], Decimal("0.40"))
        assert_equal(amounts[explicit_change_address], Decimal("0.5999"))

        self.log.info("Payment and change can use the same P2MR script at two different output indexes")
        self.generatetoaddress(node, 1, ordinary_address)
        payment_funding = source.sendtoaddress(funding, Decimal("1"))
        self.generatetoaddress(node, 1, ordinary_address)
        coin = next(utxo for utxo in default_wallet.listunspent() if utxo["txid"] == payment_funding)
        same_script = default_wallet.send([{explicit_change_address: Decimal("0.40")}], fee_rate=2,
                                          options={"inputs": [{"txid": payment_funding, "vout": coin["vout"]}],
                                                   "add_inputs": False, "replaceable": True, "change_address": explicit_change_address})["txid"]
        replacement = default_wallet.bumpfee(same_script, fee_rate=10)
        outputs = node.decoderawtransaction(default_wallet.gettransaction(replacement["txid"])["hex"])["vout"]
        assert all(out["scriptPubKey"]["address"] == explicit_change_address for out in outputs)
        assert_equal(sorted(out["value"] for out in outputs), [Decimal("0.40"), Decimal("0.60") - replacement["fee"]])

        # Sanitized runs can outlast the source wallet's unlock across these independent restores.
        source.walletpassphrase(passphrase, 60 * 60)
        self.test_early_payment_backup(source, ordinary_address, known_payment_record)
        for encrypted_catchup in (False, True):
            source.walletpassphrase(passphrase, 60 * 60)
            self.test_payment_catchup(source, ordinary_address, encrypted_catchup)
        source.walletpassphrase(passphrase, 60 * 60)
        self.test_payment_seed_rotation(source, ordinary_address)

        if not self.options.descriptors:
            self.log.info("A dump with only a PAYMENT key and newer legacy keys rescans from PQ preparation")
            # Place both the tip and every legacy key beyond the two-hour rescan window.
            late_time = node.getblockheader(boundary_block)["time"] + 3 * 60 * 60
            node.setmocktime(late_time)
            self.generatetoaddress(node, 1, ordinary_address)
            node.createwallet("late-payment", descriptors=False)
            late = node.get_wallet_rpc("late-payment")
            legacy_address = late.getnewaddress(address_type="legacy")
            assert_equal(late.getaddressinfo(legacy_address)["timestamp"], late_time)
            late.importpqkey(boundary_key)
            assert_equal([(entry["address"], entry["roles"]) for entry in late.listpqkeys()],
                         [(boundary_address, ["payment"])])
            dump = node.datadir_path / "late-payment.dump"
            late.dumpwallet(str(dump))

            node.createwallet("late-payment-restore", blank=True, descriptors=False)
            recovered = node.get_wallet_rpc("late-payment-restore")
            with node.assert_debug_log([f"Rescan started from block {boundary_block}"]):
                recovered.importwallet(str(dump))
            assert_equal(recovered.getbalance(), Decimal("1"))
            assert_equal(recovered.gettransaction(boundary_receipt)["blockhash"], boundary_block)


if __name__ == "__main__":
    WalletPQKeysTest().main()
