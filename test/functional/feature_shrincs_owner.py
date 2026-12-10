#!/usr/bin/env python3
# Copyright (c) 2026 The Syscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""SHRINCS provider handoff and portable SHRINCS-owner restoration."""

from base64 import b64decode

from feature_pq_owner_key import PQOwnerKeyTest
from test_framework.test_framework import SkipTest
from test_framework.util import Decimal, assert_equal, assert_raises_rpc_error, force_finish_mnsync


class ShrincsOwnerTest(PQOwnerKeyTest):
    def set_test_params(self):
        super().set_test_params()
        # The general test configuration disables SQLite syncing for speed.
        # Compact reservations require the production durability policy.
        self.extra_args.append("-unsafesqlitesync=0")

    def skip_test_if_missing_module(self):
        super().skip_test_if_missing_module()
        if not self.config["components"].getboolean("ENABLE_SHRINCS_OWNER_WALLET", fallback=False):
            raise SkipTest("Native SHRINCS owner signer was not configured")

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(self.default_wallet_name, descriptors=True)
        node.createwallet("customer", descriptors=True)
        node.createwallet("provider", descriptors=True)
        self.wallets()
        assert not node.protx_capabilities()["shrincsOwnerActive"]
        assert_raises_rpc_error(-8, "inactive", self.customer.protx_generate_owner_key, "shrincs-sha256")
        while self.controller.getbalance() < Decimal("210"):
            self.generatetoaddress(node, 10, self.controller.getnewaddress())
        preparation_height = node.getblockcount() + 1
        self.configure_pq_preparation(preparation_height=preparation_height)
        assert_equal(node.protx_capabilities()["nextBlockHeight"], preparation_height)
        assert node.protx_capabilities()["shrincsOwnerActive"]
        assert not node.protx_capabilities()["pqActive"]
        self.wallets()
        self.generate(node, 1)
        mn = self.create_owned_masternode(2)
        assert node.protx_capabilities()["shrincsOwnerActive"]
        # Independent fixed vector, using the public master 00..1f on this regtest genesis.
        record = "syspqkey2:5350514b020202c3f11c3f7c22e7be3169764f661f6d22460b22d3b8e11554b2ff3a3307bade433f262d26e5424b9ddbb79ec601b365f6000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f941152008c340ab4c7f1f124ea67ece42acbcb8590e7ad05ac6ff451d2c2a22868316495"
        fixture = self.customer.importpqkey(record)["address"]
        assert_equal(node.validateaddress(fixture)["witness_program"], "7420986ceaecebf5f3dde0df3f44f96ef5f873124149061e1bf9086e6d737187")
        assert_equal(self.customer.dumppqkey(fixture), record)
        owner = self.customer.protx_generate_owner_key("shrincs-sha256")
        backup = self.customer.dumppqkey(owner)
        assert backup.startswith("syspqkey2:")
        fee = self.fund_customer()
        assert_raises_rpc_error(-8, "suite mismatch", self.customer.protx_update_owner, mn["protx_hash"], owner, fee)
        self.customer.protx_update_owner(mn["protx_hash"], "shrincs-sha256:" + owner, fee, self.customer.protx_generate_voting_key())
        self.generate(node, 1)
        assert_equal(self.state(mn)["pqOwnerSuite"], "shrincs-sha256")
        request = self.prepare(mn)
        signature = self.customer.protx_register_operator_sign(request)
        tx = self.provider.protx_register_operator_submit(request, signature)
        self.generate(node, 1)
        assert_equal(node.getrawtransaction(tx, True)["confirmations"], 1)
        assert_equal(node.protx_operator_key_info(mn["protx_hash"])["keyVersion"], 1)
        assert not node.protx_capabilities()["pqActive"]
        active = self.state(mn)["ownerAddress"]
        assert active != owner
        node.createwallet("restored", descriptors=True)
        restored = node.get_wallet_rpc("restored")
        assert_equal(restored.importpqkey(backup)["address"], owner)
        assert_equal(restored.dumppqkey(active), backup)
        self.assert_key_association(restored, owner, "owner", mn, 2)
        restored_fee = restored.getnewaddress()
        self.controller.sendtoaddress(restored_fee, Decimal("0.2"))
        self.generate(node, 1)
        restored.protx_update_owner(mn["protx_hash"], "", restored_fee)
        self.generate(node, 1)
        assert_equal(self.state(mn)["pqOwnerKeyVersion"], 3)
        assert_equal(self.state(mn)["pqOwnerSuite"], "shrincs-sha256")

        self.check_owner_spending()
        self.activate_pq()
        self.wallets()
        self.check_shrincs_bootstrap()
        self.check_funded_registration()
        self.check_unavailable_journal()

    def sign_owner_partial(self, wallet, tx):
        node = self.nodes[0]
        unsigned = node.converttopsbt(tx)
        signed = wallet.walletprocesspsbt(unsigned, True, "DEFAULT", True, False)
        assert not signed["complete"], signed
        assert "hex" not in signed, signed

        # Both finalization paths consume the same already-signed witness.
        # Neither should use a second one-time slot.
        combined = node.combinepsbt([unsigned, signed["psbt"]])
        direct = node.finalizepsbt(combined)
        via_wallet = wallet.walletprocesspsbt(combined, False, "DEFAULT", True, True)
        assert direct["complete"], direct
        assert via_wallet["complete"], via_wallet
        assert_equal(direct["hex"], via_wallet["hex"])
        return direct

    def check_owner_spending(self):
        node = self.nodes[0]
        fresh = self.customer.protx_generate_owner_key("shrincs-sha256")
        recipient = self.controller.getnewaddress()
        self.controller.sendtoaddress(fresh, Decimal("1"))
        self.generate(node, 1)
        coin = self.customer.listunspent(1, 10, [fresh])[0]
        tx = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], {recipient: Decimal("0.99")})
        backup_file = self.nodes[0].datadir_path / "shrincs-before-first-slot.dat"
        self.customer.backupwallet(str(backup_file))
        # The archived wallet still contains the original binding, but the
        # explicit restore must not inherit the live installation's grant.
        node.restorewallet("slot_backup", str(backup_file), False)
        node.unloadwallet("slot_backup")
        node.loadwallet("slot_backup", False)
        restored_copy = node.get_wallet_rpc("slot_backup")
        restored_result = self.sign_owner_partial(restored_copy, tx)
        assert restored_result["complete"], restored_result
        assert_equal(node.decoderawtransaction(restored_result["hex"])["vin"][0]["txinwitness"][0][:2], "ff")

        self.restart_node(0)
        force_finish_mnsync(node)
        self.wallets()
        if "restored" not in node.listwallets():
            node.loadwallet("restored")
        result = self.sign_owner_partial(self.customer, tx)
        assert result["complete"], result
        witness = node.decoderawtransaction(result["hex"])["vin"][0]["txinwitness"]
        assert_equal(witness[0][:2], "fe")
        assert_equal(witness[2][:2], "51")
        assert node.testmempoolaccept([result["hex"]])[0]["allowed"]
        # No spend has entered the pool. Reopening still knows the slot is spent.
        node.unloadwallet("customer")
        node.loadwallet("customer")
        self.wallets()
        alternative = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], {recipient: Decimal("0.98")})
        signed_again = self.customer.signrawtransactionwithwallet(alternative)
        assert signed_again["complete"], signed_again
        assert_equal(node.decoderawtransaction(signed_again["hex"])["vin"][0]["txinwitness"][0][:2], "ff")
        backup = self.customer.dumppqkey(fresh)
        restored = node.get_wallet_rpc("restored")
        restored.importpqkey(backup)
        retry = restored.signrawtransactionwithwallet(tx)
        assert retry["complete"], retry
        assert_equal(node.decoderawtransaction(retry["hex"])["vin"][0]["txinwitness"][0][:2], "ff")
        node.sendrawtransaction(retry["hex"])
        self.generate(node, 1)

    def check_shrincs_bootstrap(self):
        node = self.nodes[0]
        owner, provider = self.customer, self.controller
        bootstrap = owner.protx_generate_owner_key("shrincs-sha256")
        cold = provider.protx_generate_collateral_key(bootstrap)
        fee = provider.getnewaddress()
        funding = provider.sendmany("", {cold["address"]: 100, fee: Decimal("0.75")})
        self.generate(node, 5)
        coin = provider.listunspent(1, 10, [cold["address"]])[0]
        fields = owner.protx_prepare_bootstrap_owner(funding, coin["vout"], bootstrap, cold["key_commitment"])
        assert_equal(len(fields["bootstrapOwnerOpening"]), 96)
        request = provider.protx_register_prepare(
            funding, coin["vout"], "", "shrincs-sha256:" + fields["ownerAddress"], "",
            owner.protx_generate_voting_key(), 0, provider.getnewaddress(), fee, cold["key_commitment"],
            fields["bootstrapOwnerOpening"], fields["bootstrapOwnerNonce"])
        signature = owner.protx_register_sign(request["tx"])
        assert_equal(b64decode(signature)[0], 254)
        protx = provider.protx_register_submit(request["tx"], signature)
        self.generate(node, 1)
        state = node.protx_info(protx)["state"]
        assert_equal(state["pqOwnerSuite"], "shrincs-sha256")
        assert_equal(state["ownerAddress"], fields["ownerAddress"])
        assert_equal(state["pqOwnerDerivationNonce"], fields["bootstrapOwnerNonce"])

        # Reopen before the first live-owner authorization. The bootstrap and its
        # derived owner have separate slots, and the latter is shared with P2MR spends.
        node.unloadwallet("customer")
        node.loadwallet("customer")
        self.wallets()
        owner = self.customer
        child = fields["ownerAddress"]
        provider.sendtoaddress(child, Decimal("1"))
        fee = self.fund_customer()
        coin = owner.listunspent(1, 10, [child])[0]
        spend = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], {fee: Decimal("0.99")})
        rotate = owner.protx_update_owner(protx, "", fee)
        outputs = node.getrawtransaction(rotate, True)["vout"]
        payload = next(bytes.fromhex(out["scriptPubKey"]["asm"].split()[1]) for out in outputs
                       if out["scriptPubKey"]["type"] == "nulldata")
        # The registrar payload ends in its CompactSize-prefixed owner signature.
        assert_equal(payload[-551:-547], bytes.fromhex("fd2402fe"))
        retry = owner.signrawtransactionwithwallet(spend)
        assert retry["complete"], retry
        assert_equal(node.decoderawtransaction(retry["hex"])["vin"][0]["txinwitness"][0][:2], "ff")
        self.generate(node, 1)

        successor = node.protx_info(protx)["state"]["ownerAddress"]
        provider.sendtoaddress(successor, Decimal("1"))
        self.generate(node, 1)
        coin = owner.listunspent(1, 10, [successor])[0]
        spend = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], {fee: Decimal("0.99")})
        for prefix in ("fe", "ff"):
            signed = owner.signrawtransactionwithwallet(spend)
            assert signed["complete"], signed
            assert_equal(node.decoderawtransaction(signed["hex"])["vin"][0]["txinwitness"][0][:2], prefix)

    def check_funded_registration(self):
        node = self.nodes[0]
        owner, provider = self.customer, self.controller
        cold = provider.protx_generate_collateral_key()
        fresh = owner.protx_generate_owner_key("shrincs-sha256")
        funds = provider.getnewaddress()
        provider.sendtoaddress(funds, Decimal("100.5"))
        self.generate(node, 1)
        tx = provider.protx_register_fund(cold["address"], "", "shrincs-sha256:" + fresh, "",
            owner.protx_generate_voting_key(), 0, provider.getnewaddress(), funds, True, cold["key_commitment"])
        self.generate(node, 1)
        state = node.protx_info(tx)["state"]
        assert_equal(state["pqOwnerSuite"], "shrincs-sha256")
        assert_equal(state["ownerAddress"], fresh)


    def check_unavailable_journal(self):
        node = self.nodes[0]
        journal = node.datadir_path / "regtest" / "shrincs-compact-slots-v1.sqlite"
        saved_journal = journal.with_suffix(".saved")
        journal.rename(saved_journal)
        try:
            journal.mkdir()  # The wallet can persist new keys, but SQLite cannot open the slot journal.
            owner = self.customer.protx_generate_owner_key("shrincs-sha256")
        finally:
            journal.rmdir()
            saved_journal.rename(journal)
        self.controller.sendtoaddress(owner, Decimal("1"))
        self.generate(node, 1)
        coin = self.customer.listunspent(1, 10, [owner])[0]
        spend = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}],
                                          {self.controller.getnewaddress(): Decimal("0.99")})
        signed = self.customer.signrawtransactionwithwallet(spend)
        assert signed["complete"], signed
        assert_equal(node.decoderawtransaction(signed["hex"])["vin"][0]["txinwitness"][0][:2], "ff")


if __name__ == "__main__":
    ShrincsOwnerTest().main()
