#!/usr/bin/env python3
# Copyright (c) 2026 The Syscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""PQ ownership at activation, late enrollment, and hosted operator setup."""

from io import BytesIO

from feature_pq_operator_lifecycle import PQOperatorLifecycleTest
from test_framework.messages import CTransaction, deser_string
from test_framework.util import (
    Decimal,
    assert_equal,
    assert_raises_rpc_error,
    get_rpc_proxy,
    p2p_port,
)


class PQOwnerKeyTest(PQOperatorLifecycleTest):
    def set_test_params(self):
        super().set_test_params()

    def wallets(self):
        node = self.nodes[0]
        for name in (self.default_wallet_name, "customer", "provider"):
            if name not in node.listwallets():
                node.loadwallet(name)
        self.controller = node.get_wallet_rpc(self.default_wallet_name)
        self.customer = node.get_wallet_rpc("customer")
        self.provider = get_rpc_proxy(
            node.url + "/wallet/provider", node.index, timeout=1200,
            coveragedir=node.coverage_dir)

    def create_owned_masternode(self, service_index, collateral_type="bech32"):
        node = self.nodes[0]
        owner_address = self.customer.getnewaddress()
        funds_address = self.controller.getnewaddress()
        fee_address = self.provider.getnewaddress()
        self.controller.sendtoaddress(funds_address, Decimal("100.001"))
        self.controller.sendtoaddress(fee_address, 1)
        self.generate(node, 1)
        keys = self.provider.protx_generate_operator_keypair()
        collateral_address = self.controller.getnewaddress(address_type=collateral_type)
        protx_hash = self.controller.protx_register_fund(
            collateral_address,
            "127.0.0.1:%d" % p2p_port(service_index),
            owner_address, "", owner_address, 0,
            self.controller.getnewaddress(), funds_address)
        self.generate(node, 1)
        info = node.protx_info(protx_hash)
        collateral = {"txid": info["collateralHash"], "vout": info["collateralIndex"]}
        # The controller wallet is loaded by RPC after the activation reindex,
        # after startup's automatic collateral-lock pass. Persist the fixture
        # lock so later fee funding cannot spend this registration's collateral.
        assert self.controller.lockunspent(False, [collateral], True)
        return {
            "protx_hash": protx_hash,
            "collateral": collateral,
            "collateral_descriptor": self.controller.getaddressinfo(collateral_address)["desc"],
            "operator_key": keys["operatorKey"],
            "chainlock_seed": keys["chainlockSeed"],
            "fee_address": fee_address,
        }

    def prepare(self, mn):
        result = self.provider.protx_register_operator_prepare(
            mn["protx_hash"], mn["operator_key"], mn["chainlock_seed"],
            mn["fee_address"])
        request = result["request"]
        # Public handoff data must never carry the provider's private material.
        assert mn["operator_key"] not in request
        assert mn["chainlock_seed"] not in request
        decoded = self.customer.protx_decode_operator_request(request)
        assert_equal(decoded["proTxHash"], mn["protx_hash"])
        assert_equal(decoded["genesisHash"], self.nodes[0].getblockhash(0))
        assert_equal(decoded["ownerType"], self.state(mn)["ownerKeyType"])
        assert_equal(decoded["ownerKeyVersion"], self.state(mn).get("pqOwnerKeyVersion", 0))
        assert_equal(len(decoded["operatorPublicKey"]), 64)
        assert_equal(len(decoded["chainlockRoot"]), 64)
        return request

    def handoff(self, mn, *, request=None):
        node = self.nodes[0]
        request = request or self.prepare(mn)
        assert_equal(self.customer.getbalance(), 0)
        assert_raises_rpc_error(
            None, None, self.provider.protx_register_operator_sign, request)
        corrupt_request = request[:-2] + ("00" if request[-2:] != "00" else "01")
        assert_raises_rpc_error(
            None, None, self.customer.protx_register_operator_sign,
            corrupt_request)
        # The provider signs its complete fee-funded request. Altering change
        # invalidates that seal before the owner approves the operator transition.
        stream = BytesIO(bytes.fromhex(request))
        deser_string(stream)  # envelope domain
        stream.read(32)  # genesis hash
        prefix = stream.getvalue()[:stream.tell()]
        transaction = CTransaction()
        transaction.deserialize(stream)
        seal = stream.read()
        change = next(output for output in transaction.vout if output.nValue > 0)
        change.nValue -= 1
        changed_output_request = (prefix + transaction.serialize() + seal).hex()
        assert_raises_rpc_error(
            None, None, self.customer.protx_decode_operator_request,
            changed_output_request)
        assert_raises_rpc_error(
            None, None, self.customer.protx_register_operator_sign,
            changed_output_request)
        signature = self.customer.protx_register_operator_sign(request)
        if self.state(mn)["ownerKeyType"] == "slh-dsa":
            self.assert_owner_nonce_bound(request, signature)
        corrupt_signature = ("00" if signature[:2] != "00" else "01") + signature[2:]
        assert_raises_rpc_error(
            None, None, self.provider.protx_register_operator_submit,
            request, corrupt_signature, False)
        rawtx = self.provider.protx_register_operator_submit(
            request, signature, False)
        admission = node.testmempoolaccept([rawtx])[0]
        assert admission["allowed"], admission
        txid = self.provider.protx_register_operator_submit(request, signature)
        assert_equal(node.decoderawtransaction(rawtx)["txid"], txid)
        self.generate(node, 1)
        assert_equal(node.protx_operator_key_info(mn["protx_hash"])["keyVersion"], 1)

    def assert_owner_nonce_bound(self, request, signature):
        # Hosted owner approval encodes opening, successor commitment, derivation nonce, and signature.
        changed = bytearray.fromhex(signature)
        assert_equal(len(changed), 32 * 3 + 7856)
        changed[64] ^= 1
        assert_raises_rpc_error(-8, "Invalid owner authorization",
                                self.provider.protx_register_operator_submit, request, changed.hex(), False)

    def fund_customer(self):
        address = self.customer.getnewaddress()
        self.controller.sendtoaddress(address, 1)
        self.generate(self.nodes[0], 1)
        return address

    def empty_customer(self):
        amount = self.customer.getbalance()
        if amount:
            self.customer.sendtoaddress(
                self.controller.getnewaddress(), amount, "", "", True)
            self.generate(self.nodes[0], 1)
        assert_equal(self.customer.getbalance(), 0)

    def state(self, mn):
        return self.nodes[0].protx_info(mn["protx_hash"])["state"]

    def assert_key_association(self, wallet, public_key, role, mn, key_version):
        keys = {entry["key_commitment"]: entry for entry in wallet.listpqkeys()}
        assert_equal(keys[public_key]["roles"], [role])
        assert_equal(keys[public_key]["associations"], [{
            "proTxHash": mn["protx_hash"], "role": role, "key_version": key_version}])

    def migrate(self, mn, *, enroll_voting=True):
        before = self.state(mn)
        new_owner = self.customer.protx_generate_owner_key()
        fee_address = self.fund_customer()
        # Locally known commitments retain their role at enrollment.
        voting_only = self.customer.protx_generate_voting_key()
        assert_raises_rpc_error(
            -8, "voting commitment", self.customer.protx_update_owner,
            mn["protx_hash"], voting_only, fee_address)
        enrollment = self.customer.protx_update_owner(
            mn["protx_hash"], new_owner, fee_address,
            voting_only if enroll_voting else "")
        raw = self.nodes[0].getrawtransaction(enrollment)
        # The export header is 7 bytes, followed by the locally stored initial
        # signing public key. The enrollment transaction carries only its commitment.
        initial_opening = bytes.fromhex(self.customer.dumppqkey(new_owner).split(":")[1])[7:39].hex()
        assert initial_opening not in raw
        if enroll_voting:
            voting_opening = bytes.fromhex(self.customer.dumppqkey(voting_only).split(":")[1])[7:39].hex()
            assert voting_opening not in raw
        self.generate(self.nodes[0], 1)
        migration_block = self.nodes[0].getbestblockhash()
        after = self.state(mn)
        assert_equal(after["pqOwnerCommitment"], new_owner)
        assert_equal(after["pqOwnerKeyVersion"], 1)
        self.assert_key_association(self.customer, new_owner, "owner", mn, 1)
        if enroll_voting:
            assert_equal(after["pqVotingCommitment"], voting_only)
            self.assert_key_association(self.customer, voting_only, "voting", mn, 1)
        preserved_fields = ["payoutAddress", "operatorPayoutAddress", "service"]
        if not enroll_voting:
            preserved_fields.extend(["pqVotingCommitment", "pqVotingKeyVersion"])
        if self.nodes[0].getblockcount() < self.BTCC_CANDIDATE_ORIGIN:
            preserved_fields.extend(["pubKeyOperator", "version"])
        for field in preserved_fields:
            if field in before:
                assert_equal(after[field], before[field])
        self.empty_customer()
        return migration_block, new_owner

    def run_test(self):
        self.extra_args.append("-blockfilterindex=1")
        node = self.nodes[0]
        node.createwallet(self.default_wallet_name, descriptors=True)
        while node.getbalance() < Decimal("210"):
            self.generatetoaddress(node, 10, node.getnewaddress())
        self.configure_pq_preparation()
        node.createwallet("customer", descriptors=True)
        node.createwallet("provider", descriptors=True)
        self.wallets()
        legacy_mn = self.create_owned_masternode(2)
        pq_mn = self.create_owned_masternode(3, collateral_type="p2sh-segwit")

        self.log.info("The customer signs a provider-funded bootstrap without fee funds")
        self.handoff(legacy_mn)
        self.log.info("A request signed before ownership migration cannot be submitted afterward")
        stale_request = self.prepare(pq_mn)
        stale_signature = self.customer.protx_register_operator_sign(stale_request)
        migration_block, pq_owner = self.migrate(pq_mn)
        assert_raises_rpc_error(
            None, None, self.provider.protx_register_operator_submit,
            stale_request, stale_signature, False)

        self.log.info("Importing a delegated voting key does not grant owner authority or alter registration")
        migrated_state = self.state(pq_mn)
        delegated_key = migrated_state["pqVotingCommitment"]
        self.provider.importpqkey(self.customer.dumppqkey(delegated_key))
        self.assert_key_association(self.provider, delegated_key, "voting", pq_mn, 1)
        request = self.prepare(pq_mn)
        assert_raises_rpc_error(
            None, None, self.provider.protx_register_operator_sign, request)
        assert_equal(self.state(pq_mn), migrated_state)

        self.log.info("Preparation rollback restores the old owner and exact PQ version")
        expected = self.state(pq_mn)
        node.invalidateblock(migration_block)
        assert_equal(self.state(pq_mn).get("pqOwnerKeyVersion", 0), 0)
        node.reconsiderblock(migration_block)
        assert_equal(self.state(pq_mn)["pqOwnerCommitment"], pq_owner)
        assert_equal(self.state(pq_mn), expected)

        self.log.info("A migrated owner authorizes the same hosted workflow with SLH")
        owner_backup = self.customer.dumppqkey(pq_owner)
        node.createwallet("backup_observer", blank=True, descriptors=True)
        observer = node.get_wallet_rpc("backup_observer")
        observer.importpqkey(owner_backup)
        self.handoff(pq_mn)
        assert_equal(self.state(pq_mn)["pqOwnerKeyVersion"], 2)
        assert self.state(pq_mn)["pqOwnerCommitment"] != pq_owner
        assert int(self.state(pq_mn)["pqOwnerDerivationNonce"], 16) != 0
        # This wallet never signed the rotation. Lookup by the new active
        # commitment recovers the same portable master and saves its association.
        assert_equal(observer.dumppqkey(self.state(pq_mn)["pqOwnerCommitment"]), owner_backup)
        self.assert_key_association(observer, pq_owner, "owner", pq_mn, 2)
        assert_raises_rpc_error(-8, "exactly 32 bytes", observer.dumppqkey, "00")
        assert_raises_rpc_error(-4, "Unknown PQ key commitment", observer.dumppqkey, "ee" * 32)
        self.log.info("A split provider and owner rotate both the global operator and its ChainLock root")
        old_operator = node.protx_operator_key_info(pq_mn["protx_hash"])
        new_operator = self.provider.protx_generate_operator_keypair()
        request = self.provider.protx_rotate_operator_prepare(
            pq_mn["protx_hash"], pq_mn["operator_key"], new_operator["operatorKey"], pq_mn["fee_address"], new_operator["chainlockSeed"])["request"]
        assert_raises_rpc_error(-8, "already used", self.customer.protx_register_operator_sign, request, pq_owner)
        approval = self.customer.protx_register_operator_sign(request)
        self.provider.protx_register_operator_submit(request, approval)
        self.generate(node, 1)
        changed_operator = node.protx_operator_key_info(pq_mn["protx_hash"])
        assert changed_operator["childKeyCommitment"] != old_operator["childKeyCommitment"]
        assert_equal(changed_operator["keyVersion"], 2)
        pq_mn["operator_key"] = new_operator["operatorKey"]
        # Owner and operator alone do not qualify once the voting-key gate
        # activates. Complete this owner's remaining voting enrollment later.
        operator_before = node.protx_operator_key_info(legacy_mn["protx_hash"])
        self.migrate(legacy_mn, enroll_voting=False)
        self.activate_pq()
        self.wallets()
        for mn in (legacy_mn, pq_mn):
            assert mn["collateral"] in self.controller.listlockunspent()
        self.generate(node, 1)
        assert_equal(self.state(legacy_mn)["pqOwnerKeyVersion"], 1)
        assert "pqVotingCommitment" not in self.state(legacy_mn)
        assert_equal(node.protx_operator_key_info(legacy_mn["protx_hash"])["keyVersion"], 1)
        # Both operators have valid pre-activation commitments, but only the
        # node with both an owner and voting key qualifies for PQ-era payments.
        assert_equal(node.masternode_current()["proTxHash"], pq_mn["protx_hash"])

        self.log.info("Late voting enrollment preserves the active operator and restores payment eligibility")
        owner_before = self.state(legacy_mn)["pqOwnerCommitment"]
        fee_address = self.fund_customer()
        voting_public = self.customer.protx_generate_voting_key()
        self.customer.protx_update_owner(
            legacy_mn["protx_hash"], "", fee_address, voting_public)
        self.generate(node, 1)
        enrolled = self.state(legacy_mn)
        assert enrolled["pqOwnerCommitment"] != owner_before
        assert_equal(enrolled["pqOwnerKeyVersion"], 2)
        self.assert_key_association(self.customer, owner_before, "owner", legacy_mn, 2)
        assert_equal(enrolled["pqVotingCommitment"], voting_public)
        assert_equal(node.masternode_current()["proTxHash"], legacy_mn["protx_hash"])
        self.log.info("An ordinary SLH registrar update rotates voting and payout independently")
        fee_address = self.fund_customer()
        voting_public = self.customer.protx_generate_voting_key()
        payout_address = self.controller.getnewaddress()
        self.customer.protx_update_registrar(
            legacy_mn["protx_hash"], "", voting_public, payout_address, fee_address)
        self.generate(node, 1)
        updated = self.state(legacy_mn)
        assert updated["pqOwnerCommitment"] not in (owner_before, enrolled["pqOwnerCommitment"])
        assert_equal(updated["pqOwnerKeyVersion"], 3)
        assert_equal(updated["pqVotingCommitment"], voting_public)
        assert_equal(updated["payoutAddress"], payout_address)
        # Readback includes the tip used for its registry snapshot. Updating an
        # unrelated owner/voting field must not mutate the operator record.
        operator_after = node.protx_operator_key_info(legacy_mn["protx_hash"])
        for context_field in ("height", "blockHash"):
            operator_before.pop(context_field, None)
            operator_after.pop(context_field, None)
        assert_equal(operator_after, operator_before)
        self.assert_key_association(self.customer, voting_public, "voting", legacy_mn, 2)
        old_voting = {entry["key_commitment"]: entry for entry in self.customer.listpqkeys()}[enrolled["pqVotingCommitment"]]
        assert_equal(old_voting["roles"], ["voting"])
        assert_equal(old_voting["associations"], [])

        self.log.info("Owner and collateral custodian roll the existing outpoint into a cold P2MR policy")
        node.createwallet("cold_collateral", descriptors=True)
        cold_wallet = node.get_wallet_rpc("cold_collateral")
        cold = cold_wallet.protx_generate_collateral_key()
        cold_record = cold_wallet.dumppqkey(cold["key_commitment"])
        before = node.protx_info(pq_mn["protx_hash"])
        old = pq_mn["collateral"]
        principal = node.gettxout(old["txid"], old["vout"])["value"]
        fee_address = self.fund_customer()
        rollover_args = (pq_mn["protx_hash"], "", fee_address, "", cold["key_commitment"], False)
        assert_raises_rpc_error(-8, "descriptor for the registered collateral",
                                self.customer.protx_update_owner, *rollover_args, legacy_mn["collateral_descriptor"])
        partial = self.customer.protx_update_owner(*rollover_args, pq_mn["collateral_descriptor"])
        prepared = node.decoderawtransaction(partial)
        assert_equal(prepared["vout"][0]["scriptPubKey"]["address"], cold["address"])
        assert_equal(prepared["vout"][0]["value"], principal)
        assert len(prepared["vin"]) >= 2
        assert any((v["txid"], v["vout"]) == (old["txid"], old["vout"]) for v in prepared["vin"])
        assert not node.testmempoolaccept([partial])[0]["allowed"]
        signed = self.controller.signrawtransactionwithwallet(partial)
        assert_equal(signed["complete"], True)
        rollover = node.sendrawtransaction(signed["hex"])
        self.generate(node, 1)
        after = node.protx_info(pq_mn["protx_hash"])
        assert_equal((after["collateralHash"], after["collateralIndex"]), (rollover, 0))
        assert_equal(after["state"]["registeredHeight"], before["state"]["registeredHeight"])
        assert_equal(after["state"]["collateralHeight"], before["state"]["collateralHeight"])
        assert after["state"]["pqOwnerCommitment"] != before["state"]["pqOwnerCommitment"]
        assert_equal(after["state"]["pqOwnerKeyVersion"], 4)
        assert_equal(node.gettxout(old["txid"], old["vout"]), None)
        assert {"txid": rollover, "vout": 0} in cold_wallet.listlockunspent()
        node.createwallet("restored_collateral", blank=True, descriptors=True)
        restored = node.get_wallet_rpc("restored_collateral")
        restored.importpqkey(cold_record)
        restored.rescanblockchain(after["state"]["registeredHeight"])
        assert {"txid": rollover, "vout": 0} in restored.listlockunspent()
        spend = node.createrawtransaction([{"txid": rollover, "vout": 0}],
                                          {self.controller.getnewaddress(): principal - Decimal("0.0001")})
        assert not self.customer.signrawtransactionwithwallet(spend)["complete"]
        self.log.info("A backup taken before three owner rotations controls the hosted operator update")
        node.createwallet("restored_owner", blank=True, descriptors=True)
        restored_owner = node.get_wallet_rpc("restored_owner")
        restored_owner.importpqkey(owner_backup)
        active = self.state(pq_mn)
        self.assert_key_association(restored_owner, pq_owner, "owner", pq_mn, active["pqOwnerKeyVersion"])
        assert restored_owner.protx_info_wallet(pq_mn["protx_hash"])["wallet"]["hasOwnerKey"]
        assert_equal(restored_owner.dumppqkey(active["pqOwnerCommitment"]), owner_backup)
        replacement = self.provider.protx_generate_operator_keypair()
        request = self.provider.protx_rotate_operator_prepare(
            pq_mn["protx_hash"], pq_mn["operator_key"], replacement["operatorKey"], pq_mn["fee_address"])["request"]
        assert_raises_rpc_error(None, None, self.provider.protx_register_operator_sign, request)
        next_owner = self.controller.protx_generate_owner_key()
        signed = restored_owner.protx_register_operator_sign(request, next_owner)
        # The provider cannot substitute its own successor in the returned authorization.
        response = bytearray.fromhex(signed)
        response[32] ^= 1
        assert_raises_rpc_error(None, None, self.provider.protx_register_operator_submit, request, response.hex(), False)
        previous_operator = node.protx_operator_key_info(pq_mn["protx_hash"])
        self.provider.protx_register_operator_submit(request, signed)
        self.generate(node, 1)
        assert node.protx_operator_key_info(pq_mn["protx_hash"])["childKeyCommitment"] == previous_operator["childKeyCommitment"]
        assert_equal(self.state(pq_mn)["pqOwnerCommitment"], next_owner)
        assert_equal(int(self.state(pq_mn)["pqOwnerDerivationNonce"], 16), 0)
        assert_equal(self.state(pq_mn)["pqOwnerKeyVersion"], 5)
        self.assert_key_association(self.controller, next_owner, "owner", pq_mn, 5)
        final_operator = self.provider.protx_generate_operator_keypair()
        next_request = self.provider.protx_rotate_operator_prepare(
            pq_mn["protx_hash"], replacement["operatorKey"], final_operator["operatorKey"], pq_mn["fee_address"])["request"]
        assert_raises_rpc_error(-4, "not in this wallet", restored_owner.protx_register_operator_sign, next_request)
        assert_raises_rpc_error(-4, "not in this wallet", self.customer.protx_register_operator_sign, next_request)
        successor_signature = self.controller.protx_register_operator_sign(next_request)
        authorized = self.provider.protx_register_operator_submit(next_request, successor_signature, False)
        assert node.testmempoolaccept([authorized])[0]["allowed"]
        signed_spend = restored.signrawtransactionwithwallet(spend)
        assert signed_spend["complete"]
        fee_coin = self.controller.listunspent()[0]
        mixed_spend = node.createrawtransaction(
            [{"txid": rollover, "vout": 0}, {"txid": fee_coin["txid"], "vout": fee_coin["vout"]}],
            {self.controller.getnewaddress(): principal})
        mixed = restored.signrawtransactionwithwallet(mixed_spend)
        assert not mixed["complete"]
        assert_equal(len(node.decoderawtransaction(mixed["hex"])["vin"][0]["txinwitness"]), 4)
        assert node.testmempoolaccept([signed_spend["hex"]])[0]["allowed"]
        expected_operator = node.protx_operator_key_info(pq_mn["protx_hash"])
        self.check_restart_and_fresh_replay(
            pq_mn, self.consensus_protx_info(node.protx_info(pq_mn["protx_hash"])),
            expected_operator)


if __name__ == "__main__":
    PQOwnerKeyTest().main()
