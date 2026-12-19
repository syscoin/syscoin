#!/usr/bin/env python3
# Copyright (c) 2026 The Syscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""PQ ownership at activation, late enrollment, and hosted operator setup."""

from io import BytesIO

from feature_pq_operator_lifecycle import PQOperatorLifecycleTest
from test_framework.messages import CTransaction, deser_string
from test_framework.segwit_addr import encode_segwit_address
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

    def create_owned_masternode(self, service_index, collateral_type="bech32", *, external=False):
        node = self.nodes[0]
        owner_address = self.customer.getnewaddress()
        funds_address = self.controller.getnewaddress()
        fee_address = self.provider.getnewaddress()
        collateral_address = self.controller.getnewaddress(address_type=collateral_type)
        payments = {fee_address: 1, funds_address: Decimal("100.001")}
        if external:
            payments[funds_address] = Decimal("0.001")
            payments[collateral_address] = 100
        self.controller.sendmany("", payments)
        self.generate(node, 1)
        keys = self.provider.protx_generate_operator_keypair()
        args = ["127.0.0.1:%d" % p2p_port(service_index), owner_address, "",
                owner_address, 0, self.controller.getnewaddress(), funds_address]
        if external:
            coin = self.controller.listunspent(1, 9999999, [collateral_address])[0]
            outpoint = {"txid": coin["txid"], "vout": coin["vout"]}
            request = self.controller.protx_register_prepare(coin["txid"], coin["vout"], *args)
            assert outpoint in self.controller.listlockunspent()
            assert self.controller.lockunspent(True, [outpoint])
            assert_raises_rpc_error(-8, "Invalid base64 collateral signature",
                                    self.controller.protx_register_submit, request["tx"], "###")
            assert outpoint not in self.controller.listlockunspent()
            sig = self.controller.signmessage(collateral_address, request["signMessage"])
            protx_hash = self.controller.protx_register_submit(request["tx"], sig)
            assert outpoint in self.controller.listlockunspent()
            assert {"txid": protx_hash, "vout": coin["vout"]} not in self.controller.listlockunspent()
        else:
            protx_hash = self.controller.protx_register_fund(collateral_address, *args)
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
        assert_equal(len(decoded["operatorPublicKey"]), 96)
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
        if self.state(mn)["ownerKeyType"] == "shrincs-sha256":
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
        # Hosted owner approval encodes both suites, opening, successor commitment, derivation nonce, and signature.
        changed = bytearray.fromhex(signature)
        assert_equal(len(changed), 2 + 48 + 32 * 2 + 5777)
        assert_equal(changed[:2], bytes([0xc6, 0xc6]))
        changed[0] = 0xc4
        assert_raises_rpc_error(-8, "Invalid owner authorization",
                                self.provider.protx_register_operator_submit, request, changed.hex(), False)
        changed[0] = 0xc6
        changed[82] ^= 1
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

    def check_registration_payout_before_preparation(self, wallet, funding):
        node = self.nodes[0]
        owner = wallet.getnewaddress()
        collateral = wallet.getnewaddress()
        payout = wallet.protx_generate_collateral_key()["address"]
        args = ["", owner, "11" * 48, owner, 0, payout, funding]
        message = "P2MR payout is not active at the next block height"
        assert_raises_rpc_error(-8, message, wallet.protx_register_fund, collateral, *args, False)
        external = wallet.listunspent(1, 9999999, [funding])[0]
        for call in (wallet.protx_register, wallet.protx_register_prepare):
            assert_raises_rpc_error(-8, message, call, external["txid"], external["vout"], *args)
        assert {"txid": external["txid"], "vout": external["vout"]} not in wallet.listlockunspent()

        # Submission checks an independently prepared payload, too. Keep the
        # witness program length unchanged when replacing the payout script.
        taproot_payout = wallet.getnewaddress(address_type="bech32m")
        args[5] = taproot_payout
        draft = wallet.protx_register_fund(collateral, *args, False)
        old_script = node.validateaddress(taproot_payout)["scriptPubKey"]
        assert_equal(draft.count(old_script), 1)
        draft = draft.replace(old_script, node.validateaddress(payout)["scriptPubKey"])
        assert_raises_rpc_error(-8, message, wallet.protx_register_submit, draft, "")

    def check_sendall_across_preparation(self, funding):
        node = self.nodes[0]
        cold = node.protx_generate_collateral_key()["address"]
        ordinary = node.getnewaddress()
        coin = node.listunspent(1, 9999999, [funding])[0]
        inputs = [{"txid": coin["txid"], "vout": coin["vout"]}]
        cases = [([cold], {}), ([{cold: 1}, ordinary], {"psbt": True})]
        locked = node.listlockunspent()
        mempool = node.getrawmempool()
        for recipients, options in cases:
            assert_raises_rpc_error(-4, "P2MR is not active at the next block height",
                                    node.sendall, recipients, fee_rate=2,
                                    options={"inputs": inputs, "lock_unspents": True, **options})
            assert_equal(node.listlockunspent(), locked)
            assert_equal(node.getrawmempool(), mempool)

        preparation_height = node.getblockcount() + 1
        self.configure_pq_preparation(preparation_height=preparation_height)
        assert_equal(node.getblockcount(), preparation_height - 1)
        for recipients, options in cases:
            sweep = node.sendall(recipients, fee_rate=2,
                                 options={"inputs": inputs, "add_to_wallet": False, **options})
            assert sweep["complete"]
            outputs = node.decoderawtransaction(sweep["hex"])["vout"]
            amounts = {out["scriptPubKey"]["address"]: out["value"] for out in outputs}
            if len(recipients) == 1:
                assert_equal(list(amounts), [cold])
            else:
                assert_equal(amounts[cold], 1)
                assert amounts[ordinary] > 0
            assert node.testmempoolaccept([sweep["hex"]])[0]["allowed"]
        self.generate(node, 1)

    def check_equal_registration_change(self, probe):
        node = self.nodes[0]
        cold = self.customer.protx_generate_collateral_key()
        payout = self.customer.protx_generate_collateral_key()["address"]
        owner = self.controller.getnewaddress()

        def prepare(funding):
            raw = self.controller.protx_register_fund(
                cold["address"], "", owner, "", owner, 0, payout, funding,
                False, cold["key_commitment"])
            return node.decoderawtransaction(raw)

        assert_raises_rpc_error(-8, "Supply collateralKeyCommitment", self.controller.protx_register_fund,
                                cold["address"], "", owner, "", owner, 0, payout, probe, False)
        # Measure the fee with one confirmed input of the same script type.
        # Move that input to a fresh fee address with exactly two principals plus the measured fee.
        principal = Decimal("100")
        coin = self.controller.listunspent(1, 9999999, [probe])[0]
        # Empty fundAddress selects the payout address even when later optional arguments are supplied.
        default_draft = self.controller.protx_register_fund(
            cold["address"], "", owner, "", owner, 0, probe, "", False, cold["key_commitment"])
        default_inputs = node.decoderawtransaction(default_draft)["vin"]
        assert_equal([(entry["txid"], entry["vout"]) for entry in default_inputs], [(coin["txid"], coin["vout"])])
        fee = coin["amount"] - sum(output["value"] for output in prepare(probe)["vout"])
        funding = self.controller.getnewaddress(address_type="bech32")
        self.controller.send({funding: 2 * principal + fee}, options={
            "inputs": [{"txid": coin["txid"], "vout": coin["vout"]}], "add_inputs": False})
        self.generate(node, 1)
        for _ in range(128):
            tx = prepare(funding)
            outputs = tx["vout"]
            assert_equal(sum(output["value"] == principal for output in outputs), 2)
            registered = outputs[tx["proRegTx"]["collateralIndex"]]
            assert_equal(registered["scriptPubKey"]["address"], cold["address"])
            if outputs[0]["scriptPubKey"].get("address") == funding:
                return
        raise AssertionError("Wallet never inserted equal-valued change before collateral")

    def state(self, mn):
        return self.nodes[0].protx_info(mn["protx_hash"])["state"]

    def assert_key_association(self, wallet, public_key, role, mn, key_version):
        keys = {entry["address"]: entry for entry in wallet.listpqkeys()}
        assert_equal(keys[public_key]["roles"], [role])
        assert_equal(keys[public_key]["associations"], [{
            "proTxHash": mn["protx_hash"], "role": role, "key_version": key_version,
            "address": self.state(mn)[role + "Address"]}])

    def migrate(self, mn, *, enroll_voting=True):
        before = self.state(mn)
        new_owner = self.customer.protx_generate_owner_key()
        fee_address = self.fund_customer()
        # Locally known commitments retain their role at enrollment.
        voting_only = self.customer.protx_generate_voting_key()
        assert_raises_rpc_error(
            -8, "voting commitment", self.customer.protx_update_owner,
            mn["protx_hash"], voting_only, fee_address)
        assert_raises_rpc_error(-8, "voting address", self.customer.protx_update_owner,
                                mn["protx_hash"], new_owner, fee_address, new_owner)
        root = bytes.fromhex(self.customer.validateaddress(new_owner)["witness_program"])
        for invalid in (encode_segwit_address("sys", 2, root), encode_segwit_address("bcrt", 2, root + b"Z"), root.hex()):
            assert_raises_rpc_error(-8, "P2MR address", self.customer.protx_update_owner,
                                    mn["protx_hash"], invalid, fee_address)
        enrollment = self.customer.protx_update_owner(
            mn["protx_hash"], new_owner, fee_address,
            voting_only if enroll_voting else "")
        raw = self.nodes[0].getrawtransaction(enrollment)
        # The export header is 7 bytes, followed by the locally stored initial
        # signing public key. The enrollment transaction carries only its commitment.
        initial_opening = bytes.fromhex(self.customer.dumppqkey(new_owner).split(":")[1])[7:55].hex()
        assert initial_opening not in raw
        if enroll_voting:
            voting_opening = bytes.fromhex(self.customer.dumppqkey(voting_only).split(":")[1])[7:55].hex()
            assert voting_opening not in raw
        self.generate(self.nodes[0], 1)
        migration_block = self.nodes[0].getbestblockhash()
        after = self.state(mn)
        assert_equal(after["ownerAddress"], new_owner)
        assert_equal(after["pqOwnerCommitment"], root.hex())
        decoded = self.nodes[0].decoderawtransaction(raw)["proUpRegTx"]
        assert_equal(decoded["ownerAddress"], new_owner)
        assert "pqOwnerOpening" not in decoded and "pqOwnerLeafVersion" not in decoded
        assert_equal(after["pqOwnerKeyVersion"], 1)
        self.assert_key_association(self.customer, new_owner, "owner", mn, 1)
        if enroll_voting:
            assert_equal(after["votingAddress"], voting_only)
            assert_equal(after["legacyVotingAddress"], before["votingAddress"])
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

    def check_bound_registration(self):
        node = self.nodes[0]
        fee_wallet, owner = self.controller, self.customer
        node.createwallet("boundcold", descriptors=True)
        cold = node.get_wallet_rpc("boundcold")
        bootstrap = owner.protx_generate_owner_key()
        original_owner_record = owner.dumppqkey(bootstrap)
        descriptor = cold.protx_generate_collateral_key(bootstrap)
        assert_equal(descriptor["bootstrap_owner_address"], bootstrap)
        assert_equal(descriptor["bootstrap_owner_root"], node.validateaddress(bootstrap)["witness_program"])
        assert_raises_rpc_error(-4, "already has a cold collateral destination", cold.protx_generate_collateral_key, bootstrap)
        cold_record = cold.dumppqkey(descriptor["address"])
        fee = fee_wallet.getnewaddress()
        payout = fee_wallet.getnewaddress()
        voter = owner.protx_generate_voting_key()
        funding_txid = fee_wallet.sendmany("", {descriptor["address"]: 100, fee: Decimal("0.75")})
        self.generate(node, 1)
        original_height = node.getblockcount()
        collateral = cold.listunspent(1, 1, [descriptor["address"]])[0]
        outpoint = {"txid": funding_txid, "vout": collateral["vout"]}
        self.generate(node, 4)
        fields = owner.protx_prepare_bootstrap_owner(funding_txid, collateral["vout"], bootstrap, descriptor["key_commitment"])
        assert fields["ownerAddress"] != bootstrap
        assert_equal(fields, owner.protx_prepare_bootstrap_owner(funding_txid, collateral["vout"], bootstrap, descriptor["key_commitment"]))
        request = fee_wallet.protx_register_prepare(
            funding_txid, collateral["vout"], "", fields["ownerAddress"], "", voter, 0, payout,
            fee, descriptor["key_commitment"], fields["bootstrapOwnerOpening"], fields["bootstrapOwnerNonce"])
        assert_equal(request["ownerAddress"], fields["ownerAddress"])
        signature = owner.protx_register_sign(request["tx"])
        node.unloadwallet("customer")
        node.loadwallet("customer")
        assert_equal(owner.protx_register_sign(request["tx"]), signature)
        alternate_fee = fee_wallet.getnewaddress()
        alternate_payout = fee_wallet.getnewaddress()
        spent_fee = node.decoderawtransaction(request["tx"])["vin"][0]
        fee_outpoint = {"txid": spent_fee["txid"], "vout": spent_fee["vout"]}
        fee_value = node.gettxout(fee_outpoint["txid"], fee_outpoint["vout"])["value"]
        conflict = node.createrawtransaction([fee_outpoint], {alternate_fee: fee_value - Decimal("0.001")})
        node.sendrawtransaction(fee_wallet.signrawtransactionwithwallet(conflict)["hex"])
        self.generate(node, 1)
        assert_raises_rpc_error(-4, "fee inputs are unavailable", owner.protx_register_sign, request["tx"])

        def prepare_again(to):
            return fee_wallet.protx_register_prepare(
                funding_txid, collateral["vout"], "", fields["ownerAddress"], "", voter, 0, to,
                alternate_fee, descriptor["key_commitment"], fields["bootstrapOwnerOpening"], fields["bootstrapOwnerNonce"])
        altered = prepare_again(alternate_payout)
        assert_raises_rpc_error(-4, "different registration", owner.protx_register_sign, altered["tx"])
        request = prepare_again(payout)
        replacement = owner.protx_register_sign(request["tx"])
        assert replacement != signature
        protx = fee_wallet.protx_register_submit(request["tx"], replacement)
        registration_block = self.generate(node, 1)[0]
        info = node.protx_info(protx)
        assert_equal((info["collateralHash"], info["collateralIndex"]), (funding_txid, collateral["vout"]))
        assert_equal(info["state"]["collateralHeight"], original_height)
        assert info["state"]["registeredHeight"] > original_height
        assert_equal(info["state"]["ownerAddress"], fields["ownerAddress"])
        assert_equal(info["state"]["pqOwnerKeyVersion"], 1)
        assert_equal(info["state"]["pqOwnerDerivationNonce"], fields["bootstrapOwnerNonce"])
        assert_equal(info["state"]["boundCollateralKeyCommitment"], descriptor["key_commitment"])

        # A backup taken before the collateral existed discovers its live v1 child at the current tip.
        node.createwallet("boundownerrestore", descriptors=True)
        restored_owner = node.get_wallet_rpc("boundownerrestore")
        restored_owner.importpqkey(original_owner_record)
        derived_backup = restored_owner.dumppqkey(fields["ownerAddress"])
        assert_equal(len(bytes.fromhex(derived_backup.split(":")[1])), 123 + 100)
        fee2 = restored_owner.getnewaddress()
        fee_wallet.sendtoaddress(fee2, Decimal("0.01"))
        self.generate(node, 1)
        # The operational owner starts at v1 on the collateral anchor. Its v2 successor uses the ProRegTx ID.
        restored_owner.protx_update_owner(protx, "", fee2)
        self.generate(node, 1)
        rotated = node.protx_info(protx)
        assert_equal(rotated["state"]["pqOwnerKeyVersion"], 2)
        assert rotated["state"]["ownerAddress"] != fields["ownerAddress"]
        assert_equal(rotated["state"]["collateralHeight"], original_height)
        node.invalidateblock(registration_block)
        assert_raises_rpc_error(-4, "successor was already used", owner.protx_prepare_bootstrap_owner,
                                funding_txid, collateral["vout"], bootstrap, descriptor["key_commitment"])
        node.reconsiderblock(registration_block)
        assert_equal(node.protx_info(protx)["state"]["ownerAddress"], rotated["state"]["ownerAddress"])

        node.createwallet("boundcoldrestore", blank=True, descriptors=True)
        restored_cold = node.get_wallet_rpc("boundcoldrestore")
        assert_equal(restored_cold.importpqkey(cold_record)["address"], descriptor["address"])
        node.unloadwallet("boundcoldrestore")
        node.loadwallet("boundcoldrestore")
        assert_equal(restored_cold.dumppqkey(descriptor["address"]), cold_record)
        withdrawal = node.createrawtransaction([outpoint], {payout: Decimal("99.99")})
        signed = restored_cold.signrawtransactionwithwallet(withdrawal)
        assert signed["complete"]
        witness = node.decoderawtransaction(signed["hex"])["vin"][0]["txinwitness"]
        assert_equal(len(bytes.fromhex(witness[2])), 101)
        assert node.testmempoolaccept([signed["hex"]])[0]["allowed"]
        node.sendrawtransaction(signed["hex"])
        self.generate(node, 1)
        assert_equal(node.gettxout(funding_txid, collateral["vout"]), None)

        # Atomic registration spends the explicitly selected principal and supplements its fee separately.
        unbound = fee_wallet.protx_generate_collateral_key()
        ordinary_fee = fee_wallet.getnewaddress()
        fee_wallet.sendtoaddress(ordinary_fee, 102)
        self.generate(node, 1)
        fields = ["", owner.protx_generate_owner_key(), "", owner.protx_generate_voting_key(),
                  0, payout, ordinary_fee, False]
        for wallet in (cold, fee_wallet):
            assert_raises_rpc_error(-8, "Supply collateralKeyCommitment", wallet.protx_register_fund,
                                    descriptor["address"], *fields)
            assert_raises_rpc_error(-8, "does not match", wallet.protx_register_fund,
                                    descriptor["address"], *fields, descriptor["key_commitment"])
        remote = cold.protx_generate_collateral_key()
        assert_raises_rpc_error(-8, "Supply collateralKeyCommitment", fee_wallet.protx_register_fund,
                                remote["address"], *fields)
        assert_raises_rpc_error(-8, "does not match", fee_wallet.protx_register_fund,
                                remote["address"], *fields, unbound["key_commitment"])
        for target, opening in [(unbound, []), (remote, [remote["key_commitment"]])]:
            draft = fee_wallet.protx_register_fund(target["address"], *fields, *opening)
            registration = node.decoderawtransaction(draft)["proRegTx"]
            assert_equal(registration["collateralMode"], "funded-p2mr")
            assert_equal(registration["collateralKeyCommitment"], target["key_commitment"])
            assert node.testmempoolaccept([draft])[0]["allowed"]
        for source in [fee_wallet.getnewaddress(address_type="p2mr"), unbound["address"]]:
            supplemental_fee = fee_wallet.getnewaddress(address_type="p2mr")
            fee_wallet.sendmany("", {source: 100, supplemental_fee: Decimal("0.02")})
            self.generate(node, 1)
            coin = fee_wallet.listunspent(1, 1, [source])[0]
            required = {"txid": coin["txid"], "vout": coin["vout"]}
            target = cold.protx_generate_collateral_key()
            args = [target["address"], "", owner.protx_generate_owner_key(), "", owner.protx_generate_voting_key(),
                    0, payout, supplemental_fee, False, target["key_commitment"]]
            assert_raises_rpc_error(-8, "duplicate selected", fee_wallet.protx_register_fund, *args, [required, required])
            if source == unbound["address"]:
                same_key = [source, *args[1:-1], unbound["key_commitment"]]
                assert_raises_rpc_error(-8, "Selected funding must be independent", fee_wallet.protx_register_fund, *same_key, [required])
            raw = fee_wallet.protx_register_fund(*args, [required])
            tx = node.decoderawtransaction(raw)
            assert_equal(tx["proRegTx"]["collateralMode"], "funded-p2mr")
            assert_equal(tx["proRegTx"]["collateralKeyCommitment"], target["key_commitment"])
            assert_equal(len(tx["vin"]), 2)
            assert any(vin["txid"] == required["txid"] and vin["vout"] == required["vout"] and len(vin["txinwitness"]) == 4 for vin in tx["vin"])
            assert node.testmempoolaccept([raw])[0]["allowed"]

        # With the fee and bootstrap owner in one wallet, the existing registration RPC derives and signs automatically.
        local_owner = fee_wallet.protx_generate_owner_key()
        local_cold = cold.protx_generate_collateral_key(local_owner)
        local_fee = fee_wallet.getnewaddress()
        fee_wallet.sendmany("", {local_cold["address"]: 100, local_fee: Decimal("0.03")})
        self.generate(node, 1)
        coin = cold.listunspent(1, 1, [local_cold["address"]])[0]
        raw = fee_wallet.protx_register(coin["txid"], coin["vout"], "", local_owner, "", owner.protx_generate_voting_key(),
                                        0, payout, local_fee, False, local_cold["key_commitment"])
        local_payload = node.decoderawtransaction(raw)["proRegTx"]
        assert local_payload["ownerAddress"] != local_owner
        assert_equal(local_payload["collateralHash"], coin["txid"])
        assert node.testmempoolaccept([raw])[0]["allowed"]

    def run_test(self):
        self.extra_args.append("-blockfilterindex=1")
        node = self.nodes[0]
        node.createwallet(self.default_wallet_name, descriptors=True)
        while node.getbalance() < Decimal("210"):
            self.generatetoaddress(node, 10, node.getnewaddress())
        probe = node.getnewaddress(address_type="bech32")
        node.sendtoaddress(probe, Decimal("201"))
        self.generate(node, 1)
        self.check_registration_payout_before_preparation(node, probe)
        self.check_sendall_across_preparation(probe)
        node.createwallet("customer", descriptors=True)
        node.createwallet("provider", descriptors=True)
        self.wallets()
        self.check_equal_registration_change(probe)
        legacy_mn = self.create_owned_masternode(2, external=True)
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
        delegated_key = migrated_state["votingAddress"]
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
        assert_equal(self.state(pq_mn)["ownerAddress"], pq_owner)
        assert_equal(self.state(pq_mn), expected)

        self.log.info("A migrated owner authorizes the same hosted workflow with SHRINCS")
        owner_backup = self.customer.dumppqkey(pq_owner)
        node.createwallet("backup_observer", blank=True, descriptors=True)
        observer = node.get_wallet_rpc("backup_observer")
        observer.importpqkey(owner_backup)
        self.handoff(pq_mn)
        assert_equal(self.state(pq_mn)["pqOwnerKeyVersion"], 2)
        assert self.state(pq_mn)["ownerAddress"] != pq_owner
        assert int(self.state(pq_mn)["pqOwnerDerivationNonce"], 16) != 0
        # This wallet never signed the rotation. Lookup by the new active
        # commitment recovers the same portable master and saves its association.
        active_observer_backup = observer.dumppqkey(self.state(pq_mn)["ownerAddress"])
        assert active_observer_backup != owner_backup
        # An online wallet learned the old initial address was opened. The
        # master bytes in a fresh export remain the same across that change.
        observed_master = bytes.fromhex(observer.dumppqkey(pq_owner).split(":")[1])
        original_master = bytes.fromhex(owner_backup.split(":")[1])
        assert_equal(observed_master[7:119], original_master[7:119])
        self.assert_key_association(observer, pq_owner, "owner", pq_mn, 2)
        assert_raises_rpc_error(-8, "P2MR address", observer.dumppqkey, "00")
        assert_raises_rpc_error(-4, "Unknown P2MR address", observer.dumppqkey,
                                encode_segwit_address("bcrt", 2, bytes.fromhex("ee" * 32)))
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
        self.activate_pq()
        self.wallets()
        for mn in (legacy_mn, pq_mn):
            assert mn["collateral"] in self.controller.listlockunspent()
        self.generate(node, 1)
        self.log.info("An operator-only sentry waits for confirmed PQ ownership after the fork")
        before_migration = node.protx_info(legacy_mn["protx_hash"])
        assert_equal(before_migration["state"]["ownerKeyType"], "ecdsa")
        assert_equal(node.masternode_current()["proTxHash"], pq_mn["protx_hash"])
        def check_inactive_operator():
            assert_raises_rpc_error(-8, "Enroll the PQ owner", self.provider.protx_update_service,
                                    legacy_mn["protx_hash"], before_migration["state"]["service"],
                                    legacy_mn["operator_key"], "", "", legacy_mn["fee_address"])
            assert_raises_rpc_error(-8, "Enroll the PQ owner", self.customer.protx_update_registrar,
                                    legacy_mn["protx_hash"], "", "", "", legacy_mn["fee_address"])
        check_inactive_operator()
        late_enrollment, _ = self.migrate(legacy_mn, enroll_voting=False)
        restored = node.protx_info(legacy_mn["protx_hash"])
        for field in ("collateralHash", "collateralIndex"):
            assert_equal(restored[field], before_migration[field])
        assert_equal(restored["state"]["registeredHeight"], before_migration["state"]["registeredHeight"])
        node.invalidateblock(late_enrollment)
        check_inactive_operator()
        node.reconsiderblock(late_enrollment)
        assert_equal(self.state(legacy_mn)["pqOwnerKeyVersion"], 1)
        assert "pqVotingCommitment" not in self.state(legacy_mn)
        assert_equal(node.protx_operator_key_info(legacy_mn["protx_hash"])["keyVersion"], 1)
        # Both operators have valid pre-activation commitments, but only the
        # node with both an owner and voting key qualifies for PQ-era payments.
        assert_equal(node.masternode_current()["proTxHash"], pq_mn["protx_hash"])

        self.log.info("Late voting enrollment preserves the active operator and restores payment eligibility")
        owner_before = self.state(legacy_mn)["ownerAddress"]
        fee_address = self.fund_customer()
        voting_public = self.customer.protx_generate_voting_key()
        self.customer.protx_update_owner(
            legacy_mn["protx_hash"], "", fee_address, voting_public)
        self.generate(node, 1)
        enrolled = self.state(legacy_mn)
        assert enrolled["ownerAddress"] != owner_before
        assert_equal(enrolled["pqOwnerKeyVersion"], 2)
        self.assert_key_association(self.customer, owner_before, "owner", legacy_mn, 2)
        assert_equal(enrolled["votingAddress"], voting_public)
        assert_equal(node.masternode_current()["proTxHash"], legacy_mn["protx_hash"])
        self.log.info("An ordinary SHRINCS registrar update rotates voting and payout independently")
        fee_address = self.fund_customer()
        voting_public = self.customer.protx_generate_voting_key()
        payout_address = self.controller.getnewaddress()
        self.customer.protx_update_registrar(
            legacy_mn["protx_hash"], "", voting_public, payout_address, fee_address)
        self.generate(node, 1)
        updated = self.state(legacy_mn)
        assert updated["ownerAddress"] not in (owner_before, enrolled["ownerAddress"])
        assert_equal(updated["pqOwnerKeyVersion"], 3)
        assert_equal(updated["votingAddress"], voting_public)
        assert_equal(updated["payoutAddress"], payout_address)
        # Readback includes the tip used for its registry snapshot. Updating an
        # unrelated owner/voting field must not mutate the operator record.
        operator_after = node.protx_operator_key_info(legacy_mn["protx_hash"])
        for context_field in ("height", "blockHash"):
            operator_before.pop(context_field, None)
            operator_after.pop(context_field, None)
        assert_equal(operator_after, operator_before)
        self.assert_key_association(self.customer, voting_public, "voting", legacy_mn, 2)
        old_voting = {entry["address"]: entry for entry in self.customer.listpqkeys()}[enrolled["votingAddress"]]
        assert_equal(old_voting["roles"], ["voting"])
        assert_equal(old_voting["associations"], [])

        self.log.info("Owner and collateral custodian roll the existing outpoint into a cold P2MR policy")
        node.createwallet("cold_collateral", descriptors=True)
        cold_wallet = node.get_wallet_rpc("cold_collateral")
        cold = cold_wallet.protx_generate_collateral_key()
        cold_record = cold_wallet.dumppqkey(cold["address"])
        before = node.protx_info(pq_mn["protx_hash"])
        old = pq_mn["collateral"]
        principal = node.gettxout(old["txid"], old["vout"])["value"]
        fee_address = self.fund_customer()
        rollover_args = (pq_mn["protx_hash"], "", fee_address, "", cold["address"], False)
        assert_raises_rpc_error(-8, "descriptor for the registered collateral",
                                self.customer.protx_update_owner, *rollover_args, legacy_mn["collateral_descriptor"], cold["key_commitment"])
        assert_raises_rpc_error(-8, "Supply collateralKeyCommitment", self.customer.protx_update_owner,
                                *rollover_args, pq_mn["collateral_descriptor"])
        assert_raises_rpc_error(-8, "does not match", self.customer.protx_update_owner,
                                *rollover_args, pq_mn["collateral_descriptor"], "a5" * 32)
        partial = self.customer.protx_update_owner(*rollover_args, pq_mn["collateral_descriptor"], cold["key_commitment"])
        prepared = node.decoderawtransaction(partial)
        assert_equal(prepared["vout"][0]["scriptPubKey"]["address"], cold["address"])
        assert_equal(prepared["vout"][0]["value"], principal)
        assert len(prepared["vin"]) >= 2
        assert any((v["txid"], v["vout"]) == (old["txid"], old["vout"]) for v in prepared["vin"])
        assert not node.testmempoolaccept([partial])[0]["allowed"]
        # This payment predates the public registrar record that supplies the
        # successor nonce. An original-master rescan must also recover it.
        pending_owner_address = prepared["proUpRegTx"]["ownerAddress"]
        assert_equal(prepared["proUpRegTx"]["pqOwnerLeafVersion"], 0xc6)
        early = self.controller.sendtoaddress(pending_owner_address, Decimal("0.5"))
        self.generate(node, 1)
        signed = self.controller.signrawtransactionwithwallet(partial)
        assert_equal(signed["complete"], True)
        rollover = node.sendrawtransaction(signed["hex"])
        self.generate(node, 1)
        after = node.protx_info(pq_mn["protx_hash"])
        assert_equal((after["collateralHash"], after["collateralIndex"]), (rollover, 0))
        assert_equal(after["state"]["registeredHeight"], before["state"]["registeredHeight"])
        assert_equal(after["state"]["collateralHeight"], before["state"]["collateralHeight"])
        assert after["state"]["ownerAddress"] != before["state"]["ownerAddress"]
        assert_equal(after["state"]["pqOwnerKeyVersion"], 4)
        assert_equal(node.gettxout(old["txid"], old["vout"]), None)
        assert {"txid": rollover, "vout": 0} in cold_wallet.listlockunspent()
        # External registration cannot prove ownership of a cold P2MR outpoint with the legacy message signature.
        # Reject before reserving the output or trying to source fees in the registering wallet.
        locks = self.provider.listlockunspent()
        assert {"txid": rollover, "vout": 0} not in locks
        for register in (self.provider.protx_register, self.provider.protx_register_prepare):
            assert_raises_rpc_error(-8, "bound to this collateral outpoint", register,
                                    rollover, 0, "", after["state"]["ownerAddress"], "",
                                    after["state"]["votingAddress"], 0, self.provider.getnewaddress())
            assert_equal(self.provider.listlockunspent(), locks)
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
        derived_backup = restored_owner.dumppqkey(active["ownerAddress"])
        assert derived_backup != owner_backup
        assert_equal(restored_owner.dumppqkey(pq_owner), owner_backup)
        replacement = self.provider.protx_generate_operator_keypair()
        request = self.provider.protx_rotate_operator_prepare(
            pq_mn["protx_hash"], pq_mn["operator_key"], replacement["operatorKey"], pq_mn["fee_address"])["request"]
        assert_raises_rpc_error(None, None, self.provider.protx_register_operator_sign, request)
        # Send ordinary SYS to the derived owner while it is active. Its
        # portable restore and wallet database must both control those coins
        # after the administrator transfers the masternode to another master.
        derived_owner = active["ownerAddress"]
        delegated_vote = active["votingAddress"]
        receiver = self.controller.getnewaddress()
        payment_txid = self.controller.sendmany("", {derived_owner: 2, delegated_vote: 3})
        self.generate(node, 1)
        payment = node.getrawtransaction(payment_txid, True)
        payment_vout = {v["scriptPubKey"].get("address"): v["n"] for v in payment["vout"]}
        owner_coin = {"txid": payment_txid, "vout": payment_vout[derived_owner]}
        vote_coin = {"txid": payment_txid, "vout": payment_vout[delegated_vote]}
        assert restored_owner.getaddressinfo(derived_owner)["ismine"]
        assert not restored_owner.getaddressinfo(delegated_vote)["ismine"]
        assert_equal(restored_owner.getreceivedbyaddress(derived_owner), 2)
        # This blank wallet holds 2 SYS and has no normal inputs to finance a payment.
        assert_raises_rpc_error(-4, "Insufficient funds", restored_owner.fundrawtransaction,
                                node.createrawtransaction([], {receiver: 1}), {"changeAddress": receiver})
        next_owner = self.controller.protx_generate_owner_key()
        for reused_address, reason in ((cold["address"], "collateral key"),
                                       (delegated_vote, "bad-protx-pq-authority-reuse")):
            assert_raises_rpc_error(-8, reason, restored_owner.protx_register_operator_sign, request, reused_address)
        signed = restored_owner.protx_register_operator_sign(request, next_owner)
        # The provider cannot substitute its own successor in the returned authorization.
        response = bytearray.fromhex(signed)
        response[2 + 48] ^= 1
        assert_raises_rpc_error(None, None, self.provider.protx_register_operator_submit, request, response.hex(), False)
        # Another sentry installs the announced successor before the hosted
        # approval is submitted. Each owner's signature binds its own sentry.
        fee_address = self.fund_customer()
        self.customer.protx_update_owner(legacy_mn["protx_hash"], next_owner, fee_address)
        self.generate(node, 1)
        assert_equal(self.state(legacy_mn)["ownerAddress"], next_owner)
        previous_operator = node.protx_operator_key_info(pq_mn["protx_hash"])
        self.provider.protx_register_operator_submit(request, signed)
        self.generate(node, 1)
        assert node.protx_operator_key_info(pq_mn["protx_hash"])["childKeyCommitment"] == previous_operator["childKeyCommitment"]
        assert_equal(self.state(pq_mn)["ownerAddress"], next_owner)
        assert_equal(int(self.state(pq_mn)["pqOwnerDerivationNonce"], 16), 0)
        assert_equal(self.state(pq_mn)["pqOwnerKeyVersion"], 5)
        associations = next(entry["associations"] for entry in self.controller.listpqkeys()
                            if entry["address"] == next_owner)
        assert_equal({entry["proTxHash"]: entry["key_version"] for entry in associations},
                     {legacy_mn["protx_hash"]: 4, pq_mn["protx_hash"]: 5})
        node.unloadwallet("restored_owner")
        node.loadwallet("restored_owner")
        restored_owner = node.get_wallet_rpc("restored_owner")
        raw = node.createrawtransaction([owner_coin, vote_coin], {receiver: Decimal("4.9998")})
        # Both selective backups work after this owner was replaced. The
        # target-specific backup needs no registration history to sign B.
        node.createwallet("retired_backup", blank=True, descriptors=True)
        exact = node.get_wallet_rpc("retired_backup")
        assert_equal(exact.importpqkey(derived_backup), {"address": derived_owner, "roles": ["owner"]})
        single = node.createrawtransaction([owner_coin], {receiver: Decimal("1.9999")})
        assert exact.signrawtransactionwithwallet(single)["complete"]
        owner_prev = dict(owner_coin, scriptPubKey=node.validateaddress(derived_owner)["scriptPubKey"], amount=2)
        assert exact.signrawtransactionwithwallet(single, [owner_prev])["complete"]
        mismatch = "P2MR owner input details must match"
        assert_raises_rpc_error(-8, mismatch, exact.signrawtransactionwithwallet, single, [dict(owner_prev, amount=1)])
        # No parent exists for this initial owner address. An unsuccessful raw
        # signing request must leave the durable opening journal untouched.
        unopened = exact.protx_generate_owner_key()
        unopened_backup = exact.dumppqkey(unopened)
        unknown = {"txid": "fa" * 32, "vout": 0}
        unknown_spend = node.createrawtransaction([unknown], {receiver: Decimal("0.9999")})
        claimed = dict(unknown, scriptPubKey=node.validateaddress(unopened)["scriptPubKey"], amount=1)
        assert_raises_rpc_error(-8, mismatch, exact.signrawtransactionwithwallet, unknown_spend, [claimed])
        assert_equal(exact.dumppqkey(unopened), unopened_backup)
        # The master exported before any rotations recovers historical B by
        # rescanning confirmed registrar/global records, even with block filters.
        node.createwallet("history_backup", blank=True, descriptors=True)
        history = node.get_wallet_rpc("history_backup")
        history.importpqkey(owner_backup)
        assert not history.getaddressinfo(derived_owner)["ismine"]
        history.rescanblockchain()
        assert history.getaddressinfo(derived_owner)["ismine"]
        assert_equal(pending_owner_address, derived_owner)
        assert_equal(history.getreceivedbyaddress(derived_owner), Decimal("2.5"))
        earlier = next(vout for vout in node.getrawtransaction(early, True)["vout"] if
                       vout["scriptPubKey"].get("address") == derived_owner)
        early_spend = node.createrawtransaction([{"txid": early, "vout": earlier["n"]}],
                                               {receiver: Decimal("0.4999")})
        assert history.signrawtransactionwithwallet(early_spend)["complete"]
        # 'send' finalizes the same owned v2 input through the PSBT wallet path.
        selected = [{"txid": early, "vout": earlier["n"]}]
        options = {"inputs": selected, "add_inputs": False, "add_to_wallet": False}
        assert_raises_rpc_error(-4, "This transaction spends P2MR funds", history.send,
                                {receiver: Decimal("0.4")}, options={**options, "change_address": receiver})
        sent = history.send({receiver: earlier["value"]}, options={**options, "subtract_fee_from_outputs": [0]})
        assert sent["complete"] and node.testmempoolaccept([sent["hex"]])[0]["allowed"]
        partial = history.walletprocesspsbt(node.createpsbt(selected, {receiver: Decimal("0.4999")}),
                                           True, "DEFAULT", False, False)
        assert not partial["complete"]
        finalized = node.finalizepsbt(partial["psbt"])
        assert finalized["complete"] and node.testmempoolaccept([finalized["hex"]])[0]["allowed"]
        # An owner opening already carried by the PSBT needs verification, not another signing key.
        held = node.descriptorprocesspsbt(partial["psbt"], [], finalize=False)
        assert not held["complete"] and "hex" not in held
        processed = node.descriptorprocesspsbt(held["psbt"], [])
        assert processed["complete"]
        assert_equal(processed["hex"], finalized["hex"])
        assert history.signrawtransactionwithwallet(single)["complete"]
        owner_only = restored_owner.signrawtransactionwithwallet(raw)
        assert not owner_only["complete"]
        signed_inputs = node.decoderawtransaction(owner_only["hex"])["vin"]
        assert_equal(len(signed_inputs[0]["txinwitness"]), 4)
        assert "txinwitness" not in signed_inputs[1] or not signed_inputs[1]["txinwitness"]
        complete = self.provider.signrawtransactionwithwallet(owner_only["hex"])
        assert complete["complete"]
        assert node.testmempoolaccept([complete["hex"]])[0]["allowed"]
        node.sendrawtransaction(complete["hex"])
        self.generate(node, 1)
        assert node.gettxout(owner_coin["txid"], owner_coin["vout"]) is None
        assert node.gettxout(vote_coin["txid"], vote_coin["vout"]) is None
        # The chain lookup now misses; the rescanned wallet still has the real
        # parent to authenticate explicit input details during offline signing.
        assert history.signrawtransactionwithwallet(single, [owner_prev])["complete"]
        assert_raises_rpc_error(-8, mismatch, history.signrawtransactionwithwallet, single, [dict(owner_prev, amount=1)])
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
        self.check_bound_registration()
        expected_operator = node.protx_operator_key_info(pq_mn["protx_hash"])
        self.check_restart_and_fresh_replay(
            pq_mn, self.consensus_protx_info(node.protx_info(pq_mn["protx_hash"])),
            expected_operator)


if __name__ == "__main__":
    PQOwnerKeyTest().main()
