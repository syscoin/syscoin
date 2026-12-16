#!/usr/bin/env python3
# Copyright (c) 2026 The Syscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""SYSCOIN: Restore a wallet whose ordinary history is current but P2MR discovery needs older blocks."""

from decimal import Decimal

from test_framework.test_framework import SyscoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class WalletPQPrunedTest(SyscoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.wallet_names = []
        common = [
            "-dip3params=1:1", "-mncollateral=100", "-pqpreparationheight=103", "-pqchainlockepochorigin=1440",
            "-pqregistrationcutoffblocks=288", "-pqrostersnapshotlag=288", "-pqfuturehorizonepochs=8",
            "-pqfinalitypreparation=1", "-txindex=0",
        ]
        self.extra_args = [common, common + ["-prune=1", "-fastprune=1"]]

    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        archive, pruned = self.nodes
        archive.createwallet("source", descriptors=True)
        source = archive.get_wallet_rpc("source")
        mining = source.getnewaddress(address_type="bech32")
        self.generatetoaddress(archive, 103, mining)

        # The locked backup can see child 19. It discovers child 20 only
        # after seeing 19 in a later block and looking back on unlock.
        phrase = "pruned-regtest"
        pruned.createwallet("original", descriptors=True, passphrase=phrase)
        owner = pruned.get_wallet_rpc("original")
        ordinary = owner.getnewaddress(address_type="bech32")
        backup = pruned.datadir_path / "original.bak"
        owner.backupwallet(str(backup))
        owner.walletpassphrase(phrase, 600)
        addresses = [owner.getnewaddress(address_type="p2mr") for _ in range(21)]
        pruned.unloadwallet("original")
        missed = source.sendtoaddress(addresses[20], Decimal("1.5"))
        self.generatetoaddress(archive, 2, mining)
        pruned.restorewallet("snapshot", str(backup))
        snapshot = pruned.get_wallet_rpc("snapshot")
        assert_equal(snapshot.getbalance(), 0)
        source.sendmany("", {ordinary: Decimal("4"), addresses[19]: Decimal("2")})
        self.generatetoaddress(archive, 501, mining)

        # Persist the ordinary locator before pruning. Otherwise wallet
        # catch-up itself needs data below the prune floor.
        pruned.gettxoutsetinfo()
        pruned.syncwithvalidationinterfacequeue()
        assert_equal(snapshot.getbalance(), 6)
        assert_equal(snapshot.getwalletinfo()["pq_payment_rescan_height"], 103)
        current = pruned.datadir_path / "current.bak"
        snapshot.backupwallet(str(current))
        pruned.unloadwallet("snapshot")
        assert pruned.pruneblockchain(pruned.getblockcount() - 288) >= 103
        self.log.info("A stale ordinary wallet locator still requires full history")
        assert_raises_rpc_error(-4, "last wallet synchronisation goes beyond pruned data", pruned.restorewallet, "old", str(backup))

        self.log.info("Spend a known P2MR coin without allocating P2MR change")
        pruned.restorewallet("current", str(current))
        known = pruned.get_wallet_rpc("current")
        known.walletpassphrase(phrase, 600)
        assert_equal(known.getbalance(), 6)
        coin, = known.listunspent(addresses=[addresses[19]])
        assert coin["spendable"]
        assert_equal(coin["amount"], 2)
        psbt = pruned.createpsbt([{"txid": coin["txid"], "vout": coin["vout"]}], [{mining: Decimal("1.9999")}])
        signed = known.walletprocesspsbt(psbt)
        assert signed["complete"]
        raw = pruned.finalizepsbt(signed["psbt"])["hex"]
        txid = pruned.sendrawtransaction(raw)
        self.generatetoaddress(pruned, 1, mining)
        assert_equal(known.gettransaction(txid)["confirmations"], 1)
        assert_equal(known.getbalance(), 4)
        assert_equal(known.getwalletinfo()["pq_payment_rescan_height"], 103)
        for getter in (known.getnewaddress, known.getrawchangeaddress):
            assert_raises_rpc_error(-4, "P2MR payment recovery is pending from height 103", getter, address_type="p2mr")

        self.log.info("Restore on the full node and recover the earlier payment")
        pending = pruned.datadir_path / "pending.bak"
        known.backupwallet(str(pending))
        pruned.unloadwallet("current")
        archive.restorewallet("full", str(pending))
        full = archive.get_wallet_rpc("full")
        full.walletpassphrase(phrase, 600)
        assert "pq_payment_rescan_height" not in full.getwalletinfo()
        assert_equal(full.getbalance(), Decimal("5.5"))
        assert_equal(full.gettransaction(missed)["amount"], Decimal("1.5"))
        archive.unloadwallet("full")
        archive.loadwallet("full")
        full.walletpassphrase(phrase, 600)
        assert "pq_payment_rescan_height" not in full.getwalletinfo()
        assert_equal(full.getbalance(), Decimal("5.5"))
        assert full.getnewaddress(address_type="p2mr") not in addresses
        assert full.getrawchangeaddress(address_type="p2mr")


if __name__ == "__main__":
    WalletPQPrunedTest().main()
