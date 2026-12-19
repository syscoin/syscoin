#!/usr/bin/env python3
# Copyright (c) 2018-2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check that it's not possible to start a second syscoind instance using the same datadir or wallet."""
import json
import random
import string

from test_framework.test_framework import SyscoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal

class FilelockTest(SyscoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self):
        self.add_nodes(self.num_nodes, extra_args=None)
        self.nodes[0].start()
        self.nodes[0].wait_for_rpc_connection()

    def check_datadir(self, pid, settings, extra_args):
        owner, duplicate = self.nodes
        cookie = owner.chain_path / '.cookie'
        original = cookie.read_bytes()
        pid_text = pid.read_bytes()
        assert_equal(int(pid_text), owner.process.pid)
        # A redundant write normalizes whitespace even if the values are unchanged.
        marker = (' \n' + json.dumps(json.loads(settings.read_text(encoding='utf-8'))) + '\n\n').encode()
        settings.write_bytes(marker)
        expected_msg = f"Error: Cannot obtain a lock on data directory {owner.chain_path}. {self.config['environment']['PACKAGE_NAME']} is probably already running."
        # Start through node 1 so TestNode cleans only its own stale cookie.
        duplicate.assert_start_raises_init_error(
            extra_args=[f'-datadir={owner.datadir_path}', '-noserver', *extra_args],
            expected_msg=expected_msg)
        assert owner.process.poll() is None
        assert original == cookie.read_bytes()
        assert_equal(pid_text, pid.read_bytes())
        assert_equal(marker, settings.read_bytes())
        if self.is_cli_compiled():
            assert_equal(owner.cli('-regtest', '-rpcclienttimeout=10').getblockcount(), owner.getblockcount())
        self.stop_node(0)
        assert not pid.exists() and not cookie.exists()

    def run_test(self):
        datadir = self.nodes[0].chain_path
        self.log.info("Check that a rejected second daemon leaves the owner's files intact")
        self.check_datadir(datadir / 'syscoind.pid', datadir / 'settings.json', [])
        pid, settings = datadir / 'alternate.pid', datadir / 'alternate-settings.json'
        args = [f'-pid={pid}', f'-settings={settings}']
        self.start_node(0, extra_args=args)
        self.check_datadir(pid, settings, args)
        self.start_node(0)

        if self.is_wallet_compiled():
            def check_wallet_filelock(descriptors):
                wallet_name = ''.join([random.choice(string.ascii_lowercase) for _ in range(6)])
                self.nodes[0].createwallet(wallet_name=wallet_name, descriptors=descriptors)
                wallet_dir = self.nodes[0].wallets_path
                self.log.info("Check that we can't start a second syscoind instance using the same wallet")
                if descriptors:
                    expected_msg = f"Error: SQLiteDatabase: Unable to obtain an exclusive lock on the database, is it being used by another instance of {self.config['environment']['PACKAGE_NAME']}?"
                else:
                    expected_msg = "Error: Error initializing wallet database environment"
                self.nodes[1].assert_start_raises_init_error(extra_args=[f'-walletdir={wallet_dir}', f'-wallet={wallet_name}', '-noserver'], expected_msg=expected_msg, match=ErrorMatch.PARTIAL_REGEX)

            if self.is_bdb_compiled():
                check_wallet_filelock(False)
            if self.is_sqlite_compiled():
                check_wallet_filelock(True)

if __name__ == '__main__':
    FilelockTest().main()
