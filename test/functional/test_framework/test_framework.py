#!/usr/bin/env python3
# Copyright (c) 2014-2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Base class for RPC testing."""

import configparser
from enum import Enum
import argparse
import logging
import os
import platform
import pdb
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import copy

from typing import List
from .address import create_deterministic_address_bcrt1_p2tr_op_true
from .authproxy import JSONRPCException
from .auxpow_testing import (
    createAuxBlockWithBTCPREVIfRequired,
    mineAuxpowBlockWithMethods,
)
from test_framework.masternodes import check_banned, check_punished
from . import coverage
from .p2p import NetworkThread
from .test_node import TestNode
from .util import (
    MAX_NODES,
    MASTERNODE_COLLATERAL,
    PortSeed,
    assert_equal,
    check_json_precision,
    get_datadir_path,
    get_rpc_proxy,  # SYSCOIN: deterministic-masternode RPC bootstrap.
    initialize_datadir,
    p2p_port,
    wait_until_helper_internal,
    set_node_times,
    copy_datadir,
    force_finish_mnsync,
    satoshi_round,
)


class TestStatus(Enum):
    PASSED = 1
    FAILED = 2
    SKIPPED = 3

TEST_EXIT_PASSED = 0
TEST_EXIT_FAILED = 1
TEST_EXIT_SKIPPED = 77

TMPDIR_PREFIX = "syscoin_func_test_"

class SkipTest(Exception):
    """This exception is raised to skip a test"""

    def __init__(self, message):
        self.message = message


class SyscoinTestMetaClass(type):
    """Metaclass for SyscoinTestFramework.

    Ensures that any attempt to register a subclass of `SyscoinTestFramework`
    adheres to a standard whereby the subclass overrides `set_test_params` and
    `run_test` but DOES NOT override either `__init__` or `main`. If any of
    those standards are violated, a ``TypeError`` is raised."""

    def __new__(cls, clsname, bases, dct):
        if not clsname == 'SyscoinTestFramework':
            if not ('run_test' in dct and 'set_test_params' in dct):
                raise TypeError("SyscoinTestFramework subclasses must override "
                                "'run_test' and 'set_test_params'")
            if '__init__' in dct or 'main' in dct:
                raise TypeError("SyscoinTestFramework subclasses may not override "
                                "'__init__' or 'main'")

        return super().__new__(cls, clsname, bases, dct)


class SyscoinTestFramework(metaclass=SyscoinTestMetaClass):
    """Base class for a syscoin test script.

    Individual syscoin test scripts should subclass this class and override the set_test_params() and run_test() methods.

    Individual tests can also override the following methods to customize the test setup:

    - add_options()
    - setup_chain()
    - setup_network()
    - setup_nodes()

    The __init__() and main() methods should not be overridden.

    This class also contains various public and private helper methods."""

    def __init__(self) -> None:
        """Sets test framework defaults. Do not override this method. Instead, override the set_test_params() method"""
        self.chain: str = 'regtest'
        self.setup_clean_chain: bool = False
        self.nodes: List[TestNode] = []
        self.extra_args = None
        self.network_thread = None
        self.rpc_timeout = 60  # Wait for up to 60 seconds for the RPC server to respond
        self.supports_cli = True
        self.bind_to_localhost_only = True
        self.parse_args()
        self.default_wallet_name = "default_wallet" if self.options.descriptors else ""
        self.wallet_data_filename = "wallet.dat"
        # Optional list of wallet names that can be set in set_test_params to
        # create and import keys to. If unset, default is len(nodes) *
        # [default_wallet_name]. If wallet names are None, wallet creation is
        # skipped. If list is truncated, wallet creation is skipped and keys
        # are not imported.
        self.wallet_names = None
        # SYSCOIN
        self.mocktime = None
        # By default the wallet is not required. Set to true by skip_if_no_wallet().
        # When False, we ignore wallet_names regardless of what it is.
        self._requires_wallet = False
        # Disable ThreadOpenConnections by default, so that adding entries to
        # addrman will not result in automatic connections to them.
        self.disable_autoconnect = True
        self.set_test_params()
        assert self.wallet_names is None or len(self.wallet_names) <= self.num_nodes
        self.rpc_timeout = int(self.rpc_timeout * self.options.timeout_factor) # optionally, increase timeout by a factor
    def main(self):
        """Main function. This should not be overridden by the subclass test scripts."""

        assert hasattr(self, "num_nodes"), "Test must set self.num_nodes in set_test_params()"

        try:
            self.setup()
            self.run_test()
        except JSONRPCException:
            self.log.exception("JSONRPC error")
            self.success = TestStatus.FAILED
        except SkipTest as e:
            self.log.warning("Test Skipped: %s" % e.message)
            self.success = TestStatus.SKIPPED
        except AssertionError:
            self.log.exception("Assertion failed")
            self.success = TestStatus.FAILED
        except KeyError:
            self.log.exception("Key error")
            self.success = TestStatus.FAILED
        except subprocess.CalledProcessError as e:
            self.log.exception("Called Process failed with '{}'".format(e.output))
            self.success = TestStatus.FAILED
        except Exception:
            self.log.exception("Unexpected exception caught during testing")
            self.success = TestStatus.FAILED
        except KeyboardInterrupt:
            self.log.warning("Exiting after keyboard interrupt")
            self.success = TestStatus.FAILED
        finally:
            exit_code = self.shutdown()
            sys.exit(exit_code)

    def parse_args(self):
        previous_releases_path = os.getenv("PREVIOUS_RELEASES_DIR") or os.getcwd() + "/releases"
        parser = argparse.ArgumentParser(usage="%(prog)s [options]")
        parser.add_argument("--nocleanup", dest="nocleanup", default=False, action="store_true",
                            help="Leave syscoinds and test.* datadir on exit or error")
        parser.add_argument("--noshutdown", dest="noshutdown", default=False, action="store_true",
                            help="Don't stop syscoinds after the test execution")
        parser.add_argument("--cachedir", dest="cachedir", default=os.path.abspath(os.path.dirname(os.path.realpath(__file__)) + "/../../cache"),
                            help="Directory for caching pregenerated datadirs (default: %(default)s)")
        parser.add_argument("--tmpdir", dest="tmpdir", help="Root directory for datadirs")
        parser.add_argument("-l", "--loglevel", dest="loglevel", default="INFO",
                            help="log events at this level and higher to the console. Can be set to DEBUG, INFO, WARNING, ERROR or CRITICAL. Passing --loglevel DEBUG will output all logs to console. Note that logs at all levels are always written to the test_framework.log file in the temporary test directory.")
        parser.add_argument("--tracerpc", dest="trace_rpc", default=False, action="store_true",
                            help="Print out all RPC calls as they are made")
        parser.add_argument("--portseed", dest="port_seed", default=os.getpid(), type=int,
                            help="The seed to use for assigning port numbers (default: current process id)")
        parser.add_argument("--previous-releases", dest="prev_releases", action="store_true",
                            default=os.path.isdir(previous_releases_path) and bool(os.listdir(previous_releases_path)),
                            help="Force test of previous releases (default: %(default)s)")
        parser.add_argument("--coveragedir", dest="coveragedir",
                            help="Write tested RPC commands into this directory")
        parser.add_argument("--configfile", dest="configfile",
                            default=os.path.abspath(os.path.dirname(os.path.realpath(__file__)) + "/../../config.ini"),
                            help="Location of the test framework config file (default: %(default)s)")
        parser.add_argument("--pdbonfailure", dest="pdbonfailure", default=False, action="store_true",
                            help="Attach a python debugger if test fails")
        parser.add_argument("--usecli", dest="usecli", default=False, action="store_true",
                            help="use syscoin-cli instead of RPC for all commands")
        parser.add_argument("--perf", dest="perf", default=False, action="store_true",
                            help="profile running nodes with perf for the duration of the test")
        parser.add_argument("--valgrind", dest="valgrind", default=False, action="store_true",
                            help="run nodes under the valgrind memory error detector: expect at least a ~10x slowdown. valgrind 3.14 or later required. Does not apply to previous release binaries.")
        parser.add_argument("--randomseed", type=int,
                            help="set a random seed for deterministically reproducing a previous test run")
        parser.add_argument("--timeout-factor", dest="timeout_factor", type=float, help="adjust test timeouts by a factor. Setting it to 0 disables all timeouts")
        parser.add_argument("--v2transport", dest="v2transport", default=False, action="store_true",
                            help="use BIP324 v2 connections between all nodes by default")

        self.add_options(parser)
        # Running TestShell in a Jupyter notebook causes an additional -f argument
        # To keep TestShell from failing with an "unrecognized argument" error, we add a dummy "-f" argument
        # source: https://stackoverflow.com/questions/48796169/how-to-fix-ipykernel-launcher-py-error-unrecognized-arguments-in-jupyter/56349168#56349168
        parser.add_argument("-f", "--fff", help="a dummy argument to fool ipython", default="1")
        self.options = parser.parse_args()
        if self.options.timeout_factor == 0:
            self.options.timeout_factor = 99999
        self.options.timeout_factor = self.options.timeout_factor or (4 if self.options.valgrind else 1)
        self.options.previous_releases_path = previous_releases_path

        config = configparser.ConfigParser()
        config.read_file(open(self.options.configfile))
        self.config = config

        if "descriptors" not in self.options:
            # Wallet is not required by the test at all and the value of self.options.descriptors won't matter.
            # It still needs to exist and be None in order for tests to work however.
            # So set it to None to force -disablewallet, because the wallet is not needed.
            self.options.descriptors = None
        elif self.options.descriptors is None:
            # Some wallet is either required or optionally used by the test.
            # Prefer SQLite unless it isn't available
            if self.is_sqlite_compiled():
                self.options.descriptors = True
            elif self.is_bdb_compiled():
                self.options.descriptors = False
            else:
                # If neither are compiled, tests requiring a wallet will be skipped and the value of self.options.descriptors won't matter
                # It still needs to exist and be None in order for tests to work however.
                # So set it to None, which will also set -disablewallet.
                self.options.descriptors = None

        PortSeed.n = self.options.port_seed

    def set_binary_paths(self):
        """Update self.options with the paths of all binaries from environment variables or their default values"""

        binaries = {
            "syscoind": ("syscoind", "SYSCOIND"),
            "syscoin-cli": ("syscoincli", "SYSCOINCLI"),
            "syscoin-util": ("syscoinutil", "SYSCOINUTIL"),
            "syscoin-wallet": ("syscoinwallet", "SYSCOINWALLET"),
        }
        for binary, [attribute_name, env_variable_name] in binaries.items():
            default_filename = os.path.join(
                self.config["environment"]["BUILDDIR"],
                "src",
                binary + self.config["environment"]["EXEEXT"],
            )
            setattr(self.options, attribute_name, os.getenv(env_variable_name, default=default_filename))

    def setup(self):
        """Call this method to start up the test framework object with options set."""

        check_json_precision()

        self.options.cachedir = os.path.abspath(self.options.cachedir)

        config = self.config

        self.set_binary_paths()

        os.environ['PATH'] = os.pathsep.join([
            os.path.join(config['environment']['BUILDDIR'], 'src'),
            os.path.join(config['environment']['BUILDDIR'], 'src', 'qt'), os.environ['PATH']
        ])

        # Set up temp directory and start logging
        if self.options.tmpdir:
            self.options.tmpdir = os.path.abspath(self.options.tmpdir)
            os.makedirs(self.options.tmpdir, exist_ok=False)
        else:
            self.options.tmpdir = tempfile.mkdtemp(prefix=TMPDIR_PREFIX)
        self._start_logging()

        # Seed the PRNG. Note that test runs are reproducible if and only if
        # a single thread accesses the PRNG. For more information, see
        # https://docs.python.org/3/library/random.html#notes-on-reproducibility.
        # The network thread shouldn't access random. If we need to change the
        # network thread to access randomness, it should instantiate its own
        # random.Random object.
        seed = self.options.randomseed

        if seed is None:
            seed = random.randrange(sys.maxsize)
        else:
            self.log.info("User supplied random seed {}".format(seed))

        random.seed(seed)
        self.log.info("PRNG seed is: {}".format(seed))

        self.log.debug('Setting up network thread')
        self.network_thread = NetworkThread()
        self.network_thread.start()

        if self.options.usecli:
            if not self.supports_cli:
                raise SkipTest("--usecli specified but test does not support using CLI")
            self.skip_if_no_cli()
        self.skip_test_if_missing_module()
        self.setup_chain()
        self.setup_network()

        self.success = TestStatus.PASSED

    def shutdown(self):
        """Call this method to shut down the test framework object."""

        if self.success == TestStatus.FAILED and self.options.pdbonfailure:
            print("Testcase failed. Attaching python debugger. Enter ? for help")
            pdb.set_trace()

        self.log.debug('Closing down network thread')
        self.network_thread.close()
        if not self.options.noshutdown:
            self.log.info("Stopping nodes")
            if self.nodes:
                self.stop_nodes()
        else:
            for node in self.nodes:
                node.cleanup_on_exit = False
            self.log.info("Note: syscoinds were not stopped and may still be running")

        should_clean_up = (
            not self.options.nocleanup and
            not self.options.noshutdown and
            self.success != TestStatus.FAILED and
            not self.options.perf
        )
        if should_clean_up:
            self.log.info("Cleaning up {} on exit".format(self.options.tmpdir))
            cleanup_tree_on_exit = True
        elif self.options.perf:
            self.log.warning("Not cleaning up dir {} due to perf data".format(self.options.tmpdir))
            cleanup_tree_on_exit = False
        else:
            self.log.warning("Not cleaning up dir {}".format(self.options.tmpdir))
            cleanup_tree_on_exit = False

        if self.success == TestStatus.PASSED:
            self.log.info("Tests successful")
            exit_code = TEST_EXIT_PASSED
        elif self.success == TestStatus.SKIPPED:
            self.log.info("Test skipped")
            exit_code = TEST_EXIT_SKIPPED
        else:
            self.log.error("Test failed. Test logging available at %s/test_framework.log", self.options.tmpdir)
            self.log.error("")
            self.log.error("Hint: Call {} '{}' to consolidate all logs".format(os.path.normpath(os.path.dirname(os.path.realpath(__file__)) + "/../combine_logs.py"), self.options.tmpdir))
            self.log.error("")
            self.log.error("If this failure happened unexpectedly or intermittently, please file a bug and provide a link or upload of the combined log.")
            self.log.error(self.config['environment']['PACKAGE_BUGREPORT'])
            self.log.error("")
            exit_code = TEST_EXIT_FAILED
        # Logging.shutdown will not remove stream- and filehandlers, so we must
        # do it explicitly. Handlers are removed so the next test run can apply
        # different log handler settings.
        # See: https://docs.python.org/3/library/logging.html#logging.shutdown
        for h in list(self.log.handlers):
            h.flush()
            h.close()
            self.log.removeHandler(h)
        rpc_logger = logging.getLogger("SyscoinRPC")
        for h in list(rpc_logger.handlers):
            h.flush()
            rpc_logger.removeHandler(h)
        if cleanup_tree_on_exit:
            shutil.rmtree(self.options.tmpdir)

        self.nodes.clear()
        return exit_code

    # Methods to override in subclass test scripts.
    def set_test_params(self):
        """Tests must override this method to change default values for number of nodes, topology, etc"""
        raise NotImplementedError

    def add_options(self, parser):
        """Override this method to add command-line options to the test"""
        pass

    def skip_test_if_missing_module(self):
        """Override this method to skip a test if a module is not compiled"""
        pass

    def setup_chain(self):
        """Override this method to customize blockchain setup"""
        self.log.info("Initializing test directory " + self.options.tmpdir)
        if self.setup_clean_chain:
            self._initialize_chain_clean()
        else:
            self._initialize_chain()

    def setup_network(self):
        """Override this method to customize test network topology"""
        self.setup_nodes()

        # Connect the nodes as a "chain".  This allows us
        # to split the network between nodes 1 and 2 to get
        # two halves that can work on competing chains.
        #
        # Topology looks like this:
        # node0 <-- node1 <-- node2 <-- node3
        #
        # If all nodes are in IBD (clean chain from genesis), node0 is assumed to be the source of blocks (miner). To
        # ensure block propagation, all nodes will establish outgoing connections toward node0.
        # See fPreferredDownload in net_processing.
        #
        # If further outbound connections are needed, they can be added at the beginning of the test with e.g.
        # self.connect_nodes(1, 2)
        for i in range(self.num_nodes - 1):
            self.connect_nodes(i + 1, i)
        self.sync_all()

    def setup_nodes(self):
        """Override this method to customize test node setup"""
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()
        if self._requires_wallet:
            self.import_deterministic_coinbase_privkeys()
        if not self.setup_clean_chain:
            for n in self.nodes:
                assert_equal(n.getblockchaininfo()["blocks"], 199)
            # To ensure that all nodes are out of IBD, the most recent block
            # must have a timestamp not too old (see IsInitialBlockDownload()).
            self.log.debug('Generate a block with current time')
            block_hash = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
            block = self.nodes[0].getblock(blockhash=block_hash, verbosity=0)
            for n in self.nodes:
                n.submitblock(block)
                chain_info = n.getblockchaininfo()
                assert_equal(chain_info["blocks"], 200)
                assert_equal(chain_info["initialblockdownload"], False)

    def import_deterministic_coinbase_privkeys(self):
        for i in range(self.num_nodes):
            self.init_wallet(node=i)

    def init_wallet(self, *, node):
        wallet_name = self.default_wallet_name if self.wallet_names is None else self.wallet_names[node] if node < len(self.wallet_names) else False
        if wallet_name is not False:
            n = self.nodes[node]
            if wallet_name is not None:
                n.createwallet(wallet_name=wallet_name, descriptors=self.options.descriptors, load_on_startup=True)
            n.importprivkey(privkey=n.get_deterministic_priv_key().key, label='coinbase', rescan=True)

    def run_test(self):
        """Tests must override this method to define test logic"""
        raise NotImplementedError

    # Public helper methods. These can be accessed by the subclass test scripts.

    def add_wallet_options(self, parser, *, descriptors=True, legacy=True):
        kwargs = {}
        if descriptors + legacy == 1:
            # If only one type can be chosen, set it as default
            kwargs["default"] = descriptors
        group = parser.add_mutually_exclusive_group(
            # If only one type is allowed, require it to be set in test_runner.py
            required=os.getenv("REQUIRE_WALLET_TYPE_SET") == "1" and "default" in kwargs)
        if descriptors:
            group.add_argument("--descriptors", action='store_const', const=True, **kwargs,
                               help="Run test using a descriptor wallet", dest='descriptors')
        if legacy:
            group.add_argument("--legacy-wallet", action='store_const', const=False, **kwargs,
                               help="Run test using legacy wallets", dest='descriptors')
    # SYSCOIN add offset
    def add_nodes(self, num_nodes: int, extra_args=None, *, rpchost=None, binary=None, binary_cli=None, versions=None, offset = None):
        """Instantiate TestNode objects.

        Should only be called once after the nodes have been specified in
        set_test_params()."""
        def get_bin_from_version(version, bin_name, bin_default):
            if not version:
                return bin_default
            return os.path.join(
                self.options.previous_releases_path,
                re.sub(
                    r'\.0$',
                    '',  # remove trailing .0 for point releases
                    'v{}.{}.{}.{}'.format(
                        (version % 100000000) // 1000000,
                        (version % 1000000) // 10000,
                        (version % 10000) // 100,
                        (version % 100) // 1,
                    ),
                ),
                'bin',
                bin_name,
            )

        if self.bind_to_localhost_only:
            extra_confs = [["bind=127.0.0.1"]] * num_nodes
        else:
            extra_confs = [[]] * num_nodes
        if extra_args is None:
            extra_args = [[]] * num_nodes
        if versions is None:
            versions = [None] * num_nodes
        if binary is None:
            binary = [get_bin_from_version(v, 'syscoind', self.options.syscoind) for v in versions]
        if binary_cli is None:
            binary_cli = [get_bin_from_version(v, 'syscoin-cli', self.options.syscoincli) for v in versions]
        assert_equal(len(extra_confs), num_nodes)
        assert_equal(len(extra_args), num_nodes)
        assert_equal(len(versions), num_nodes)
        assert_equal(len(binary), num_nodes)
        assert_equal(len(binary_cli), num_nodes)
        offsetNum = 0
        if offset is not None:
            offsetNum = offset
        for i in range(num_nodes):
            index = i + offsetNum
            args = list(extra_args[i])
            if self.options.v2transport and ("-v2transport=0" not in args):
                args.append("-v2transport=1")
            test_node_i = TestNode(
                index,
                get_datadir_path(self.options.tmpdir, index),
                chain=self.chain,
                rpchost=rpchost,
                timewait=self.rpc_timeout,
                timeout_factor=self.options.timeout_factor,
                syscoind=binary[i],
                syscoin_cli=binary_cli[i],
                version=versions[i],
                coverage_dir=self.options.coveragedir,
                cwd=self.options.tmpdir,
                extra_conf=extra_confs[i],
                extra_args=args,
                use_cli=self.options.usecli,
                start_perf=self.options.perf,
                use_valgrind=self.options.valgrind,
                descriptors=self.options.descriptors,
            )
            self.nodes.append(test_node_i)
            if not test_node_i.version_is_at_least(170000):
                # adjust conf for pre 17
                test_node_i.replace_in_config([('[regtest]', '')])

    def start_node(self, i, *args, **kwargs):
        """Start a syscoind"""

        node = self.nodes[i]
        node.start(*args, **kwargs)
        node.wait_for_rpc_connection()

        if self.options.coveragedir is not None:
            coverage.write_all_rpc_commands(self.options.coveragedir, node.rpc)

    def start_nodes(self, extra_args=None, *args, **kwargs):
        """Start multiple syscoinds"""

        if extra_args is None:
            extra_args = [None] * self.num_nodes

        assert_equal(len(extra_args), self.num_nodes)
        try:
            for i, node in enumerate(self.nodes):
                node.start(extra_args[i], *args, **kwargs)
            for node in self.nodes:
                node.wait_for_rpc_connection()
        except Exception:
            # If one node failed to start, stop the others
            self.stop_nodes()
            raise

        if self.options.coveragedir is not None:
            for node in self.nodes:
                coverage.write_all_rpc_commands(self.options.coveragedir, node.rpc)

    # SYSCOIN: Preserve TestNode's dynamic public-profile stderr default.
    def stop_node(self, i, expected_stderr=None, wait=0):
        """Stop a syscoind test node"""
        self.nodes[i].stop_node(expected_stderr, wait=wait)

    def stop_nodes(self, wait=0):
        """Stop multiple syscoind test nodes"""
        for node in self.nodes:
            # Issue RPC to stop nodes
            node.stop_node(wait=wait, wait_until_stopped=False)

        for node in self.nodes:
            # Wait for nodes to stop
            node.wait_until_stopped()

    def restart_node(self, i, extra_args=None):
        """Stop and start a test node"""
        self.stop_node(i)
        self.start_node(i, extra_args)

    def wait_for_node_exit(self, i, timeout):
        self.nodes[i].process.wait(timeout)

    def connect_nodes(self, a, b, *, peer_advertises_v2=None, wait_for_connect: bool = True):
        """
        Kwargs:
            wait_for_connect: if True, block until the nodes are verified as connected. You might
                want to disable this when using -stopatheight with one of the connected nodes,
                since there will be a race between the actual connection and performing
                the assertions before one node shuts down.
        """
        from_connection = self.nodes[a]
        to_connection = self.nodes[b]
        ip_port = "127.0.0.1:" + str(p2p_port(b))

        if peer_advertises_v2 is None:
            peer_advertises_v2 = self.options.v2transport

        if wait_for_connect:
            # Use subversion as peer id. Test nodes have their node number
            # appended to the user agent string.
            from_connection_subver = from_connection.getnetworkinfo()['subversion']
            to_connection_subver = to_connection.getnetworkinfo()['subversion']

            def connection_ready(node, peer_subversion):
                return any(
                    peer['subver'] == peer_subversion and peer['bytesrecv_per_msg'].get('pong', 0) >= 29
                    for peer in node.getpeerinfo()
                )

        if peer_advertises_v2:
            from_connection.addnode(node=ip_port, command="onetry", v2transport=True)
        else:
            # skip the optional third argument (default false) for
            # compatibility with older clients
            from_connection.addnode(ip_port, "onetry")

        if not wait_for_connect:
            return

        # A pong can only be received after fSuccessfullyConnected is set, so
        # it proves the version/verack handshake has been fully processed. Do
        # not require a direction here: Syscoin masternodes can automatically
        # establish the reverse connection before addnode is called.
        self.wait_until(lambda: connection_ready(from_connection, to_connection_subver))
        self.wait_until(lambda: connection_ready(to_connection, from_connection_subver))

    def disconnect_nodes(self, a, b):
        def disconnect_nodes_helper(node_a, node_b):
            def get_peer_ids(from_connection, node_num):
                result = []
                for peer in from_connection.getpeerinfo():
                    if "testnode{}".format(node_num) in peer['subver']:
                        result.append(peer['id'])
                return result

            peer_ids = get_peer_ids(node_a, node_b.index)
            if not peer_ids:
                self.log.warning("disconnect_nodes: {} and {} were not connected".format(
                    node_a.index,
                    node_b.index,
                ))
                return
            for peer_id in peer_ids:
                try:
                    node_a.disconnectnode(nodeid=peer_id)
                except JSONRPCException as e:
                    # If this node is disconnected between calculating the peer id
                    # and issuing the disconnect, don't worry about it.
                    # This avoids a race condition if we're mass-disconnecting peers.
                    if e.error['code'] != -29:  # RPC_CLIENT_NODE_NOT_CONNECTED
                        raise

            # wait to disconnect
            self.wait_until(lambda: not get_peer_ids(node_a, node_b.index), timeout=5)
            self.wait_until(lambda: not get_peer_ids(node_b, node_a.index), timeout=5)

        disconnect_nodes_helper(self.nodes[a], self.nodes[b])

    def split_network(self):
        """
        Split the network of four nodes into nodes 0/1 and 2/3.
        """
        self.disconnect_nodes(1, 2)
        self.sync_all(self.nodes[:2])
        self.sync_all(self.nodes[2:])

    def join_network(self):
        """
        Join the (previously split) network halves together.
        """
        self.connect_nodes(1, 2)
        self.sync_all()

    # SYSCOIN
    def isolate_node(self, node, timeout=5):
        node.setnetworkactive(False)
        st = time.time()
        while time.time() < st + timeout:
            if node.getconnectioncount() == 0:
                return
            time.sleep(0.5)
        raise AssertionError("disconnect_node timed out")

    def reconnect_isolated_node(self, node, node_num):
        node.setnetworkactive(True)
        self.connect_nodes(node.index, node_num, wait_for_connect=False)

    def no_op(self):
        pass

    def generate(self, generator, *args, sync_fun=None, **kwargs):
        blocks = generator.generate(*args, invalid_call=False, **kwargs)
        sync_fun() if sync_fun else self.sync_all()
        return blocks

    def generateblock(self, generator, *args, sync_fun=None, **kwargs):
        blocks = generator.generateblock(*args, invalid_call=False, **kwargs)
        sync_fun() if sync_fun else self.sync_all()
        return blocks

    def generatetoaddress(self, generator, *args, sync_fun=None, **kwargs):
        blocks = generator.generatetoaddress(*args, invalid_call=False, **kwargs)
        sync_fun() if sync_fun else self.sync_all()
        return blocks

    def generatetodescriptor(self, generator, *args, sync_fun=None, **kwargs):
        blocks = generator.generatetodescriptor(*args, invalid_call=False, **kwargs)
        sync_fun() if sync_fun else self.sync_all()
        return blocks

    def sync_blocks(self, nodes=None, wait=1, timeout=60):
        """
        Wait until everybody has the same tip.
        sync_blocks needs to be called with an rpc_connections set that has least
        one node already synced to the latest, stable tip, otherwise there's a
        chance it might return before all nodes are stably synced.
        """
        rpc_connections = nodes or self.nodes
        timeout = int(timeout * self.options.timeout_factor)
        stop_time = time.time() + timeout
        while time.time() <= stop_time:
            best_hash = [x.getbestblockhash() for x in rpc_connections]
            if best_hash.count(best_hash[0]) == len(rpc_connections):
                return
            # Check that each peer has at least one connection
            assert (all([len(x.getpeerinfo()) for x in rpc_connections]))
            time.sleep(wait)
        raise AssertionError("Block sync timed out after {}s:{}".format(
            timeout,
            "".join("\n  {!r}".format(b) for b in best_hash),
        ))

    def sync_mempools(self, nodes=None, wait=1, timeout=60, flush_scheduler=True):
        """
        Wait until everybody has the same transactions in their memory
        pools
        """
        rpc_connections = nodes or self.nodes
        timeout = int(timeout * self.options.timeout_factor)
        stop_time = time.time() + timeout
        while time.time() <= stop_time:
            pool = [set(r.getrawmempool()) for r in rpc_connections]
            if pool.count(pool[0]) == len(rpc_connections):
                if flush_scheduler:
                    for r in rpc_connections:
                        r.syncwithvalidationinterfacequeue()
                return
            # Check that each peer has at least one connection
            assert (all([len(x.getpeerinfo()) for x in rpc_connections]))
            time.sleep(wait)
        raise AssertionError("Mempool sync timed out after {}s:{}".format(
            timeout,
            "".join("\n  {!r}".format(m) for m in pool),
        ))

    def sync_all(self, nodes=None):
        self.sync_blocks(nodes)
        self.sync_mempools(nodes)

    def wait_until(self, test_function, timeout=60):
        return wait_until_helper_internal(test_function, timeout=timeout, timeout_factor=self.options.timeout_factor)

    # Private helper methods. These should not be accessed by the subclass test scripts.

    def _start_logging(self):
        # Add logger and logging handlers
        self.log = logging.getLogger('TestFramework')
        self.log.setLevel(logging.DEBUG)
        # Create file handler to log all messages
        fh = logging.FileHandler(self.options.tmpdir + '/test_framework.log', encoding='utf-8')
        fh.setLevel(logging.DEBUG)
        # Create console handler to log messages to stderr. By default this logs only error messages, but can be configured with --loglevel.
        ch = logging.StreamHandler(sys.stdout)
        # User can provide log level as a number or string (eg DEBUG). loglevel was caught as a string, so try to convert it to an int
        ll = int(self.options.loglevel) if self.options.loglevel.isdigit() else self.options.loglevel.upper()
        ch.setLevel(ll)
        # Format logs the same as syscoind's debug.log with microprecision (so log files can be concatenated and sorted)
        formatter = logging.Formatter(fmt='%(asctime)s.%(msecs)03d000Z %(name)s (%(levelname)s): %(message)s', datefmt='%Y-%m-%dT%H:%M:%S')
        formatter.converter = time.gmtime
        fh.setFormatter(formatter)
        ch.setFormatter(formatter)
        # add the handlers to the logger
        self.log.addHandler(fh)
        self.log.addHandler(ch)

        if self.options.trace_rpc:
            rpc_logger = logging.getLogger("SyscoinRPC")
            rpc_logger.setLevel(logging.DEBUG)
            rpc_handler = logging.StreamHandler(sys.stdout)
            rpc_handler.setLevel(logging.DEBUG)
            rpc_logger.addHandler(rpc_handler)

    def _initialize_chain(self):
        """Initialize a pre-mined blockchain for use by the test.

        Create a cache of a 199-block-long chain
        Afterward, create num_nodes copies from the cache."""

        CACHE_NODE_ID = 0  # Use node 0 to create the cache for all other nodes
        cache_node_dir = get_datadir_path(self.options.cachedir, CACHE_NODE_ID)
        assert self.num_nodes <= MAX_NODES

        if not os.path.isdir(cache_node_dir):
            self.log.debug("Creating cache directory {}".format(cache_node_dir))

            initialize_datadir(self.options.cachedir, CACHE_NODE_ID, self.chain, self.disable_autoconnect)
            self.nodes.append(
                TestNode(
                    CACHE_NODE_ID,
                    cache_node_dir,
                    chain=self.chain,
                    extra_conf=["bind=127.0.0.1"],
                    extra_args=['-disablewallet'],
                    rpchost=None,
                    timewait=self.rpc_timeout,
                    timeout_factor=self.options.timeout_factor,
                    syscoind=self.options.syscoind,
                    syscoin_cli=self.options.syscoincli,
                    coverage_dir=None,
                    cwd=self.options.tmpdir,
                    descriptors=self.options.descriptors,
                ))
            self.start_node(CACHE_NODE_ID)
            cache_node = self.nodes[CACHE_NODE_ID]

            # Wait for RPC connections to be ready
            cache_node.wait_for_rpc_connection()

            # Set a time in the past, so that blocks don't end up in the future
            cache_node.setmocktime(cache_node.getblockheader(cache_node.getbestblockhash())['time'])

            # Create a 199-block-long chain; each of the 3 first nodes
            # gets 25 mature blocks and 25 immature.
            # The 4th address gets 25 mature and only 24 immature blocks so that the very last
            # block in the cache does not age too much (have an old tip age).
            # This is needed so that we are out of IBD when the test starts,
            # see the tip age check in IsInitialBlockDownload().
            gen_addresses = [k.address for k in TestNode.PRIV_KEYS][:3] + [create_deterministic_address_bcrt1_p2tr_op_true()[0]]
            assert_equal(len(gen_addresses), 4)
            for i in range(8):
                self.generatetoaddress(
                    cache_node,
                    nblocks=25 if i != 7 else 24,
                    address=gen_addresses[i % len(gen_addresses)],
                )

            assert_equal(cache_node.getblockchaininfo()["blocks"], 199)

            # Shut it down, and clean up cache directories:
            self.stop_nodes()
            self.nodes = []

            def cache_path(*paths):
                return os.path.join(cache_node_dir, self.chain, *paths)

            os.rmdir(cache_path('wallets'))  # Remove empty wallets dir
            # SYSCOIN: Preserve fork-owned deterministic/PQ/NEVM sidecars in
            # the reusable cached chain.
            for entry in os.listdir(cache_path()):
                if entry not in ['chainstate', 'blocks', 'indexes', 'pq-upgrade', 'nevmminttx', 'nevmtxroots', 'geth', 'dbblockindex', 'evodb_dmn', 'evodb_dmn_aux_gc', 'evodb_dmn_inverse', 'evodb_dmn_pq_registry', 'evodb_dmn_pq_payment_probation', 'evodb_sb', 'nevmdata', 'nevmblobdata']:
                    os.remove(cache_path(entry))

        for i in range(self.num_nodes):
            self.log.debug("Copy cache directory {} to node {}".format(cache_node_dir, i))
            to_dir = get_datadir_path(self.options.tmpdir, i)
            shutil.copytree(cache_node_dir, to_dir)
            initialize_datadir(self.options.tmpdir, i, self.chain, self.disable_autoconnect)  # Overwrite port/rpcport in syscoin.conf

    def _initialize_chain_clean(self):
        """Initialize empty blockchain for use by the test.

        Create an empty blockchain and num_nodes wallets.
        Useful if a test case wants complete control over initialization."""
        for i in range(self.num_nodes):
            initialize_datadir(self.options.tmpdir, i, self.chain, self.disable_autoconnect)

    def skip_if_no_py3_zmq(self):
        """Attempt to import the zmq package and skip the test if the import fails."""
        try:
            import zmq  # noqa
        except ImportError:
            raise SkipTest("python3-zmq module not available.")

    def skip_if_no_py_sqlite3(self):
        """Attempt to import the sqlite3 package and skip the test if the import fails."""
        try:
            import sqlite3  # noqa
        except ImportError:
            raise SkipTest("sqlite3 module not available.")

    def skip_if_no_python_bcc(self):
        """Attempt to import the bcc package and skip the tests if the import fails."""
        try:
            import bcc  # type: ignore[import] # noqa: F401
        except ImportError:
            raise SkipTest("bcc python module not available")

    def skip_if_no_syscoind_tracepoints(self):
        """Skip the running test if syscoind has not been compiled with USDT tracepoint support."""
        if not self.is_usdt_compiled():
            raise SkipTest("syscoind has not been built with USDT tracepoints enabled.")

    def skip_if_no_bpf_permissions(self):
        """Skip the running test if we don't have permissions to do BPF syscalls and load BPF maps."""
        # check for 'root' permissions
        if os.geteuid() != 0:
            raise SkipTest("no permissions to use BPF (please review the tests carefully before running them with higher privileges)")

    def skip_if_platform_not_linux(self):
        """Skip the running test if we are not on a Linux platform"""
        if platform.system() != "Linux":
            raise SkipTest("not on a Linux system")

    def skip_if_platform_not_posix(self):
        """Skip the running test if we are not on a POSIX platform"""
        if os.name != 'posix':
            raise SkipTest("not on a POSIX system")

    def skip_if_no_syscoind_zmq(self):
        """Skip the running test if syscoind has not been compiled with zmq support."""
        if not self.is_zmq_compiled():
            raise SkipTest("syscoind has not been built with zmq enabled.")

    def skip_if_no_wallet(self):
        """Skip the running test if wallet has not been compiled."""
        self._requires_wallet = True
        if not self.is_wallet_compiled():
            raise SkipTest("wallet has not been compiled.")
        if self.options.descriptors:
            self.skip_if_no_sqlite()
        else:
            self.skip_if_no_bdb()

    def skip_if_no_sqlite(self):
        """Skip the running test if sqlite has not been compiled."""
        if not self.is_sqlite_compiled():
            raise SkipTest("sqlite has not been compiled.")

    def skip_if_no_bdb(self):
        """Skip the running test if BDB has not been compiled."""
        if not self.is_bdb_compiled():
            raise SkipTest("BDB has not been compiled.")

    def skip_if_no_wallet_tool(self):
        """Skip the running test if syscoin-wallet has not been compiled."""
        if not self.is_wallet_tool_compiled():
            raise SkipTest("syscoin-wallet has not been compiled")

    def skip_if_no_syscoin_util(self):
        """Skip the running test if syscoin-util has not been compiled."""
        if not self.is_syscoin_util_compiled():
            raise SkipTest("syscoin-util has not been compiled")

    def skip_if_no_cli(self):
        """Skip the running test if syscoin-cli has not been compiled."""
        if not self.is_cli_compiled():
            raise SkipTest("syscoin-cli has not been compiled.")

    def skip_if_no_previous_releases(self):
        """Skip the running test if previous releases are not available."""
        if not self.has_previous_releases():
            raise SkipTest("previous releases not available or disabled")

    def has_previous_releases(self):
        """Checks whether previous releases are present and enabled."""
        if not os.path.isdir(self.options.previous_releases_path):
            if self.options.prev_releases:
                raise AssertionError("Force test of previous releases but releases missing: {}".format(
                    self.options.previous_releases_path))
        return self.options.prev_releases

    def skip_if_no_external_signer(self):
        """Skip the running test if external signer support has not been compiled."""
        if not self.is_external_signer_compiled():
            raise SkipTest("external signer support has not been compiled.")

    def is_cli_compiled(self):
        """Checks whether syscoin-cli was compiled."""
        return self.config["components"].getboolean("ENABLE_CLI")

    def is_external_signer_compiled(self):
        """Checks whether external signer support was compiled."""
        return self.config["components"].getboolean("ENABLE_EXTERNAL_SIGNER")

    def is_wallet_compiled(self):
        """Checks whether the wallet module was compiled."""
        return self.config["components"].getboolean("ENABLE_WALLET")

    def is_specified_wallet_compiled(self):
        """Checks whether wallet support for the specified type
           (legacy or descriptor wallet) was compiled."""
        if self.options.descriptors:
            return self.is_sqlite_compiled()
        else:
            return self.is_bdb_compiled()

    def is_wallet_tool_compiled(self):
        """Checks whether syscoin-wallet was compiled."""
        return self.config["components"].getboolean("ENABLE_WALLET_TOOL")

    def is_syscoin_util_compiled(self):
        """Checks whether syscoin-util was compiled."""
        return self.config["components"].getboolean("ENABLE_SYSCOIN_UTIL")

    def is_zmq_compiled(self):
        """Checks whether the zmq module was compiled."""
        return self.config["components"].getboolean("ENABLE_ZMQ")

    def is_usdt_compiled(self):
        """Checks whether the USDT tracepoints were compiled."""
        return self.config["components"].getboolean("ENABLE_USDT_TRACEPOINTS")

    def is_sqlite_compiled(self):
        """Checks whether the wallet module was compiled with Sqlite support."""
        return self.config["components"].getboolean("USE_SQLITE")

    def is_bdb_compiled(self):
        """Checks whether the wallet module was compiled with BDB support."""
        return self.config["components"].getboolean("USE_BDB")

    def has_blockfile(self, node, filenum: str):
        blocksdir = node.datadir_path / self.chain / 'blocks'
        return (blocksdir / f"blk{filenum}.dat").is_file()

    def bump_mocktime(self, t, nodes=None):
        if self.mocktime is None:
            self.mocktime = int(time.time())
        else:
            self.mocktime += t
        set_node_times(nodes or self.nodes, self.mocktime)


# SYSCOIN BEGIN: deterministic-masternode and PQ functional framework.
class MasternodeInfo:
    def __init__(self, proTxHash, ownerAddr, votingAddr, operatorKey,
                 chainlockSeed, collateral_address, collateral_txid,
                 collateral_vout, service, operatorPayoutAddress,
                 pqVotingPublicKey):
        self.proTxHash = proTxHash
        self.ownerAddr = ownerAddr
        self.votingAddr = votingAddr
        self.operatorKey = operatorKey
        self.chainlockSeed = chainlockSeed
        self.collateral_address = collateral_address
        self.collateral_txid = collateral_txid
        self.collateral_vout = collateral_vout
        self.service = service
        self.operatorPayoutAddress = operatorPayoutAddress
        self.pqVotingPublicKey = pqVotingPublicKey


class AuxPoWMiningMixin:
    """Opt fixture mining into scheduled AuxPoW without changing its lifecycle."""

    PQ_BTCC_CANDIDATE_PERIOD = 10
    # Preparation can require thousands of blocks before AuxPoW is enabled.
    # Bound each RPC so slower CI builds return before the per-call timeout.
    MINING_RPC_BATCH_SIZE = 10

    def generate(self, generator, nblocks, *, sync_fun=None):
        return self.generatetoaddress(
            generator, nblocks, generator.get_deterministic_priv_key().address,
            sync_fun=sync_fun)

    def generatetoaddress(self, generator, nblocks, address, *, sync_fun=None):
        """Mine fixture blocks; RPC argument/nonce-budget tests use the node RPC."""
        # Restart overrides need not update TestNode.extra_args. The launched
        # arguments contain the schedule actually installed by this framework.
        origin = next((
            int(arg.split("=", 1)[1]) for arg in reversed(generator.process.args)
            if arg.startswith("-pqbtcccandidateorigin=")), None)
        period = self.PQ_BTCC_CANDIDATE_PERIOD
        scheduled = origin is not None and 0 <= origin <= 2**31 - 1 - period
        if nblocks <= 0:
            return super().generatetoaddress(
                generator, nblocks, address, sync_fun=sync_fun)

        blocks = []
        while len(blocks) < nblocks:
            ordinary_count = min(nblocks - len(blocks), self.MINING_RPC_BATCH_SIZE)
            if scheduled:
                height = generator.getblockcount() + 1
                candidate_height = origin + max(
                    0, (height - origin + period - 1) // period) * period
                ordinary_count = min(ordinary_count, candidate_height - height)
            if ordinary_count:
                # Never let a normal RPC batch cross a candidate: it can mine
                # a prefix before failing and lose the caller's block hashes.
                mined = generator.generatetoaddress(
                    ordinary_count, address, invalid_call=False)
                blocks.extend(mined)
                if len(mined) != ordinary_count:
                    break
            else:
                blocks.append(mineAuxpowBlockWithMethods(
                    lambda: createAuxBlockWithBTCPREVIfRequired(generator, address),
                    generator.submitauxblock))
        sync_fun() if sync_fun else self.sync_all()
        return blocks


class DashTestFramework(AuxPoWMiningMixin, SyscoinTestFramework):
    PQ_ACTIVATION_PREDECESSOR_HEIGHT = 2304
    # Generic MN/governance tests do not exercise non-null BTCC receipts, but
    # complete activation geometry still starts the canonical candidate here.
    PQ_BTCC_CANDIDATE_ORIGIN = 2305

    def add_wallet_options(self, parser, *, descriptors=True, legacy=True):
        # Dash/MN functional tests are descriptor-only.
        super().add_wallet_options(parser, descriptors=True, legacy=False)

    def skip_if_no_wallet(self):
        """Dash/MN tests require descriptor wallets (sqlite)."""
        self._requires_wallet = True
        if not self.is_wallet_compiled():
            raise SkipTest("wallet has not been compiled.")
        if self.options.descriptors is not True:
            self.log.info("Dash tests force descriptor wallets; ignoring legacy wallet selection")
        self.options.descriptors = True
        self.default_wallet_name = "default_wallet"
        self.skip_if_no_sqlite()

    # Methods to override in subclass test scripts.
    def run_test(self):
        """Tests must override this method to define test logic"""
        raise NotImplementedError
    def set_test_params(self):
        """Tests must this method to change default values for number of nodes, topology, etc"""
        raise NotImplementedError
    def set_dash_test_params(self, num_nodes, masterodes_count, extra_args=None, fast_dip3_enforcement=False):
        self.mn_count = masterodes_count
        self.num_nodes = num_nodes
        self.mninfo = []
        self.setup_clean_chain = True
        # additional args
        if extra_args is None:
            extra_args = [[]] * num_nodes
        assert_equal(len(extra_args), num_nodes)
        self.extra_args = [copy.deepcopy(a) for a in extra_args]
        self.extra_args[0] += ["-sporkkey=cVpF924EspNh8KjYsfhgY96mmxvT6DgdWiTYMtMjuM74hJaU5psW"]
        self.fast_dip3_enforcement = fast_dip3_enforcement
        for i in range(0, num_nodes):
            self.extra_args[i] = [
                arg for arg in self.extra_args[i]
                if not arg.startswith("-dip3params=")
            ]
            # PQ registry preparation starts with the first DIP3 block.
            self.extra_args[i].append("-dip3params=1:1")
            self.extra_args[i].append("-mncollateral=100")
            # Enable CL receipt consensus rules for Syscoin/Dash functional tests.
            self.extra_args[i].append("-clreceiptstartheight=0")
        self.disable_autoconnect = False

    def configure_pq_preparation(self):
        assert_equal(self.nodes[0].getblockcount(), 0)
        self.bump_mocktime(1, nodes=[self.nodes[0]])
        self.generatetoaddress(
            self.nodes[0], 1, self.nodes[0].getnewaddress(),
            sync_fun=self.no_op)
        preparation_state = self.nodes[0].protx_migration_info()
        assert_equal(preparation_state["height"], 1)

        registration_cutoff_blocks = 288
        # SYSCOIN: roster membership is sampled only after root registration closes.
        roster_snapshot_lag = 288
        assert registration_cutoff_blocks >= roster_snapshot_lag
        pq_args = [
            "-pqpreparationheight=1",
            "-pqchainlockepochorigin=1440",
            "-pqregistrationcutoffblocks=%d" % registration_cutoff_blocks,
            "-pqrostersnapshotlag=%d" % roster_snapshot_lag,
            "-pqfuturehorizonepochs=8",
            "-pqfinalitypreparation=1",
            # SYSCOIN: Generic MN/governance tests need registry and global-key
            # authorization, not 65,536-leaf child signing trees. The focused
            # live PQ ChainLock test independently exercises real child keys.
            "-pqoperatorcommitmentteststub=1",
        ]
        for node_args in self.extra_args:
            node_args.extend(pq_args)

        self.stop_node(0)
        self.nodes[0].extra_args = copy.deepcopy(self.extra_args[0])
        self.start_node(0, extra_args=self.extra_args[0] + ["-reindex"])
        force_finish_mnsync(self.nodes[0])
        assert_equal(self.nodes[0].protx_migration_info(), preparation_state)

    def create_simple_node(self):
        idx = len(self.nodes)
        self.add_nodes(1, offset=idx, extra_args=[self.extra_args[idx]])
        self.start_node(idx)
        for i in range(0, idx):
            self.connect_nodes(i, idx)

    def prepare_masternodes(self):
        self.log.info("Preparing %d masternodes" % self.mn_count)
        for idx in range(0, self.mn_count):
            self.prepare_masternode(idx)
        self.sync_all()

    def pq_activation_height(self):
        for arg in self.extra_args[0]:
            if arg.startswith("-pqactivationheight="):
                return int(arg.split("=", 1)[1])
        return None

    def activate_prepared_pq_masternodes(self):
        if self.mn_count == 0 or self.pq_activation_height() is not None:
            return

        predecessor_height = getattr(
            self, "ACTIVATION_PREDECESSOR_HEIGHT",
            self.PQ_ACTIVATION_PREDECESSOR_HEIGHT)
        candidate_origin = getattr(
            self, "BTC_CANDIDATE_ORIGIN",
            self.PQ_BTCC_CANDIDATE_ORIGIN)
        assert self.nodes[0].getblockcount() <= predecessor_height
        # Root registration consumed the setup fee outputs. Refill each
        # operator's isolated source before the long preparation catch-up so
        # the A-block service batch has confirmed inputs.
        for mn in self.mninfo:
            self.nodes[0].sendtoaddress(mn.collateral_address, 0.01)
        self.generatetoaddress(
            self.nodes[0],
            predecessor_height - self.nodes[0].getblockcount(),
            self.nodes[0].getnewaddress(),
        )
        self.sync_blocks(self.nodes)
        predecessor_hash = self.nodes[0].getblockhash(predecessor_height)
        activation_args = [
            "-pqactivationheight=%d" % (predecessor_height + 1),
            "-pqbtcccandidateorigin=%d" % candidate_origin,
            "-pqbtccreceiptanchorheight=%d" % predecessor_height,
            "-pqbtccreceiptanchorblockhash=%s" % predecessor_hash,
            "-pqbtccreceiptanchorcursorheight=-1",
            "-pqbtccreceiptanchorcursorsyshash=%s" % ("0" * 64),
            "-pqbtccreceiptanchorcursorbtchash=%s" % ("0" * 64),
            "-pqbtccreceiptanchorstatehash=%s" % ("0" * 64),
            "-pqbtccreceiptanchorlatesttargetheight=-1",
            "-pqbtccreceiptanchorlatestcarrierheight=-1",
        ]
        for index, args in enumerate(self.extra_args):
            self.extra_args[index] = [
                arg for arg in args
                if arg != "-pqfinalitypreparation=1"
            ] + activation_args

        self.stop_nodes()
        for index, node in enumerate(self.nodes):
            node.extra_args = copy.deepcopy(self.extra_args[index])
            self.start_node(
                index, extra_args=self.extra_args[index] + ["-reindex"])
            force_finish_mnsync(node)
        for index in range(1, len(self.nodes)):
            self.connect_nodes(0, index)
        self.sync_blocks(self.nodes)
        assert_equal(self.nodes[0].getblockcount(), predecessor_height)
        assert_equal(self.nodes[0].getbestblockhash(), predecessor_hash)

        # Preserve the service/payout state that legacy ProUpServ would have
        # established during setup, but authorize it under the PQ rules in A.
        for mn in self.mninfo:
            self.nodes[0].protx_update_service(
                mn.proTxHash, mn.service, mn.operatorKey, "",
                mn.operatorPayoutAddress, mn.collateral_address)
        self.generate(self.nodes[0], 1)
        self.sync_blocks(self.nodes)

        # Registrar authority belongs to the controller, not the operators.
        # A separate block keeps each MN's service and registrar mutations disjoint.
        for mn in self.mninfo:
            self.nodes[0].protx_update_registrar(
                mn.proTxHash, "", mn.pqVotingPublicKey, "",
                mn.collateral_address)
        self.generate(self.nodes[0], 1)
        self.sync_blocks(self.nodes)

    def prepare_masternode(self, idx):
        register_fund = (idx % 2) == 0

        operator_keys = self.nodes[0].protx_generate_operator_keypair()
        address = self.nodes[0].getnewaddress()
        txid = self.nodes[0].sendtoaddress(address, MASTERNODE_COLLATERAL)

        collateral_vout = 0
        if not register_fund:
            txraw = self.nodes[0].getrawtransaction(txid, True)
            for vout_idx in range(0, len(txraw["vout"])):
                vout = txraw["vout"][vout_idx]
                if vout["value"] == MASTERNODE_COLLATERAL:
                    collateral_vout = vout_idx
            self.nodes[0].lockunspent(False, [{'txid': txid, 'vout': collateral_vout}])


        # send to same address to reserve some funds for fees
        self.nodes[0].sendtoaddress(address, 0.001)

        ownerAddr = self.nodes[0].getnewaddress()
        votingAddr = self.nodes[0].getnewaddress()
        pqVotingPublicKey = self.nodes[0].protx_generate_voting_key()
        rewardsAddr = self.nodes[0].getnewaddress()
        port = p2p_port(len(self.nodes) + idx)
        ipAndPort = '127.0.0.1:%d' % port
        operatorReward = idx
        submit = (idx % 4) < 2
        activation_height = self.pq_activation_height()
        pq_registration = (activation_height is not None and
                           self.nodes[0].getblockcount() + 1 >= activation_height)
        if pq_registration:
            ownerAddr = self.nodes[0].protx_generate_owner_key()
        voting_credential = (
            pqVotingPublicKey if pq_registration else votingAddr)
        if register_fund:
            # self.nodes[0].lockunspent(True, [{'txid': txid, 'vout': collateral_vout}])
            protx_result = self.nodes[0].protx_register_fund(address, ipAndPort, ownerAddr, "", voting_credential, operatorReward, rewardsAddr, address, submit)
        else:
            self.generate(self.nodes[0], 1, sync_fun=self.no_op)
            protx_result = self.nodes[0].protx_register(txid, collateral_vout, ipAndPort, ownerAddr, "", voting_credential, operatorReward, rewardsAddr, address, submit)

        if submit:
            proTxHash = protx_result
        else:
            proTxHash = self.nodes[0].sendrawtransaction(protx_result)

        # Preparation uses the legacy ProReg form. One owner-authorized
        # transaction binds the global key and deterministic SHRINCS epoch
        # tree root before the PQ-only activation height.
        self.generate(self.nodes[0], 1)
        registered_mn = self.nodes[0].protx_info(proTxHash)
        collateral_txid = registered_mn["collateralHash"]
        collateral_vout = registered_mn["collateralIndex"]
        # SYSCOIN: constructing the fixed 65,536-leaf SHRINCS epoch commitment is the
        # only setup RPC that can exceed the ordinary 60-second test budget on
        # low-core CI builders. Give this one call a bounded fresh connection
        # without weakening timeout detection for every other RPC.
        operator_registration_rpc = get_rpc_proxy(
            self.nodes[0].url,
            self.nodes[0].index,
            timeout=600,
            coveragedir=self.nodes[0].coverage_dir,
        )
        operator_registration_rpc.protx_register_operator_key(
            proTxHash, operator_keys["operatorKey"],
            operator_keys["chainlockSeed"], address)
        self.generate(self.nodes[0], 1)
        if not pq_registration:
            # Prepare owner authority independently of the operator root so
            # this fixture remains payment-eligible at PQ activation.
            self.nodes[0].protx_update_owner(
                proTxHash, self.nodes[0].protx_generate_owner_key(), address,
                pqVotingPublicKey)
            self.generate(self.nodes[0], 1)
        operatorPayoutAddress = (
            self.nodes[0].getnewaddress() if operatorReward > 0 else "")
        activation_height = self.pq_activation_height()
        if (activation_height is not None and
                self.nodes[0].getblockcount() + 1 >= activation_height):
            self.nodes[0].protx_update_service(
                proTxHash, ipAndPort, operator_keys["operatorKey"], "",
                operatorPayoutAddress, address)
            self.generate(self.nodes[0], 1)

        self.mninfo.append(MasternodeInfo(
            proTxHash, ownerAddr, votingAddr,
            operator_keys["operatorKey"], operator_keys["chainlockSeed"],
            address, collateral_txid, collateral_vout,
            ipAndPort, operatorPayoutAddress, pqVotingPublicKey))

        self.log.info("Prepared masternode %d: collateral_txid=%s, collateral_vout=%d, protxHash=%s" % (idx, collateral_txid, collateral_vout, proTxHash))

    def remove_masternode(self, idx):
        mn = self.mninfo[idx]
        rawtx = self.nodes[0].createrawtransaction([{"txid": mn.collateral_txid, "vout": mn.collateral_vout}], {self.nodes[0].getnewaddress(): 99.9999})
        rawtx = self.nodes[0].signrawtransactionwithwallet(rawtx)
        self.nodes[0].sendrawtransaction(rawtx["hex"])
        self.generate(self.nodes[0], 1)
        self.mninfo.remove(mn)

        self.log.info("Removed masternode %d", idx)

    def prepare_datadirs(self):
        # stop faucet node so that we can copy the datadir
        self.stop_node(0)

        start_idx = len(self.nodes)
        for idx in range(0, self.mn_count):
            copy_datadir(0, idx + start_idx, self.options.tmpdir)

        # restart faucet node
        self.start_node(0)
        force_finish_mnsync(self.nodes[0])

    def start_masternodes(self):
        self.log.info("Starting %d masternodes", self.mn_count)

        start_idx = len(self.nodes)
        # SYSCOIN add offset and add nodes individually with offset and custom args
        for idx in range(0, self.mn_count):
            self.add_nodes(1, offset=idx + start_idx, extra_args=[self.extra_args[idx + start_idx]])

        def do_connect(idx):
            # SYSCOIN: a non-masternode rejects identity-bearing inbound peers.
            # Initiate from the controller so the masternode's identity is
            # authenticated on the controller's outbound connection.
            self.connect_nodes(0, self.mninfo[idx].nodeIdx)


        # start up nodes in parallel
        for idx in range(0, self.mn_count):
            self.mninfo[idx].nodeIdx = idx + start_idx
            time.sleep(0.5)
            self.start_masternode(self.mninfo[idx])


        for idx in range(0, self.mn_count):
            do_connect(idx)


    def start_masternode(self, mninfo, extra_args=None):
        key_args = [
            '-masternodeoperatorseed=%s' % mninfo.operatorKey,
            '-masternodechainlockseed=%s' % mninfo.chainlockSeed,
        ]
        for arg in key_args:
            if arg not in self.extra_args[mninfo.nodeIdx]:
                self.extra_args[mninfo.nodeIdx].append(arg)
        args = list(self.extra_args[mninfo.nodeIdx])
        if extra_args is not None:
            args += extra_args
        self.start_node(mninfo.nodeIdx, extra_args=args)
        mninfo.node = self.nodes[mninfo.nodeIdx]
        force_finish_mnsync(mninfo.node)

    def setup_network(self):
        if not self.is_sqlite_compiled():
            raise SkipTest("sqlite has not been compiled (required for Dash descriptor-wallet tests).")
        if self.options.descriptors is not True:
            self.log.info("Dash tests force descriptor wallets; using descriptors")
        self.options.descriptors = True
        self.default_wallet_name = "default_wallet"
        self.log.info("Creating and starting controller node")
        self.add_nodes(1, extra_args=[self.extra_args[0]])
        self.start_node(0)
        num_nodes_copy = self.num_nodes
        self.num_nodes = 1
        if self.is_wallet_compiled():
            self.import_deterministic_coinbase_privkeys()
        self.num_nodes = num_nodes_copy
        self.configure_pq_preparation()
        required_balance = MASTERNODE_COLLATERAL * self.mn_count + 1
        self.log.info("Generating %d coins" % required_balance)
        force_finish_mnsync(self.nodes[0])
        while self.nodes[0].getbalance() < required_balance:
            self.bump_mocktime(1)
            self.generatetoaddress(self.nodes[0], 10, self.nodes[0].getnewaddress())
        num_simple_nodes = self.num_nodes - self.mn_count - 1
        self.log.info("Creating and starting %s simple nodes", num_simple_nodes)
        for i in range(0, num_simple_nodes):
            self.create_simple_node()

        self.log.info("Activating DIP3")
        if not self.fast_dip3_enforcement:
            while self.nodes[0].getblockcount() < 500:
                self.generatetoaddress(self.nodes[0], 10, self.nodes[0].getnewaddress())
        self.sync_all()

        # create masternodes
        self.prepare_masternodes()
        self.activate_prepared_pq_masternodes()
        self.prepare_datadirs()
        self.start_masternodes()

        # non-masternodes where disconnected from the control node during prepare_datadirs,
        # let's reconnect them back to make sure they receive updates
        for i in range(0, num_simple_nodes):
            self.connect_nodes(i+1, 0)

        self.bump_mocktime(1)
        self.generate(self.nodes[0], 1)
        # Enable ChainLocks by default
        self.nodes[0].spork("SPORK_19_CHAINLOCKS_ENABLED", 0)
        # SYSCOIN: several PQ-authenticated peers can perform global SHRINCS
        # work concurrently on constrained CI hosts. Keep convergence bounded
        # without inheriting the ordinary short spork deadline.
        self.wait_for_sporks_same(timeout=600)
        self.bump_mocktime(1)

        mn_info = self.nodes[0].masternode_list("status")
        assert (len(mn_info) == self.mn_count)
        for status in mn_info.values():
            assert (status == 'ENABLED')

    def create_raw_tx(self, node_from, node_to, amount, min_inputs, max_inputs):
        assert (min_inputs <= max_inputs)
        # fill inputs
        inputs = []
        balances = node_from.listunspent()
        in_amount = 0.0
        last_amount = 0.0
        for tx in balances:
            if len(inputs) < min_inputs:
                input = {}
                input["txid"] = tx['txid']
                input['vout'] = tx['vout']
                in_amount += float(tx['amount'])
                inputs.append(input)
            elif in_amount > amount:
                break
            elif len(inputs) < max_inputs:
                input = {}
                input["txid"] = tx['txid']
                input['vout'] = tx['vout']
                in_amount += float(tx['amount'])
                inputs.append(input)
            else:
                input = {}
                input["txid"] = tx['txid']
                input['vout'] = tx['vout']
                in_amount -= last_amount
                in_amount += float(tx['amount'])
                inputs[-1] = input
            last_amount = float(tx['amount'])

        assert (len(inputs) >= min_inputs)
        assert (len(inputs) <= max_inputs)
        assert (in_amount >= amount)
        # fill outputs
        receiver_address = node_to.getnewaddress()
        change_address = node_from.getnewaddress()
        fee = 0.001
        outputs = {}
        outputs[receiver_address] = satoshi_round(amount)
        outputs[change_address] = satoshi_round(in_amount - amount - fee)
        rawtx = node_from.createrawtransaction(inputs, outputs)
        ret = node_from.signrawtransactionwithwallet(rawtx)
        decoded = node_from.decoderawtransaction(ret['hex'])
        ret = {**decoded, **ret}
        return ret

    def _throttled_bump_mocktime(self, throttle_key, *, step=1, nodes=None, min_interval=0.5):
        now = time.time()
        if not hasattr(self, "_mocktime_bump_last"):
            self._mocktime_bump_last = {}
        last = self._mocktime_bump_last.get(throttle_key, 0.0)
        if now - last >= min_interval:
            self.bump_mocktime(step, nodes=nodes)
            self._mocktime_bump_last[throttle_key] = now
            return True
        return False

    def wait_for_chainlocked_block(self, node, block_hash, expected=True, timeout=60):
        def check_chainlocked_block():
            try:
                self._throttled_bump_mocktime(f"wait_for_chainlocked_block:{node.index}", step=1)
                block = node.getblock(block_hash)
                return block["confirmations"] > 0 and block["chainlock"] is True
            except Exception:
                return False
        if wait_until_helper_internal(check_chainlocked_block, timeout=timeout) and not expected:
            raise AssertionError("waiting unexpectedly succeeded")

    def wait_for_chainlocked_block_all_nodes(self, block_hash, timeout=60):
        beforeTime = int(time.time())
        for node in self.nodes:
            self.wait_for_chainlocked_block(node, block_hash, timeout=timeout)
        afterTime = int(time.time())
        self.log.info("Chainlock found in {} seconds across {} nodes".format(int(afterTime - beforeTime), len(self.nodes)))

    def wait_for_sporks_same(self, timeout=30):
        def check_sporks_same():
            self._throttled_bump_mocktime("wait_for_sporks_same", step=1)
            sporks = self.nodes[0].spork('show')
            return all(node.spork('show') == sporks for node in self.nodes)
        self.wait_until(check_sporks_same, timeout=timeout)

    def sync_mempools_helper(self, nodes):
        try:
            self._throttled_bump_mocktime("sync_mempools_helper", step=1, nodes=nodes)
            self.sync_mempools(timeout=1, nodes=nodes)
        except:
            return False
        return True

    def sync_blocks_helper(self, nodes):
        try:
            self._throttled_bump_mocktime("sync_blocks_helper", step=1, nodes=nodes)
            self.sync_blocks(timeout=1, nodes=nodes)
        except:
            return False
        return True
 
    def sync_gov(self,  mode="all", nodes=None, wait=1, timeout=60):
        rpc_connections = nodes or self.nodes
        timeout = int(timeout * self.options.timeout_factor)
        stop_time = time.time() + timeout
        while time.time() <= stop_time:
            if mode == "all":
                if all([x.mnsync("status")["IsSynced"] for x in rpc_connections]):
                    return
            elif mode == "blockchain":
                if all([x.mnsync("status")["IsBlockchainSynced"] for x in rpc_connections]):
                    return
            time.sleep(wait)
        raise AssertionError("mnsync timed out after {}s".format(
            timeout
        ))

    def sync_mnsync_helper(self, nodes, mode="all"):
        try:
            self._throttled_bump_mocktime("sync_mnsync_helper", step=1, nodes=nodes)
            if mode == "all":
                return all(node.mnsync("status")["IsSynced"] for node in nodes)
            if mode == "blockchain":
                return all(node.mnsync("status")["IsBlockchainSynced"] for node in nodes)
        except:
            return False
        return False
    
    def sync_mnsync(self, nodes, mode="all", timeout=60):
        try:
            self.wait_until(
                lambda: self.sync_mnsync_helper(nodes=nodes, mode=mode),
                timeout=timeout,
            )
        except:
            return False
        return True  

    def sync_all_helper(self, nodes):
        try:
            self.wait_until(lambda: self.sync_mempools_helper(nodes=nodes))
            self.wait_until(lambda: self.sync_blocks_helper(nodes=nodes))
        except:
            return False
        return True

    def generate_block_helper(self, node, number, sync_fun, nodes=None):
        self.bump_mocktime(1, nodes=nodes)
        self.generate(node, number, sync_fun=sync_fun)
        return True

    def generate_helper(self, node, number, sync_fun=None, nodes=None):
        self.log.info('try generating blocks...')
        time.sleep(1)
        for i in range(number):
            self.wait_until(lambda: self.generate_block_helper(node, 1, sync_fun, nodes))

    def get_mninfo(self, proTxHash):
        for mn in self.mninfo:
            if mn.proTxHash == proTxHash:
                return mn
        return None

    def wait_for_mnauth(self, node, count, timeout=10):
        def test():
            pi = node.getpeerinfo()
            c = 0
            for p in pi:
                if "verified_proregtx_hash" in p and p["verified_proregtx_hash"] != "":
                    c += 1
            return c >= count
        wait_until_helper_internal(test, timeout=timeout)

# SYSCOIN END: deterministic-masternode and PQ functional framework.
