#!/usr/bin/env python3
# Copyright (c) 2019-2020 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
import secrets
import random
import time
from threading import Event, Thread
from io import BytesIO
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error, force_finish_mnsync
from test_framework.messages import (
    NEVM_DATA_EXPIRE_TIME,
    MAX_DATA_BLOBS,
    MAX_NEVM_DATA_BLOB,
    NEVM_DATA_SCALE_FACTOR,
    CNEVMBlock,
    CNEVMBlockConnectPair,
    CNEVMBlockDisconnect,
    deser_string,
    hash256,
    ser_compact_size,
    ser_string,
    uint256_from_str,
)

class NEVMDataTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(5, 4, [["-disablewallet=0","-walletrejectlongchains=0"]] * 5, fast_dip3_enforcement=True)
        # Framework setup mines without a paired engine. Its ordinary blocks
        # must stay below NEVM activation; run_test selects the first paired
        # height after setup has finished.
        for i in range(self.num_nodes):
            self.extra_args[i].append("-nevmstartheight=2147483647")

    def skip_test_if_missing_module(self):
        self.skip_if_no_py3_zmq()
        self.skip_if_no_syscoind_zmq()
        self.skip_if_no_wallet()

    def assert_no_pq_finality(self, nodes=None):
        # SYSCOIN: this five-node data fixture has only four registered
        # operators. The production PQ profile is fixed at 400 members, so it
        # must fail closed instead of manufacturing regtest ChainLocks.
        for node in nodes or self.nodes:
            assert_raises_rpc_error(
                -32603, "Unable to find any ChainLock",
                node.getbestchainlock)
            assert_raises_rpc_error(
                -32603, "Unable to find any chainlock",
                node.getchainlocks)

    def sync_without_finality(self, nodes=None, timeout=180):
        nodes = nodes or self.nodes
        self.wait_until(lambda: self.sync_blocks_helper(nodes), timeout=timeout)
        self.assert_no_pq_finality(nodes)

    def assert_blob_is_not_chainlocked(self, versionhash, nodes=None):
        # SYSCOIN: NEVM data remains queryable without falsely reporting PQ
        # finality when the fixed production roster cannot be formed.
        nodes = nodes or self.nodes
        self.assert_no_pq_finality(nodes)
        for node in nodes:
            assert_equal(
                node.getnevmblobdata(versionhash).get('chainlock', False),
                False)

    def assert_blob_block_membership(self, block_hash, expected_count):
        node = self.nodes[1]
        blob_txids = {
            node.getnevmblobdata(versionhash)['txid']
            for versionhash in self.blobVHs
        }
        # Mempool blobs and successive blocks can share an MTP. Identify
        # mined blobs by transaction membership, not by their timestamps.
        mined = blob_txids.intersection(node.getblock(block_hash)['tx'])
        assert_equal(len(mined), expected_count)
        return mined, blob_txids.intersection(node.getrawmempool())

    def nevm_data_max_size_blob(self):
        print('Testing for max size of a blob (2MB)')
        blobDataMax = secrets.token_hex(MAX_NEVM_DATA_BLOB)
        print('Creating large blob (2MB)...')
        vh = self.nodes[0].syscoincreatenevmblob(blobDataMax)['versionhash']
        self.wait_until(lambda: self.sync_mempools_helper(self.nodes))
        print('Generating block...')
        self.generate_helper(self.nodes[0], 5)
        self.sync_without_finality()
        print('Testing nodes to see if blob exists...')
        assert_equal(self.nodes[0].getnevmblobdata(vh, True)['data'], blobDataMax)
        assert_equal(self.nodes[1].getnevmblobdata(vh, True)['data'], blobDataMax)
        assert_equal(self.nodes[2].getnevmblobdata(vh, True)['data'], blobDataMax)
        assert_equal(self.nodes[3].getnevmblobdata(vh, True)['data'], blobDataMax)
        assert_equal(self.nodes[4].getnevmblobdata(vh, True)['data'], blobDataMax)
        vh = secrets.token_hex(32)
        print('Trying 2MB + 1 to ensure it cannot create blob...')
        blobDataMaxPlus = secrets.token_hex(MAX_NEVM_DATA_BLOB + 1)
        txBad = self.nodes[0].syscoincreatenevmblob(blobDataMaxPlus)['txid']
        assert_raises_rpc_error(-5, "No such mempool transaction", self.nodes[1].getrawtransaction, txid=txBad)
        print('Making 2MB * MAX_DATA_BLOBS+1...')
        self.blobVHs = []
        for i in range(0, 33):
            blobDataMax = secrets.token_hex(MAX_NEVM_DATA_BLOB)
            vh = self.nodes[0].syscoincreatenevmblob(blobDataMax)['versionhash']
            self.blobVHs.append(vh)
        self.wait_until(lambda: self.sync_mempools_helper(self.nodes))
        print('Generating block...')
        tip = self.generate(self.nodes[0], 1)[-1]
        rpc_details = self.nodes[0].getblock(tip, 2)
        print('Ensure fees will be properly calculated due to the block size being correctly calculated based on PoDA policy (100x factor of blob data)...')
        # Transaction hex excludes blob bytes. Account for the actual header,
        # inputs and witnesses instead of assuming a fixed wallet spend size.
        ordinary_size = (
            len(self.nodes[0].getblockheader(tip, False)) // 2
            + len(ser_compact_size(len(rpc_details['tx'])))
            + sum(len(tx['hex']) // 2 for tx in rpc_details['tx'])
        )
        assert_equal(
            rpc_details['size'],
            ordinary_size + MAX_DATA_BLOBS * int(MAX_NEVM_DATA_BLOB * NEVM_DATA_SCALE_FACTOR))
        self.wait_until(lambda: self.sync_blocks_helper(self.nodes))
        print('Testing nodes to see if MAX_DATA_BLOBS blobs exist at 2MB each in the tip...')
        first_mined, remaining = self.assert_blob_block_membership(tip, MAX_DATA_BLOBS)
        assert_equal(len(remaining), 1)
        assert_equal(first_mined.intersection(remaining), set())
        print('Generating next block...')
        tip = self.generate(self.nodes[0], 1)[-1]
        print('Testing nodes to see if MAX_DATA_BLOBS+1 blobs exist after the next block...')
        second_mined, remaining_after = self.assert_blob_block_membership(tip, 1)
        assert_equal(second_mined, remaining)
        assert_equal(remaining_after, set())
        assert_equal(len(first_mined.union(second_mined)), MAX_DATA_BLOBS + 1)
        self.generate(self.nodes[0], 3)
        self.wait_until(lambda: self.sync_blocks_helper(self.nodes))

    def nevm_data_block_max_blobs(self):
        print('Testing for max number of blobs in a block (32)')
        self.blobVHs = []
        print('Populate 2 * MAX_DATA_BLOBS blobs in mempool (64)')
        for i in range(0, MAX_DATA_BLOBS*2):
            vh = self.nodes[0].syscoincreatenevmblob(secrets.token_hex(55))['versionhash']
            self.blobVHs.append(vh)
        self.wait_until(lambda: self.sync_mempools_helper(self.nodes))
        print('Generating block...')
        self.generate_helper(self.nodes[0], 1)
        tip = self.nodes[0].getbestblockhash()
        print('Testing nodes to see if only MAX_DATA_BLOBS blobs exist...')
        first_mined, remaining = self.assert_blob_block_membership(tip, MAX_DATA_BLOBS)
        assert_equal(len(remaining), MAX_DATA_BLOBS)
        assert_equal(first_mined.intersection(remaining), set())
        # mine the rest of the blobs
        print('Generating next block...')
        self.generate_helper(self.nodes[0], 1)
        tip = self.nodes[0].getbestblockhash()
        print('Testing nodes to see if MAX_DATA_BLOBS*2 blobs exist...')
        second_mined, remaining_after = self.assert_blob_block_membership(tip, MAX_DATA_BLOBS)
        assert_equal(second_mined, remaining)
        assert_equal(remaining_after, set())
        assert_equal(len(first_mined.union(second_mined)), MAX_DATA_BLOBS * 2)
        self.generate_helper(self.nodes[0], 3)
        self.sync_without_finality()

    def bump_until_mtp_exceeds(self, expiry_timestamp):
        node = self.nodes[0]
        mtp = node.getblockheader(node.getbestblockhash())["mediantime"]
        if mtp <= expiry_timestamp:
            self.bump_mocktime(max(0, expiry_timestamp + 1 - self.mocktime))
            for node_to_sync in self.nodes:
                force_finish_mnsync(node_to_sync)
            # Six newer timestamps move the median of the last eleven blocks
            # past expiry. Read the resulting tip, not the pre-mining tip.
            self.generate(node, 6)
            self.sync_without_finality()
            mtp = node.getblockheader(node.getbestblockhash())["mediantime"]
        assert_greater_than(mtp, expiry_timestamp)

    def basic_nevm_data(self):
        print('Testing relay in mempool and compact blocks around blobs')
        # test relay with block
        print('Stop node 4 which will be used later to resync blobs to test relay from scratch')
        self.stop_node(4)
        print('Creating a few blobs across nodes...')
        startblockhash = self.nodes[0].getbestblockhash()
        self.nodes[0].syscoincreatenevmblob(secrets.token_hex(55))
        node = self.nodes[1]
        payload = secrets.token_hex(55)
        assert_raises_rpc_error(-4, "no matching transaction", node.syscoinpreparenevmblob, payload, True)
        prepared = node.syscoinpreparenevmblob(payload, False)
        assert prepared["txid"] not in node.getrawmempool()
        assert_raises_rpc_error(-8, "identity", node.syscoinrelaynevmblob, prepared["hex"], "00" * 32, payload)
        assert_raises_rpc_error(-8, "does not commit", node.syscoinrelaynevmblob, prepared["hex"], prepared["txid"], payload + "01")
        for _ in range(2):
            assert_equal(node.syscoinrelaynevmblob(prepared["hex"], prepared["txid"], payload), prepared["txid"])
        legacy_payload = secrets.token_hex(55)
        legacy = node.syscoincreatenevmblob(legacy_payload, False, "blake2s")
        assert_equal(node.syscoinpreparenevmblob(legacy_payload, True)["txid"], legacy["txid"])
        txidData = secrets.token_hex(55)
        txid = self.nodes[1].syscoincreatenevmblob(txidData)['txid']
        txid1Data = secrets.token_hex(55)
        txid1 = self.nodes[0].syscoincreatenevmblob(txid1Data)['txid']
        vhData = secrets.token_hex(55)
        res = self.nodes[3].syscoincreatenevmblob(vhData)
        vh = res['versionhash']
        vhTxid = res['txid']
        self.nodes[3].syscoincreatenevmblob(secrets.token_hex(55))
        print('Checking for duplicate versionhash...')
        assert vhTxid != self.nodes[3].syscoincreaterawnevmblob(vh, vhData)['txid']
        self.wait_until(lambda: self.sync_mempools_helper(self.nodes[0:4]))
        self.nodes[3].syscoincreatenevmblob(secrets.token_hex(55))['txid']
        print('Generating blocks without waiting for mempools to sync...')
        # Mine on ZMQ-enabled node to avoid NEVM-data validation divergence.
        self.generate_helper(self.nodes[0], 5, sync_fun=self.no_op, nodes=self.nodes[0:4])
        self.wait_until(lambda: self.sync_blocks_helper(self.nodes[0:4]))
        self.generate_helper(self.nodes[0], 5, sync_fun=self.no_op, nodes=self.nodes[0:4])
        print('Check for consistency...')
        self.nodes[3].syscoincreatenevmblob(secrets.token_hex(55))
        self.wait_until(lambda: self.sync_mempools_helper(self.nodes[0:4]))
        self.nodes[3].syscoincreatenevmblob(secrets.token_hex(55))
        self.wait_until(lambda: self.sync_mempools_helper(self.nodes[0:4]))
        prepared_receipt = self.nodes[0].getnevmblobdata(prepared["versionhash"], True)
        assert_equal(prepared_receipt["txid"], prepared["txid"])
        assert_equal(prepared_receipt["data"], payload)
        assert_equal(self.nodes[0].getnevmblobdata(txid, True)['data'], txidData)
        assert_equal(self.nodes[1].getnevmblobdata(vh, True)['data'], vhData)
        assert_equal(self.nodes[1].getnevmblobdata(txid, True)['data'], txidData)
        # Give the renewed blob a distinct retention window. A few seconds
        # between inclusions can be consumed by mining and synchronization
        # during the original blobs' expiry and reorg checks below.
        renewal_time_gap = NEVM_DATA_EXPIRE_TIME // 2
        renewal_timestamp = self.nodes[0].getnevmblobdata(txid1)['mtp'] + renewal_time_gap
        self.bump_mocktime(max(0, renewal_timestamp - self.mocktime), nodes=self.nodes[0:4])
        for node in self.nodes[0:4]:
            force_finish_mnsync(node)
        self.generate(self.nodes[0], 6, sync_fun=self.no_op)
        self.wait_until(lambda: self.sync_blocks_helper(self.nodes[0:4]))
        # test relay before block creation
        print('Create more blobs...')
        self.nodes[0].syscoincreatenevmblob(secrets.token_hex(55))
        self.nodes[0].syscoincreatenevmblob(secrets.token_hex(55))
        self.nodes[0].syscoincreatenevmblob(secrets.token_hex(55))
        self.nodes[0].syscoincreatenevmblob(secrets.token_hex(55))
        self.nodes[0].syscoincreatenevmblob(secrets.token_hex(55))
        data = secrets.token_hex(55)
        self.nodes[0].syscoincreatenevmblob(data)
        self.nodes[0].syscoincreatenevmblob(vhData, True)
        self.nodes[0].syscoincreatenevmblob(data, True)
        self.nodes[0].syscoincreatenevmblob(data, True)
        self.nodes[0].syscoincreatenevmblob(data, True)
        for i in range(0, 33):
            blobDataMax = secrets.token_hex(MAX_NEVM_DATA_BLOB)
            self.nodes[0].syscoincreatenevmblob(blobDataMax)
        print('Generating blocks after waiting for mempools to sync...')
        self.wait_until(lambda: self.sync_mempools_helper(self.nodes[0:4]))
        self.generate_helper(self.nodes[0], 5, sync_fun=self.no_op, nodes=self.nodes[0:4])
        self.wait_until(lambda: self.sync_blocks_helper(self.nodes[0:4]))
        print('Test reindex...')
        self.restart_node(1, extra_args=["-mocktime=" + str(self.mocktime), '-reindex', *self.extra_args[1]])
        force_finish_mnsync(self.nodes[1])
        for i in range(len(self.nodes[0:4])):
            if i != 1:
                self.connect_nodes(i, 1, wait_for_connect=False)
                self.connect_nodes(1, i, wait_for_connect=False)
        self.generate_helper(self.nodes[0], 5, sync_fun=self.no_op, nodes=self.nodes[0:4])
        self.wait_until(lambda: self.sync_blocks_helper(self.nodes[0:4]))
        assert_equal(self.nodes[1].getnevmblobdata(txid, True)['data'], txidData)
        assert_equal(self.nodes[1].getnevmblobdata(vh, True)['data'], vhData)
        assert_equal(self.nodes[1].getnevmblobdata(txid1, True)['data'], txid1Data)
        mtp = self.nodes[1].getnevmblobdata(txid1)['mtp']
        assert_greater_than(
            self.nodes[1].getnevmblobdata(vh)['mtp'],
            mtp + renewal_time_gap - 1)
        print('Start node 4...')
        self.start_node(4, extra_args=["-mocktime=" + str(self.mocktime), *self.extra_args[4]])
        force_finish_mnsync(self.nodes[4])
        for i in range(len(self.nodes)):
            if i != 4:
                self.connect_nodes(i, 4, wait_for_connect=False)
                self.connect_nodes(4, i, wait_for_connect=False)
        self.wait_until(lambda: self.sync_blocks_helper(self.nodes))
        assert_equal(self.nodes[4].getnevmblobdata(txid, True)['data'], txidData)
        assert_equal(self.nodes[4].getnevmblobdata(vh, True)['data'], vhData)
        assert_equal(self.nodes[4].getnevmblobdata(txid1, True)['data'], txid1Data)
        # SYSCOIN: reindex and offline catch-up must not synthesize finality
        # from this deliberately undersized operator set.
        self.generate_helper(self.nodes[0], 5)
        self.sync_without_finality()
        self.assert_blob_is_not_chainlocked(vh)
        print('Test blob expiry...')
        expiry_timestamp = (mtp + NEVM_DATA_EXPIRE_TIME)
        bump_to_expiry = expiry_timestamp - self.mocktime
        self.bump_mocktime(bump_to_expiry-1) # right before expiry
        for i in range(len(self.nodes)):
            force_finish_mnsync(self.nodes[i])
        self.generate(self.nodes[0], 5)
        self.sync_without_finality()
        assert_equal(self.nodes[3].getnevmblobdata(txid, True)['data'], txidData)
        assert_equal(self.nodes[2].getnevmblobdata(vh, True)['data'], vhData)
        assert_equal(self.nodes[3].getnevmblobdata(txid1, True)['data'], txid1Data)
        self.bump_mocktime(3) # push median time over expiry
        for i in range(len(self.nodes)):
            force_finish_mnsync(self.nodes[i])
        self.generate(self.nodes[0], 10)
        self.sync_without_finality()
        self.bump_until_mtp_exceeds(expiry_timestamp)
        assert_raises_rpc_error(-32602, 'Could not find blob information for versionhash', self.nodes[0].getnevmblobdata, txid)
        assert_raises_rpc_error(-32602, 'Could not find blob information for versionhash', self.nodes[0].getnevmblobdata, txid1)
        assert_raises_rpc_error(-32602, 'Could not find blob information for versionhash', self.nodes[4].getnevmblobdata, txid)
        assert_raises_rpc_error(-32602, 'Could not find blob information for versionhash', self.nodes[2].getnevmblobdata, txid1)
        assert_raises_rpc_error(-32602, 'Could not find blob information for versionhash', self.nodes[1].getnevmblobdata, txid1)
        # vh got recreated so its MTP was updated to a later time
        assert_equal(self.nodes[2].getnevmblobdata(vh, True)['data'], vhData)
        assert_equal(self.nodes[3].getnevmblobdata(vh, True)['data'], vhData)
        nowblockhash = self.nodes[0].getbestblockhash()
        print('Checking NEVM data reorg without fabricated PQ finality')
        print('Invalidating back to the original blockhash {}'.format(startblockhash))
        fences_before = len(self._zmq_durable_pair_events)
        self.nodes[0].invalidateblock(startblockhash)
        assert_greater_than(len(self._zmq_durable_pair_events), fences_before)
        rollback_count = self.nodes[0].getblockcount() - self._nevm_start_height + 1
        rollback_hash = int(self.nodes[0].getbestblockhash(), 16) if rollback_count else 0
        assert_equal(self._zmq_durable_pair_events[-1], (rollback_count, rollback_hash))
        assert_equal(self._zmq_durable_syshashes, self._zmq_applied_syshashes)
        print('Reconsidering block')
        self.nodes[0].reconsiderblock(startblockhash)
        assert_equal(self.nodes[0].getbestblockhash(), nowblockhash)
        assert_equal(self.nodes[2].getnevmblobdata(vh, True)['data'], vhData)
        assert_equal(self.nodes[3].getnevmblobdata(vh, True)['data'], vhData)
        assert_raises_rpc_error(-32602, 'Could not find blob information for versionhash', self.nodes[0].getnevmblobdata, txid)
        assert_raises_rpc_error(-32602, 'Could not find blob information for versionhash', self.nodes[0].getnevmblobdata, txid1)
        # Reconsideration restores Core's tip before the execution scheduler
        # has verified the restored pair and reopened mining.
        def mining_ready():
            try:
                template = self.nodes[0].getblocktemplate({"rules": ["segwit"]})
            except JSONRPCException as error:
                if error.error["code"] == -10 and "execution recovery" in error.error["message"]:
                    return False
                raise
            assert_equal(template["previousblockhash"], nowblockhash)
            return True

        self.wait_until(mining_ready)
        self.generate_helper(self.nodes[0], 5)
        self.sync_without_finality()
        assert_raises_rpc_error(-32602, 'Could not find blob information for versionhash', self.nodes[0].getnevmblobdata, txid)
        assert_equal(self.nodes[0].getnevmblobdata(vh, True)['data'], vhData)
        assert_raises_rpc_error(-32602, 'Could not find blob information for versionhash', self.nodes[0].getnevmblobdata, txid1)
        print('Checking for invalid versionhash...')
        assert_raises_rpc_error(-32602, "Invalid version hash length", self.nodes[3].syscoincreaterawnevmblob, secrets.token_hex(55), secrets.token_hex(55))
        print('Expire updated blob...')
        mtp = self.nodes[0].getnevmblobdata(vh)['mtp']
        expiry_timestamp = (mtp + NEVM_DATA_EXPIRE_TIME)
        self.bump_until_mtp_exceeds(expiry_timestamp)
        for i in range(len(self.nodes)):
            force_finish_mnsync(self.nodes[i])
        self.generate(self.nodes[0], 5)
        self.sync_without_finality()
        assert_raises_rpc_error(-32602, 'Could not find blob information for versionhash', self.nodes[0].getnevmblobdata, vh)
        assert_raises_rpc_error(-32602, 'Could not find blob information for versionhash', self.nodes[0].getnevmblobdata, txid)
        assert_raises_rpc_error(-32602, 'Could not find blob information for versionhash', self.nodes[0].getnevmblobdata, txid1)

    def _start_nevm_zmq_responder(self):
        import zmq

        self._zmq_running = True
        self._zmq_connect_count = 0
        self._zmq_connect_events = []
        # Setup blocks are below activation and have no NEVM commitments.
        # Only real connection notifications establish this engine's prefix.
        self._zmq_applied_syshashes = []
        self._zmq_durable_syshashes = []
        self._zmq_durable_pair_events = []
        self._zmq_ctx = zmq.Context()
        self._zmq_ready = Event()
        self._zmq_error = None

        def _loop():
            sock = None
            try:
                # ZeroMQ sockets are thread-affine. Create, use, and close the
                # REP socket in this worker instead of crossing thread bounds.
                sock = self._zmq_ctx.socket(zmq.REP)
                sock.setsockopt(zmq.RCVTIMEO, 1000)
                sock.setsockopt(zmq.SNDTIMEO, 1000)
                sock.bind("tcp://127.0.0.1:29555")
                self._zmq_ready.set()
                while self._zmq_running:
                    try:
                        parts = sock.recv_multipart()
                    except zmq.Again:
                        continue
                    if not parts:
                        continue
                    topic = parts[0]
                    if topic == b"nevmcomms":
                        response = b"ack"
                        command = deser_string(BytesIO(parts[1]))
                        if parts[1] == ser_string(b"connect-pair-v1"):
                            response = b"connect-pair-v1"
                        elif parts[1] == ser_string(b"flush"):
                            # This mock applies every accepted connect inline.
                            response = b"flushed"
                        elif command.startswith(b"durable-pair-v1:"):
                            count = len(self._zmq_applied_syshashes)
                            tip = self._zmq_applied_syshashes[-1] if count else 0
                            expected = f"durable-pair-v1:{count}:{tip:064x}".encode()
                            if command != expected:
                                response = b"error:mock-durable-pair-mismatch"
                            else:
                                self._zmq_durable_syshashes = self._zmq_applied_syshashes[:]
                                self._zmq_durable_pair_events.append((count, tip))
                                response = command
                        sock.send_multipart([b"nevmcomms", response])
                    elif topic == b"nevmblock":
                        h = hash256(str(random.randint(-0x80000000, 0x7FFFFFFF)).encode())
                        u = uint256_from_str(h)
                        nevm_block = CNEVMBlock()
                        nevm_block.nBlockHash = u
                        nevm_block.nTxRoot = u
                        nevm_block.nReceiptRoot = u
                        nevm_block.vchNEVMBlockData = b"nevmblock"
                        sock.send_multipart([b"nevmblock", nevm_block.serialize()])
                    elif topic == b"nevmblockinfo":
                        # Never call Core while it may be waiting for this
                        # response with cs_main held.
                        applied_tip = self._zmq_applied_syshashes[-1] if self._zmq_applied_syshashes else 0
                        sock.send_multipart(
                            [
                                b"nevmblockinfo",
                                str(len(self._zmq_applied_syshashes)).encode(),
                                f"{applied_tip:064x}".encode(),
                            ]
                        )
                    elif topic == b"nevmconnectpair":
                        self._zmq_connect_count += 1
                        nevm_connect = CNEVMBlockConnectPair()
                        nevm_connect.deserialize(BytesIO(parts[1]))
                        self._zmq_connect_events.append((nevm_connect.sysblockhash, nevm_connect.btcprevhash))
                        if nevm_connect.sysblockhash != 0:
                            exact_retry = self._zmq_applied_syshashes and self._zmq_applied_syshashes[-1] == nevm_connect.sysblockhash
                            if not exact_retry:
                                self._zmq_applied_syshashes.append(nevm_connect.sysblockhash)
                        sock.send_multipart([b"nevmconnectpair", b"connected"])
                    elif topic == b"nevmdisconnect":
                        nevm_disconnect = CNEVMBlockDisconnect()
                        nevm_disconnect.deserialize(BytesIO(parts[1]))
                        assert self._zmq_applied_syshashes
                        assert_equal(self._zmq_applied_syshashes[-1], nevm_disconnect.sysblockhash)
                        self._zmq_applied_syshashes.pop()
                        sock.send_multipart([b"nevmdisconnect", b"disconnected"])
                    else:
                        sock.send_multipart([topic, b"ack"])
            except Exception as e:
                self._zmq_error = e
                self._zmq_ready.set()
            finally:
                if sock is not None:
                    sock.close(linger=0)

        self._zmq_thread = Thread(target=_loop, daemon=True)
        self._zmq_thread.start()
        if not self._zmq_ready.wait(timeout=10):
            self._zmq_running = False
            raise RuntimeError("Timed out starting the NEVM ZMQ responder")
        if self._zmq_error is not None:
            self._zmq_thread.join(timeout=5)
            self._zmq_ctx.destroy(linger=0)
            raise RuntimeError("Failed to start the NEVM ZMQ responder") from self._zmq_error

    def _stop_nevm_zmq_responder(self):
        self._zmq_running = False
        if hasattr(self, "_zmq_thread"):
            self._zmq_thread.join(timeout=5)
            if self._zmq_thread.is_alive():
                raise RuntimeError("Timed out stopping the NEVM ZMQ responder")
        if hasattr(self, "_zmq_ctx"):
            self._zmq_ctx.destroy(linger=0)
        if self._zmq_error is not None:
            raise RuntimeError("NEVM ZMQ responder failed") from self._zmq_error

    def run_test(self):
        setup_height = self.nodes[0].getblockcount()
        for node in self.nodes:
            assert_equal(node.getblockcount(), setup_height)
        self._nevm_start_height = setup_height + 1
        for i in range(self.num_nodes):
            self.extra_args[i] = [arg for arg in self.extra_args[i] if not arg.startswith("-nevmstartheight=")]
            self.extra_args[i].append(f"-nevmstartheight={self._nevm_start_height}")
        self._start_nevm_zmq_responder()
        try:
            # Enable ZMQ NEVM publisher only after responder is up to avoid
            # startup-time RPC stalls in framework setup_network mining.
            self.extra_args[0].append("-zmqpubnevm=tcp://127.0.0.1:29555")
            self.extra_args[0].append("-debug=zmq")
            # Every validator and later reindex/restart must use the same
            # activation height, with no uncommitted setup carrier above it.
            self.stop_nodes()
            self.start_nodes(self.extra_args)
            self.nodes[1].createwallet("")
            self.nodes[2].createwallet("")
            self.nodes[3].createwallet("")
            for i in range(len(self.nodes)):
                force_finish_mnsync(self.nodes[i])
            for i in range(0, len(self.nodes)):
                for j in range(i, len(self.nodes)):
                    self.connect_nodes(i, j, wait_for_connect=False)
            self.generate_helper(self.nodes[0], 10)
            self.sync_blocks(self.nodes, timeout=60)
            assert_equal(len(self._zmq_applied_syshashes), 10)
            assert_equal(self._zmq_applied_syshashes[-1], int(self.nodes[0].getbestblockhash(), 16))
            assert_equal(self._zmq_durable_pair_events, [])
            self.nodes[0].spork("SPORK_19_CHAINLOCKS_ENABLED", 0)
            self.wait_for_sporks_same()

            # SYSCOIN: legacy DKG formation was removed. Four operators are
            # intentionally insufficient for the fixed 400/267 PQ profile.
            self.log.info("Checking that the undersized fixture fails closed")
            self.generate_helper(self.nodes[0], 5)
            self.sync_without_finality()
            # Keep mining on ZMQ-enabled node so NEVM data output is produced deterministically.
            self.generate_helper(self.nodes[0], 5)
            self.wait_until(lambda: self.sync_blocks_helper(self.nodes))
            self.nodes[0].sendtoaddress(self.nodes[1].getnewaddress(), 1)
            self.nodes[0].sendtoaddress(self.nodes[2].getnewaddress(), 1)
            self.nodes[0].sendtoaddress(self.nodes[3].getnewaddress(), 1)
            self.generate_helper(self.nodes[0], 5)
            self.wait_until(lambda: self.sync_blocks_helper(self.nodes))
            # PQ setup can take longer in wall time than mocktime advances.
            # Catch up so peer inventory timers created during startup are due
            # before this test starts measuring transaction relay.
            self.bump_mocktime(max(1, int(time.time()) - self.mocktime + 1))
            self.nevm_data_max_size_blob()
            self.nevm_data_block_max_blobs()
            self.basic_nevm_data()
        finally:
            self._stop_nevm_zmq_responder()


if __name__ == '__main__':
    NEVMDataTest().main()
