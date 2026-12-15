#!/usr/bin/env python3
# Copyright (c) 2010 ArtForz -- public domain half-a-node
# Copyright (c) 2012 Jeff Garzik
# Copyright (c) 2010-2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Syscoin test framework primitive and message structures

CBlock, CTransaction, CBlockHeader, CTxIn, CTxOut, etc....:
    data structures that should map to corresponding structures in
    syscoin/primitives

msg_block, msg_tx, msg_headers, etc.:
    data structures that represent network messages

ser_*, deser_*: functions that handle serialization/deserialization.

Classes use __slots__ to ensure extraneous attributes aren't accidentally added
by tests, compromising their intended effect.
"""
from base64 import b32decode, b32encode
import copy
import hashlib
from io import BytesIO
import math
import random
import socket
import struct
import time
import unittest
from unittest.mock import patch

from test_framework.siphash import siphash256
from test_framework.util import assert_equal
# SYSCOIN
MAX_LOCATOR_SZ = 101
MAX_BLOCK_WEIGHT = 4000000
MAX_BLOOM_FILTER_SIZE = 36000
MAX_BLOOM_HASH_FUNCS = 50
SYSCOIN_TX_VERSION_NEVM_DATA_SHA3 = 137
MAX_NEVM_DATA_BLOB = 2097152
MAX_DATA_BLOBS = 32
NEVM_DATA_SCALE_FACTOR = 0.01
MAX_NEVM_BLOCK_SIZE = (32 * 1024 * 1024)
MAX_BLOCK_SERIALIZED_SIZE = MAX_BLOCK_WEIGHT + MAX_NEVM_BLOCK_SIZE
WITNESS_SCALE_FACTOR = 4
MAX_NEVM_DATA_BLOCK = MAX_NEVM_DATA_BLOB * MAX_DATA_BLOBS
NEVM_DATA_EXPIRE_TIME = 21600
COIN = 100000000  # 1 sys in satoshis
MAX_MONEY = 1000000000000000000 - 1

MAX_BIP125_RBF_SEQUENCE = 0xfffffffd  # Sequence number that is rbf-opt-in (BIP 125) and csv-opt-out (BIP 68)
# SYSCOIN
MAX_PROTOCOL_MESSAGE_LENGTH = 100 * 1024 * 1024  # Maximum length of incoming protocol messages
SEQUENCE_FINAL = 0xffffffff  # Sequence number that disables nLockTime if set for every input of a tx
MAX_HEADERS_RESULTS = 2000  # Number of headers sent in one getheaders result
MAX_INV_SIZE = 50000  # Maximum number of entries in an 'inv' protocol message

NODE_NETWORK = (1 << 0)
NODE_BLOOM = (1 << 2)
NODE_WITNESS = (1 << 3)
NODE_COMPACT_FILTERS = (1 << 6)
NODE_NETWORK_LIMITED = (1 << 10)
NODE_P2P_V2 = (1 << 11)

MSG_TX = 1
MSG_BLOCK = 2
MSG_FILTERED_BLOCK = 3
MSG_CMPCT_BLOCK = 4
MSG_WTX = 5
MSG_WITNESS_FLAG = 1 << 30
MSG_TYPE_MASK = 0xffffffff >> 2
MSG_WITNESS_TX = MSG_TX | MSG_WITNESS_FLAG

# SYSCOIN
MSG_SPORK = 11
MSG_GOVERNANCE_OBJECT = 12
MSG_GOVERNANCE_OBJECT_VOTE = 13
MSG_CLSIG = 20
MSG_PQPOSECERT = 22
MSG_WITNESS_BLOCK_NO_PODA = 23 | MSG_WITNESS_FLAG
PQ_MNAUTH_PROTO_VERSION = 70018
VERSION_NEVM = (1 << 7)
# Constants for the auxpow block version.
VERSION_AUXPOW = (1 << 8)
VERSION_START_BIT = 16
VERSION_CHAIN_START = (1 << VERSION_START_BIT)
VERSIONAUXPOW_TOP_MASK = (1 << 28) + (1 << 29) + (1 << 30)
CHAIN_ID = 16

FILTER_TYPE_BASIC = 0

WITNESS_SCALE_FACTOR = 4

DEFAULT_ANCESTOR_LIMIT = 25    # default max number of in-mempool ancestors
DEFAULT_DESCENDANT_LIMIT = 25  # default max number of in-mempool descendants

# Default setting for -datacarriersize. 80 bytes of data, +1 for OP_RETURN, +2 for the pushdata opcodes.
MAX_OP_RETURN_RELAY = 83

DEFAULT_MEMPOOL_EXPIRY_HOURS = 336  # hours

def sha256(s):
    return hashlib.sha256(s).digest()


def sha3(s):
    return hashlib.sha3_256(s).digest()


def hash256(s):
    return sha256(sha256(s))


def ser_compact_size(l):
    r = b""
    if l < 253:
        r = struct.pack("B", l)
    elif l < 0x10000:
        r = struct.pack("<BH", 253, l)
    elif l < 0x100000000:
        r = struct.pack("<BI", 254, l)
    else:
        r = struct.pack("<BQ", 255, l)
    return r


def deser_compact_size(f):
    nit = struct.unpack("<B", f.read(1))[0]
    if nit == 253:
        nit = struct.unpack("<H", f.read(2))[0]
    elif nit == 254:
        nit = struct.unpack("<I", f.read(4))[0]
    elif nit == 255:
        nit = struct.unpack("<Q", f.read(8))[0]
    return nit


def deser_string(f):
    nit = deser_compact_size(f)
    return f.read(nit)


def ser_string(s):
    return ser_compact_size(len(s)) + s


def deser_uint256(f):
    return int.from_bytes(f.read(32), 'little')


def ser_uint256(u):
    return u.to_bytes(32, 'little')


def uint256_from_str(s):
    return int.from_bytes(s[:32], 'little')


def uint256_from_compact(c):
    nbytes = (c >> 24) & 0xFF
    v = (c & 0xFFFFFF) << (8 * (nbytes - 3))
    return v


# deser_function_name: Allow for an alternate deserialization function on the
# entries in the vector.
def deser_vector(f, c, deser_function_name=None):
    nit = deser_compact_size(f)
    r = []
    for _ in range(nit):
        t = c()
        if deser_function_name:
            getattr(t, deser_function_name)(f)
        else:
            t.deserialize(f)
        r.append(t)
    return r


# ser_function_name: Allow for an alternate serialization function on the
# entries in the vector (we use this for serializing the vector of transactions
# for a witness block).
def ser_vector(l, ser_function_name=None):
    r = ser_compact_size(len(l))
    for i in l:
        if ser_function_name:
            r += getattr(i, ser_function_name)()
        else:
            r += i.serialize()
    return r


def deser_uint256_vector(f):
    nit = deser_compact_size(f)
    r = []
    for _ in range(nit):
        t = deser_uint256(f)
        r.append(t)
    return r


def ser_uint256_vector(l):
    r = ser_compact_size(len(l))
    for i in l:
        r += ser_uint256(i)
    return r


def deser_string_vector(f):
    nit = deser_compact_size(f)
    r = []
    for _ in range(nit):
        t = deser_string(f)
        r.append(t)
    return r


def ser_string_vector(l):
    r = ser_compact_size(len(l))
    for sv in l:
        r += ser_string(sv)
    return r

# SYSCOIN
def deser_dyn_bitset(f, bytes_based):
    if bytes_based:
        nb = deser_compact_size(f)
        n = nb * 8
    else:
        n = deser_compact_size(f)
        nb = int((n + 7) / 8)
    b = f.read(nb)
    r = []
    for i in range(n):
        r.append((b[int(i / 8)] & (1 << (i % 8))) != 0)
    return r


def ser_dyn_bitset(l, bytes_based):
    n = len(l)
    nb = int((n + 7) / 8)
    r = [0] * nb
    for i in range(n):
        r[int(i / 8)] |= (1 if l[i] else 0) << (i % 8)
    if bytes_based:
        r = ser_compact_size(nb) + bytes(r)
    else:
        r = ser_compact_size(n) + bytes(r)
    return r

def from_hex(obj, hex_string):
    """Deserialize from a hex string representation (e.g. from RPC)

    Note that there is no complementary helper like e.g. `to_hex` for the
    inverse operation. To serialize a message object to a hex string, simply
    use obj.serialize().hex()"""
    obj.deserialize(BytesIO(bytes.fromhex(hex_string)))
    return obj


def tx_from_hex(hex_string):
    """Deserialize from hex string to a transaction object"""
    return from_hex(CTransaction(), hex_string)

# like from_hex, but without the hex part
def from_binary(cls, stream):
    """deserialize a binary stream (or bytes object) into an object"""
    # handle bytes object by turning it into a stream
    was_bytes = isinstance(stream, bytes)
    if was_bytes:
        stream = BytesIO(stream)
    obj = cls()
    obj.deserialize(stream)
    if was_bytes:
        assert len(stream.read()) == 0
    return obj

# Objects that map to syscoind objects, which can be serialized/deserialized
# SYSCOIN

class CNEVMAddressEntry:
    def __init__(self):
        self.address = None
        self.collateralHeight = None

    def deserialize(self, f):
        self.address = deser_string(f)
        self.collateralHeight = struct.unpack("<I", f.read(4))[0]

    def serialize(self):
        return ser_string(self.address) + struct.pack("<I", self.collateralHeight)

    def __repr__(self):
        return "CNEVMAddressEntry(address=%s, collateralHeight=%d)" % (self.address.hex(), self.collateralHeight)

class CNEVMAddressUpdateEntry:
    def __init__(self):
        self.oldAddress = None
        self.newAddress = None
        self.collateralHeight = None

    def deserialize(self, f):
        self.oldAddress = deser_string(f)
        self.newAddress = deser_string(f)
        self.collateralHeight = struct.unpack("<I", f.read(4))[0]
        
    def serialize(self):
        return (ser_string(self.oldAddress) + ser_string(self.newAddress) +
                struct.pack("<I", self.collateralHeight))

    def __repr__(self):
        return "CNEVMAddressUpdateEntry(oldAddress=%s, newAddress=%s, collateralHeight=%d)" % (self.oldAddress.hex(), self.newAddress.hex(), self.collateralHeight)

class CNEVMRemoveEntry:
    def __init__(self):
        self.address = None

    def deserialize(self, f):
        self.address = deser_string(f)
        
    def serialize(self):
        return ser_string(self.address)

    def __repr__(self):
        return "CNEVMRemoveEntry(address=%s)" % (self.address.hex())
          
class CDeterministicMNListNEVMAddressDiff:
    __slots__ = ("addedMNNEVM", "updatedMNNEVM", "removedMNNEVM")

    def __init__(self):
        self.addedMNNEVM = []
        self.updatedMNNEVM = []
        self.removedMNNEVM = []

    def deserialize(self, f):
        # Deserialize addedMNNEVM as a list of (address, collateralHeight)
        self.addedMNNEVM = deser_vector(f, CNEVMAddressEntry)

        # Deserialize updatedMNNEVM as a list of (oldAddress, newAddress)
        self.updatedMNNEVM = deser_vector(f, CNEVMAddressUpdateEntry)

        # Deserialize removedMNNEVM as a list of addresses
        self.removedMNNEVM = deser_vector(f, CNEVMRemoveEntry)

    def serialize(self):
        return (ser_vector(self.addedMNNEVM) + ser_vector(self.updatedMNNEVM) +
                ser_vector(self.removedMNNEVM))

    def __repr__(self):
        return "CDeterministicMNListNEVMAddressDiff(addedMNNEVM=%s, updatedMNNEVM=%s, removedMNNEVM=%s)" % (
            repr(self.addedMNNEVM), repr(self.updatedMNNEVM), repr(self.removedMNNEVM)
        )

class NEVMDataVec:
    def __init__(self):
        self.data = []

    def deserialize(self, f):
        self.data = deser_string_vector(f)

    def serialize(self):
        return ser_string_vector(self.data)

    def __repr__(self):
        return "NEVMDataVec(data=%s)" % repr(self.data)

class CNEVMHeader:
    __slots__ = ("nBlockHash", "nTxRoot", "nReceiptRoot")

    def __init__(self):
        self.nBlockHash = 0
        self.nTxRoot = 0
        self.nReceiptRoot = 0

    def deserialize(self, f):
        self.nBlockHash = deser_uint256(f)
        self.nTxRoot = deser_uint256(f)
        self.nReceiptRoot = deser_uint256(f)

    def serialize(self):
        r = b""
        r += ser_uint256(self.nBlockHash)
        r += ser_uint256(self.nTxRoot)
        r += ser_uint256(self.nReceiptRoot)
        return r

    def set_null(self):
        self.nBlockHash = 0
        self.nTxRoot = 0
        self.nReceiptRoot = 0

    def __repr__(self):
        return "CNEVMHeader(nBlockHash=%064x, nTxRoot=%064x, nReceiptRoot=%064x)" % (
            self.nBlockHash, self.nTxRoot, self.nReceiptRoot)

class CNEVMBlock(CNEVMHeader):
    __slots__ = ("vchNEVMBlockData",)

    def __init__(self):
        super().__init__()
        self.vchNEVMBlockData = b""

    def deserialize(self, f):
        super().deserialize(f)
        self.vchNEVMBlockData = deser_string(f)

    def serialize(self):
        r = b""
        r += super().serialize()
        r += ser_string(self.vchNEVMBlockData)
        return r

    def __repr__(self):
        return "CNEVMBlock(nBlockHash=%064x, nTxRoot=%064x, nReceiptRoot=%064x, vchNEVMBlockData=%s)" % (
            self.nBlockHash, self.nTxRoot, self.nReceiptRoot, self.vchNEVMBlockData.hex())

class CNEVMBlockConnect:
    __slots__ = ("evmBlock", "sysblockhash", "NEVMDataVecOut", "diff", "btcprevhash")

    def __init__(self):
        self.evmBlock = CNEVMBlock()
        self.sysblockhash = 0
        self.NEVMDataVecOut = NEVMDataVec()
        self.diff = CDeterministicMNListNEVMAddressDiff()
        self.btcprevhash = 0

    def deserialize(self, f):
        self.evmBlock.deserialize(f)
        self.sysblockhash = deser_uint256(f)
        self.NEVMDataVecOut.deserialize(f)
        self.diff.deserialize(f)
        self.btcprevhash = deser_uint256(f)

    def serialize(self):
        r = b""
        r += self.evmBlock.serialize()
        r += ser_uint256(self.sysblockhash)
        r += self.NEVMDataVecOut.serialize()
        r += self.diff.serialize()
        r += ser_uint256(self.btcprevhash)
        return r

    def __repr__(self):
        return "CNEVMBlockConnect(evmBlock=%s, sysblockhash=%064x, NEVMDataVecOut=%s, diff=%s, btcprevhash=%064x)" % (
            repr(self.evmBlock), self.sysblockhash, repr(self.NEVMDataVecOut), repr(self.diff), self.btcprevhash)

class CNEVMBlockConnectPair(CNEVMBlockConnect):
    __slots__ = ("number", "parent_syshash")

    def __init__(self):
        super().__init__()
        self.number = 0
        self.parent_syshash = 0

    def deserialize(self, f):
        self.number = struct.unpack("<Q", f.read(8))[0]
        self.parent_syshash = deser_uint256(f)
        super().deserialize(f)

    def serialize(self):
        return struct.pack("<Q", self.number) + ser_uint256(self.parent_syshash) + super().serialize()


class CNEVMBlockDisconnect:
    __slots__ = ("sysblockhash", "diff")

    def __init__(self):
        self.sysblockhash = 0
        self.diff = CDeterministicMNListNEVMAddressDiff()

    def deserialize(self, f):
        self.sysblockhash = deser_uint256(f)
        self.diff.deserialize(f)

    def __repr__(self):
        return "CNEVMBlockDisconnect(sysblockhash=%064x, diff=%s)" % (
            self.sysblockhash, repr(self.diff))

class CService:
    __slots__ = ("ip", "port")
    def __init__(self):
        self.ip = ""
        self.port = 0

    def deserialize(self, f):
        self.ip = socket.inet_ntop(socket.AF_INET6, f.read(16))
        self.port = struct.unpack(">H", f.read(2))[0]

    def serialize(self):
        r = b""
        r += socket.inet_pton(socket.AF_INET6, self.ip)
        r += struct.pack(">H", self.port)
        return r

    def __repr__(self):
        return "CService(ip=%s port=%i)" % (self.ip, self.port)

class CAddress:
    __slots__ = ("net", "ip", "nServices", "port", "time")

    # see https://github.com/bitcoin/bips/blob/master/bip-0155.mediawiki
    NET_IPV4 = 1
    NET_IPV6 = 2
    NET_TORV3 = 4
    NET_I2P = 5
    NET_CJDNS = 6

    ADDRV2_NET_NAME = {
        NET_IPV4: "IPv4",
        NET_IPV6: "IPv6",
        NET_TORV3: "TorV3",
        NET_I2P: "I2P",
        NET_CJDNS: "CJDNS"
    }

    ADDRV2_ADDRESS_LENGTH = {
        NET_IPV4: 4,
        NET_IPV6: 16,
        NET_TORV3: 32,
        NET_I2P: 32,
        NET_CJDNS: 16
    }

    I2P_PAD = "===="

    def __init__(self):
        self.time = 0
        self.nServices = 1
        self.net = self.NET_IPV4
        self.ip = "0.0.0.0"
        self.port = 0

    def __eq__(self, other):
        return self.net == other.net and self.ip == other.ip and self.nServices == other.nServices and self.port == other.port and self.time == other.time

    def deserialize(self, f, *, with_time=True):
        """Deserialize from addrv1 format (pre-BIP155)"""
        if with_time:
            # VERSION messages serialize CAddress objects without time
            self.time = struct.unpack("<I", f.read(4))[0]
        self.nServices = struct.unpack("<Q", f.read(8))[0]
        # We only support IPv4 which means skip 12 bytes and read the next 4 as IPv4 address.
        f.read(12)
        self.net = self.NET_IPV4
        self.ip = socket.inet_ntoa(f.read(4))
        self.port = struct.unpack(">H", f.read(2))[0]

    def serialize(self, *, with_time=True):
        """Serialize in addrv1 format (pre-BIP155)"""
        assert self.net == self.NET_IPV4
        r = b""
        if with_time:
            # VERSION messages serialize CAddress objects without time
            r += struct.pack("<I", self.time)
        r += struct.pack("<Q", self.nServices)
        r += b"\x00" * 10 + b"\xff" * 2
        r += socket.inet_aton(self.ip)
        r += struct.pack(">H", self.port)
        return r

    def deserialize_v2(self, f):
        """Deserialize from addrv2 format (BIP155)"""
        self.time = struct.unpack("<I", f.read(4))[0]

        self.nServices = deser_compact_size(f)

        self.net = struct.unpack("B", f.read(1))[0]
        assert self.net in self.ADDRV2_NET_NAME

        address_length = deser_compact_size(f)
        assert address_length == self.ADDRV2_ADDRESS_LENGTH[self.net]

        addr_bytes = f.read(address_length)
        if self.net == self.NET_IPV4:
            self.ip = socket.inet_ntoa(addr_bytes)
        elif self.net == self.NET_IPV6:
            self.ip = socket.inet_ntop(socket.AF_INET6, addr_bytes)
        elif self.net == self.NET_TORV3:
            prefix = b".onion checksum"
            version = bytes([3])
            checksum = sha3(prefix + addr_bytes + version)[:2]
            self.ip = b32encode(addr_bytes + checksum + version).decode("ascii").lower() + ".onion"
        elif self.net == self.NET_I2P:
            self.ip = b32encode(addr_bytes)[0:-len(self.I2P_PAD)].decode("ascii").lower() + ".b32.i2p"
        elif self.net == self.NET_CJDNS:
            self.ip = socket.inet_ntop(socket.AF_INET6, addr_bytes)
        else:
            raise Exception(f"Address type not supported")

        self.port = struct.unpack(">H", f.read(2))[0]

    def serialize_v2(self):
        """Serialize in addrv2 format (BIP155)"""
        assert self.net in self.ADDRV2_NET_NAME
        r = b""
        r += struct.pack("<I", self.time)
        r += ser_compact_size(self.nServices)
        r += struct.pack("B", self.net)
        r += ser_compact_size(self.ADDRV2_ADDRESS_LENGTH[self.net])
        if self.net == self.NET_IPV4:
            r += socket.inet_aton(self.ip)
        elif self.net == self.NET_IPV6:
            r += socket.inet_pton(socket.AF_INET6, self.ip)
        elif self.net == self.NET_TORV3:
            sfx = ".onion"
            assert self.ip.endswith(sfx)
            r += b32decode(self.ip[0:-len(sfx)], True)[0:32]
        elif self.net == self.NET_I2P:
            sfx = ".b32.i2p"
            assert self.ip.endswith(sfx)
            r += b32decode(self.ip[0:-len(sfx)] + self.I2P_PAD, True)
        elif self.net == self.NET_CJDNS:
            r += socket.inet_pton(socket.AF_INET6, self.ip)
        else:
            raise Exception(f"Address type not supported")
        r += struct.pack(">H", self.port)
        return r

    def __repr__(self):
        return ("CAddress(nServices=%i net=%s addr=%s port=%i)"
                % (self.nServices, self.ADDRV2_NET_NAME[self.net], self.ip, self.port))


class CInv:
    __slots__ = ("hash", "type")

    typemap = {
        0: "Error",
        MSG_TX: "TX",
        MSG_BLOCK: "Block",
        MSG_TX | MSG_WITNESS_FLAG: "WitnessTx",
        MSG_BLOCK | MSG_WITNESS_FLAG: "WitnessBlock",
        MSG_FILTERED_BLOCK: "filtered Block",
        MSG_CMPCT_BLOCK: "CompactBlock",
        MSG_WTX: "WTX",
        # SYSCOIN message types
        MSG_SPORK: "spork",
        MSG_GOVERNANCE_OBJECT: "govobj",
        MSG_GOVERNANCE_OBJECT_VOTE: "govobjvote",
        MSG_CLSIG: "clsig",
        MSG_PQPOSECERT: "pqposecert",
        MSG_WITNESS_BLOCK_NO_PODA: "WitnessBlockNoPoDA",
    }

    def __init__(self, t=0, h=0):
        self.type = t
        self.hash = h

    def deserialize(self, f):
        self.type = struct.unpack("<I", f.read(4))[0]
        self.hash = deser_uint256(f)

    def serialize(self):
        r = b""
        r += struct.pack("<I", self.type)
        r += ser_uint256(self.hash)
        return r

    def __repr__(self):
        return "CInv(type=%s hash=%064x)" \
            % (self.typemap[self.type], self.hash)

    def __eq__(self, other):
        return isinstance(other, CInv) and self.hash == other.hash and self.type == other.type


class CBlockLocator:
    __slots__ = ("nVersion", "vHave")

    def __init__(self):
        self.vHave = []

    def deserialize(self, f):
        struct.unpack("<i", f.read(4))[0]  # Ignore version field.
        self.vHave = deser_uint256_vector(f)

    def serialize(self):
        r = b""
        r += struct.pack("<i", 0)  # Bitcoin Core ignores version field. Set it to 0.
        r += ser_uint256_vector(self.vHave)
        return r

    def __repr__(self):
        return "CBlockLocator(vHave=%s)" % (repr(self.vHave))


class COutPoint:
    __slots__ = ("hash", "n")

    def __init__(self, hash=0, n=0):
        self.hash = hash
        self.n = n

    def deserialize(self, f):
        self.hash = deser_uint256(f)
        self.n = struct.unpack("<I", f.read(4))[0]

    def serialize(self):
        r = b""
        r += ser_uint256(self.hash)
        r += struct.pack("<I", self.n)
        return r

    def __repr__(self):
        return "COutPoint(hash=%064x n=%i)" % (self.hash, self.n)


class CTxIn:
    __slots__ = ("nSequence", "prevout", "scriptSig")

    def __init__(self, outpoint=None, scriptSig=b"", nSequence=0):
        if outpoint is None:
            self.prevout = COutPoint()
        else:
            self.prevout = outpoint
        self.scriptSig = scriptSig
        self.nSequence = nSequence

    def deserialize(self, f):
        self.prevout = COutPoint()
        self.prevout.deserialize(f)
        self.scriptSig = deser_string(f)
        self.nSequence = struct.unpack("<I", f.read(4))[0]

    def serialize(self):
        r = b""
        r += self.prevout.serialize()
        r += ser_string(self.scriptSig)
        r += struct.pack("<I", self.nSequence)
        return r

    def __repr__(self):
        return "CTxIn(prevout=%s scriptSig=%s nSequence=%i)" \
            % (repr(self.prevout), self.scriptSig.hex(),
               self.nSequence)


class CTxOut:
    __slots__ = ("nValue", "scriptPubKey", "vchNEVMData")

    def __init__(self, nValue=0, scriptPubKey=b""):
        self.nValue = nValue
        self.scriptPubKey = scriptPubKey
        self.vchNEVMData = b""

    # SYSCOIN: CTxOut includes a CompactSize vector even for omitted PoDA on the wire.
    def is_unspendable(self):
        return self.scriptPubKey.startswith(b"\x6a") or len(self.scriptPubKey) > 10000

    def deserialize_poda(self, f):
        self.deserialize(f)
        if self.is_unspendable():
            self.vchNEVMData = deser_string(f)

    def serialize_poda(self):
        return self.serialize() + (ser_string(self.vchNEVMData) if self.is_unspendable() else b"")

    def deserialize(self, f):
        self.nValue = struct.unpack("<q", f.read(8))[0]
        self.scriptPubKey = deser_string(f)

    def serialize(self):
        r = b""
        r += struct.pack("<q", self.nValue)
        r += ser_string(self.scriptPubKey)
        return r

    def __repr__(self):
        return "CTxOut(nValue=%i.%08i scriptPubKey=%s)" \
            % (self.nValue // COIN, self.nValue % COIN,
               self.scriptPubKey.hex())


class CScriptWitness:
    __slots__ = ("stack",)

    def __init__(self):
        # stack is a vector of strings
        self.stack = []

    def __repr__(self):
        return "CScriptWitness(%s)" % \
               (",".join([x.hex() for x in self.stack]))

    def is_null(self):
        if self.stack:
            return False
        return True


class CTxInWitness:
    __slots__ = ("scriptWitness",)

    def __init__(self):
        self.scriptWitness = CScriptWitness()

    def deserialize(self, f):
        self.scriptWitness.stack = deser_string_vector(f)

    def serialize(self):
        return ser_string_vector(self.scriptWitness.stack)

    def __repr__(self):
        return repr(self.scriptWitness)

    def is_null(self):
        return self.scriptWitness.is_null()


class CTxWitness:
    __slots__ = ("vtxinwit",)

    def __init__(self):
        self.vtxinwit = []

    def deserialize(self, f):
        for i in range(len(self.vtxinwit)):
            self.vtxinwit[i].deserialize(f)

    def serialize(self):
        r = b""
        # This is different than the usual vector serialization --
        # we omit the length of the vector, which is required to be
        # the same length as the transaction's vin vector.
        for x in self.vtxinwit:
            r += x.serialize()
        return r

    def __repr__(self):
        return "CTxWitness(%s)" % \
               (';'.join([repr(x) for x in self.vtxinwit]))

    def is_null(self):
        for x in self.vtxinwit:
            if not x.is_null():
                return False
        return True


class CTransaction:
    __slots__ = ("hash", "nLockTime", "nVersion", "sha256", "vin", "vout",
                 "wit", "extraData")

    def __init__(self, tx=None):
        # SYSCOIN
        self.extraData = None
        if tx is None:
            self.nVersion = 2
            self.vin = []
            self.vout = []
            self.wit = CTxWitness()
            self.nLockTime = 0
            self.sha256 = None
            self.hash = None
        else:
            self.nVersion = tx.nVersion
            self.vin = copy.deepcopy(tx.vin)
            self.vout = copy.deepcopy(tx.vout)
            self.nLockTime = tx.nLockTime
            self.sha256 = tx.sha256
            self.hash = tx.hash
            self.wit = copy.deepcopy(tx.wit)

    def deserialize(self, f, *, network=False):
        self.nVersion = struct.unpack("<i", f.read(4))[0]
        output = "deserialize_poda" if network and self.nVersion == SYSCOIN_TX_VERSION_NEVM_DATA_SHA3 else None
        self.vin = deser_vector(f, CTxIn)
        flags = 0
        if len(self.vin) == 0:
            flags = struct.unpack("<B", f.read(1))[0]
            # Not sure why flags can't be zero, but this
            # matches the implementation in syscoind
            if (flags != 0):
                self.vin = deser_vector(f, CTxIn)
                self.vout = deser_vector(f, CTxOut, output)
        else:
            self.vout = deser_vector(f, CTxOut, output)
        if flags != 0:
            self.wit.vtxinwit = [CTxInWitness() for _ in range(len(self.vin))]
            self.wit.deserialize(f)
        else:
            self.wit = CTxWitness()
        self.nLockTime = struct.unpack("<I", f.read(4))[0]
        self.sha256 = None
        self.hash = None

    def serialize_without_witness(self):
        return self._serialize(with_witness=False)

    def serialize_with_witness(self):
        return self._serialize(with_witness=True)

    # SYSCOIN: RPC, txid and wtxid all omit PoDA. Preserve custom witness encoders in other tests.
    def serialize_network(self, with_witness=True):
        if self.nVersion == SYSCOIN_TX_VERSION_NEVM_DATA_SHA3:
            return self._serialize(with_witness, with_poda=True)
        return self.serialize_with_witness() if with_witness else self.serialize_without_witness()

    def _serialize(self, with_witness, *, with_poda=False):
        flags = 0
        if with_witness and not self.wit.is_null():
            flags |= 1
        r = b""
        r += struct.pack("<i", self.nVersion)
        if flags:
            dummy = []
            r += ser_vector(dummy)
            r += struct.pack("<B", flags)
        r += ser_vector(self.vin)
        r += ser_vector(self.vout, "serialize_poda" if with_poda else None)
        if flags & 1:
            if (len(self.wit.vtxinwit) != len(self.vin)):
                # vtxinwit must have the same length as vin
                self.wit.vtxinwit = self.wit.vtxinwit[:len(self.vin)]
                for _ in range(len(self.wit.vtxinwit), len(self.vin)):
                    self.wit.vtxinwit.append(CTxInWitness())
            r += self.wit.serialize()
        r += struct.pack("<I", self.nLockTime)
        return r

    # Regular serialization is with witness -- must explicitly
    # call serialize_without_witness to exclude witness data.
    def serialize(self):
        return self.serialize_with_witness()

    def getwtxid(self):
        return hash256(self.serialize())[::-1].hex()

    # Recalculate the txid (transaction hash without witness)
    def rehash(self):
        self.sha256 = None
        self.calc_sha256()
        return self.hash

    # We will only cache the serialization without witness in
    # self.sha256 and self.hash -- those are expected to be the txid.
    def calc_sha256(self, with_witness=False):
        if with_witness:
            # Don't cache the result, just return it
            return uint256_from_str(hash256(self.serialize_with_witness()))

        if self.sha256 is None:
            self.sha256 = uint256_from_str(hash256(self.serialize_without_witness()))
        self.hash = hash256(self.serialize_without_witness())[::-1].hex()

    def is_valid(self):
        self.calc_sha256()
        for tout in self.vout:
            if tout.nValue < 0 or tout.nValue > MAX_MONEY:
                return False
        return True

    # Calculate the transaction weight using witness and non-witness
    # serialization size (does NOT use sigops).
    def get_weight(self):
        with_witness_size = len(self.serialize_with_witness())
        without_witness_size = len(self.serialize_without_witness())
        return (WITNESS_SCALE_FACTOR - 1) * without_witness_size + with_witness_size

    def get_vsize(self):
        return math.ceil(self.get_weight() / WITNESS_SCALE_FACTOR)

    def __repr__(self):
        return "CTransaction(nVersion=%i vin=%s vout=%s wit=%s nLockTime=%i)" \
            % (self.nVersion, repr(self.vin), repr(self.vout), repr(self.wit), self.nLockTime)


class CAuxPow(CTransaction):
    __slots__ = ("hashBlock", "vMerkleBranch", "nIndex",
                 "vChainMerkleBranch", "nChainIndex", "parentBlock")

    def __init__(self):
        super(CAuxPow, self).__init__()
        self.hashBlock = 0
        self.vMerkleBranch = []
        self.nIndex = 0
        self.vChainMerkleBranch = []
        self.nChainIndex = 0
        self.parentBlock = CBlockHeader()

    def deserialize(self, f):
        super(CAuxPow, self).deserialize(f)
        self.hashBlock = deser_uint256(f)
        self.vMerkleBranch = deser_uint256_vector(f)
        self.nIndex = struct.unpack("<I", f.read(4))[0]
        self.vChainMerkleBranch = deser_uint256_vector(f)
        self.nChainIndex = struct.unpack("<I", f.read(4))[0]
        # SYSCOIN: A Bitcoin parent's version bits cannot extend its 80-byte header.
        self.parentBlock.deserialize_pure(f)

    # SYSCOIN: The witness flag also applies to the parent coinbase.
    def serialize(self, with_witness=True):
        r = self.serialize_with_witness() if with_witness else self.serialize_without_witness()
        r += ser_uint256(self.hashBlock)
        r += ser_uint256_vector(self.vMerkleBranch)
        r += struct.pack("<I", self.nIndex)
        r += ser_uint256_vector(self.vChainMerkleBranch)
        r += struct.pack("<I", self.nChainIndex)
        r += self.parentBlock.serialize_pure()
        return r


class CBlockHeader:
    __slots__ = ("hash", "hashMerkleRoot", "hashPrevBlock", "nBits", "nNonce",
                 "auxpow", "nTime", "nVersion", "sha256")

    def __init__(self, header=None):
        if header is None:
            self.set_null()
        else:
            self.nVersion = header.nVersion
            self.hashPrevBlock = header.hashPrevBlock
            self.hashMerkleRoot = header.hashMerkleRoot
            self.nTime = header.nTime
            self.nBits = header.nBits
            self.nNonce = header.nNonce
            self.auxpow = header.auxpow
            self.sha256 = header.sha256
            self.hash = header.hash
            self.calc_sha256()

    def set_null(self):
        self.nVersion = 4
        self.hashPrevBlock = 0
        self.hashMerkleRoot = 0
        self.nTime = 0
        self.nBits = 0
        self.nNonce = 0
        self.auxpow = None
        self.sha256 = None
        self.hash = None

    def set_base_version(self, n):
        withoutTopMask = n & ~VERSIONAUXPOW_TOP_MASK
        assert withoutTopMask >= 0 and withoutTopMask < VERSION_CHAIN_START
        self.nVersion = n | (CHAIN_ID << VERSION_START_BIT)

    def mark_auxpow(self):
        self.nVersion |= VERSION_AUXPOW

    def mark_nevm(self):
        self.nVersion |= VERSION_NEVM

    def is_auxpow(self):
        return (self.nVersion & VERSION_AUXPOW) > 0

    def is_nevm(self):
        return (self.nVersion & VERSION_NEVM) > 0

    # SYSCOIN BEGIN: Share CPureBlockHeader encoding with AuxPoW and block hashing.
    def deserialize_pure(self, f):
        self.nVersion = struct.unpack("<i", f.read(4))[0]
        self.hashPrevBlock = deser_uint256(f)
        self.hashMerkleRoot = deser_uint256(f)
        self.nTime = struct.unpack("<I", f.read(4))[0]
        self.nBits = struct.unpack("<I", f.read(4))[0]
        self.nNonce = struct.unpack("<I", f.read(4))[0]
        self.auxpow = None
        self.sha256 = None
        self.hash = None

    def deserialize(self, f):
        self.deserialize_pure(f)
        # SYSCOIN: Only AuxPoW extends the header. NEVM data follows the transactions.
        if self.is_auxpow():
            self.auxpow = CAuxPow()
            self.auxpow.deserialize(f)

    def serialize_pure(self):
        r = b""
        r += struct.pack("<i", self.nVersion)
        r += ser_uint256(self.hashPrevBlock)
        r += ser_uint256(self.hashMerkleRoot)
        r += struct.pack("<I", self.nTime)
        r += struct.pack("<I", self.nBits)
        r += struct.pack("<I", self.nNonce)
        return r

    def serialize(self, with_witness=True):
        r = self.serialize_pure()
        if self.is_auxpow():
            r += self.auxpow.serialize(with_witness)
        return r

    def calc_sha256(self):
        if self.sha256 is None:
            digest = hash256(self.serialize_pure())
            self.sha256 = uint256_from_str(digest)
            self.hash = digest[::-1].hex()
    # SYSCOIN END: Shared pure header encoding.

    def rehash(self):
        self.sha256 = None
        self.calc_sha256()
        return self.sha256

    def __repr__(self):
        return "CBlockHeader(nVersion=%i hashPrevBlock=%064x hashMerkleRoot=%064x nTime=%s nBits=%08x nNonce=%08x)" \
            % (self.nVersion, self.hashPrevBlock, self.hashMerkleRoot,
               time.ctime(self.nTime), self.nBits, self.nNonce)

BLOCK_HEADER_SIZE = len(CBlockHeader().serialize())
assert_equal(BLOCK_HEADER_SIZE, 80)

class CBlock(CBlockHeader):
    # SYSCOIN BEGIN: Keep explicit replay payloads outside the raw block prefix.
    __slots__ = ("vtx", "vchNEVMBlockData")

    def __init__(self, header=None):
        super().__init__(header)
        self.vtx = []
        self.vchNEVMBlockData = b""

    def deserialize(self, f, *, with_nevm=False):
        super().deserialize(f)
        self.vtx = deser_vector(f, CTransaction)
        self.vchNEVMBlockData = deser_string(f) if with_nevm and self.is_nevm() else b""

    def serialize_nevm(self):
        return ser_string(self.vchNEVMBlockData) if self.is_nevm() else b""

    def serialize(self, with_witness=True):
        r = super().serialize(with_witness)
        # SYSCOIN END: Keep explicit replay payloads outside the raw block prefix.
        if with_witness:
            r += ser_vector(self.vtx, "serialize_with_witness")
        else:
            r += ser_vector(self.vtx, "serialize_without_witness")
        return r

    # Calculate the merkle root given a vector of transaction hashes
    @classmethod
    def get_merkle_root(cls, hashes):
        while len(hashes) > 1:
            newhashes = []
            for i in range(0, len(hashes), 2):
                i2 = min(i+1, len(hashes)-1)
                newhashes.append(hash256(hashes[i] + hashes[i2]))
            hashes = newhashes
        return uint256_from_str(hashes[0])

    def calc_merkle_root(self):
        hashes = []
        for tx in self.vtx:
            tx.calc_sha256()
            hashes.append(ser_uint256(tx.sha256))
        return self.get_merkle_root(hashes)

    def calc_witness_merkle_root(self):
        # For witness root purposes, the hash of the
        # coinbase, with witness, is defined to be 0...0
        hashes = [ser_uint256(0)]

        for tx in self.vtx[1:]:
            # Calculate the hashes with witness data
            hashes.append(ser_uint256(tx.calc_sha256(True)))

        return self.get_merkle_root(hashes)

    def is_valid(self):
        self.calc_sha256()
        target = uint256_from_compact(self.nBits)

        # FIXME: Validation is not actually used anywhere.  If it is in
        # the future, need to implement basic auxpow checking.
        assert not self.is_auxpow()

        if self.sha256 > target:
            return False
        for tx in self.vtx:
            if not tx.is_valid():
                return False
        if self.calc_merkle_root() != self.hashMerkleRoot:
            return False
        return True

    def solve(self):
        self.rehash()
        target = uint256_from_compact(self.nBits)
        while self.sha256 > target:
            self.nNonce += 1
            self.rehash()

    # Calculate the block weight using witness and non-witness
    # serialization size (does NOT use sigops).
    def get_weight(self):
        with_witness_size = len(self.serialize(with_witness=True))
        without_witness_size = len(self.serialize(with_witness=False))
        return (WITNESS_SCALE_FACTOR - 1) * without_witness_size + with_witness_size

    def __repr__(self):
        return "CBlock(nVersion=%i hashPrevBlock=%064x hashMerkleRoot=%064x nTime=%s nBits=%08x nNonce=%08x vtx=%s)" \
            % (self.nVersion, self.hashPrevBlock, self.hashMerkleRoot,
               time.ctime(self.nTime), self.nBits, self.nNonce, repr(self.vtx))


class PrefilledTransaction:
    __slots__ = ("index", "tx")

    def __init__(self, index=0, tx = None):
        self.index = index
        self.tx = tx

    def deserialize(self, f):
        self.index = deser_compact_size(f)
        self.tx = CTransaction()
        self.tx.deserialize(f)

    def serialize(self, with_witness=True):
        r = b""
        r += ser_compact_size(self.index)
        if with_witness:
            r += self.tx.serialize_with_witness()
        else:
            r += self.tx.serialize_without_witness()
        return r

    def serialize_without_witness(self):
        return self.serialize(with_witness=False)

    def serialize_with_witness(self):
        return self.serialize(with_witness=True)

    def __repr__(self):
        return "PrefilledTransaction(index=%d, tx=%s)" % (self.index, repr(self.tx))


# This is what we send on the wire, in a cmpctblock message.
class P2PHeaderAndShortIDs:
    __slots__ = ("header", "nonce", "prefilled_txn", "prefilled_txn_length",
                 "shortids", "shortids_length")

    def __init__(self):
        self.header = CBlockHeader()
        self.nonce = 0
        self.shortids_length = 0
        self.shortids = []
        self.prefilled_txn_length = 0
        self.prefilled_txn = []

    def deserialize(self, f):
        self.header.deserialize(f)
        self.nonce = struct.unpack("<Q", f.read(8))[0]
        self.shortids_length = deser_compact_size(f)
        for _ in range(self.shortids_length):
            # shortids are defined to be 6 bytes in the spec, so append
            # two zero bytes and read it in as an 8-byte number
            self.shortids.append(struct.unpack("<Q", f.read(6) + b'\x00\x00')[0])
        self.prefilled_txn = deser_vector(f, PrefilledTransaction)
        self.prefilled_txn_length = len(self.prefilled_txn)
        f.read(1)

    # When using version 2 compact blocks, we must serialize with_witness.
    def serialize(self, with_witness=False):
        r = b""
        r += self.header.serialize()
        r += struct.pack("<Q", self.nonce)
        r += ser_compact_size(self.shortids_length)
        for x in self.shortids:
            # We only want the first 6 bytes
            r += struct.pack("<Q", x)[0:6]
        if with_witness:
            r += ser_vector(self.prefilled_txn, "serialize_with_witness")
        else:
            r += ser_vector(self.prefilled_txn, "serialize_without_witness")
        # SYSCOIN nevm data
        r += struct.pack("<b", 0)
        return r

    def __repr__(self):
        return "P2PHeaderAndShortIDs(header=%s, nonce=%d, shortids_length=%d, shortids=%s, prefilled_txn_length=%d, prefilledtxn=%s" % (repr(self.header), self.nonce, self.shortids_length, repr(self.shortids), self.prefilled_txn_length, repr(self.prefilled_txn))


# P2P version of the above that will use witness serialization (for compact
# block version 2)
class P2PHeaderAndShortWitnessIDs(P2PHeaderAndShortIDs):
    __slots__ = ()
    def serialize(self):
        return super().serialize(with_witness=True)

# Calculate the BIP 152-compact blocks shortid for a given transaction hash
def calculate_shortid(k0, k1, tx_hash):
    expected_shortid = siphash256(k0, k1, tx_hash)
    expected_shortid &= 0x0000ffffffffffff
    return expected_shortid


# This version gets rid of the array lengths, and reinterprets the differential
# encoding into indices that can be used for lookup.
class HeaderAndShortIDs:
    __slots__ = ("header", "nonce", "prefilled_txn", "shortids", "use_witness")

    def __init__(self, p2pheaders_and_shortids = None):
        self.header = CBlockHeader()
        self.nonce = 0
        self.shortids = []
        self.prefilled_txn = []
        self.use_witness = False

        if p2pheaders_and_shortids is not None:
            self.header = p2pheaders_and_shortids.header
            self.nonce = p2pheaders_and_shortids.nonce
            self.shortids = p2pheaders_and_shortids.shortids
            last_index = -1
            for x in p2pheaders_and_shortids.prefilled_txn:
                self.prefilled_txn.append(PrefilledTransaction(x.index + last_index + 1, x.tx))
                last_index = self.prefilled_txn[-1].index

    def to_p2p(self):
        if self.use_witness:
            ret = P2PHeaderAndShortWitnessIDs()
        else:
            ret = P2PHeaderAndShortIDs()
        ret.header = self.header
        ret.nonce = self.nonce
        ret.shortids_length = len(self.shortids)
        ret.shortids = self.shortids
        ret.prefilled_txn_length = len(self.prefilled_txn)
        ret.prefilled_txn = []
        last_index = -1
        for x in self.prefilled_txn:
            ret.prefilled_txn.append(PrefilledTransaction(x.index - last_index - 1, x.tx))
            last_index = x.index
        return ret

    def get_siphash_keys(self):
        header_nonce = self.header.serialize()
        header_nonce += struct.pack("<Q", self.nonce)
        hash_header_nonce_as_str = sha256(header_nonce)
        key0 = struct.unpack("<Q", hash_header_nonce_as_str[0:8])[0]
        key1 = struct.unpack("<Q", hash_header_nonce_as_str[8:16])[0]
        return [ key0, key1 ]

    # Version 2 compact blocks use wtxid in shortids (rather than txid)
    def initialize_from_block(self, block, nonce=0, prefill_list=None, use_witness=False):
        if prefill_list is None:
            prefill_list = [0]
        self.header = CBlockHeader(block)
        self.nonce = nonce
        self.prefilled_txn = [ PrefilledTransaction(i, block.vtx[i]) for i in prefill_list ]
        self.shortids = []
        self.use_witness = use_witness
        [k0, k1] = self.get_siphash_keys()
        for i in range(len(block.vtx)):
            if i not in prefill_list:
                tx_hash = block.vtx[i].sha256
                if use_witness:
                    tx_hash = block.vtx[i].calc_sha256(with_witness=True)
                self.shortids.append(calculate_shortid(k0, k1, tx_hash))

    def __repr__(self):
        return "HeaderAndShortIDs(header=%s, nonce=%d, shortids=%s, prefilledtxn=%s" % (repr(self.header), self.nonce, repr(self.shortids), repr(self.prefilled_txn))


class BlockTransactionsRequest:
    __slots__ = ("blockhash", "indexes")

    def __init__(self, blockhash=0, indexes = None):
        self.blockhash = blockhash
        self.indexes = indexes if indexes is not None else []

    def deserialize(self, f):
        self.blockhash = deser_uint256(f)
        indexes_length = deser_compact_size(f)
        for _ in range(indexes_length):
            self.indexes.append(deser_compact_size(f))

    def serialize(self):
        r = b""
        r += ser_uint256(self.blockhash)
        r += ser_compact_size(len(self.indexes))
        for x in self.indexes:
            r += ser_compact_size(x)
        return r

    # helper to set the differentially encoded indexes from absolute ones
    def from_absolute(self, absolute_indexes):
        self.indexes = []
        last_index = -1
        for x in absolute_indexes:
            self.indexes.append(x-last_index-1)
            last_index = x

    def to_absolute(self):
        absolute_indexes = []
        last_index = -1
        for x in self.indexes:
            absolute_indexes.append(x+last_index+1)
            last_index = absolute_indexes[-1]
        return absolute_indexes

    def __repr__(self):
        return "BlockTransactionsRequest(hash=%064x indexes=%s)" % (self.blockhash, repr(self.indexes))


class BlockTransactions:
    __slots__ = ("blockhash", "transactions")

    def __init__(self, blockhash=0, transactions = None):
        self.blockhash = blockhash
        self.transactions = transactions if transactions is not None else []

    def deserialize(self, f):
        self.blockhash = deser_uint256(f)
        self.transactions = deser_vector(f, CTransaction)
        f.read(1)

    def serialize(self, with_witness=True):
        r = b""
        r += ser_uint256(self.blockhash)
        if with_witness:
            r += ser_vector(self.transactions, "serialize_with_witness")
        else:
            r += ser_vector(self.transactions, "serialize_without_witness")
        # SYSCOIN nevm data
        r += struct.pack("<b", 0)
        return r

    def __repr__(self):
        return "BlockTransactions(hash=%064x transactions=%s)" % (self.blockhash, repr(self.transactions))


class CPartialMerkleTree:
    __slots__ = ("nTransactions", "vBits", "vHash")

    def __init__(self):
        self.nTransactions = 0
        self.vHash = []
        self.vBits = []

    def deserialize(self, f):
        self.nTransactions = struct.unpack("<i", f.read(4))[0]
        self.vHash = deser_uint256_vector(f)
        vBytes = deser_string(f)
        self.vBits = []
        for i in range(len(vBytes) * 8):
            self.vBits.append(vBytes[i//8] & (1 << (i % 8)) != 0)

    def serialize(self):
        r = b""
        r += struct.pack("<i", self.nTransactions)
        r += ser_uint256_vector(self.vHash)
        vBytesArray = bytearray([0x00] * ((len(self.vBits) + 7)//8))
        for i in range(len(self.vBits)):
            vBytesArray[i // 8] |= self.vBits[i] << (i % 8)
        r += ser_string(bytes(vBytesArray))
        return r

    def __repr__(self):
        return "CPartialMerkleTree(nTransactions=%d, vHash=%s, vBits=%s)" % (self.nTransactions, repr(self.vHash), repr(self.vBits))


class CMerkleBlock:
    __slots__ = ("header", "txn")

    def __init__(self):
        self.header = CBlockHeader()
        self.txn = CPartialMerkleTree()

    def deserialize(self, f):
        self.header.deserialize(f)
        self.txn.deserialize(f)

    def serialize(self):
        r = b""
        r += self.header.serialize()
        r += self.txn.serialize()
        return r

    def __repr__(self):
        return "CMerkleBlock(header=%s, txn=%s)" % (repr(self.header), repr(self.txn))


class CFinalCommitment:
    __slots__ = ("nVersion", "quorumHash", "signers", "validMembers", "quorumPublicKey",
                 "quorumVvecHash", "quorumSig", "membersSig")

    def __init__(self):
        self.set_null()

    def set_null(self):
        self.nVersion = 0
        self.quorumHash = 0
        self.signers = []
        self.validMembers = []
        self.quorumPublicKey = b'\x00' * 48
        self.quorumVvecHash = 0
        self.quorumSig = b'\x00' * 96
        self.membersSig = b'\x00' * 96

    def deserialize(self, f):
        self.nVersion = struct.unpack("<H", f.read(2))[0]
        self.quorumHash = deser_uint256(f)
        self.signers = deser_dyn_bitset(f, False)
        self.validMembers = deser_dyn_bitset(f, False)
        self.quorumPublicKey = f.read(48)
        self.quorumVvecHash = deser_uint256(f)
        self.quorumSig = f.read(96)
        self.membersSig = f.read(96)

    def serialize(self):
        r = b""
        r += struct.pack("<H", self.nVersion)
        r += ser_uint256(self.quorumHash)
        r += ser_dyn_bitset(self.signers, False)
        r += ser_dyn_bitset(self.validMembers, False)
        r += self.quorumPublicKey
        r += ser_uint256(self.quorumVvecHash)
        r += self.quorumSig
        r += self.membersSig
        return r

    def __repr__(self):
        return "CFinalCommitment(nVersion={} quorumHash={:x} signers={}" \
               " validMembers={} quorumPublicKey={} quorumVvecHash={:x}) quorumSig={} membersSig={})" \
            .format(self.nVersion, self.quorumHash, repr(self.signers),
                    repr(self.validMembers), self.quorumPublicKey.hex(), self.quorumVvecHash, self.quorumSig.hex(), self.membersSig.hex())

class CGovernanceObject:
    __slots__ = ("nHashParent", "nRevision", "nTime", "nCollateralHash", "vchData", "nObjectType",
                 "masternodeOutpoint", "vchSig")

    def __init__(self):
        self.nHashParent = 0
        self.nRevision = 0
        self.nTime = 0
        self.nCollateralHash = 0
        self.vchData = []
        self.nObjectType = 0
        self.masternodeOutpoint = COutPoint()
        self.vchSig = []

    def deserialize(self, f):
        self.nHashParent = deser_uint256(f)
        self.nRevision = struct.unpack("<i", f.read(4))[0]
        self.nTime = struct.unpack("<q", f.read(8))[0]
        self.nCollateralHash = deser_uint256(f)
        size = deser_compact_size(f)
        if size > 0:
            self.vchData = f.read(size)
        self.nObjectType = struct.unpack("<i", f.read(4))[0]
        self.masternodeOutpoint.deserialize(f)
        size = deser_compact_size(f)
        if size > 0:
            self.vchSig = f.read(size)

    def serialize(self):
        r = b""
        r += ser_uint256(self.nParentHash)
        r += struct.pack("<i", self.nRevision)
        r += struct.pack("<q", self.nTime)
        r += deser_uint256(self.nCollateralHash)
        r += deser_compact_size(len(self.vchData))
        r += self.vchData
        r += struct.pack("<i", self.nObjectType)
        r += self.masternodeOutpoint.serialize()
        r += deser_compact_size(len(self.vchSig))
        r += self.vchSig
        return r


class CGovernanceVote:
    __slots__ = ("masternodeOutpoint", "nParentHash", "nVoteOutcome", "nVoteSignal", "nTime", "vchSig")

    def __init__(self):
        self.masternodeOutpoint = COutPoint()
        self.nParentHash = 0
        self.nVoteOutcome = 0
        self.nVoteSignal = 0
        self.nTime = 0
        self.vchSig = []

    def deserialize(self, f):
        self.masternodeOutpoint.deserialize(f)
        self.nParentHash = deser_uint256(f)
        self.nVoteOutcome = struct.unpack("<i", f.read(4))[0]
        self.nVoteSignal = struct.unpack("<i", f.read(4))[0]
        self.nTime = struct.unpack("<q", f.read(8))[0]
        size = deser_compact_size(f)
        if size > 0:
            self.vchSig = f.read(size)

    def serialize(self):
        r = b""
        r += self.masternodeOutpoint.serialize()
        r += ser_uint256(self.nParentHash)
        r += struct.pack("<i", self.nVoteOutcome)
        r += struct.pack("<i", self.nVoteSignal)
        r += struct.pack("<q", self.nTime)
        r += ser_compact_size(len(self.vchSig))
        r += self.vchSig
        return r


# Objects that correspond to messages on the wire
class msg_version:
    # SYSCOIN: PQ MNAUTH binds the masternode identity to the VERSION transcript.
    __slots__ = ("addrFrom", "addrTo", "nNonce", "relay", "nServices",
                 "nStartingHeight", "nTime", "nVersion", "strSubVer",
                 "receivedMNAuthChallenge", "fOtherMasternode",
                 "mnAuthVersion", "mnAuthProTxHash",
                 "mnAuthGlobalKeyVersion", "mnAuthCookie")
    msgtype = b"version"

    def __init__(self):
        self.nVersion = 0
        self.nServices = 0
        self.nTime = int(time.time())
        self.addrTo = CAddress()
        self.addrFrom = CAddress()
        # SYSCOIN: Zero is reserved and cannot bind an MNAUTH transcript.
        self.nNonce = random.randrange(1, 1 << 64)
        self.strSubVer = ''
        self.nStartingHeight = -1
        self.relay = 0
        # SYSCOIN
        self.receivedMNAuthChallenge = random.randrange(1, 1 << 256)
        self.fOtherMasternode = 0
        self.mnAuthVersion = 1
        self.mnAuthProTxHash = 0
        self.mnAuthGlobalKeyVersion = 0
        self.mnAuthCookie = random.randrange(1, 1 << 256)


    def deserialize(self, f):
        self.nVersion = struct.unpack("<i", f.read(4))[0]
        self.nServices = struct.unpack("<Q", f.read(8))[0]
        self.nTime = struct.unpack("<q", f.read(8))[0]
        self.addrTo = CAddress()
        self.addrTo.deserialize(f, with_time=False)

        self.addrFrom = CAddress()
        self.addrFrom.deserialize(f, with_time=False)
        self.nNonce = struct.unpack("<Q", f.read(8))[0]
        self.strSubVer = deser_string(f).decode('utf-8')

        self.nStartingHeight = struct.unpack("<i", f.read(4))[0]

        # Relay field is optional for version 70001 onwards
        # But, unconditionally check it to match behaviour in syscoind
        try:
            self.relay = struct.unpack("<b", f.read(1))[0]
        except struct.error:
            self.relay = 0
        # SYSCOIN: Decode the legacy challenge/role and protocol-gated PQ suffix.
        self.receivedMNAuthChallenge = deser_uint256(f)
        self.fOtherMasternode = struct.unpack("<b", f.read(1))[0]
        if self.nVersion >= PQ_MNAUTH_PROTO_VERSION:
            self.mnAuthVersion = struct.unpack("<H", f.read(2))[0]
            self.mnAuthProTxHash = deser_uint256(f)
            self.mnAuthGlobalKeyVersion = struct.unpack("<I", f.read(4))[0]
            self.mnAuthCookie = deser_uint256(f)

    def serialize(self):
        r = b""
        r += struct.pack("<i", self.nVersion)
        r += struct.pack("<Q", self.nServices)
        r += struct.pack("<q", self.nTime)
        r += self.addrTo.serialize(with_time=False)
        r += self.addrFrom.serialize(with_time=False)
        r += struct.pack("<Q", self.nNonce)
        r += ser_string(self.strSubVer.encode('utf-8'))
        r += struct.pack("<i", self.nStartingHeight)
        r += struct.pack("<b", self.relay)
        # SYSCOIN: Serialize the same role-scoped transcript consumed by Core.
        r += ser_uint256(self.receivedMNAuthChallenge)
        r += struct.pack("<b", self.fOtherMasternode)
        if self.nVersion >= PQ_MNAUTH_PROTO_VERSION:
            r += struct.pack("<H", self.mnAuthVersion)
            r += ser_uint256(self.mnAuthProTxHash)
            r += struct.pack("<I", self.mnAuthGlobalKeyVersion)
            r += ser_uint256(self.mnAuthCookie)
        return r

    def __repr__(self):
        return 'msg_version(nVersion=%i nServices=%i nTime=%s addrTo=%s addrFrom=%s nNonce=0x%016X strSubVer=%s nStartingHeight=%i nRelay=%i, receivedMNAuthChallenge=%064x, fOtherMasternode=%i)' \
            % (self.nVersion, self.nServices, time.ctime(self.nTime),
               repr(self.addrTo), repr(self.addrFrom), self.nNonce,
               self.strSubVer, self.nStartingHeight, self.relay, self.receivedMNAuthChallenge, self.fOtherMasternode)


class msg_verack:
    __slots__ = ()
    msgtype = b"verack"

    def __init__(self):
        pass

    def deserialize(self, f):
        pass

    def serialize(self):
        return b""

    def __repr__(self):
        return "msg_verack()"


class msg_addr:
    __slots__ = ("addrs",)
    msgtype = b"addr"

    def __init__(self):
        self.addrs = []

    def deserialize(self, f):
        self.addrs = deser_vector(f, CAddress)

    def serialize(self):
        return ser_vector(self.addrs)

    def __repr__(self):
        return "msg_addr(addrs=%s)" % (repr(self.addrs))


class msg_addrv2:
    __slots__ = ("addrs",)
    msgtype = b"addrv2"

    def __init__(self):
        self.addrs = []

    def deserialize(self, f):
        self.addrs = deser_vector(f, CAddress, "deserialize_v2")

    def serialize(self):
        return ser_vector(self.addrs, "serialize_v2")

    def __repr__(self):
        return "msg_addrv2(addrs=%s)" % (repr(self.addrs))


class msg_sendaddrv2:
    __slots__ = ()
    msgtype = b"sendaddrv2"

    def __init__(self):
        pass

    def deserialize(self, f):
        pass

    def serialize(self):
        return b""

    def __repr__(self):
        return "msg_sendaddrv2()"


class msg_inv:
    __slots__ = ("inv",)
    msgtype = b"inv"

    def __init__(self, inv=None):
        if inv is None:
            self.inv = []
        else:
            self.inv = inv

    def deserialize(self, f):
        self.inv = deser_vector(f, CInv)

    def serialize(self):
        return ser_vector(self.inv)

    def __repr__(self):
        return "msg_inv(inv=%s)" % (repr(self.inv))


class msg_getdata:
    __slots__ = ("inv",)
    msgtype = b"getdata"

    def __init__(self, inv=None):
        self.inv = inv if inv is not None else []

    def deserialize(self, f):
        self.inv = deser_vector(f, CInv)

    def serialize(self):
        return ser_vector(self.inv)

    def __repr__(self):
        return "msg_getdata(inv=%s)" % (repr(self.inv))


class msg_getblocks:
    __slots__ = ("locator", "hashstop")
    msgtype = b"getblocks"

    def __init__(self):
        self.locator = CBlockLocator()
        self.hashstop = 0

    def deserialize(self, f):
        self.locator = CBlockLocator()
        self.locator.deserialize(f)
        self.hashstop = deser_uint256(f)

    def serialize(self):
        r = b""
        r += self.locator.serialize()
        r += ser_uint256(self.hashstop)
        return r

    def __repr__(self):
        return "msg_getblocks(locator=%s hashstop=%064x)" \
            % (repr(self.locator), self.hashstop)


class msg_tx:
    __slots__ = ("tx",)
    msgtype = b"tx"

    def __init__(self, tx=None):
        self.tx = tx if tx is not None else CTransaction()

    def deserialize(self, f):
        self.tx.deserialize(f, network=True)

    def serialize(self):
        return self.tx.serialize_network()

    def __repr__(self):
        return "msg_tx(tx=%s)" % (repr(self.tx))

class msg_wtxidrelay:
    __slots__ = ()
    msgtype = b"wtxidrelay"

    def __init__(self):
        pass

    def deserialize(self, f):
        pass

    def serialize(self):
        return b""

    def __repr__(self):
        return "msg_wtxidrelay()"


class msg_no_witness_tx(msg_tx):
    __slots__ = ()

    def serialize(self):
        return self.tx.serialize_network(with_witness=False)


class msg_block:
    __slots__ = ("block",)
    msgtype = b"block"

    def __init__(self, block=None):
        if block is None:
            self.block = CBlock()
        else:
            self.block = block

    def deserialize(self, f):
        # SYSCOIN: Only a full wire message consumes the trailing NEVM vector.
        self.block.deserialize(f, with_nevm=True)

    def serialize(self):
        return self.block.serialize() + self.block.serialize_nevm()

    def __repr__(self):
        return "msg_block(block=%s)" % (repr(self.block))


class msg_blocknopoda(msg_block):
    msgtype = b"blocknopoda"


# for cases where a user needs tighter control over what is sent over the wire
# note that the user must supply the name of the msgtype, and the data
class msg_generic:
    # SYSCOIN: malformed PQ-message tests need the documented dynamic command.
    __slots__ = ("data", "msgtype")

    def __init__(self, msgtype, data=None):
        self.msgtype = msgtype
        self.data = data

    def serialize(self):
        return self.data

    def __repr__(self):
        return "msg_generic()"


class msg_no_witness_block(msg_block):
    __slots__ = ()
    def serialize(self):
        # SYSCOIN: Stripping witnesses does not strip the NEVM vector.
        return self.block.serialize(with_witness=False) + self.block.serialize_nevm()


class msg_getaddr:
    __slots__ = ()
    msgtype = b"getaddr"

    def __init__(self):
        pass

    def deserialize(self, f):
        pass

    def serialize(self):
        return b""

    def __repr__(self):
        return "msg_getaddr()"


class msg_ping:
    __slots__ = ("nonce",)
    msgtype = b"ping"

    def __init__(self, nonce=0):
        self.nonce = nonce

    def deserialize(self, f):
        self.nonce = struct.unpack("<Q", f.read(8))[0]

    def serialize(self):
        r = b""
        r += struct.pack("<Q", self.nonce)
        return r

    def __repr__(self):
        return "msg_ping(nonce=%08x)" % self.nonce


class msg_pong:
    __slots__ = ("nonce",)
    msgtype = b"pong"

    def __init__(self, nonce=0):
        self.nonce = nonce

    def deserialize(self, f):
        self.nonce = struct.unpack("<Q", f.read(8))[0]

    def serialize(self):
        r = b""
        r += struct.pack("<Q", self.nonce)
        return r

    def __repr__(self):
        return "msg_pong(nonce=%08x)" % self.nonce


class msg_mempool:
    __slots__ = ()
    msgtype = b"mempool"

    def __init__(self):
        pass

    def deserialize(self, f):
        pass

    def serialize(self):
        return b""

    def __repr__(self):
        return "msg_mempool()"


class msg_notfound:
    __slots__ = ("vec", )
    msgtype = b"notfound"

    def __init__(self, vec=None):
        self.vec = vec or []

    def deserialize(self, f):
        self.vec = deser_vector(f, CInv)

    def serialize(self):
        return ser_vector(self.vec)

    def __repr__(self):
        return "msg_notfound(vec=%s)" % (repr(self.vec))


class msg_sendheaders:
    __slots__ = ()
    msgtype = b"sendheaders"

    def __init__(self):
        pass

    def deserialize(self, f):
        pass

    def serialize(self):
        return b""

    def __repr__(self):
        return "msg_sendheaders()"


# getheaders message has
# number of entries
# vector of hashes
# hash_stop (hash of last desired block header, 0 to get as many as possible)
class msg_getheaders:
    __slots__ = ("hashstop", "locator",)
    msgtype = b"getheaders"

    def __init__(self):
        self.locator = CBlockLocator()
        self.hashstop = 0

    def deserialize(self, f):
        self.locator = CBlockLocator()
        self.locator.deserialize(f)
        self.hashstop = deser_uint256(f)

    def serialize(self):
        r = b""
        r += self.locator.serialize()
        r += ser_uint256(self.hashstop)
        return r

    def __repr__(self):
        return "msg_getheaders(locator=%s, stop=%064x)" \
            % (repr(self.locator), self.hashstop)


# headers message has
# <count> <vector of block headers>
class msg_headers:
    __slots__ = ("headers",)
    msgtype = b"headers"

    def __init__(self, headers=None):
        self.headers = headers if headers is not None else []

    def deserialize(self, f):
        # SYSCOIN: HEADERS encodes empty blocks, including an empty payload on NEVM.
        for _ in range(deser_compact_size(f)):
            header = CBlockHeader()
            header.deserialize(f)
            header.calc_sha256()
            deser_compact_size(f)  # Transaction count
            if header.is_nevm():
                deser_compact_size(f)  # NEVM payload length
            self.headers.append(header)

    def serialize(self):
        return ser_compact_size(len(self.headers)) + b"".join(
            CBlockHeader.serialize(h) + (b"\x00\x00" if h.is_nevm() else b"\x00")
            for h in self.headers)

    def __repr__(self):
        return "msg_headers(headers=%s)" % repr(self.headers)


class msg_merkleblock:
    __slots__ = ("merkleblock",)
    msgtype = b"merkleblock"

    def __init__(self, merkleblock=None):
        if merkleblock is None:
            self.merkleblock = CMerkleBlock()
        else:
            self.merkleblock = merkleblock

    def deserialize(self, f):
        self.merkleblock.deserialize(f)

    def serialize(self):
        return self.merkleblock.serialize()

    def __repr__(self):
        return "msg_merkleblock(merkleblock=%s)" % (repr(self.merkleblock))


class msg_filterload:
    __slots__ = ("data", "nHashFuncs", "nTweak", "nFlags")
    msgtype = b"filterload"

    def __init__(self, data=b'00', nHashFuncs=0, nTweak=0, nFlags=0):
        self.data = data
        self.nHashFuncs = nHashFuncs
        self.nTweak = nTweak
        self.nFlags = nFlags

    def deserialize(self, f):
        self.data = deser_string(f)
        self.nHashFuncs = struct.unpack("<I", f.read(4))[0]
        self.nTweak = struct.unpack("<I", f.read(4))[0]
        self.nFlags = struct.unpack("<B", f.read(1))[0]

    def serialize(self):
        r = b""
        r += ser_string(self.data)
        r += struct.pack("<I", self.nHashFuncs)
        r += struct.pack("<I", self.nTweak)
        r += struct.pack("<B", self.nFlags)
        return r

    def __repr__(self):
        return "msg_filterload(data={}, nHashFuncs={}, nTweak={}, nFlags={})".format(
            self.data, self.nHashFuncs, self.nTweak, self.nFlags)


class msg_filteradd:
    __slots__ = ("data")
    msgtype = b"filteradd"

    def __init__(self, data):
        self.data = data

    def deserialize(self, f):
        self.data = deser_string(f)

    def serialize(self):
        r = b""
        r += ser_string(self.data)
        return r

    def __repr__(self):
        return "msg_filteradd(data={})".format(self.data)


class msg_filterclear:
    __slots__ = ()
    msgtype = b"filterclear"

    def __init__(self):
        pass

    def deserialize(self, f):
        pass

    def serialize(self):
        return b""

    def __repr__(self):
        return "msg_filterclear()"


class msg_feefilter:
    __slots__ = ("feerate",)
    msgtype = b"feefilter"

    def __init__(self, feerate=0):
        self.feerate = feerate

    def deserialize(self, f):
        self.feerate = struct.unpack("<Q", f.read(8))[0]

    def serialize(self):
        r = b""
        r += struct.pack("<Q", self.feerate)
        return r

    def __repr__(self):
        return "msg_feefilter(feerate=%08x)" % self.feerate


class msg_sendcmpct:
    __slots__ = ("announce", "version")
    msgtype = b"sendcmpct"

    def __init__(self, announce=False, version=1):
        self.announce = announce
        self.version = version

    def deserialize(self, f):
        self.announce = struct.unpack("<?", f.read(1))[0]
        self.version = struct.unpack("<Q", f.read(8))[0]

    def serialize(self):
        r = b""
        r += struct.pack("<?", self.announce)
        r += struct.pack("<Q", self.version)
        return r

    def __repr__(self):
        return "msg_sendcmpct(announce=%s, version=%lu)" % (self.announce, self.version)


class msg_cmpctblock:
    __slots__ = ("header_and_shortids",)
    msgtype = b"cmpctblock"

    def __init__(self, header_and_shortids = None):
        self.header_and_shortids = header_and_shortids

    def deserialize(self, f):
        self.header_and_shortids = P2PHeaderAndShortIDs()
        self.header_and_shortids.deserialize(f)

    def serialize(self):
        r = b""
        r += self.header_and_shortids.serialize()
        return r

    def __repr__(self):
        return "msg_cmpctblock(HeaderAndShortIDs=%s)" % repr(self.header_and_shortids)


class msg_getblocktxn:
    __slots__ = ("block_txn_request",)
    msgtype = b"getblocktxn"

    def __init__(self):
        self.block_txn_request = None

    def deserialize(self, f):
        self.block_txn_request = BlockTransactionsRequest()
        self.block_txn_request.deserialize(f)

    def serialize(self):
        r = b""
        r += self.block_txn_request.serialize()
        return r

    def __repr__(self):
        return "msg_getblocktxn(block_txn_request=%s)" % (repr(self.block_txn_request))


class msg_blocktxn:
    __slots__ = ("block_transactions",)
    msgtype = b"blocktxn"

    def __init__(self):
        self.block_transactions = BlockTransactions()

    def deserialize(self, f):
        self.block_transactions.deserialize(f)

    def serialize(self):
        r = b""
        r += self.block_transactions.serialize()
        return r

    def __repr__(self):
        return "msg_blocktxn(block_transactions=%s)" % (repr(self.block_transactions))


class msg_getmnlistd():
    msgtype = b"getmnlistd"

    def __init__(self, baseBlockHash=0, blockHash=0):
        self.baseBlockHash = baseBlockHash
        self.blockHash = blockHash

    def deserialize(self, f):
        self.baseBlockHash = deser_uint256(f)
        self.blockHash = deser_uint256(f)

    def serialize(self):
        r = b""
        r += ser_uint256(self.baseBlockHash)
        r += ser_uint256(self.blockHash)
        return r

    def __repr__(self):
        return "msg_getmnlistd(baseBlockHash=%064x, blockHash=%064x)" % (self.baseBlockHash, self.blockHash)

# SYSCOIN: GETCLSIG supports either an empty best-certificate request or one
# exact logical ID for a targeted retry.
class msg_getclsig:
    __slots__ = ("logical_id",)
    msgtype = b"getclsig"

    def __init__(self, logical_id=None):
        self.logical_id = logical_id

    def deserialize(self, f):
        payload = f.read()
        assert len(payload) in (0, 32)
        self.logical_id = None if not payload else uint256_from_str(payload)

    def serialize(self):
        return b"" if self.logical_id is None else ser_uint256(self.logical_id)

    def __repr__(self):
        if self.logical_id is None:
            return "msg_getclsig(best=True)"
        return "msg_getclsig(logical_id=%064x)" % self.logical_id


# SYSCOIN BEGIN: Post-quantum ChainLock and payment-audit wire messages.
class msg_clann:
    """A final ChainLock's exact witness and scheduled signer set."""
    msgtype = b"clann"
    wire = struct.Struct("<32s32si32s32sB200s")

    def __init__(self, logical_id=0, witness_id=0, height=0, block_hash=0,
                 quorum_context_hash=0, selected_quorum_mask=0, signer_bitmaps=bytes(200)):
        self.logical_id = logical_id
        self.witness_id = witness_id
        self.height = height
        self.block_hash = block_hash
        self.quorum_context_hash = quorum_context_hash
        self.selected_quorum_mask = selected_quorum_mask
        self.signer_bitmaps = signer_bitmaps

    def deserialize(self, f):
        logical, witness, self.height, block, context, self.selected_quorum_mask, self.signer_bitmaps = self.wire.unpack(f.read())
        self.logical_id = uint256_from_str(logical)
        self.witness_id = uint256_from_str(witness)
        self.block_hash = uint256_from_str(block)
        self.quorum_context_hash = uint256_from_str(context)

    def serialize(self):
        assert len(self.signer_bitmaps) == 200
        return self.wire.pack(ser_uint256(self.logical_id), ser_uint256(self.witness_id),
                              self.height, ser_uint256(self.block_hash), ser_uint256(self.quorum_context_hash),
                              self.selected_quorum_mask, self.signer_bitmaps)

    def __repr__(self):
        return "msg_clann(logical_id=%064x, witness_id=%064x, height=%d)" % (
            self.logical_id, self.witness_id, self.height)


class msg_getcldata:
    """Request an exact ChainLock witness. CLNOTFOUND echoes the attempt ID."""
    msgtype = b"getcldata"
    wire = struct.Struct("<32s32sBQ")
    FULL = 0
    COMPACT = 1
    PARTIAL_FULL = 2
    PARTIAL_COMPACT = 3

    def __init__(self, logical_id=0, witness_id=0, encoding=FULL, attempt_id=1, missing=b""):
        self.logical_id = logical_id
        self.witness_id = witness_id
        self.encoding = encoding
        self.attempt_id = attempt_id
        self.missing = missing

    def deserialize(self, f):
        logical, witness, self.encoding, self.attempt_id = self.wire.unpack(f.read(self.wire.size))
        self.logical_id = uint256_from_str(logical)
        self.witness_id = uint256_from_str(witness)
        self.missing = f.read(200) if self.encoding in (self.PARTIAL_FULL, self.PARTIAL_COMPACT) else b""
        assert not f.read()
        self.serialize()

    def serialize(self):
        assert len(self.missing) == (200 if self.encoding in (self.PARTIAL_FULL, self.PARTIAL_COMPACT) else 0)
        return (self.wire.pack(ser_uint256(self.logical_id), ser_uint256(self.witness_id), self.encoding, self.attempt_id)
                + self.missing)

    def __repr__(self):
        return "%s(logical_id=%064x, witness_id=%064x, encoding=%d, attempt_id=%d)" % (
            type(self).__name__, self.logical_id, self.witness_id, self.encoding, self.attempt_id)


class msg_clnotfound(msg_getcldata):
    """The exact witness requested is unavailable."""
    msgtype = b"clnotfound"


class msg_pqclshare:
    """Opaque fixed-width post-quantum ChainLock share."""
    msgtype = b"pqclshare"

    def __init__(self, payload=b""):
        self.payload = payload

    def deserialize(self, f):
        self.payload = f.read()

    def serialize(self):
        return self.payload

    def __repr__(self):
        return "msg_pqclshare(bytes=%d)" % len(self.payload)

class msg_pqclbatch(msg_pqclshare):
    msgtype = b"pqclbatch"

    @classmethod
    def from_shares(cls, shares):
        assert 2 <= len(shares) <= 8
        statement = shares[0][:32]
        forms = {694: 0, 1254: 1}
        assert all(share[:32] == statement for share in shares)
        return cls(statement + bytes([len(shares)]) +
                   b"".join(bytes([forms[len(share)]]) + share[32:] for share in shares))


class msg_pqclack(msg_pqclshare):
    msgtype = b"pqclack"


class _OpaqueChainLockMessage:

    def __init__(self, payload=b""):
        self.payload = payload

    def deserialize(self, f):
        self.payload = f.read()

    def serialize(self):
        return self.payload

    def __repr__(self):
        return "%s(bytes=%d)" % (type(self).__name__, len(self.payload))


class msg_clsig(_OpaqueChainLockMessage):
    """Full certificate returned for an exact witness and request attempt."""
    msgtype = b"clsig"
    prefix = struct.Struct("<32sQ")

    def __init__(self, payload=b"", witness_id=0, attempt_id=0):
        super().__init__(payload)
        self.witness_id = witness_id
        self.attempt_id = attempt_id

    @classmethod
    def for_request(cls, request, payload):
        return cls(payload, request.witness_id, request.attempt_id)

    def deserialize(self, f):
        witness, self.attempt_id = self.prefix.unpack(f.read(self.prefix.size))
        self.witness_id = uint256_from_str(witness)
        super().deserialize(f)

    def serialize(self):
        return self.prefix.pack(ser_uint256(self.witness_id), self.attempt_id) + self.payload


class msg_cmpclsig(_OpaqueChainLockMessage):
    """One-sibling ChainLock certificate."""
    msgtype = b"cmpclsig"


class msg_partclsig:
    """Exact requested signatures in roster and member order."""
    msgtype = b"partclsig"
    prefix = struct.Struct("<32s32sQ")

    def __init__(self, logical_id=0, witness_id=0, attempt_id=1, signatures=b""):
        self.logical_id = logical_id
        self.witness_id = witness_id
        self.attempt_id = attempt_id
        self.signatures = signatures

    def deserialize(self, f):
        logical, witness, self.attempt_id = self.prefix.unpack(f.read(self.prefix.size))
        self.logical_id = uint256_from_str(logical)
        self.witness_id = uint256_from_str(witness)
        self.signatures = f.read()

    def serialize(self):
        return self.prefix.pack(ser_uint256(self.logical_id), ser_uint256(self.witness_id), self.attempt_id) + self.signatures

    def __repr__(self):
        return "msg_partclsig(witness_id=%064x, attempt_id=%d, bytes=%d)" % (
            self.witness_id, self.attempt_id, len(self.signatures))


class msg_cldesc(_OpaqueChainLockMessage):
    """Public reconstruction data for one authenticated roster member."""
    msgtype = b"cldesc"


class msg_getcldesc(_OpaqueChainLockMessage):
    """One roster ID and a bitmap of requested descriptors."""
    msgtype = b"getcldesc"


class msg_clcache(_OpaqueChainLockMessage):
    """Per-roster descriptor availability for a peer."""
    msgtype = b"clcache"


class msg_getpqpose:
    """Request one exact payment-audit witness from durable storage."""
    __slots__ = ("witness_id",)
    msgtype = b"getpqpose"

    def __init__(self, witness_id=0):
        self.witness_id = witness_id

    def deserialize(self, f):
        self.witness_id = deser_uint256(f)
        assert not f.read()

    def serialize(self):
        return ser_uint256(self.witness_id)

    def __repr__(self):
        return "msg_getpqpose(witness_id=%064x)" % self.witness_id


class msg_pqposecert:
    """Opaque fixed-width final payment-audit certificate."""
    __slots__ = ("payload",)
    msgtype = b"pqposecert"

    def __init__(self, payload=b""):
        self.payload = payload

    def deserialize(self, f):
        self.payload = f.read()

    def serialize(self):
        return self.payload

    def __repr__(self):
        return "msg_pqposecert(bytes=%d)" % len(self.payload)

# SYSCOIN END: Post-quantum ChainLock and payment-audit wire messages.

class msg_no_witness_blocktxn(msg_blocktxn):
    __slots__ = ()

    def serialize(self):
        return self.block_transactions.serialize(with_witness=False)


class msg_getcfilters:
    __slots__ = ("filter_type", "start_height", "stop_hash")
    msgtype =  b"getcfilters"

    def __init__(self, filter_type=None, start_height=None, stop_hash=None):
        self.filter_type = filter_type
        self.start_height = start_height
        self.stop_hash = stop_hash

    def deserialize(self, f):
        self.filter_type = struct.unpack("<B", f.read(1))[0]
        self.start_height = struct.unpack("<I", f.read(4))[0]
        self.stop_hash = deser_uint256(f)

    def serialize(self):
        r = b""
        r += struct.pack("<B", self.filter_type)
        r += struct.pack("<I", self.start_height)
        r += ser_uint256(self.stop_hash)
        return r

    def __repr__(self):
        return "msg_getcfilters(filter_type={:#x}, start_height={}, stop_hash={:x})".format(
            self.filter_type, self.start_height, self.stop_hash)

class msg_cfilter:
    __slots__ = ("filter_type", "block_hash", "filter_data")
    msgtype =  b"cfilter"

    def __init__(self, filter_type=None, block_hash=None, filter_data=None):
        self.filter_type = filter_type
        self.block_hash = block_hash
        self.filter_data = filter_data

    def deserialize(self, f):
        self.filter_type = struct.unpack("<B", f.read(1))[0]
        self.block_hash = deser_uint256(f)
        self.filter_data = deser_string(f)

    def serialize(self):
        r = b""
        r += struct.pack("<B", self.filter_type)
        r += ser_uint256(self.block_hash)
        r += ser_string(self.filter_data)
        return r

    def __repr__(self):
        return "msg_cfilter(filter_type={:#x}, block_hash={:x})".format(
            self.filter_type, self.block_hash)

class msg_getcfheaders:
    __slots__ = ("filter_type", "start_height", "stop_hash")
    msgtype =  b"getcfheaders"

    def __init__(self, filter_type=None, start_height=None, stop_hash=None):
        self.filter_type = filter_type
        self.start_height = start_height
        self.stop_hash = stop_hash

    def deserialize(self, f):
        self.filter_type = struct.unpack("<B", f.read(1))[0]
        self.start_height = struct.unpack("<I", f.read(4))[0]
        self.stop_hash = deser_uint256(f)

    def serialize(self):
        r = b""
        r += struct.pack("<B", self.filter_type)
        r += struct.pack("<I", self.start_height)
        r += ser_uint256(self.stop_hash)
        return r

    def __repr__(self):
        return "msg_getcfheaders(filter_type={:#x}, start_height={}, stop_hash={:x})".format(
            self.filter_type, self.start_height, self.stop_hash)

class msg_cfheaders:
    __slots__ = ("filter_type", "stop_hash", "prev_header", "hashes")
    msgtype =  b"cfheaders"

    def __init__(self, filter_type=None, stop_hash=None, prev_header=None, hashes=None):
        self.filter_type = filter_type
        self.stop_hash = stop_hash
        self.prev_header = prev_header
        self.hashes = hashes

    def deserialize(self, f):
        self.filter_type = struct.unpack("<B", f.read(1))[0]
        self.stop_hash = deser_uint256(f)
        self.prev_header = deser_uint256(f)
        self.hashes = deser_uint256_vector(f)

    def serialize(self):
        r = b""
        r += struct.pack("<B", self.filter_type)
        r += ser_uint256(self.stop_hash)
        r += ser_uint256(self.prev_header)
        r += ser_uint256_vector(self.hashes)
        return r

    def __repr__(self):
        return "msg_cfheaders(filter_type={:#x}, stop_hash={:x})".format(
            self.filter_type, self.stop_hash)

class msg_getcfcheckpt:
    __slots__ = ("filter_type", "stop_hash")
    msgtype =  b"getcfcheckpt"

    def __init__(self, filter_type=None, stop_hash=None):
        self.filter_type = filter_type
        self.stop_hash = stop_hash

    def deserialize(self, f):
        self.filter_type = struct.unpack("<B", f.read(1))[0]
        self.stop_hash = deser_uint256(f)

    def serialize(self):
        r = b""
        r += struct.pack("<B", self.filter_type)
        r += ser_uint256(self.stop_hash)
        return r

    def __repr__(self):
        return "msg_getcfcheckpt(filter_type={:#x}, stop_hash={:x})".format(
            self.filter_type, self.stop_hash)

class msg_cfcheckpt:
    __slots__ = ("filter_type", "stop_hash", "headers")
    msgtype =  b"cfcheckpt"

    def __init__(self, filter_type=None, stop_hash=None, headers=None):
        self.filter_type = filter_type
        self.stop_hash = stop_hash
        self.headers = headers

    def deserialize(self, f):
        self.filter_type = struct.unpack("<B", f.read(1))[0]
        self.stop_hash = deser_uint256(f)
        self.headers = deser_uint256_vector(f)

    def serialize(self):
        r = b""
        r += struct.pack("<B", self.filter_type)
        r += ser_uint256(self.stop_hash)
        r += ser_uint256_vector(self.headers)
        return r

    def __repr__(self):
        return "msg_cfcheckpt(filter_type={:#x}, stop_hash={:x})".format(
            self.filter_type, self.stop_hash)

class msg_sendtxrcncl:
    __slots__ = ("version", "salt")
    msgtype = b"sendtxrcncl"

    def __init__(self):
        self.version = 0
        self.salt = 0

    def deserialize(self, f):
        self.version = struct.unpack("<I", f.read(4))[0]
        self.salt = struct.unpack("<Q", f.read(8))[0]

    def serialize(self):
        r = b""
        r += struct.pack("<I", self.version)
        r += struct.pack("<Q", self.salt)
        return r

    def __repr__(self):
        return "msg_sendtxrcncl(version=%lu, salt=%lu)" %\
            (self.version, self.salt)

class TestFrameworkScript(unittest.TestCase):
    # SYSCOIN: v137 sends PoDA alongside each unspendable output, before witness data.
    def test_poda_transactions(self):
        tx = CTransaction()
        tx.nVersion = SYSCOIN_TX_VERSION_NEVM_DATA_SHA3
        tx.vin = [CTxIn()]
        tx.vout = [CTxOut(0, b"\x6a\x01a"), CTxOut(1, b"\x51"), CTxOut(0, b"\x6a\x01b")]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"witness"]
        first, change, last = [out.serialize() for out in tx.vout]
        for kind, raw in ((msg_tx, tx.serialize()), (msg_no_witness_tx, tx.serialize_without_witness())):
            for data in (b"", bytes(253)):
                outputs = first + ser_string(data) + change + last + b"\x00"
                wire = raw.replace(first + change + last, outputs)
                stream = BytesIO(wire + b"next")
                message = kind()
                message.deserialize(stream)
                self.assertEqual(stream.read(), b"next")
                self.assertEqual(message.serialize(), wire)
                self.assertEqual([out.vchNEVMData for out in message.tx.vout], [data, b"", b""])
                self.assertEqual(message.tx.serialize(), raw)
                self.assertEqual(message.tx.rehash(), tx.rehash())
                self.assertEqual(message.tx.getwtxid(), hash256(raw)[::-1].hex())

    # SYSCOIN: Keep the header, transaction count and trailing NEVM field distinct.
    def test_nevm_header_boundaries(self):
        raw = struct.pack("<i", 4 | VERSION_NEVM) + bytes(76)
        tx = CTransaction()
        tx.vin = [CTxIn()]
        body = b"\x01" + tx.serialize()
        payload = ser_string(b"nevmblock")
        stream = BytesIO(raw + body + payload)
        block = CBlock()
        block.deserialize(stream)
        self.assertEqual(CBlockHeader(block).serialize(), raw)
        self.assertEqual(block.serialize(), raw + body)
        self.assertEqual(stream.read(), payload)

        mixed = b"\x02" + raw + b"\x00\x00" + CBlockHeader().serialize() + b"\x00"
        stream = BytesIO(mixed)
        headers = msg_headers()
        headers.deserialize(stream)
        self.assertEqual(stream.read(), b"")
        self.assertEqual(headers.serialize(), mixed)
        self.assertEqual(msg_headers([block]).serialize(), b"\x01" + raw + b"\x00\x00")

        # SYSCOIN: Both flag bits may also occur in a Bitcoin parent's version.
        parent = struct.pack("<i", 0x20000180) + bytes(range(76))
        child = struct.pack("<i", 4 | VERSION_AUXPOW | VERSION_NEVM) + bytes(76)
        proof = tx.serialize() + bytes(32 + 1 + 4 + 1 + 4) + parent
        stream = BytesIO(child + proof + body + payload)
        block.deserialize(stream)
        self.assertEqual(block.serialize(), child + proof + body)
        self.assertEqual(stream.read(), payload)
        self.assertEqual(block.rehash(), uint256_from_str(hash256(child)))
        self.assertEqual(block.auxpow.parentBlock.rehash(), uint256_from_str(hash256(parent)))

    # SYSCOIN: P2P owns the NEVM suffix. Raw replay tests supply it separately.
    def test_nevm_block_messages(self):
        tx = CTransaction()
        tx.vin = [CTxIn()]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(32)]
        parent = struct.pack("<I", 0x20000180) + bytes(76)

        def wire(flags, encoded):
            raw = struct.pack("<i", 4 | flags) + bytes(76)
            aux = encoded + bytes(42) + parent if flags & VERSION_AUXPOW else b""
            suffix = ser_string(bytes(253)) if flags & VERSION_NEVM else b""
            return raw + aux + b"\x01" + encoded + suffix

        for flags in (0, VERSION_AUXPOW, VERSION_NEVM, VERSION_AUXPOW | VERSION_NEVM):
            full = wire(flags, tx.serialize())
            stripped = wire(flags, tx.serialize_without_witness())
            for kind in (msg_block, msg_blocknopoda, msg_no_witness_block):
                data = stripped if kind is msg_no_witness_block else full
                stream = BytesIO(data + b"next")
                message = kind()
                message.deserialize(stream)
                self.assertEqual(stream.read(), b"next")
                self.assertEqual(message.serialize(), data)
                self.assertEqual(msg_no_witness_block(message.block).serialize(), stripped)
                self.assertEqual(message.block.rehash(), uint256_from_str(hash256(data[:80])))

    def test_nevm_connect_serialization(self):
        def string(raw):
            n = len(raw)
            return (bytes([n]) if n < 253 else b"\xfd" + struct.pack("<H", n)) + raw

        def roundtrip(cls, raw):
            stream = BytesIO(raw)
            obj = cls()
            obj.deserialize(stream)
            self.assertEqual(stream.read(), b"")
            self.assertEqual(obj.serialize(), raw)
            return obj

        a, b, c = bytes(range(20)), b"\x22" * 20, b"\x33" * 20
        diff = (b"\x01" + string(a) + struct.pack("<I", 0xffffffff)
                + b"\x01" + string(b) + string(c) + struct.pack("<I", 257)
                + b"\x01" + string(c))
        decoded = roundtrip(CDeterministicMNListNEVMAddressDiff, diff)
        self.assertEqual(decoded.addedMNNEVM[0].collateralHeight, 0xffffffff)
        self.assertEqual(decoded.updatedMNNEVM[0].oldAddress, b)
        self.assertEqual(decoded.updatedMNNEVM[0].newAddress, c)
        self.assertEqual(decoded.removedMNNEVM[0].address, c)
        roundtrip(CDeterministicMNListNEVMAddressDiff, b"\x00" * 3)

        blobs = [b"", b"abc", bytes(range(253))]
        data = b"\x03" + b"".join(string(blob) for blob in blobs)
        self.assertEqual(roundtrip(NEVMDataVec, data).data, blobs)
        roundtrip(NEVMDataVec, b"\xfd\xfd\x00" + b"\x00" * 253)

        # Synthetic wire data, not an execution-valid block.
        execution = b"\x11" * 32 + b"\x22" * 32 + b"\x33" * 32 + string(b"\xc0")
        sys_hash, btc_hash = b"\x44" * 32, b"\x55" * 32
        payload = execution + sys_hash + data + diff + btc_hash
        roundtrip(CNEVMBlockConnect, payload)
        paired = roundtrip(CNEVMBlockConnectPair, struct.pack("<Q", 2) + b"\x66" * 32 + payload)
        self.assertEqual(paired.number, 2)
        self.assertEqual(paired.parent_syshash, int.from_bytes(b"\x66" * 32, "little"))
        roundtrip(CNEVMBlockConnect, execution + sys_hash + b"\x00" * 4 + btc_hash)

    def test_getclsig_receive_dispatch(self):
        from test_framework.p2p import P2PInterface

        peer = P2PInterface()
        peer.peer_connect_helper("127.0.0.1", 0, "regtest", timeout_factor=1)
        transport = object()
        peer._transport = transport
        request = msg_getclsig()
        self.assertEqual(request.serialize(), b"")

        # Decode a real wire frame through the shared receive and dispatch path.
        # A following message must still be handled by this ordinary peer.
        peer.data_received(peer.build_message(request) + peer.build_message(msg_pong(7)))
        self.assertEqual(peer.message_count["getclsig"], 1)
        self.assertIsInstance(peer.last_message["getclsig"], msg_getclsig)
        self.assertEqual(peer.last_message["pong"].nonce, 7)
        self.assertIs(peer._transport, transport)
        self.assertTrue(peer.is_connected)
        self.assertEqual(peer.recvbuf, b"")

        class UnknownMessage:
            msgtype = b"unknown"

            def serialize(self):
                return b""

        with patch("test_framework.p2p.logger.exception"):
            with self.assertRaisesRegex(ValueError, "Received unknown msgtype"):
                peer.data_received(peer.build_message(UnknownMessage()))

    def test_addrv2_encode_decode(self):
        def check_addrv2(ip, net):
            addr = CAddress()
            addr.net, addr.ip = net, ip
            ser = addr.serialize_v2()
            actual = CAddress()
            actual.deserialize_v2(BytesIO(ser))
            self.assertEqual(actual, addr)

        check_addrv2("1.65.195.98", CAddress.NET_IPV4)
        check_addrv2("2001:41f0::62:6974:636f:696e", CAddress.NET_IPV6)
        check_addrv2("2bqghnldu6mcug4pikzprwhtjjnsyederctvci6klcwzepnjd46ikjyd.onion", CAddress.NET_TORV3)
        check_addrv2("255fhcp6ajvftnyo7bwz3an3t4a4brhopm3bamyh2iu5r3gnr2rq.b32.i2p", CAddress.NET_I2P)
        check_addrv2("fc32:17ea:e415:c3bf:9808:149d:b5a2:c9aa", CAddress.NET_CJDNS)
