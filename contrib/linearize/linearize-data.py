#!/usr/bin/env python3
#
# linearize-data.py: Construct a linear, no-fork version of the chain.
#
# Copyright (c) 2013-2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#

import struct
import re
import os
import os.path
import sys
import hashlib
import datetime
import time
import tempfile
from array import array
from collections import namedtuple

settings = {}

def calc_hash_str(blk_hdr):
    blk_hdr_hash = hashlib.sha256(hashlib.sha256(blk_hdr).digest()).digest()
    return blk_hdr_hash[::-1].hex()

def get_blk_dt(blk_hdr):
    members = struct.unpack("<I", blk_hdr[68:68+4])
    nTime = members[0]
    dt = datetime.datetime.fromtimestamp(nTime)
    dt_ym = datetime.datetime(dt.year, dt.month, 1)
    return (dt_ym, nTime)

# When getting the list of block hashes, undo any byte reversals.
def get_block_hashes(settings):
    blkindex = []
    with open(settings['hashlist'], "r", encoding="utf8") as f:
        for number, line in enumerate(f, 1):
            line = line.strip().lower()
            if not re.fullmatch(r'[0-9a-f]{64}', line):
                raise ValueError(f"Invalid block hash on line {number}")
            if settings['rev_hash_bytes'] == 'true':
                line = bytes.fromhex(line)[::-1].hex()
            blkindex.append(line)

    print("Read " + str(len(blkindex)) + " hashes")

    return blkindex

# The block map shouldn't give or receive byte-reversed hashes.
def mkblockmap(blkindex):
    blkmap = {}
    for height,hash in enumerate(blkindex):
        blkmap[hash] = height
    return blkmap

def block_file_range(directory):
    # A pruned snapshot may start above zero. Never skip an interior gap
    # or stop at the first complete prefix: later files may contain repairs.
    with os.scandir(directory) as entries:
        # FlatFileSeq uses %05u with a nonnegative int file number.
        numbers = []
        for entry in entries:
            if re.fullmatch(r'blk[0-9]{5,10}\.dat', entry.name):
                number = int(entry.name[3:-4])
                if number <= 0x7fffffff and entry.name == f'blk{number:05d}.dat':
                    numbers.append(number)
    if not numbers:
        raise ValueError(f'No block files in {directory}')
    return min(numbers), max(numbers)

# CPureBlockHeader serialization flags (src/primitives/pureheader.h).
VERSION_AUXPOW = 1 << 8
VERSION_NEVM = 1 << 7

# SYSCOIN: A short disk length can end inside a locktime or NEVM payload.
# Even the next byte being zero is ambiguous with normal file padding.
# Walk the SER_DISK layout without allocating scripts, witnesses or blobs.
def check_block_framing(header, body):
    offset = 0

    def skip(size):
        nonlocal offset
        offset += size
        if offset > len(body):
            raise ValueError('short block record')

    def byte():
        skip(1)
        return body[offset - 1]

    def compact_size():
        marker = byte()
        if marker < 253:
            return marker
        width, minimum = ((2, 253), (4, 1 << 16), (8, 1 << 32))[marker - 253]
        skip(width)
        value = int.from_bytes(body[offset - width:offset], 'little')
        if value < minimum:
            raise ValueError('non-canonical CompactSize')
        return value

    def transaction():
        skip(4)  # version
        inputs = compact_size()
        flags = byte() if inputs == 0 else 0
        if flags not in (0, 1):
            raise ValueError('unknown transaction flags')
        if flags:
            inputs = compact_size()
        for _ in range(inputs):
            skip(36)  # outpoint
            skip(compact_size())
            skip(4)  # sequence
        # With an empty input vector and zero flags the empty output
        # vector has already been consumed. PoDA blobs are network-only.
        outputs = compact_size() if inputs or flags else 0
        for _ in range(outputs):
            skip(8)
            skip(compact_size())
        if flags:
            has_witness = False
            for _ in range(inputs):
                items = compact_size()
                if items:
                    has_witness = True
                for _ in range(items):
                    skip(compact_size())
            if not has_witness:
                raise ValueError('superfluous witness record')
        skip(4)  # locktime

    version = struct.unpack_from('<I', header)[0]
    if version & VERSION_AUXPOW:  # CAuxPow follows the pure header
        transaction()
        skip(32)
        for _ in range(2):
            skip(32 * compact_size() + 4)  # branch and index
        skip(80)
    for _ in range(compact_size()):
        transaction()
    if version & VERSION_NEVM:  # CBlock::vchNEVMBlockData
        skip(compact_size())
    if offset != len(body):
        raise ValueError('trailing bytes in block record')

# Block header and extent on disk
BlockExtent = namedtuple('BlockExtent', ['fn', 'offset', 'inhdr', 'blkhdr', 'size'])

class BlockDataCopier:
    def __init__(self, settings, blkindex, blkmap):
        self.settings = settings
        self.blkindex = blkindex
        self.blkmap = blkmap

        self.inFn, self.lastInFn = block_file_range(settings['input'])
        # SYSCOIN: the 80-byte header does not identify the NEVM payload.
        # Keep compact disk positions (12 bytes per height), not whole
        # blocks, for comparing later copies even after staging the output.
        self.sourceFiles = array('I', [0]) * len(blkindex)
        self.sourceOffsets = array('Q', [0]) * len(blkindex)
        self.indexed = {}
        if 'indexed_blocks' in settings:
            with os.scandir(settings['indexed_blocks']) as entries:
                for entry in entries:
                    if entry.name.endswith('.hex') and entry.name[:-4] in blkmap:
                        self.indexed[entry.name[:-4]] = entry.path
        self.inF = None
        self.outFn = 0
        self.outsz = 0
        self.outF = None
        self.outFname = None
        self.blkCountIn = 0
        self.blkCountOut = 0

        self.lastDate = datetime.datetime(2000, 1, 1)
        self.highTS = 1408893517 - 315360000
        self.timestampSplit = False
        self.fileOutput = True
        self.setFileTime = False
        self.maxOutSz = settings['max_out_sz']
        if 'output' in settings:
            self.fileOutput = False
        if settings['file_timestamp'] != 0:
            self.setFileTime = True
        if not self.fileOutput and settings['split_timestamp'] != 0:
            self.timestampSplit = True
        # Extents and cache for out-of-order blocks
        self.blockExtents = {}
        self.outOfOrderData = {}
        self.outOfOrderSize = 0 # running total size for items in outOfOrderData

    def closeOutput(self):
        if self.outF is not None:
            self.outF.close()
            self.outF = None
            if self.setFileTime:
                os.utime(self.outFname, (int(time.time()), self.highTS))
            self.outFn += 1
            self.outsz = 0

    def writeBlock(self, inhdr, blk_hdr, rawblock):
        # SYSCOIN: a reorg can put hashes from two branches in one list.
        # Check in output order, including blocks drained from the cache.
        if self.blkCountOut and blk_hdr[4:36][::-1].hex() != self.blkindex[self.blkCountOut - 1]:
            raise ValueError(f'Parent mismatch at height {self.blkCountOut}. '
                             'Regenerate the hash list from a consistent chain.')
        try:
            check_block_framing(blk_hdr, rawblock)
        except ValueError as exc:
            raise ValueError(f'Invalid record for {self.blkindex[self.blkCountOut]} '
                             f'at height {self.blkCountOut}: {exc}') from exc
        blockSizeOnDisk = len(inhdr) + len(blk_hdr) + len(rawblock)
        if not self.fileOutput and self.outsz + blockSizeOnDisk > self.maxOutSz:
            self.closeOutput()

        (blkDate, blkTS) = get_blk_dt(blk_hdr)
        if self.timestampSplit and blkDate > self.lastDate:
            self.lastDate = blkDate
            self.closeOutput()

        if self.outF is None:
            self.outFname = os.path.join(self.staging, "blk%05d.dat" % self.outFn)
            self.outF = open(self.outFname, "xb")

        self.outF.write(inhdr)
        self.outF.write(blk_hdr)
        self.outF.write(rawblock)
        self.outsz = self.outsz + len(inhdr) + len(blk_hdr) + len(rawblock)

        self.blkCountOut = self.blkCountOut + 1
        if blkTS > self.highTS:
            self.highTS = blkTS

        if (self.blkCountOut % 1000) == 0:
            print('%i blocks scanned, %i blocks written (of %i, %.1f%% complete)' %
                    (self.blkCountIn, self.blkCountOut, len(self.blkindex), 100.0 * self.blkCountOut / len(self.blkindex)))

    def inFileName(self, fn):
        return os.path.join(self.settings['input'], "blk%05d.dat" % fn)

    @staticmethod
    def readBody(f, size):
        data = f.read(size)
        if len(data) != size:
            raise ValueError(f"Truncated block in {f.name}")
        return data

    def fetchBlock(self, extent):
        '''Fetch block contents from disk given extents'''
        with open(self.inFileName(extent.fn), "rb") as f:
            f.seek(extent.offset)
            return self.readBody(f, extent.size)

    def selectRecord(self, height, extent):
        block_hash = self.blkindex[height]
        if block_hash in self.indexed:
            # Only accept an exact disk match. Do not copy bytes from an
            # external file or assume the last append reached the index.
            with open(self.indexed[block_hash], encoding='ascii') as f:
                indexed = bytes.fromhex(f.read())
            if (len(indexed) != 80 + extent.size or indexed[:80] != extent.blkhdr
                    or self.fetchBlock(extent) != indexed[80:]):
                return False

        if self.sourceOffsets[height]:
            prefix = extent.inhdr + extent.blkhdr
            with open(self.inFileName(self.sourceFiles[height]), 'rb') as f:
                f.seek(self.sourceOffsets[height] - len(prefix))
                if (self.readBody(f, len(prefix)) != prefix
                        or self.readBody(f, extent.size) != self.fetchBlock(extent)):
                    raise ValueError(f'Conflicting records for {block_hash} at height {height}. '
                                     f'Provide {block_hash}.hex from Core in indexed_blocks.')
            return False

        self.sourceFiles[height] = extent.fn
        self.sourceOffsets[height] = extent.offset
        return True

    def copyOneBlock(self):
        '''Find the next block to be written in the input, and copy it to the output.'''
        extent = self.blockExtents.pop(self.blkCountOut)
        if self.blkCountOut in self.outOfOrderData:
            # If the data is cached, use it from memory and remove from the cache
            rawblock = self.outOfOrderData.pop(self.blkCountOut)
            self.outOfOrderSize -= len(rawblock)
        else: # Otherwise look up data on disk
            rawblock = self.fetchBlock(extent)

        self.writeBlock(extent.inhdr, extent.blkhdr, rawblock)

    def run(self):
        # SYSCOIN: stage on the destination filesystem. A missing block must
        # leave a previously exported bootstrap intact, even after rotation.
        directory = (os.path.dirname(os.path.abspath(self.settings['output_file']))
                     if self.fileOutput else self.settings['output'])
        with tempfile.TemporaryDirectory(dir=directory, prefix='.linearize-') as self.staging:
            try:
                self.copyBlocks()
            finally:
                if self.inF is not None:
                    self.inF.close()
                self.closeOutput()

            for n in range(self.outFn):
                name = "blk%05d.dat" % n
                destination = self.settings['output_file'] if self.fileOutput else os.path.join(directory, name)
                os.replace(os.path.join(self.staging, name), destination)
                print("Output file " + destination)

        print("Done (%i blocks written)" % self.blkCountOut)

    def copyBlocks(self):
        while self.inFn <= self.lastInFn:
            if not self.inF:
                fname = self.inFileName(self.inFn)
                print("Input file " + fname)
                try:
                    self.inF = open(fname, "rb")
                    fileSize = os.fstat(self.inF.fileno()).st_size
                except FileNotFoundError as exc:
                    raise ValueError(f"Missing block data at {fname} after copying "
                                     f"{self.blkCountOut} of {len(self.blkindex)} blocks") from exc

            inhdr = self.inF.read(8)
            # Preallocated block files can end with zero padding.
            if not any(inhdr):
                while padding := self.inF.read(1024 * 1024):
                    if padding.strip(b'\0'):
                        raise ValueError(f"Data after zero padding in {self.inF.name}")
                self.inF.close()
                self.inF = None
                self.inFn = self.inFn + 1
                continue

            if len(inhdr) != 8:
                raise ValueError(f"Truncated record header in {self.inF.name}")
            inMagic = inhdr[:4]
            if (inMagic != self.settings['netmagic']):
                # Seek backwards 7 bytes (skipping the first byte in the previous search)
                # and continue searching from the new position if the magic bytes are not
                # found.
                self.inF.seek(-7, os.SEEK_CUR)
                continue
            inLen = struct.unpack("<I", inhdr[4:])[0] - 80
            if inLen <= 0:
                raise ValueError(f"Invalid block length in {self.inF.name}")
            blk_hdr = self.inF.read(80)
            if len(blk_hdr) != 80:
                raise ValueError(f"Truncated block header in {self.inF.name}")
            if self.inF.tell() + inLen > fileSize:
                raise ValueError(f"Truncated block in {self.inF.name}")
            inExtent = BlockExtent(self.inFn, self.inF.tell(), inhdr, blk_hdr, inLen)

            self.hash_str = calc_hash_str(blk_hdr)
            if self.hash_str not in self.blkmap:
                # Because blocks can be written to files out-of-order as of 0.10, the script
                # may encounter blocks it doesn't know about. Treat as debug output.
                if self.settings['debug_output'] == 'true':
                    print("Skipping unknown block " + self.hash_str)
                self.inF.seek(inLen, os.SEEK_CUR)
                continue

            blkHeight = self.blkmap[self.hash_str]
            self.blkCountIn += 1

            if not self.selectRecord(blkHeight, inExtent):
                self.inF.seek(inLen, os.SEEK_CUR)
                continue

            if self.blkCountOut == blkHeight:
                # If in-order block, just copy
                rawblock = self.readBody(self.inF, inLen)
                self.writeBlock(inhdr, blk_hdr, rawblock)

                # See if we can catch up to prior out-of-order blocks
                while self.blkCountOut in self.blockExtents:
                    self.copyOneBlock()

            else: # If out-of-order, skip over block data for now
                self.blockExtents[blkHeight] = inExtent
                if self.outOfOrderSize < self.settings['out_of_order_cache_sz']:
                    # If there is space in the cache, read the data
                    # Reading the data in file sequence instead of seeking and fetching it later is preferred,
                    # but we don't want to fill up memory
                    self.outOfOrderData[blkHeight] = self.readBody(self.inF, inLen)
                    self.outOfOrderSize += inLen
                else: # If no space in cache, seek forward
                    self.inF.seek(inLen, os.SEEK_CUR)

        if self.blkCountOut != len(self.blkindex):
            missing = self.blkindex[self.blkCountOut]
            raise ValueError(f"Missing block data for {missing} after copying "
                             f"{self.blkCountOut} of {len(self.blkindex)} blocks")


if __name__ == '__main__':
    if len(sys.argv) != 2:
        print("Usage: linearize-data.py CONFIG-FILE")
        sys.exit(1)

    with open(sys.argv[1], encoding="utf8") as f:
        for line in f:
            # skip comment lines
            m = re.search(r'^\s*#', line)
            if m:
                continue

            # parse key=value lines
            m = re.search(r'^(\w+)\s*=\s*(\S.*)$', line)
            if m is None:
                continue
            settings[m.group(1)] = m.group(2)

    # Force hash byte format setting to be lowercase to make comparisons easier.
    # Also place upfront in case any settings need to know about it.
    if 'rev_hash_bytes' not in settings:
        settings['rev_hash_bytes'] = 'false'
    settings['rev_hash_bytes'] = settings['rev_hash_bytes'].lower()

    # SYSCOIN: use the mainnet identity from CMainParams.
    if 'netmagic' not in settings:
        settings['netmagic'] = 'cee2caff'
    if 'genesis' not in settings:
        settings['genesis'] = '0000022642db0346b6e01c2a397471f4f12e65d4f4251ec96c1f85367a61a7ab'
    if 'input' not in settings:
        settings['input'] = 'input'
    if 'hashlist' not in settings:
        settings['hashlist'] = 'hashlist.txt'
    if 'file_timestamp' not in settings:
        settings['file_timestamp'] = 0
    if 'split_timestamp' not in settings:
        settings['split_timestamp'] = 0
    if 'max_out_sz' not in settings:
        settings['max_out_sz'] = 1000 * 1000 * 1000
    if 'out_of_order_cache_sz' not in settings:
        settings['out_of_order_cache_sz'] = 100 * 1000 * 1000
    if 'debug_output' not in settings:
        settings['debug_output'] = 'false'

    settings['max_out_sz'] = int(settings['max_out_sz'])
    settings['split_timestamp'] = int(settings['split_timestamp'])
    settings['file_timestamp'] = int(settings['file_timestamp'])
    settings['out_of_order_cache_sz'] = int(settings['out_of_order_cache_sz'])
    settings['debug_output'] = settings['debug_output'].lower()

    if 'output_file' not in settings and 'output' not in settings:
        print("Missing output file / directory")
        sys.exit(1)

    try:
        settings['netmagic'] = bytes.fromhex(settings['netmagic'])
        if len(settings['netmagic']) != 4:
            raise ValueError("Expected four bytes of network magic")
        blkindex = get_block_hashes(settings)
        if not blkindex or blkindex[0] != settings['genesis'].lower():
            raise ValueError("Hash list must start with the configured genesis block")
        blkmap = mkblockmap(blkindex)
        if len(blkmap) != len(blkindex):
            raise ValueError("Duplicate block hash in hash list")
        BlockDataCopier(settings, blkindex, blkmap).run()
    except (OSError, ValueError, OverflowError) as exc:
        sys.exit(f"Bootstrap export failed: {exc}")
