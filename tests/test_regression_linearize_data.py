"""Exercise the bootstrap copier offline with Syscoin genesis records."""

import hashlib
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

LINEARIZE = Path(__file__).resolve().parents[1] / 'contrib' / 'linearize'
# SYSCOIN: Both networks use the same genesis transaction, with different
# headers and message starts. No node or downloaded blocks are required.
COINBASE = bytes.fromhex(
    '0100000001' + '00' * 32 + 'ffffffff4d04ffff001d010445'
    '5468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e20'
    '6272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73'
    'ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828'
    'e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d'
    '578a4c702b6bf11d5fac00000000'
)


def hash256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def record(magic='cee2caff', timestamp=1559520000, nonce=1372898, parent=bytes(32)):
    header = struct.pack('<I32s32sIII', 1, parent, hash256(COINBASE), timestamp, 0x1e0fffff, nonce)
    payload = header + b'\x01' + COINBASE
    return hash256(header)[::-1].hex(), bytes.fromhex(magic) + struct.pack('<I', len(payload)) + payload


class LinearizeDataTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.output = self.root / 'bootstrap.dat'
        self.genesis, self.first = record()
        self.next_hash, self.second = record(timestamp=1565000000, nonce=2, parent=bytes.fromhex(self.genesis)[::-1])

    def export(self, data, hashes, *, first_file=0, **options):
        (self.root / f'blk{first_file:05d}.dat').write_bytes(data)
        (self.root / 'hashlist.txt').write_text(''.join(h + '\n' for h in hashes), encoding='ascii')
        config = {'input': '.', 'output_file': self.output.name, **options}
        (self.root / 'linearize.cfg').write_text(''.join(f'{k}={v}\n' for k, v in config.items()), encoding='utf8')
        return subprocess.run([sys.executable, '-IB', LINEARIZE / 'linearize-data.py', 'linearize.cfg'],
                              cwd=self.root, capture_output=True, text=True, timeout=10)

    def test_example_networks(self):
        example = (LINEARIZE / 'example-linearize.cfg').read_text(encoding='utf8')
        for network, (digest, data) in [('mainnet', record()), ('testnet', record('cee2cafe', 1576000000, 297648))]:
            with self.subTest(network=network):
                section = example.split('# ' + network + '\n')[1].split('\n\n')[0]
                pins = dict(re.findall(r'^#?(netmagic|genesis)=(\w+)$', section, re.MULTILINE))
                self.assertEqual(pins, {'genesis': digest, 'netmagic': data[:4].hex()})
                result = self.export(data, [digest], **pins)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.output.read_bytes(), data)

    def test_mainnet_defaults_and_out_of_order(self):
        hashes = [bytes.fromhex(h)[::-1].hex() for h in (self.genesis, self.next_hash)]
        for cache in (0, 10000):
            with self.subTest(cache=cache):
                result = self.export(self.second + self.first, hashes, rev_hash_bytes=True, out_of_order_cache_sz=cache)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.output.read_bytes(), self.first + self.second)

    def test_reorg_between_hash_batches(self):
        # Both branches are on disk. The first RPC batch ended on the old
        # branch but the next batch starts with a child of its replacement.
        replacement, other = record(nonce=3, parent=bytes.fromhex(self.genesis)[::-1])
        tip, child = record(nonce=4, parent=bytes.fromhex(replacement)[::-1])
        out_of_order = child + other + self.second + self.first
        dest = self.root / 'split'
        dest.mkdir()
        self.output.write_bytes(b'prior export')
        for cache in (0, 10000):
            for split in (False, True):
                with self.subTest(cache=cache, split=split):
                    opts = {'output': 'split', 'max_out_sz': len(self.first)} if split else {}
                    # Exercise both direct writes and the out-of-order drain.
                    data = out_of_order if cache else self.first + self.second + other + child
                    result = self.export(data, [self.genesis, self.next_hash, tip],
                                         out_of_order_cache_sz=cache, **opts)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('Parent mismatch at height 2', result.stderr)
                    self.assertNotIn('Done', result.stdout)
                    self.assertEqual(self.output.read_bytes(), b'prior export')
                    self.assertEqual(list(dest.iterdir()), [])

        hashes = [bytes.fromhex(h)[::-1].hex() for h in (self.genesis, replacement, tip)]
        result = self.export(out_of_order, hashes, rev_hash_bytes=True, out_of_order_cache_sz=0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_bytes(), self.first + other + child)

    def test_incomplete_export_preserves_previous_file(self):
        self.output.write_bytes(b'prior export')
        for data in (self.first, self.first + self.second[:6], self.first + self.second[:32],
                     self.first + self.second[:-1], self.second[:-1]):
            with self.subTest(length=len(data)):
                result = self.export(data, [self.genesis, self.next_hash], genesis=self.genesis, netmagic='cee2caff')
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn('Done', result.stdout)
                self.assertEqual(self.output.read_bytes(), b'prior export')

    def test_invalid_hash_lists_publish_nothing(self):
        for hashes in ([], [self.next_hash], [self.next_hash, self.genesis], [self.genesis] * 2, [self.genesis, 'bad']):
            with self.subTest(hashes=hashes):
                result = self.export(self.first + self.second, hashes)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.output.exists())

    def test_missing_block_never_publishes_new_file(self):
        result = self.export(self.first, [self.genesis, self.next_hash])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('1 of 2 blocks', result.stderr)
        self.assertFalse(self.output.exists())

    def test_split_files_wait_for_complete_input(self):
        dest = self.root / 'split'
        dest.mkdir()
        hashes = [self.genesis, self.next_hash]
        # Even when the first file has already rotated, a missing third
        # record must not publish a partial set.
        result = self.export(self.first + self.second, hashes + ['22' * 32], output='split', max_out_sz=len(self.first))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(dest.iterdir()), [])
        result = self.export(self.first + self.second, hashes, output='split', max_out_sz=len(self.first))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.output.exists())
        self.assertEqual((dest / 'blk00000.dat').read_bytes(), self.first)
        self.assertEqual((dest / 'blk00001.dat').read_bytes(), self.second)

    def test_late_conflict_preserves_single_and_split_outputs(self):
        # The index can select a replacement payload with the same header
        # after a full copy of the requested chain is already on disk.
        hashes = [self.genesis, self.next_hash]
        other = self.second[:-1] + b'Q'
        self.output.write_bytes(b'previous')
        dest = self.root / 'split'
        dest.mkdir()
        for part in (b'', other):
            with self.subTest(same_file=bool(part)):
                (self.root / 'blk00001.dat').write_bytes(b'' if part else other)
                for options in ({}, {'output': 'split', 'max_out_sz': len(self.first)}):
                    result = self.export(self.first + self.second + part, hashes, **options)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(self.next_hash, result.stderr)
                    self.assertEqual(self.output.read_bytes(), b'previous')
                    self.assertEqual(list(dest.iterdir()), [])

    def test_declared_length_cannot_hide_a_short_locktime(self):
        # The missing zero is indistinguishable from preallocation padding
        # unless the copier walks the serialized transaction.
        self.output.write_bytes(b'previous')
        short = self.first[:4] + struct.pack('<I', len(self.first) - 9) + self.first[8:]
        for suffix in (bytes(256), self.second):
            with self.subTest(following_record=bool(suffix.strip(b'\0'))):
                result = self.export(short + suffix, [self.genesis])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(self.genesis, result.stderr)
                self.assertEqual(self.output.read_bytes(), b'previous')

    def test_auxpow_witness_and_nevm_framing_before_split_publication(self):
        header = struct.pack('<I', 1 | (1 << 8) | (1 << 7)) + self.second[12:88]
        child = hash256(header)[::-1].hex()
        witness = COINBASE[:4] + b'\x00\x01' + COINBASE[4:-4] + b'\x02\x00\x01x' + COINBASE[-4:]
        branch = b'\x01' + bytes(32 + 4)
        auxpow = witness + bytes(32) + branch * 2 + self.first[8:88]
        txs = b'\x02' + COINBASE + witness
        data = b'\xfd\xfd\x00' + bytes(253)
        dest = self.root / 'pieces'
        dest.mkdir()

        def export(body, adjustment=0, **options):
            size = len(header) + len(body) + adjustment
            frame = self.first[:4] + struct.pack('<I', size) + header + body
            result = self.export(frame + self.first, [self.genesis, child], **options)
            return frame, result

        for cache in (0, 10000):
            with self.subTest(cache=cache):
                frame, ok = export(auxpow + txs + data, out_of_order_cache_sz=cache)
                self.assertEqual(ok.returncode, 0, ok.stderr)
                self.assertEqual(self.output.read_bytes(), self.first + frame)
                for body, delta in ((auxpow + txs + data, -1), (auxpow + txs + data, 1),
                                    (auxpow + txs + b'\xfd\x01\x00x', 0), (auxpow + txs + b'\xff', 0),
                                    (auxpow + txs + data + b'\x00', 0),
                                    (auxpow[:-1], 0), (auxpow + txs[:-5], 0),
                                    (auxpow + b'\x01' + witness[:5] + b'\x02' + witness[6:] + data, 0),
                                    (auxpow + b'\x01' + witness[:-8] + bytes(5) + data, 0)):
                    _, failed = export(body, delta, out_of_order_cache_sz=cache, output='pieces',
                                       max_out_sz=len(self.first))
                    self.assertNotEqual(failed.returncode, 0)
                    self.assertEqual(list(dest.iterdir()), [])

    def test_block_filenames_use_a_minimum_width_of_five(self):
        hashes = [self.genesis, self.next_hash]
        repaired = self.second[:-1] + b'Q'
        later = self.root / 'blk100000.dat'
        # Noncanonical aliases should not fabricate an interior gap.
        (self.root / 'blk000001.dat').write_bytes(self.first)
        result = self.export(self.first + self.second, hashes, first_file=100000)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_bytes(), self.first + self.second)
        later.write_bytes(repaired)
        result = self.export(self.first + self.second, hashes, first_file=99999)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(self.next_hash, result.stderr)
        self.assertEqual(self.output.read_bytes(), self.first + self.second)
        (self.root / (self.next_hash + '.hex')).write_text(repaired[8:].hex(), encoding='ascii')
        result = self.export(self.first + self.second, hashes, first_file=99999, indexed_blocks='.')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_bytes(), self.first + repaired)
        later.rename(self.root / 'blk100001.dat')
        result = self.export(self.first + self.second, hashes, first_file=99999)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.output.read_bytes(), self.first + repaired)

    def test_repaired_body_needs_exact_indexed_bytes(self):
        # Model NEVM's variable-size trailer including the CompactSize.
        header = struct.pack('<I', 1 | (1 << 7)) + self.second[12:88]
        child = hash256(header)[::-1].hex()

        def with_data(data):
            payload = header + self.second[88:] + bytes([len(data)]) + data
            return self.second[:4] + struct.pack('<I', len(payload)) + payload

        old, active, uncommitted = map(with_data, (b'123', b'QR', b'future'))
        hashes = [self.genesis, child]
        indexed = self.root / 'indexed'
        indexed.mkdir()
        pin = indexed / (child + '.hex')
        for cache in (0, 1, 10000):
            with self.subTest(cache=cache):
                # A failed index flush can leave an even later copy.
                data = old + active + uncommitted + self.first
                result = self.export(data, hashes, out_of_order_cache_sz=cache)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.output.exists())
                pin.write_text(active[8:].hex() + '\n', encoding='ascii')
                result = self.export(data, hashes, indexed_blocks=indexed, out_of_order_cache_sz=cache)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.output.read_bytes(), self.first + active)
                self.output.unlink()

        for invalid in (b'', b'invalid hex', self.first[8:].hex().encode(), active[8:].hex().encode()):
            with self.subTest(pin=invalid[:8]):
                pin.write_bytes(invalid)
                result = self.export(self.first + old, hashes, indexed_blocks=indexed)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.output.exists())

    def test_identical_duplicates_and_unrequested_conflicts(self):
        other = record(nonce=3)[1]
        data = self.second * 2 + self.first + other + other[:-1] + b'Q' + self.second
        for cache in (0, 1, 10000):
            with self.subTest(cache=cache):
                result = self.export(data, [self.genesis, self.next_hash], out_of_order_cache_sz=cache)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.output.read_bytes(), self.first + self.second)

    def test_unreadable_tail_does_not_hide_a_conflict(self):
        hashes = [self.genesis, self.next_hash]
        for tail in (self.second[:-1], bytes(16) + self.second[:-1] + b'Q'):
            result = self.export(self.first + self.second + tail, hashes)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(self.output.exists())
        (self.root / 'blk00002.dat').write_bytes(self.second)
        result = self.export(self.first + self.second, hashes)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())

    def test_single_file_across_months(self):
        result = self.export(self.first + self.second, [self.genesis, self.next_hash], split_timestamp=1)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_bytes(), self.first + self.second)


if __name__ == '__main__':
    unittest.main()
