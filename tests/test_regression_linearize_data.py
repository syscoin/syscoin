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


def record(magic='cee2caff', timestamp=1559520000, nonce=1372898):
    header = struct.pack('<I32s32sIII', 1, bytes(32), hash256(COINBASE), timestamp, 0x1e0fffff, nonce)
    payload = header + b'\x01' + COINBASE
    return hash256(header)[::-1].hex(), bytes.fromhex(magic) + struct.pack('<I', len(payload)) + payload


class LinearizeDataTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.output = self.root / 'bootstrap.dat'
        self.genesis, self.first = record()
        self.next_hash, self.second = record(timestamp=1565000000, nonce=2)

    def export(self, data, hashes, **options):
        (self.root / 'blk00000.dat').write_bytes(data)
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

    def test_repaired_body_needs_exact_indexed_bytes(self):
        # Model NEVM's variable-size trailer including the CompactSize.
        def with_data(data):
            payload = self.second[8:] + bytes([len(data)]) + data
            return self.second[:4] + struct.pack('<I', len(payload)) + payload

        old, active, uncommitted = map(with_data, (b'123', b'QR', b'future'))
        hashes = [self.genesis, self.next_hash]
        indexed = self.root / 'indexed'
        indexed.mkdir()
        pin = indexed / (self.next_hash + '.hex')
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
