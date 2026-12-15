"""Offline regression tests for JSON-RPC batch handling in linearize-hashes."""

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / 'contrib' / 'linearize' / 'linearize-hashes.py'
SPEC = importlib.util.spec_from_file_location('linearize_hashes', SCRIPT)
linearize = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(linearize)


def success(idx, height):
    return {'id': idx, 'result': f'{height:064x}', 'error': None}


class LinearizeHashesTest(unittest.TestCase):
    def export(self, batches, max_height=102, reverse=False):
        settings = {
            'host': 'localhost', 'port': 8370, 'rpcuser': '', 'rpcpassword': '',
            'min_height': 100, 'max_height': max_height,
            'rev_hash_bytes': 'true' if reverse else 'false',
        }
        stdout = io.StringIO()
        stderr = io.StringIO()
        status = 0
        with patch.object(linearize, 'HTTPConnection') as connection:
            conn = connection.return_value
            conn.getresponse.return_value.read.side_effect = [
                json.dumps(batch).encode('utf-8') for batch in batches
            ]
            with redirect_stdout(stdout), redirect_stderr(stderr):
                try:
                    linearize.get_block_hashes(settings, max_blocks_per_call=3)
                except SystemExit as err:
                    status = err.code
            self.requests = [json.loads(call[0][2]) for call in conn.request.call_args_list]
        return status, stdout.getvalue(), stderr.getvalue()

    def test_ordered_and_shuffled_replies(self):
        expected = ''.join(f'{height:064x}\n' for height in range(100, 103))
        for order in ((0, 1, 2), (2, 0, 1)):
            with self.subTest(order=order):
                batch = [success(idx, 100 + idx) for idx in order]
                self.assertEqual(self.export([batch]), (0, expected, ''))

    def test_mixed_case_hashes_with_and_without_byte_reversal(self):
        batch = [{'id': 0, 'result': 'aB' + '00' * 30 + 'Cd', 'error': None}]
        for reverse, expected in ((False, 'ab' + '00' * 30 + 'cd'),
                                  (True, 'cd' + '00' * 30 + 'ab')):
            with self.subTest(reverse=reverse):
                self.assertEqual(self.export([batch], max_height=100, reverse=reverse),
                                 (0, expected + '\n', ''))

    def test_multiple_batches_and_byte_reversal(self):
        batches = [
            [success(2, 102), success(0, 100), success(1, 101)],
            [success(1, 104), success(0, 103)],
        ]
        expected = ''.join(f'{height:02x}' + '00' * 31 + '\n' for height in range(100, 105))
        self.assertEqual(self.export(batches, max_height=104, reverse=True), (0, expected, ''))
        self.assertEqual(
            [[(req['id'], req['method'], req['params']) for req in batch] for batch in self.requests],
            [[(0, 'getblockhash', [100]), (1, 'getblockhash', [101]), (2, 'getblockhash', [102])],
             [(0, 'getblockhash', [103]), (1, 'getblockhash', [104])]],
        )

    def test_invalid_batch_writes_no_hashes(self):
        first = success(0, 100)
        second = success(1, 101)
        third = success(2, 102)
        cases = [
            (None, 'no response'),
            ([], 'missing'),
            ([first, second], 'height 102'),
            ([first, third], 'height 101'),
            ([first, second, second], 'duplicate'),
            ([first, second, third, third], 'duplicate'),
            ([first, second, success(-1, 102)], 'invalid response id'),
            ([first, second, success(3, 102)], 'invalid response id'),
            ([first, second, success('2', 102)], 'invalid response id'),
            ([first, success(True, 101), third], 'invalid response id'),
            ([first, second, success(2.0, 102)], 'invalid response id'),
            ([first, second, {'id': 2, 'result': None}], 'height 102'),
            ([first, second, {'id': 2, 'result': 'ab'}], 'height 102'),
            ([first, second, {'id': 2, 'result': 'zz' * 32}], 'height 102'),
        ]
        for batch, diagnostic in cases:
            with self.subTest(batch=batch):
                status, stdout, stderr = self.export([batch])
                self.assertEqual(status, 1)
                self.assertEqual(stdout, '')
                self.assertIn(diagnostic, stderr)

    def test_lookup_error_uses_request_height(self):
        batch = [
            {'id': 2, 'error': {'code': -8, 'message': 'Block height out of range'}},
            success(0, 100), success(1, 101),
        ]
        status, stdout, stderr = self.export([batch])
        self.assertEqual(status, 1)
        self.assertEqual(stdout, '')
        self.assertIn('height 102', stderr)
        self.assertIn('Block height out of range', stderr)

    def test_incomplete_final_batch_preserves_only_complete_batches(self):
        batches = [[success(idx, 100 + idx) for idx in range(3)], [success(0, 103)]]
        status, stdout, stderr = self.export(batches, max_height=104)
        self.assertEqual(status, 1)
        self.assertEqual(stdout, ''.join(f'{height:064x}\n' for height in range(100, 103)))
        self.assertIn('height 104', stderr)


if __name__ == '__main__':
    unittest.main()
