#!/usr/bin/env python3
"""A failed workers comparison keeps only the corresponding synthetic file, by request."""
import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('session_mac', ROOT / 'tools/session-mac.py')
MAC = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MAC)
ROW = 'lldb-core-workers-threads'
PAYLOAD = b'worker fixture sentinel\n'


class WorkerEvidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.work = base / 'run'
        self.work.mkdir(mode=0o700)
        self.args = argparse.Namespace(work=str(self.work), fixtures=str(base / 'fixtures'),
                                       only='^' + ROW + '$', lldb='not-run', sniff='not-run',
                                       lldb_timeout=1, deadline=5, keep_failed_workers=True)
        self.source = self.work / 'cores/workers-work.core'
        self.saved = self.work / 'failed-workers/workers-work.core'
        self.expected = json.loads((MAC.EVID / (ROW + '.facts.json')).read_text())
        self.addCleanup(MAC.DEADLINE.__setitem__, 0, None)

    def check(self, facts):
        def cores(rows, *unused):
            self.assertEqual([r['name'] for r in rows], [ROW])
            self.source.parent.mkdir(exist_ok=True)
            self.source.write_bytes(PAYLOAD)
            return {'workers-work': self.source}

        def read(_):
            if isinstance(facts, Exception):
                raise facts
            return facts

        with patch.object(MAC, 'make_cores', cores), patch.object(MAC, 'facts_sniff', read), \
             patch.object(MAC, 'sniff_core_run', return_value=('raw output', '', 0)), \
             contextlib.redirect_stdout(io.StringIO()):
            return MAC.cmd_check(self.args)

    def check_saved(self):
        self.assertEqual(list(self.work.rglob('*.core')), [self.saved])
        self.assertEqual(self.saved.read_bytes(), PAYLOAD)
        self.assertEqual(self.saved.stat().st_mode & 0o777, 0o400)
        self.assertEqual(self.saved.parent.stat().st_mode & 0o777, 0o700)
        meta = json.loads((self.saved.parent / 'record.json').read_text())
        self.assertEqual(meta['sha256'], hashlib.sha256(PAYLOAD).hexdigest())
        self.assertEqual(meta['row'], ROW)
        self.assertEqual((self.work / (ROW + '.got')).read_text(), 'raw output')

    def test_worker_mismatch(self):
        self.expected[5] = ['frame', 0, 'spin', 'main.c', 46]
        self.assertEqual(self.check(self.expected), 1)
        self.check_saved()
        self.assertEqual(hashlib.sha256(self.saved.read_bytes()).hexdigest(), '0' * 64)

    def test_worker_comparison_error(self):
        with self.assertRaisesRegex(ValueError, 'comparison failed'):
            self.check(ValueError('comparison failed'))
        self.check_saved()

    def test_worker_success(self):
        self.assertEqual(self.check(self.expected), 0)
        self.assertFalse(self.saved.parent.exists())
        self.assertFalse(list(self.work.rglob('*.core')))

    def test_default_cleanup(self):
        self.args.keep_failed_workers = False
        self.assertEqual(self.check([]), 1)
        self.assertFalse(list(self.work.rglob('*.core')))


if __name__ == '__main__':
    unittest.main(verbosity=2)
