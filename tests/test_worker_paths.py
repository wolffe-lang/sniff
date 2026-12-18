#!/usr/bin/env python3
"""Checks specific to the opt-in workers evidence directory."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('worker_rows', Path(__file__).with_name('test_worker_evidence.py'))
ROWS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ROWS)
MAC = ROWS.MAC


class WorkerPaths(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.work = self.base / 'work'
        self.work.mkdir(mode=0o700)
        self.source = self.work / 'cores/workers-work.core'
        self.other = self.base / 'other'
        self.other.write_bytes(b'not a core')
        self.row = next(r for r in MAC.load()['rows'] if r['name'] == ROWS.ROW)

    def test_only_one_row_in_an_empty_directory(self):
        with self.assertRaises(ValueError):
            MAC.worker_take(self.work, [self.row, self.row])
        with self.assertRaises(ValueError):
            MAC.worker_take(self.work, [])
        (self.work / 'cores').symlink_to(self.base, target_is_directory=True)
        with self.assertRaises(ValueError):
            MAC.worker_take(self.work, [self.row])
        alias = self.base / 'alias'
        alias.symlink_to(self.work, target_is_directory=True)
        with self.assertRaises(ValueError):
            MAC.worker_take(alias, [self.row])

    def test_reject_unrelated_or_linked_source(self):
        self.source.parent.mkdir()
        with self.assertRaises(ValueError):
            MAC.keep_workers(self.work, self.other, self.row, 'mismatch')
        self.source.symlink_to(self.other)
        with self.assertRaises(ValueError):
            MAC.keep_workers(self.work, self.source, self.row, 'mismatch')
        self.source.unlink()
        os.link(self.other, self.source)
        with self.assertRaises(ValueError):
            MAC.keep_workers(self.work, self.source, self.row, 'mismatch')
        self.assertEqual(self.other.read_bytes(), b'not a core')
        self.assertFalse((self.work / 'failed-workers').exists())

    def test_no_overwrite_or_destination_link(self):
        self.source.parent.mkdir()
        self.source.write_bytes(ROWS.PAYLOAD)
        (self.work / 'failed-workers').symlink_to(self.base, target_is_directory=True)
        with self.assertRaises(FileExistsError):
            MAC.keep_workers(self.work, self.source, self.row, 'mismatch')
        self.assertFalse((self.base / self.source.name).exists())
        self.assertEqual(self.source.read_bytes(), ROWS.PAYLOAD)

    def test_retention_error_still_fails_and_keeps_the_failed_original(self):
        case = ROWS.WorkerEvidence()
        case.setUp()
        self.addCleanup(case.doCleanups)
        with patch.object(MAC, 'keep_workers', side_effect=OSError('no space')):
            self.assertEqual(case.check([]), 1)
        self.assertEqual(case.source.read_bytes(), ROWS.PAYLOAD)
        self.assertFalse(case.saved.exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
