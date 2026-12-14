#!/usr/bin/env python3
"""tools/session-perf.py's memory rows: the limit they hold, the rows they run, and the measurement itself on
stand-in programs (no debugger needed). notes/sn10-memory.md derives the limit."""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('session_perf', ROOT / 'tools/session-perf.py')
perf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(perf)

# The figure sniff#58 set: sniff's peak at most twice the pinned gdb's on both rows. A looser limit fails here.
LIMIT = 2.0


class MemoryGate(unittest.TestCase):
    def test_limit(self):
        self.assertLessEqual(perf.MEM_LIMIT, LIMIT, 'FAIL memory-limit: the memory rows hold %s, above %s' %
                             (perf.MEM_LIMIT, LIMIT))

    def test_rows(self):
        rows = {name: (prog, lines, core) for name, prog, lines, core in perf.MEM_ROWS}
        self.assertEqual(rows['startup-wolf-large-dwarf'], ('wolf/scalars/wolf-debug/prog', ['break helper', 'run'], False))
        self.assertEqual(rows['core-wolf-large-dwarf'], ('wolf/scalars/wolf-debug/prog', ['bt'], True))

    def test_peak_is_the_childs_own(self):
        # a child that touches 64 MiB, then one that touches 8: the second reads its own peak, not the first's
        big = [sys.executable, '-c', 'b = bytearray(64 << 20); b[::4096] = b"x" * len(b[::4096])']
        small = [sys.executable, '-c', 'b = bytearray(8 << 20); b[::4096] = b"x" * len(b[::4096])']
        env = dict(os.environ)
        hi, rc1 = perf.peak_of(big, cwd=str(ROOT), env=env)
        lo, rc2 = perf.peak_of(small, cwd=str(ROOT), env=env)
        self.assertEqual((rc1, rc2), (0, 0))
        scale = 1024 if sys.platform == 'darwin' else 1  # ru_maxrss is bytes on macOS, KiB on Linux
        self.assertGreater(hi / scale, 64 * 1024)
        self.assertLess(lo / scale, 48 * 1024)

    def test_median(self):
        self.assertEqual(perf.median([5, 1, 3]), 3)
        self.assertEqual(perf.median([4, 1, 3, 2]), 2.5)


if __name__ == '__main__':
    unittest.main()
