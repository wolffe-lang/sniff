#!/usr/bin/env python3
"""tools/session-perf.py's memory rows: the limit they hold, the rows they run, and the measurement itself on
stand-in programs (no debugger needed). notes/sn10-memory.md derives the limit."""
import importlib.util
import io
import os
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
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

    def test_wait_keeps_child_cpu_and_rss_together(self):
        cmd = [sys.executable, '-I', '-c', 'sum(i*i for i in range(2000000)); print("finished")']
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as d:
            sample, text = perf.child_take(cmd, str(ROOT), dict(os.environ), d)
        self.assertEqual(sample['exit'], 0)
        self.assertGreater(sample['rss_kib'], 0)
        self.assertGreater(sample['user_us'] + sample['system_us'], 0)
        self.assertEqual(text, 'finished\n')

    def sample_row(self):
        return {'row': 'memory startup-wolf-large-dwarf', 'runs': 1,
                'samples': {tool: [{'exit': 0, 'rss_kib': rss, 'user_us': 20000, 'system_us': 10000,
                                    'facts': [['stop', 'helper', 'a=3,b=4', 'scalars/main.lu', 2]]}]
                            for tool, rss in [('gdb', 56000), ('sniff', 80000)]}}

    def test_missing_child_cpu_refuses_the_pair_by_name(self):
        row = self.sample_row()
        self.assertEqual(perf.check_pairs(row), [])
        del row['samples']['sniff'][0]['user_us']
        self.assertEqual(perf.check_pairs(row), ['sniff sample 1: missing user_us'])

    def test_transcript_mismatch_is_an_independent_refusal(self):
        row = self.sample_row()
        row['samples']['sniff'][0]['facts'][0][-1] = 3
        self.assertEqual(perf.check_pairs(row), ['sniff sample 1: transcript facts differ from gdb sample 1'])

    def test_stop_facts_do_not_erase_the_source_location(self):
        text = ('Breakpoint 1 at 0x100: file /work/fixtures/wolf/scalars/main.lu, line 2.\n'
                'Breakpoint 1, 0x100 in helper (a=3, b=4) at /work/fixtures/wolf/scalars/main.lu:2\n')
        self.assertEqual(perf.memory_facts(text, False), [['stop', 'helper', 'a=3,b=4', 'scalars/main.lu', 2]])
        with self.assertRaisesRegex(ValueError, 'helper stop'):
            perf.memory_facts(text.splitlines()[0], False)

    def test_running_a_mismatched_pair_is_red_even_when_both_children_exit_zero(self):
        output = io.StringIO()
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as d:
            root = Path(d)
            prog = root / 'wolf/scalars/wolf-debug/prog'
            prog.parent.mkdir(parents=True)
            prog.write_bytes(b'standin program')
            (root / 'perf-memory.core').write_bytes(b'standin core')
            for tool, line in [('gdb', 2), ('sniff', 3)]:
                script = root / tool
                script.write_text('#!/bin/sh\ncat <<EOF\n'
                                  f'Breakpoint 1, helper (a=3, b=4) at /work/fixtures/wolf/scalars/main.lu:{line}\n'
                                  '#0  helper (a=3, b=4) at /work/fixtures/wolf/scalars/main.lu:2\n'
                                  '#1  0x123 in main () at /work/fixtures/wolf/scalars/main.lu:9\nEOF\n')
                script.chmod(0o700)
            args = SimpleNamespace(work=d, fixtures=d, sniff=str(root / 'sniff'), runs=1, warmups=0, core=None,
                                   wait4=None, memory_aa=False)
            record = []
            base_peak = perf.peak_of

            def portable_peak(argv):
                if argv == ['/bin/true'] and not Path(argv[0]).exists():
                    argv = ['/usr/bin/true']
                return base_peak(argv)

            with patch.object(perf, 'CWD', d), patch.object(perf, 'peak_of', portable_peak), redirect_stdout(output):
                bad = perf.memory_rows(args, [str(root / 'gdb')], record)
        self.assertEqual(bad, 1, output.getvalue())
        self.assertIn('FAIL memory startup-wolf-large-dwarf: sniff sample 1: transcript facts differ', output.getvalue())
        self.assertIn('PASS memory core-wolf-large-dwarf', output.getvalue())


if __name__ == '__main__':
    unittest.main()
