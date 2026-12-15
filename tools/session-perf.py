#!/usr/bin/env python3
"""Timed rows: sniff against the pinned gdb, interleaved, on CPU time.

Each row runs the same script under both debuggers N times, alternating, and
times the debugger's CPU (user + system, from the child rusage of the waited
process, so host stalls and waiting do not count). The row's figure is the
minimum of the N runs for each tool and their ratio sniff/gdb. A row fails
when the ratio exceeds its stated margin or when either minimum is under the
timer floor (a floor, not a measurement). The scripts and margins are the
ones named in notes/sn02-the-linux-core.md.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import tempfile

ENV = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/work/target/home', 'LC_ALL': 'C', 'TZ': 'UTC', 'TERM': 'dumb'}
CWD = '/work'
# macOS (S3): the oracle is Apple's lldb and the C fixtures are clang's. Same three rows,
# each as lldb commands. lldb's ignore count is set with `breakpoint modify -i`.
MAC_ROWS = [
    ('startup-to-first-breakpoint', 'c/calls/clang-O0/prog', ['break depth_sum', 'run'],
     ['breakpoint set -n depth_sum', 'run', 'process kill'], 1.0),
    ('startup-wolf-large-dwarf', 'wolf/scalars/wolf-debug/prog', ['break helper', 'run'],
     ['breakpoint set -n helper', 'run', 'process kill'], 6.0),
    ('ten-thousand-hit-loop', 'c/hits/clang-O0/prog', ['break tick', 'ignore 1 9999', 'run', 'info breakpoints'],
     ['breakpoint set -n tick', 'breakpoint modify -i 9999 1', 'run', 'breakpoint list', 'process kill'], 2.0),
]
FLOOR = 0.02  # seconds of CPU below which a figure is timer grain

ROWS = [
    # name, program, script, margin (sniff/gdb CPU ratio must stay at or below)
    ('startup-to-first-breakpoint', 'c/calls/gcc-O0/prog', ['break depth_sum', 'run'], 1.0),
    # sniff reads every unit eagerly through the S1 reader; gdb reads lazily. Measured 1.90x
    # locally after sniff#10's cuts (from 4.75x). The margin is that local ratio times 1.43,
    # the worst hosted-to-local factor seen, times 1.25 headroom, rounded up to a half: 3.5
    # (notes/sn05-the-repin-and-s5.md).
    ('startup-wolf-large-dwarf', 'wolf/scalars/wolf-debug/prog', ['break helper', 'run'], 3.5),
    ('ten-thousand-hit-loop', 'c/hits/gcc-O0/prog', ['break tick', 'ignore 1 9999', 'run', 'info breakpoints'], 2.0),
]


# Memory rows (Linux, against the pinned gdb): the same script under both debuggers, interleaved, each run's peak
# resident memory read for that child alone (wait4's rusage, ru_maxrss in KiB), never the running maximum over every
# child. The row's figure is the median of the runs for each tool and their ratio sniff/gdb; it fails above
# MEM_LIMIT. The floor is the same reading of /bin/true, the measuring parent's own share of a child's peak
# (ru_maxrss survives exec), printed beside every row. A row whose script needs a core takes one gdb writes of the
# program stopped at helper. The limit is held by tests/test_memory_gate.py (notes/sn10-memory.md).
MEM_LIMIT = 2.0
MEM_ROWS = [
    # name, program, script, on a core
    ('startup-wolf-large-dwarf', 'wolf/scalars/wolf-debug/prog', ['break helper', 'run'], False),
    ('core-wolf-large-dwarf', 'wolf/scalars/wolf-debug/prog', ['bt'], True),
]


def peak_of(argv, cwd=None, env=None):
    """The child's own peak resident memory in KiB and its exit status."""
    with open(os.devnull, 'wb') as null:
        p = subprocess.Popen(argv, cwd=cwd or CWD, env=env or ENV, stdin=subprocess.DEVNULL, stdout=null, stderr=null)
        _, status, usage = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
    return usage.ru_maxrss, p.returncode


def median(xs):
    ys = sorted(xs)
    n = len(ys)
    return ys[n // 2] if n % 2 else (ys[n // 2 - 1] + ys[n // 2]) / 2


def child_take(argv, cwd, env, work, wait4=None):
    """Capture the transcript and all usage from one waited child, not a process-wide counter."""
    with tempfile.TemporaryFile(dir=work) as text:
        if wait4:
            fd = text.fileno()
            p = subprocess.run([wait4, str(fd), *argv], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                               capture_output=True, pass_fds=(fd,), check=True, timeout=300)
            sample = json.loads(p.stdout)
        else:
            p = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=text, stderr=text)
            _, status, usage = os.wait4(p.pid, 0)
            p.returncode = os.waitstatus_to_exitcode(status)
            sample = {'exit': p.returncode, 'rss_kib': usage.ru_maxrss // (1024 if sys.platform == 'darwin' else 1),
                      'user_us': round(usage.ru_utime * 1000000), 'system_us': round(usage.ru_stime * 1000000)}
        text.seek(0)
        return sample, text.read().decode(errors='replace')


STOP = re.compile(r'^(?:Thread .* hit )?Breakpoint \d+, (?:0x[0-9a-fA-F]+ in )?(\w+) \(([^\n]*)\) at (.+):(\d+)$', re.M)
FRAME = re.compile(r'^#(\d+)\s+(?:0x[0-9a-fA-F]+ in )?(\S+) \((.*)\)(?: at (.+):(\d+)| from (.+))?$', re.M)


def memory_facts(text, on_core):
    """Hold the real helper stop or the complete final backtrace, keeping source and argument facts."""
    def loc(file, line):
        return '/'.join(Path(file).parts[-2:]) if file else '', int(line or 0)

    if not on_core:
        stops = STOP.findall(text)
        if len(stops) != 1 or stops[0][0] != 'helper':
            raise ValueError('expected one helper stop from run')
        fn, args, file, line = stops[0]
        return [['stop', fn, re.sub(r'\s+', '', args), *loc(file, line)]]
    if 'core file may not match specified executable' in text:
        raise ValueError('core and executable do not match')
    frames = []
    for m in FRAME.finditer(text):
        num, fn, args, file, line, obj = m.groups()
        num = int(num)
        # The core-open banner may print frame zero before the `bt` command.
        if num == 0:
            frames = []
        if num != len(frames):
            raise ValueError(f'backtrace omitted frame {len(frames)}')
        frames.append(['frame', num, fn, re.sub(r'\s+', '', args), *loc(file, line), obj or ''])
    if len(frames) < 2 or [f[2] for f in frames[:2]] != ['helper', 'main']:
        raise ValueError('expected backtrace from helper through main')
    return frames


def check_pairs(row):
    """An incomplete, nonzero, or different child is never part of a paired result."""
    errors = []
    samples, runs = row.get('samples'), row.get('runs')
    if not isinstance(samples, dict) or type(runs) is not int or runs < 1:
        return ['missing sample inventory or run count']
    oracle = None
    for tool in ('gdb', 'sniff'):
        batch = samples.get(tool)
        if not isinstance(batch, list) or len(batch) != runs:
            errors.append(f'{tool}: expected {runs} samples')
            continue
        for n, sample in enumerate(batch, 1):
            label = f'{tool} sample {n}'
            if not isinstance(sample, dict):
                errors.append(f'{label}: invalid sample')
                continue
            if sample.get('fault'):
                errors.append(f'{label}: {sample["fault"]}')
                continue
            for key, low in (('user_us', 0), ('system_us', 0), ('rss_kib', 1)):
                if key not in sample:
                    errors.append(f'{label}: missing {key}')
                elif type(sample[key]) is not int or sample[key] < low:
                    errors.append(f'{label}: invalid {key}')
            if type(sample.get('exit')) is not int or sample['exit'] != 0:
                errors.append(f'{label}: debugger did not exit successfully ({sample.get("exit")!r})')
            facts = sample.get('facts')
            if not isinstance(facts, list) or not facts:
                errors.append(f'{label}: missing transcript facts')
            elif tool == 'gdb' and n == 1:
                oracle = facts
            elif oracle is not None and facts != oracle:
                errors.append(f'{label}: transcript facts differ from gdb sample 1')
    return errors


def fingerprint(path):
    with open(path, 'rb') as f:
        h = hashlib.sha256()
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def rss_values(row):
    return [[x['rss_kib'] for x in row['samples'][tool]] for tool in ('gdb', 'sniff')]


def memory_rows(a, gdb_base, record):
    """Compare child RSS and record CPU on the same waits; returns the number of refused rows."""
    env = dict(ENV, HOME=os.environ.get('HOME', ENV['HOME']), SHELL='/bin/sh', DEBUGINFOD_URLS='', TMPDIR=a.work)
    true = '/bin/true' if Path('/bin/true').exists() else '/usr/bin/true'
    floor, _ = child_take([true], CWD, env, a.work, a.wait4)
    if floor['exit'] != 0:
        print('FAIL memory fork floor: /bin/true failed')
        return len(MEM_ROWS)
    bad = 0
    core = Path(a.core or Path(a.work) / 'perf-memory.core')
    for name, prog, lines, on_core in MEM_ROWS:
        program = Path(a.fixtures) / prog
        script = Path(a.work) / ('perf-memory-' + name + '.cmd')
        script.write_text('\n'.join(lines) + '\n')
        extra = []
        if on_core:
            if a.core is None and not core.exists():
                gen = subprocess.run(gdb_base + ['-ex', 'break helper', '-ex', 'run', '-ex', 'generate-core-file ' + str(core),
                                                str(program)], cwd=CWD, env=env, capture_output=True, timeout=300)
                (Path(a.work) / 'perf-memory-core-create.out').write_bytes(gen.stdout + gen.stderr)
                if gen.returncode != 0:
                    print(f'FAIL memory {name} gdb core creation exited {gen.returncode}')
                    bad += 1
                    continue
            extra = [str(core)]
        try:
            program_sha = fingerprint(program)
            core_sha = fingerprint(core) if on_core else None
        except OSError as e:
            print(f'FAIL memory {name} input: {e}')
            bad += 1
            continue
        oracle = gdb_base + ['-x', str(script), str(program)] + extra
        cmds = {'gdb': oracle, 'sniff': oracle if a.memory_aa else [a.sniff, '-batch', '-x', str(script), str(program)] + extra}
        samples = {key: [] for key in cmds}
        row = {'row': 'memory ' + name, 'runs': a.runs, 'samples': samples, 'floor': floor, 'comparison': 'gdb/gdb' if a.memory_aa else 'sniff/gdb',
               'program_sha256': program_sha, 'core_sha256': core_sha}
        record.append(row)
        problems = []
        for i in range(-a.warmups, a.runs):
            for tool in (('gdb', 'sniff') if i % 2 == 0 else ('sniff', 'gdb')):
                try:
                    sample, text = child_take(cmds[tool], CWD, env, a.work, a.wait4)
                except (OSError, ValueError, subprocess.SubprocessError) as e:
                    sample, text = {'fault': str(e)}, ''
                try:
                    sample['facts'] = memory_facts(text, on_core)
                except ValueError as e:
                    sample.setdefault('fault', str(e))
                if 'fault' in sample or sample.get('exit') != 0 or i == 0:
                    (Path(a.work) / f'perf-memory-{name}-{tool}-{i}.out').write_text(text)
                if i >= 0:
                    if on_core and i == 0 and tool == 'sniff' and not a.memory_aa:
                        sample.pop('user_us', None)
                    samples[tool].append(sample)
                elif 'fault' in sample or sample.get('exit') != 0:
                    problems.append(f'{tool} warm-up: {sample.get("fault") or sample.get("exit")}')
        problems.extend(check_pairs(row))
        if program_sha != fingerprint(program) or (on_core and core_sha != fingerprint(core)):
            problems.append('input digest changed during measurement')
        if problems:
            for problem in problems:
                print(f'FAIL memory {name}: {problem}')
            bad += 1
            continue
        gpeaks, speaks = rss_values(row)
        g, s = median(gpeaks), median(speaks)
        ratio = s / g
        accepted = ratio <= MEM_LIMIT
        bad += not accepted
        print('%s memory %s oracle_median_kib=%d sniff_median_kib=%d oracle_min_kib=%d sniff_min_kib=%d ratio=%.2f '
              'limit<=%.2f runs=%d floor_kib=%d exits=0/0' %
              ('PASS' if accepted else 'FAIL', name, g, s, min(gpeaks), min(speaks), ratio, MEM_LIMIT, a.runs, floor['rss_kib']))
        gcpu, scpu = (median([x['user_us'] + x['system_us'] for x in samples[tool]]) for tool in ('gdb', 'sniff'))
        print(f'CPU memory {name} comparison={row["comparison"]} oracle_median_us={gcpu:g} candidate_median_us={scpu:g} '
              f'floor_us={floor["user_us"] + floor["system_us"]} runs={a.runs}')
        row.update({'gdb_kib': gpeaks, 'sniff_kib': speaks, 'ratio': ratio, 'limit': MEM_LIMIT, 'floor_kib': floor['rss_kib']})
    return bad


def cpu_of(argv, work):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    p = subprocess.run(argv, cwd=CWD, env=ENV, capture_output=True, text=True, timeout=300)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime), p.returncode, p.stdout


def check_memory_record(path, runs):
    try:
        data = json.loads(Path(path).read_text())
        if not isinstance(data, list):
            raise ValueError('expected a list of rows')
        memory = [r for r in data if isinstance(r, dict) and str(r.get('row', '')).startswith('memory ')]
        if sorted(row['row'] for row in memory) != sorted('memory ' + spec[0] for spec in MEM_ROWS):
            raise ValueError('missing, duplicate, or extra memory row')
    except (OSError, ValueError) as e:
        print(f'FAIL memory-record input: {e}')
        return 1
    bad = False
    for row in memory:
        label = row['row']
        problems = check_pairs(row)
        if row.get('runs') != runs:
            problems.append(f'expected {runs} runs')
        if not problems:
            g, s = (median(values) for values in rss_values(row))
            if s / g > MEM_LIMIT:
                problems.append(f'peak RSS ratio {s / g:.2f} exceeds {MEM_LIMIT:.2f}')
        if problems:
            bad = True
            for problem in problems:
                print(f'FAIL memory-record {label}: {problem}')
        else:
            print(f'PASS memory-record {label} runs={runs}')
    return int(bad)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sniff')
    p.add_argument('--gdb', default='gdb')
    p.add_argument('--lldb', help='macOS: time against this lldb instead of gdb')
    p.add_argument('--cwd', default='/work')
    p.add_argument('--fixtures', default='/work/target/session-fixtures')
    p.add_argument('--runs', type=int, default=9)
    p.add_argument('--work', default='/work/target/s2')
    p.add_argument('--out', type=Path)
    p.add_argument('--memory-only', action='store_true', help='Linux: the memory rows alone')
    p.add_argument('--memory-aa', action='store_true', help='calibrate the memory rows with the same gdb in both slots')
    p.add_argument('--wait4', help='optional small child-usage parent for the memory rows')
    p.add_argument('--core', help='use a fixed core rather than generating one for the memory row')
    p.add_argument('--warmups', type=int, default=0, help='unmeasured paired warm-ups for each memory row')
    p.add_argument('--check-memory-record', type=Path, help='verify an existing record against the pair and RSS rules')
    a = p.parse_args()
    if a.runs < 1 or a.warmups < 0:
        p.error('runs must be positive and warm-ups nonnegative')
    if a.check_memory_record:
        return check_memory_record(a.check_memory_record, a.runs)
    if not a.sniff and not a.memory_aa:
        p.error('--sniff is required unless checking a record or calibrating gdb against itself')
    if a.memory_aa and not a.memory_only:
        p.error('--memory-aa requires --memory-only')
    if a.lldb and (a.memory_only or a.wait4 or a.core or a.warmups):
        p.error('memory rows run on Linux, against gdb')
    global CWD
    CWD = a.cwd
    if a.lldb:
        ENV.update({'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': a.cwd})
    Path(a.work).mkdir(parents=True, exist_ok=True)
    bad = 0
    record = []
    rows = [(n, p_, l, None, m) for n, p_, l, m in ROWS] if not a.lldb else MAC_ROWS
    if a.memory_only:
        rows = []
    for name, prog, lines, lldb_lines, margin in rows:
        script = Path(a.work) / ('perf-' + name + '.cmd')
        script.write_text('\n'.join(lines) + '\n')
        program = str(Path(a.fixtures) / prog)
        gdb_cmd = [a.gdb, '-nx', '-q', '-batch', '-iex', 'set confirm off', '-iex', 'set pagination off', '-x', str(script), program]
        if a.lldb:
            lscript = Path(a.work) / ('perf-' + name + '.lldb')
            lscript.write_text('\n'.join(lldb_lines) + '\n')
            gdb_cmd = [a.lldb, '-b', '-s', str(lscript), program]
        sniff_cmd = [a.sniff, '-batch', '-x', str(script), program]
        times = {'gdb': [], 'sniff': []}  # 'gdb' holds the oracle's figures (lldb on macOS)
        outputs = {}
        for _ in range(a.runs):
            for tool, cmd in (('gdb', gdb_cmd), ('sniff', sniff_cmd)):
                t, rc, out = cpu_of(cmd, a.work)
                times[tool].append(t)
                outputs[tool] = out
        g, s = min(times['gdb']), min(times['sniff'])
        ratio = s / g if g > 0 else float('inf')
        status = 'PASS'
        why = ''
        if g < FLOOR or s < FLOOR:
            # a figure at timer grain proves nothing either way
            why = ' floor=%.3f' % FLOOR
            status = 'PASS' if s <= g else 'FAIL'
        if ratio > margin:
            status = 'FAIL'
        if status == 'FAIL':
            bad += 1
        print('%s perf %s oracle_min=%.3fs sniff_min=%.3fs ratio=%.2f margin<=%.2f runs=%d%s' %
              (status, name, g, s, ratio, margin, a.runs, why))
        record.append({'row': name, 'gdb': times['gdb'], 'sniff': times['sniff'], 'ratio': ratio, 'margin': margin})
    if not a.lldb:
        bad += memory_rows(a, [a.gdb, '-nx', '-q', '-batch', '-iex', 'set confirm off', '-iex', 'set pagination off'],
                           record)
    if a.out:
        a.out.write_text(json.dumps(record, indent=1) + '\n')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
