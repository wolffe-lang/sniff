#!/usr/bin/env python3
"""Repeat the real arm64 calls row. Optionally interleave a baseline and a revert."""
import argparse
import importlib.util
import itertools
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import time

SPEC = importlib.util.spec_from_file_location('session_mac', Path(__file__).with_name('session-mac.py'))
MAC = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MAC)
ROW = 'step-clang-stepi'
REPEATS = 320


def schedule(comparing):
    orders = list(itertools.permutations(('stock', 'fix', 'plant'))) if comparing else [('fix',)]
    for i in range(REPEATS):
        for name in orders[i % len(orders)]:
            yield i + 1, name


def judge(text, row, golden):
    """A malformed run cannot supply evidence that a control stopped early."""
    pcs = re.findall(r'^pc\s+(0x[\da-f]+)\s+(0x[\da-f]+) <count\+(\d+)>$', text, re.M)
    starts = re.findall(r'^Breakpoint 1 at (0x[\da-f]+):', text, re.M)
    if len(pcs) != 1 or len(starts) != 1 or 'Breakpoint 1, count (limit=5)' not in text:
        raise ValueError('missing count breakpoint or register reading')
    address, repeated, offset = pcs[0]
    if address != repeated or int(address, 16) - int(starts[0], 16) != int(offset) - 8:
        raise ValueError('inconsistent count PC')
    raw = MAC.step_pc_problem(text)
    want = MAC.normalize(golden, [], set()).splitlines()
    got = MAC.normalize(text, [], set()).splitlines()
    want, got, _, bad = MAC.apply_drops(row['drop'], want, got)
    if bad:
        raise ValueError(bad)
    if offset in ('12', '16') and raw:
        # A repeated line-13 stop can lack the address prefix. Everything else must match.
        def remove_prefix(lines):
            return [s.removeprefix('0xA\t') if s.startswith('0xA\t13\t') else s for s in lines]
        if remove_prefix(want) == remove_prefix(got):
            return int(offset), raw
    if raw or want != got:
        raise ValueError(raw or 'unexpected normalized transcript')
    return int(offset), ''


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sniff', required=True, type=Path)
    p.add_argument('--fixtures', required=True, type=Path)
    p.add_argument('--out', required=True, type=Path)
    p.add_argument('--stock', type=Path)
    p.add_argument('--plant', type=Path)
    args = p.parse_args()
    if platform.system() != 'Darwin' or platform.machine() != 'arm64':
        p.error('requires macOS arm64')
    if bool(args.stock) != bool(args.plant):
        p.error('provide both --stock and --plant or neither')
    bins = {'fix': args.sniff.resolve()}
    if args.stock:
        bins.update(stock=args.stock.resolve(), plant=args.plant.resolve())
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    env = dict(MAC.ENV_BASE, HOME=str(out), TMPDIR=str(out), SHELL='/bin/sh')
    row, = [r for r in MAC.load()['rows'] if r['name'] == ROW]
    golden = (MAC.LINUX_GOLD / (ROW + '.out')).read_text()
    prog = args.fixtures.resolve() / MAC.linux_rows()[ROW]['prog']
    script = out / 'step.cmd'
    script.write_text('\n'.join(row['script']) + '\n')
    failures = dict.fromkeys(bins, 0)
    seen = dict.fromkeys(bins, 0)
    print('macOS', platform.mac_ver()[0], 'fixture', prog, flush=True)
    with (out / 'steps.jsonl').open('w') as log:
        for i, name in schedule(bool(args.stock)):
            begin = time.monotonic_ns()
            child = subprocess.Popen([bins[name], '-batch', '-x', script, prog], cwd=out, env=env,
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                stdout, stderr = child.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
            record = dict(arm=name, round=i, pid=child.pid, elapsed_ns=time.monotonic_ns() - begin,
                          stdout=stdout, stderr=stderr, status=child.returncode)
            try:
                if child.returncode or stderr:
                    raise ValueError(f'{name} round {i}: debugger exit {child.returncode}: {stderr}')
                offset, problem = judge(stdout, row, golden)
                record.update(offset=offset, problem=problem)
            finally:
                print(json.dumps(record), file=log, flush=True)
            failures[name] += int(bool(problem))
            seen[name] += 1
    for name in bins:
        print(f'arm64-step {name} divergent={failures[name]}/{seen[name]}')
    if any(count != REPEATS for count in seen.values()) or failures['fix']:
        raise SystemExit('FAIL arm64-step: incomplete or incorrect step')
    if args.stock and (not failures['stock'] or not failures['plant']):
        raise SystemExit('INCONCLUSIVE arm64-step: a control did not reproduce the early stop')
    print('PASS arm64-step')


if __name__ == '__main__':
    main()
