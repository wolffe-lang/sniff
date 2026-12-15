#!/usr/bin/env python3
"""Check a portability take's literal SMP rows, not just its process exit."""
import argparse
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
JUDGED = {r['name'] for r in json.loads((ROOT / 'tests/remote-smp-rows.json').read_text())['rows']
          if not r.get('observe')}
SOURCE_ROWS = {'remote-smp4-ap-break', 'remote-smp4-step-selected'}
WARNINGS = {'missing': 'No such file or directory', 'fresh-time': 'Source file is more recent than executable'}


def verify(directory, accelerator, client, failure):
    """One client's take, containing the unedited gate log and each row's raw driver verdict."""
    errors = []
    lines = (directory / 'take.log').read_text().splitlines()
    if sum(bool(re.fullmatch(r'QEMU version=.* accel=' + accelerator + r'(?: .*)?', ln)) for ln in lines) != 1:
        errors.append('no unique pinned QEMU line for ' + accelerator)
    expected = SOURCE_ROWS if failure == 'missing' or (failure == 'fresh-time' and client == 'gdb') else set()
    actual = {}
    for line in lines:
        m = re.fullmatch(r'(PASS|FAIL|SKIP) remote (\S+)(?: (.*))?', line)
        if m:
            status, name, detail = m.groups()
            if name in actual or name not in JUDGED:
                errors.append('duplicate or extra judged result: ' + line)
            actual[name] = status, detail
    if actual.keys() != JUDGED:
        errors.append(f'judged rows differ: missing={sorted(JUDGED - actual.keys())} extra={sorted(actual.keys() - JUDGED)}')
    for row, (status, detail) in actual.items():
        want = 'FAIL' if row in expected else 'PASS'
        if status != want:
            errors.append(f'{row}: wanted {want}, got {status} {detail or ""}'.rstrip())
        elif status == 'FAIL' and (not detail or not detail.startswith('line 8:') or WARNINGS[failure] not in detail):
            errors.append(f'{row}: not the predicted source-line comparison: {detail}')
        try:
            driver = json.loads((directory / 'rows' / (row + '.driver.json')).read_text())
            if driver['driver_fault'] or driver['comparison_problem']:
                errors.append(f'{row}: driver did not complete: {driver}')
        except (OSError, ValueError, KeyError) as e:
            errors.append(f'{row}: missing/invalid recorded driver verdict: {e}')
    verdict = (directory / 'exit').read_text().strip()
    if verdict != ('1' if expected else '0'):
        errors.append(f'wrong harness exit: {verdict}')
    return errors


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory', type=Path)
    p.add_argument('--accel', required=True, choices=('kvm', 'tcg'))
    p.add_argument('--client', required=True, choices=('gdb', 'sniff'))
    p.add_argument('--expect', choices=('portable', *WARNINGS), default='portable')
    a = p.parse_args()
    try:
        errors = verify(a.directory, a.accel, a.client, a.expect)
    except (OSError, ValueError) as e:
        errors = [str(e)]
    for e in errors:
        print(f'FAIL remote-smp-portability accel={a.accel} client={a.client} {e}')
    if not errors:
        print(f'PASS remote-smp-portability expect={a.expect} accel={a.accel} client={a.client} rows={len(JUDGED)}')
    return int(bool(errors))


if __name__ == '__main__':
    raise SystemExit(main())
