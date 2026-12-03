#!/usr/bin/env python3
"""ELF compression twins: raw reader bytes, dump oracles and live gdb sessions.

Run inside the pinned Linux oracle image, after build-fixtures.py and
build-session.py. objcopy is a fixture maker only. No codec library source
is read. gABI and symbol rows compare the oracle on the same artifact directly.
The pinned llvm-dwarfdump does not decode legacy .zdebug payloads: those dump
rows use the oracle on the uncompressed twin, bound to allocated program bytes,
and normalise only the first path line. readelf legacy twin rows separately
normalise exact section titles, never attribute text. Session rules are the
existing named normalisations plus executable paths. Every twin is preserved.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(argv, cwd, env):
    return subprocess.run(list(map(str, argv)), cwd=cwd, env=env,
                          capture_output=True, timeout=180)


def sections(path):
    """gABI ELF64 little-endian section metadata, for fixture assertions only."""
    data = path.read_bytes()
    if data[:6] != b'\x7fELF\x02\x01':
        raise ValueError('compression-fixture-profile')
    off = struct.unpack_from('<Q', data, 40)[0]
    size, count, names = struct.unpack_from('<HHH', data, 58)
    if size != 64 or not count or names >= count:
        raise ValueError('compression-fixture-sections')
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, off + i * size) for i in range(count)]
    nh = headers[names]
    strings = data[nh[4]:nh[4] + nh[5]]
    out = {}
    for h in headers:
        name = strings[h[0]:].split(b'\0', 1)[0].decode('ascii')
        out[name] = h
    return out


def header_path(text, path):
    first, newline, body = text.partition(b'\n')
    prefix = (str(path) + ':\tfile format ').encode()
    if first.startswith(prefix):
        return b'<FILE>:\tfile format ' + first[len(prefix):] + newline + body
    return text


def session_path(text, path):
    # The command language reports the exact path of the executable it starts.
    return text.replace(str(path), '<PROGRAM>')


def program_key(path):
    """Bind twins to allocated program bytes, never to their debug encoding."""
    data = path.read_bytes()
    h = hashlib.sha256(b'allocated-elf-program-v1\0')
    # Identification/profile, entry and processor flags; not file-table offsets.
    h.update(data[:9] + data[16:32] + data[48:52])
    allocated = [(name, sec) for name, sec in sections(path).items() if sec[2] & 2]
    if not allocated:
        raise ValueError('compression-program-identity-no-allocated-sections')
    for name, sec in sorted(allocated):
        h.update(name.encode() + b'\0')
        h.update(struct.pack('<IQQQQQ', sec[1], sec[2], sec[3], sec[5], sec[8], sec[9]))
        if sec[1] != 8:
            offset, size = sec[4:6]
            if offset > len(data) or size > len(data) - offset:
                raise ValueError('compression-program-identity-bounds')
            h.update(data[offset:offset + size])
    return h.hexdigest()


def dump_reference_verdict(got_rc, got, got_path, ref_rc, reference, ref_path,
                           identity, reference_identity):
    """Legacy reference rule: same program, same bytes except its path line."""
    if identity != reference_identity:
        return 'program-identity'
    if got_rc != ref_rc:
        return 'exit'
    for text, path in ((got, got_path), (reference, ref_path)):
        if text.partition(b'\n')[0] != (str(path) + ':\tfile format elf64-x86-64').encode():
            return 'header'
    return '' if header_path(got, got_path) == header_path(reference, ref_path) else 'stdout'


READELF_TITLE = re.compile(rb'^(Contents of the )\.zdebug_([A-Za-z0-9_]+)( section:)$')


def readelf_titles(text):
    """Only exact unindented section-title lines lose the legacy z prefix."""
    return b'\n'.join(READELF_TITLE.sub(rb'\1.debug_\2\3', line) for line in text.split(b'\n'))


def readelf_twin_verdict(got, reference, normalise=None):
    mapped = (normalise or readelf_titles)(got)
    before, after = got.split(b'\n'), mapped.split(b'\n')
    if len(before) != len(after):
        return 'non-title-mapping'
    for old, new in zip(before, after):
        if new != READELF_TITLE.sub(rb'\1.debug_\2\3', old):
            return 'non-title-mapping'
    return '' if mapped == reference else 'stdout'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sniff', required=True, type=Path)
    p.add_argument('--probe', required=True, type=Path)
    p.add_argument('--readers', required=True, type=Path)
    p.add_argument('--sessions', required=True, type=Path)
    p.add_argument('--out', required=True, type=Path)
    p.add_argument('--dry', action='store_true', help='one real compressed reader row')
    a = p.parse_args()
    a.out = a.out.resolve()
    a.out.mkdir(parents=True, exist_ok=True)
    home = a.out / 'home'
    home.mkdir(exist_ok=True)
    env = dict(os.environ, SHELL='/bin/sh', HOME=str(home), LC_ALL='C', TZ='UTC', TERM='dumb')
    dump = module('compression_dump', ROOT / 'tools/dump-matrix.py')
    session = module('compression_session', ROOT / 'tools/session.py')
    session.ENV_BASE = dict(env)
    tools = {'dwarfdump': dump.pinned('dwarfdump', 'linux'), 'symbols': dump.pinned('symbols', 'linux')}
    objcopy = shutil.which('objcopy')
    if not objcopy:
        raise ValueError('compression-objcopy-missing')
    print('FIXTURE-MAKER objcopy sha256=' + hashlib.sha256(Path(objcopy).read_bytes()).hexdigest())
    gdb = shutil.which('gdb')
    # Match gdb's binary against the repository's oracle lock before sessions.
    lock = (ROOT / 'ci/oracle-binaries.lock').read_text()
    if not gdb or hashlib.sha256(Path(gdb).read_bytes()).hexdigest() not in lock:
        raise ValueError('compression-gdb-pin')
    failures = rows = 0

    def check(name, good, detail=''):
        nonlocal failures, rows
        rows += 1
        failures += not good
        print(('PASS ' if good else 'FAIL ') + name + (' ' + detail if detail else ''), flush=True)

    def negative_control(kind, got_file, reference=None, got_program=None, reference_program=None):
        argv = [sys.executable, '-I', ROOT / 'tools/compression-control.py',
                '--kind', kind, '--got', got_file]
        if reference is not None:
            argv += ['--reference', reference, '--got-program', got_program,
                     '--reference-program', reference_program]
        started = time.monotonic()
        result = run(argv, ROOT, env)
        log = got_file.parent / ('control-' + kind + '.log')
        end = 'END compression-rule-control-%s exit=%d secs=%d\n' % (
            kind, result.returncode, int(time.monotonic() - started))
        log.write_bytes(result.stdout + result.stderr + end.encode())
        log.with_suffix('.exit').write_text(str(result.returncode) + '\n')
        prefix = b'FAIL compression-readelf-twin ' if kind == 'readelf-body' else b'FAIL compression-dump-reference '
        check('compression-rule-control ' + kind,
              result.returncode == 1 and result.stdout.startswith(prefix),
              'expected-exit=1 observed-exit=%d artifact=%s' % (result.returncode, log))

    builds = json.loads((a.readers / 'builds.json').read_text())['fixtures']
    if a.dry:
        builds = builds[:1]
    for f in builds:
        original = (a.readers / f['id'] / 'prog').resolve()
        original_key = program_key(original)
        metadata = sections(original)
        if f['id'].startswith('wolf/'):
            check('compression-producer-uncompressed ' + f['id'],
                  not any(h[2] & 2048 or n.startswith('.zdebug') for n, h in metadata.items()),
                  'pinned wolf does not emit compressed sections')
        plain_probe = run([a.probe, original], ROOT, env)
        for form in (('zlib',) if a.dry else ('zlib', 'zlib-gnu')):
            work = a.out / 'readers' / f['id'] / form
            work.mkdir(parents=True, exist_ok=True)
            twin = work / 'prog'
            made = run([objcopy, '--compress-debug-sections=' + form, original, twin], ROOT, env)
            if made.returncode:
                check('compression-fixture ' + f['id'] + '/' + form, False, made.stderr.decode(errors='replace'))
                continue
            meta = sections(twin)
            twin_key = program_key(twin)
            if form == 'zlib-gnu':
                check('compression-reference-program-identity ' + f['id'], twin_key == original_key)
                print('ORACLE-GAP legacy .zdebug payloads are not decoded by the pinned llvm-dwarfdump; '
                      'dump-reference rows use the uncompressed twin with only its path line normalised.')
            # objcopy may leave a small section raw; require at least one actual compressed section.
            check('compression-fixture ' + f['id'] + '/' + form,
                  any(h[2] & 2048 if form == 'zlib' else n.startswith('.zdebug') for n, h in meta.items()))
            compressed_probe = run([a.probe, twin], ROOT, env)
            check('compression-reader-bytes ' + f['id'] + '/' + form,
                  plain_probe.returncode == compressed_probe.returncode == 0 and plain_probe.stdout == compressed_probe.stdout)
            (work / 'probe.err').write_bytes(compressed_probe.stderr)
            for mode in (['debug-info'] if a.dry else dump.ALL_MODES):
                oracle = run(dump.oracle_command(mode, 'linux', tools) + [twin], ROOT, env)
                got = run([a.sniff, 'dump', '--' + mode, twin], ROOT, env)
                plain = run([a.sniff, 'dump', '--' + mode, original], ROOT, env)
                (work / (mode + '.oracle')).write_bytes(oracle.stdout)
                (work / (mode + '.sniff')).write_bytes(got.stdout)
                (work / (mode + '.err')).write_bytes(got.stderr)
                if form == 'zlib-gnu' and mode != 'symbols':
                    reference = run(dump.oracle_command(mode, 'linux', tools) + [original], ROOT, env)
                    reference_file = work / (mode + '.reference')
                    reference_file.write_bytes(reference.stdout)
                    why = dump_reference_verdict(got.returncode, got.stdout, twin,
                                                 reference.returncode, reference.stdout, original,
                                                 twin_key, original_key)
                    check('compression-dump-reference ' + f['id'] + '/' + form + '/' + mode,
                          not why, 'rule=zdebug-reference-path reference=uncompressed reason=' + (why or 'equal'))
                    if f['id'] == builds[0]['id'] and mode == 'debug-info':
                        negative_control('dump-byte', work / (mode + '.sniff'), reference_file,
                                         twin, original)
                        other = next(item for item in builds if item['id'].split('/')[:2] != f['id'].split('/')[:2])
                        wrong = (a.readers / other['id'] / 'prog').resolve()
                        wrong_result = run(dump.oracle_command(mode, 'linux', tools) + [wrong], ROOT, env)
                        if wrong_result.returncode != reference.returncode:
                            raise ValueError('compression-control-wrong-program-oracle-exit')
                        wrong_file = work / (mode + '.wrong-reference')
                        wrong_file.write_bytes(wrong_result.stdout)
                        negative_control('wrong-program', work / (mode + '.sniff'), wrong_file,
                                         twin, wrong)
                else:
                    check('compression-dump-oracle ' + f['id'] + '/' + form + '/' + mode,
                          oracle.returncode == got.returncode and oracle.stdout == got.stdout,
                          'rule=direct-same-file')
                check('compression-dump-twin ' + f['id'] + '/' + form + '/' + mode,
                      plain.returncode == got.returncode and header_path(plain.stdout, original) == header_path(got.stdout, twin))
            readelf = run(tools['symbols'] + ['-wi', twin], ROOT, env)
            plain_readelf = run(tools['symbols'] + ['-wi', original], ROOT, env)
            (work / 'readelf-wi').write_bytes(readelf.stdout)
            if form == 'zlib-gnu':
                why = readelf_twin_verdict(readelf.stdout, plain_readelf.stdout)
                detail = 'rule=section-titles-only reason=' + (why or 'equal')
                equal = not why
                if f['id'] == builds[0]['id']:
                    negative_control('readelf-body', work / 'readelf-wi')
            else:
                equal = readelf.stdout == plain_readelf.stdout
                detail = 'rule=direct-bytes'
            check('compression-readelf-twin ' + f['id'] + '/' + form,
                  readelf.returncode == plain_readelf.returncode == 0 and equal, detail)
    if not a.dry:
        for cc in ('gcc', 'clang'):
            original = (a.sessions / ('c/calls/' + cc + '-O0/prog')).resolve()
            script = ['break main.c:7', 'run', 'continue', 'continue', 'bt', 'info locals', 'print n']
            # Same absolute input path for both debuggers; same commands and byte comparison.
            for form in ('zlib', 'zlib-gnu'):
                work = a.out / 'sessions' / cc / form
                work.mkdir(parents=True, exist_ok=True)
                twin = work / 'prog'
                subprocess.run([objcopy, '--compress-debug-sections=' + form, str(original), str(twin)], check=True, env=env)
                cmd = work / 'commands'
                cmd.write_text('\n'.join(script) + '\n')
                results = []
                for tool, program in ((str(a.sniff), original), (str(a.sniff), twin), (gdb, twin)):
                    argv = ([tool, '-nx', '-q', '-batch', '-iex', 'set confirm off', '-iex', 'set pagination off', '-x', str(cmd), '--args', str(program)]
                            if tool == gdb else [tool, '-batch', '-x', str(cmd), str(program)])
                    result = run(argv, ROOT, env)
                    fired = set()
                    out = session_path(session.normalize(result.stdout.decode(errors='replace'), fired), program)
                    err = session_path(session.normalize(result.stderr.decode(errors='replace'), fired), program)
                    results.append((out, err, result.returncode))
                    tag = 'gdb' if tool == gdb else ('plain' if program == original else 'compressed')
                    (work / (tag + '.out')).write_text(out)
                    (work / (tag + '.err')).write_text(err)
                    print('NORMALISE compression-session ' + cc + '/' + form + '/' + tag + ' rules=program-path,' + ','.join(sorted(fired)))
                check('compression-session-twin ' + cc + '/' + form, results[0] == results[1] and results[0][2] == 0)
                check('compression-session-gdb ' + cc + '/' + form, results[1] == results[2] and results[2][2] == 0)
    print('SUMMARY compression rows=%d failed=%d' % (rows, failures))
    return int(bool(failures))


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print('FAIL compression ' + str(error))
        sys.exit(1)
