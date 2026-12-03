#!/usr/bin/env python3
"""ELF compression twins: raw reader bytes, dump oracles and live gdb sessions.

Run inside the pinned Linux oracle image, after build-fixtures.py and
build-session.py. objcopy is a fixture maker only. No codec library source
is read. File-header paths (dump) and executable paths plus the session
harness's existing named normalisations (sessions) are the only changes
made to output before comparison. Every original and twin is preserved.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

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
    return text.replace((str(path) + ':\tfile format ').encode(), b'<FILE>:\tfile format ', 1)


def session_path(text, path):
    # The command language reports the exact path of the executable it starts.
    return text.replace(str(path), '<PROGRAM>')


def program_key(path):
    """Identity scaffold; compression-invariant identity is tested separately."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dump_reference_verdict(got_rc, got, got_path, ref_rc, reference, ref_path,
                           identity, reference_identity):
    """Strict baseline before the legacy-oracle reference rule."""
    if got_rc != ref_rc:
        return 'exit'
    return '' if got == reference else 'stdout'


def readelf_titles(text):
    return text


def readelf_twin_verdict(got, reference, normalise=None):
    return '' if got == reference else 'stdout'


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

    builds = json.loads((a.readers / 'builds.json').read_text())['fixtures']
    if a.dry:
        builds = builds[:1]
    for f in builds:
        original = (a.readers / f['id'] / 'prog').resolve()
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
                check('compression-dump-oracle ' + f['id'] + '/' + form + '/' + mode,
                      oracle.returncode == got.returncode and oracle.stdout == got.stdout)
                check('compression-dump-twin ' + f['id'] + '/' + form + '/' + mode,
                      plain.returncode == got.returncode and header_path(plain.stdout, original) == header_path(got.stdout, twin))
            readelf = run(tools['symbols'] + ['-wi', twin], ROOT, env)
            plain_readelf = run(tools['symbols'] + ['-wi', original], ROOT, env)
            (work / 'readelf-wi').write_bytes(readelf.stdout)
            check('compression-readelf-twin ' + f['id'] + '/' + form,
                  readelf.returncode == plain_readelf.returncode == 0 and readelf.stdout == plain_readelf.stdout)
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
