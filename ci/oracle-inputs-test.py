#!/usr/bin/env python3
"""ci/oracle-inputs-test.py: the oracle image's inputs (python3 only): every
.deb it installs and the QEMU release tarball it builds, by digest, from more
than one source, and an image built with no network at all.

ci/oracle-inputs fetches the files ci/oracle-inputs.lock names into
ci/inputs/debs/, trying for each: the files already there (the Actions
cache), the archive's pool, Launchpad's librarian, then Ubuntu's snapshot
archive (the lock's URI). A file is taken only when its size and SHA512 are
the lock's. ci/oracle.Containerfile installs those files and nothing else,
and ci/oracle-image fetches them before a build and builds with no network.
These rows run the fetcher against a stand-in HTTP server (nothing leaves
the machine):

  warm        every file already present: no request at all
  no-snapshot the snapshot refuses, another source serves: the set completes
  pool-only   the librarian and the snapshot refuse, the pool serves
  none        every source refuses: FETCH-FAILURE naming the file and every
              source tried, exit 75, within the bounds
  pool-first  the archive's pool is asked first: it holds every version
              still current and is mirrored apart from the other two; a
              source that answers that it has no such file is not failing
  wrong-bytes a source serving other bytes is refused, the next one used
  skip        a source that fails two files in a row is asked last after
              that, so it costs nothing while another source gives, and is
              still asked for a file no other source gives
  budget      a set that outruns its budget ends in FETCH-FAILURE, exit 75
  stall       a source that never answers is ended at the per-file bound
  rounds      a file every source has failed is asked for again, source by
              source, while its own bound has room, and a later round's
              answer is taken; a source that said it does not hold the file
              is not asked again; no round outlasts the file's bound or the
              set's budget, and a later round's try is cut to the time the
              file has left; a file every source says it does not hold ends
              after one round
  lock        the lock's lines are `SET URI FILE SIZE SHA512:HEX`: one line a
              package, the recipe's snapshot, the file named from its URI,
              every package at the version ci/packages.txt pins; and one line
              for QEMU's release tarball, its URI and SHA256 the ones
              sniff-oracle.toml pins
  offline     the recipe fetches nothing: it installs only the locked .deb
              files and builds QEMU from the locked tarball, checked twice by
              its pinned digest; tools/in-container fetches the inputs first
              and builds with no network
  wiring      the linux job restores the inputs by the lock's digest before
              the image is made and keeps a completed set after; the image's
              key covers its recipe, its inputs lock and its fetcher
"""
import hashlib
import http.server
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FETCH = ROOT / 'ci' / 'oracle-inputs'
SNAP = '20261129T000000Z'


class Source:
    """A stand-in for one source: serves `files` (pool name -> bytes) at /<prefix>/...,
    or refuses (status), or stalls."""

    def __init__(self, case, files=None, status=200, stall=False, wrong=False, fail_first=0, stall_after=None):
        self.hits = 0
        files = files or {}
        me = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                me.hits += 1
                if me.hits <= fail_first:
                    self.send_response(503)
                    self.end_headers()
                    return
                if stall or (stall_after is not None and me.hits > stall_after):
                    time.sleep(30)
                    return
                name = self.path.rsplit('/', 1)[-1]
                body = files.get(name)
                if status != 200 or body is None:
                    self.send_response(status if status != 200 else 404)
                    self.end_headers()
                    return
                if wrong:
                    body = body[::-1]
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        case.addCleanup(self.httpd.server_close)
        case.addCleanup(self.httpd.shutdown)
        self.base = 'http://127.0.0.1:%d/' % self.httpd.server_address[1]


class Rig:
    def __init__(self, case, n=3):
        self.dir = Path(tempfile.mkdtemp(prefix='sniff-inputs-test.'))
        case.addCleanup(shutil.rmtree, self.dir, True)
        self.files = {'pkg%d_1.0-1_amd64.deb' % i: ('deb %d ' % i).encode() * (50 + i) for i in range(n)}
        self.out = self.dir / 'inputs'

    def lock(self, snapshot_base):
        lines = ['# a test lock']
        for name, body in sorted(self.files.items()):
            uri = '%subuntu/%s/pool/main/p/pkg/%s' % (snapshot_base, SNAP, name)
            lines.append('oracle %s %s %d SHA512:%s' % (uri, name, len(body), hashlib.sha512(body).hexdigest()))
        p = self.dir / 'oracle-inputs.lock'
        p.write_text('\n'.join(lines) + '\n')
        return p

    def warm(self):
        (self.out / 'debs').mkdir(parents=True, exist_ok=True)
        for name, body in self.files.items():
            (self.out / 'debs' / name).write_bytes(body)

    def run(self, lock, librarian, archive, budget='60', file_seconds='3', pause='0', timeout=120, read='2'):
        env = dict(os.environ, ORACLE_INPUTS_PAUSE=pause, ORACLE_INPUTS_FILE_SECONDS=file_seconds,
                   ORACLE_INPUTS_READ_SECONDS=read)
        started = time.monotonic()
        p = subprocess.run([sys.executable, '-I', str(FETCH), 'fetch', '--lock', str(lock), '--set', 'oracle',
                            '--out', str(self.out), '--librarian', librarian, '--archive', archive,
                            '--budget', budget], capture_output=True, text=True, env=env, timeout=timeout)
        p.seconds = time.monotonic() - started
        p.all = p.stdout + p.stderr
        return p

    def complete(self):
        return all((self.out / 'debs' / n).is_file() and (self.out / 'debs' / n).read_bytes() == b
                   for n, b in self.files.items())


class Fetch(unittest.TestCase):
    def test_warm_run_asks_no_source(self):
        rig = Rig(self)
        lib, snap, pool = Source(self, rig.files), Source(self, rig.files), Source(self, rig.files)
        rig.warm()
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'warm\n' + p.all)
        self.assertEqual(lib.hits + snap.hits + pool.hits, 0, 'warm-no-request')

    def test_no_snapshot_completes_from_the_librarian(self):
        rig = Rig(self)
        lib, snap, pool = Source(self, rig.files), Source(self, status=503), Source(self, status=503)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'no-snapshot\n' + p.all)
        self.assertTrue(rig.complete(), 'no-snapshot-complete')
        self.assertEqual(snap.hits, 0, 'no-snapshot-librarian-first')

    def test_pool_alone_completes(self):
        rig = Rig(self, n=2)
        lib, snap, pool = Source(self, status=503), Source(self, status=503), Source(self, rig.files)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'pool-only\n' + p.all)
        self.assertTrue(rig.complete(), 'pool-only-complete')

    def test_every_source_refused_is_named(self):
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, status=503), Source(self, status=503), Source(self, status=500)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 75, 'none\n' + p.all)
        self.assertRegex(p.all, r'FETCH-FAILURE oracle-inputs: pkg0_1\.0-1_amd64\.deb: cache, archive, librarian, snapshot',
                         'none-named')
        self.assertLess(p.seconds, 60, 'none-within-bounds')

    def test_the_pool_is_asked_first(self):
        rig = Rig(self)
        lib, snap, pool = Source(self, rig.files), Source(self, rig.files), Source(self, rig.files)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'pool-first\n' + p.all)
        self.assertEqual((pool.hits, lib.hits, snap.hits), (3, 0, 0), 'pool-first-only-the-pool')

    def test_not_found_is_not_a_failure(self):
        rig = Rig(self, n=4)
        lib, snap, pool = Source(self, rig.files), Source(self, status=503), Source(self, {})
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'not-found\n' + p.all)
        self.assertEqual(pool.hits, 4, 'not-found-pool-still-asked-first')
        self.assertNotIn('archive asked last', p.all, 'not-found-not-counted')

    def test_wrong_bytes_are_refused(self):
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, rig.files, wrong=True), Source(self, rig.files), Source(self, status=503)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'wrong-bytes\n' + p.all)
        self.assertIn('MISMATCH pkg0_1.0-1_amd64.deb from librarian', p.all, 'wrong-bytes-named')
        self.assertTrue(rig.complete(), 'wrong-bytes-then-right')

    def test_a_failing_source_is_skipped_after_two(self):
        rig = Rig(self, n=4)
        lib, snap, pool = Source(self, status=503), Source(self, rig.files), Source(self, status=503)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'skip\n' + p.all)
        self.assertEqual(lib.hits, 2, 'skip-librarian-after-two')
        self.assertIn('librarian asked last from now on, after 2 consecutive failures', p.all, 'skip-named')

    def test_a_source_asked_last_is_still_asked(self):
        rig = Rig(self, n=4)
        names = sorted(rig.files)
        early = {n: rig.files[n] for n in names[:2]}
        lib, snap, pool = Source(self, rig.files, fail_first=2), Source(self, early), Source(self, status=503)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'last-still-asked\n' + p.all)
        self.assertTrue(rig.complete(), 'last-still-asked-complete')
        self.assertEqual(lib.hits, 4, 'last-still-asked-librarian-gave-the-rest')

    def test_budget_bounds_the_set(self):
        rig = Rig(self, n=4)
        lib, snap, pool = Source(self, stall=True), Source(self, stall=True), Source(self, stall=True)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', budget='4', file_seconds='3')
        self.assertEqual(p.returncode, 75, 'budget\n' + p.all)
        self.assertIn('outran its 4 s budget', p.all, 'budget-named')
        self.assertLess(p.seconds, 30, 'budget-within')

    def test_stalled_source_is_ended_per_file(self):
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, stall=True), Source(self, rig.files), Source(self, status=503)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', file_seconds='2')
        self.assertEqual(p.returncode, 0, 'stall\n' + p.all)
        self.assertLess(p.seconds, 20, 'stall-bounded')

    def test_a_second_round_gives_what_the_first_did_not(self):
        # R1: the librarian fails the first round and answers the second; the snapshot is out, the pool has none.
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, rig.files, fail_first=1), Source(self, status=503), Source(self, {})
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', file_seconds='10', pause='0.1')
        self.assertEqual(p.returncode, 0, 'round-two\n' + p.all)
        self.assertTrue(rig.complete(), 'round-two-complete')
        self.assertEqual(lib.hits, 2, 'round-two-librarian-asked-again')
        self.assertIn('round 2', p.all, 'round-two-named')

    def test_a_source_without_the_file_is_not_asked_again(self):
        # R2: the pool's 404 stands for every later round of that file.
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, status=503), Source(self, status=503), Source(self, {})
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', file_seconds='3', pause='0.1')
        self.assertEqual(p.returncode, 75, 'not-found-once\n' + p.all)
        self.assertEqual(pool.hits, 1, 'not-found-asked-once')

    def test_rounds_end_within_the_file_bound(self):
        # R3: every source fails at once; the rounds stop at the file's bound (plus at most one read bound).
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, status=503), Source(self, status=503), Source(self, status=500)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', file_seconds='3', pause='0.1')
        self.assertEqual(p.returncode, 75, 'file-bound\n' + p.all)
        self.assertRegex(p.all, r'FETCH-FAILURE oracle-inputs: pkg0_1\.0-1_amd64\.deb: cache, archive, librarian, snapshot',
                         'file-bound-named')
        self.assertLess(p.seconds, 3 + 4 + 3, 'file-bound-holds')

    def test_a_later_round_try_ends_at_the_file_bound(self):
        # R6: the librarian fails the first round and never answers the second; its read wait (20 s) is far longer
        # than the file has left, and the try is cut to what is left.
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, fail_first=1, stall_after=1), Source(self, status=503), Source(self, {})
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', file_seconds='4', pause='0.01', read='10')
        self.assertEqual(p.returncode, 75, 'later-try\n' + p.all)
        self.assertIn('round 2', p.all, 'later-try-asked-again')
        self.assertEqual(lib.hits, 2, 'later-try-librarian-twice')
        self.assertLess(p.seconds, 4 + 2, 'later-try-ends-at-the-file-bound')

    def test_rounds_end_within_the_set_budget(self):
        # R4: the set's budget is shorter than the file's bound; no round starts past it.
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, status=503), Source(self, status=503), Source(self, status=500)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', budget='2', file_seconds='30', pause='0.1')
        self.assertEqual(p.returncode, 75, 'set-budget\n' + p.all)
        self.assertLess(p.seconds, 2 + 4 + 3, 'set-budget-holds')

    def test_a_file_no_source_holds_ends_after_one_round(self):
        # R5: every remote source says it does not hold the file: nothing to ask again.
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, {}), Source(self, {}), Source(self, {})
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', file_seconds='30', pause='0.1')
        self.assertEqual(p.returncode, 75, 'all-not-found\n' + p.all)
        self.assertEqual((pool.hits, lib.hits, snap.hits), (1, 1, 1), 'all-not-found-one-round')
        self.assertLess(p.seconds, 10, 'all-not-found-fast')


class Repository(unittest.TestCase):
    def rows(self):
        return [l.split() for l in (ROOT / 'ci' / 'oracle-inputs.lock').read_text().splitlines()
                if l.strip() and not l.startswith('#')]

    def test_lock_shape(self):
        rows = self.rows()
        self.assertTrue(rows, 'lock-not-empty')
        pins = {}
        for line in (ROOT / 'ci' / 'packages.txt').read_text().split():
            name, version = line.split('=', 1)
            pins[name.split(':')[0]] = version
        qemu = tomllib.loads((ROOT / 'sniff-oracle.toml').read_text())['qemu']
        snaps, names, tarballs = set(), [], []
        for r in rows:
            self.assertEqual(len(r), 5, 'lock-five-fields %s' % r)
            s, uri, name, size, digest = r
            self.assertEqual(s, 'oracle', 'lock-set')
            self.assertRegex(size, r'^\d+$', 'lock-size')
            if not name.endswith('.deb'):
                tarballs.append(r)
                continue
            m = re.match(r'^https://snapshot\.ubuntu\.com/ubuntu/(\d{8}T\d{6}Z)/pool/[a-z]+/[^/]+/[^/]+/([^/]+\.deb)$', uri)
            self.assertTrue(m, 'lock-uri %s' % uri)
            snaps.add(m[1])
            self.assertEqual(name.split('_')[0], m[2].split('_')[0], 'lock-file-is-the-uri %s' % name)
            self.assertRegex(digest, r'^SHA512:[0-9a-f]{128}$', 'lock-digest')
            package, version = name.split('_')[:2]
            names.append(package)
            self.assertEqual(pins.get(package), version.replace('%3a', ':'), 'lock-the-pinned-version %s' % name)
        self.assertEqual(snaps, {(ROOT / 'ci' / 'apt-snapshot').read_text().strip()}, 'lock-the-recipe-snapshot')
        self.assertEqual(len(names), len(set(names)), 'lock-one-line-a-package')
        self.assertEqual(len(tarballs), 1, 'lock-one-qemu-tarball')
        _, uri, name, size, digest = tarballs[0]
        self.assertEqual(uri, qemu['source'], 'lock-qemu-the-pinned-source')
        self.assertEqual(name, uri.rsplit('/', 1)[1], 'lock-qemu-file-is-the-uri')
        self.assertEqual(digest, 'SHA256:' + qemu['source_sha256'], 'lock-qemu-the-pinned-digest')

    def test_recipe_is_offline(self):
        text = '\n'.join(l for l in (ROOT / 'ci' / 'oracle.Containerfile').read_text().splitlines()
                         if not l.lstrip().startswith('#'))
        for word in ('curl ', 'wget ', '--snapshot', 'http://', 'https://', 'apt-get update', 'download-only',
                     'snapshot-update', 'snapshot-install', 'bootstrap'):
            self.assertNotIn(word, text, 'offline-recipe-fetches-nothing (%s)' % word)
        self.assertIn('COPY ci/inputs/debs/*.deb /pins/debs/', text, 'offline-copies-the-locked-packages')
        self.assertIn('/pins/debs/*.deb', text, 'offline-installs-the-locked-packages')
        qemu = tomllib.loads((ROOT / 'sniff-oracle.toml').read_text())['qemu']
        tarball = qemu['source'].rsplit('/', 1)[1]
        self.assertIn('COPY ci/inputs/debs/%s /tmp/qemu.tar.xz' % tarball, text, 'offline-copies-the-locked-tarball')
        self.assertIn('printf "%%s  %%s\\n" %s /tmp/qemu.tar.xz | sha256sum -c -' % qemu['source_sha256'], text,
                      'offline-checks-the-tarball-by-its-pin')
        self.assertIn('ci/inputs/', (ROOT / '.gitignore').read_text().splitlines(), 'offline-inputs-not-committed')
        wrapper = (ROOT / 'tools' / 'in-container').read_text()
        self.assertIn('ci/oracle-inputs" fetch', wrapper, 'offline-in-container-fetches-the-inputs')
        self.assertIn('--network=none', wrapper, 'offline-in-container-builds-with-no-network')
        self.assertLess(wrapper.index('ci/oracle-inputs" fetch'), wrapper.index('--network=none'),
                        'offline-the-fetch-comes-first')

    def test_workflow_wiring(self):
        text = (ROOT / '.github' / 'workflows' / 'ci.yml').read_text()
        linux = text.split('\n  linux:\n', 1)[1].split('\n  macos:\n', 1)[0]
        parts = re.split(r'\n(?=      - )', linux)
        restore = [i for i, s in enumerate(parts) if 'actions/cache/restore@' in s and 'path: ci/inputs' in s]
        image = [i for i, s in enumerate(parts) if 'SNIFF_PREPARE_ONLY' in s]
        save = [i for i, s in enumerate(parts) if 'actions/cache/save@' in s and 'path: ci/inputs' in s]
        self.assertTrue(restore and image and save, 'wiring-inputs-steps')
        self.assertTrue(restore[0] < image[0] < save[0], 'wiring-inputs-order')
        key = "sniff-oracle-inputs-${{ hashFiles('ci/oracle-inputs.lock') }}"
        self.assertIn('key: ' + key, parts[restore[0]], 'wiring-inputs-keyed-by-the-lock')
        self.assertIn('key: ' + key, parts[save[0]], 'wiring-inputs-saved-under-the-lock')
        self.assertIn("steps.restore.outputs.cache-hit != 'true'", parts[restore[0]], 'wiring-inputs-only-for-a-build')
        self.assertIn("hashFiles('ci/inputs/sources.txt') != ''", parts[save[0]], 'wiring-save-only-a-complete-set')
        self.assertIn('!cancelled()', parts[save[0]], 'wiring-save-even-when-the-build-fails')
        key_tool = (ROOT / 'tools' / 'oracle-image-key').read_text()
        for name in ('ci/oracle.Containerfile', 'ci/oracle-inputs.lock', 'ci/oracle-inputs'):
            self.assertIn("'%s'" % name, key_tool, 'wiring-image-key-covers %s' % name)


if __name__ == '__main__':
    unittest.main(verbosity=2)
