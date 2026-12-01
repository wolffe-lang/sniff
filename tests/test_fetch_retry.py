#!/usr/bin/env python3
"""tools/fetch-toolchain.py's download, retried through a transient error of any kind.

    tests/test_fetch_retry.py

GitHub has answered a release download with HTTP 618, which curl's --retry does
not count as transient, so one bad answer ended a toolchain stage. Each row runs
exactly the command tools/fetch-toolchain.py builds (curl_argv) against a loopback
HTTP server that answers by a plan, so no network is used:

- fetch-retry-618: 618 once, then the bytes. Exit 0, the bytes on disk, two requests.
- fetch-retry-gives-up: 618 always. Fails after at most four requests (one try and
  three retries): a lasting error is still an error.
- fetch-failure-named: download() on that failure prints
  `FETCH-FAILURE <url> curl-exit=<n>` and exits 2.
- fetch-argv-pinned-flags: -f, --retry 3, --retry-all-errors, --connect-timeout 30
  and --max-time 600 stay in the command.
- fetch-toolchain-uses-the-ladder: the script downloads only through curl_argv.

Prints PASS or FAIL per row, then FETCH-RETRY-ROWS rows=N failed=M; exit 1 when any row fails.
"""
import http.server
import importlib.machinery
import importlib.util
import io
import contextlib
import re
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BODY = b'sniff-archive-bytes\n' * 64


def fetcher():
    loader = importlib.machinery.SourceFileLoader('fetch_toolchain', str(ROOT / 'tools' / 'fetch-toolchain.py'))
    spec = importlib.util.spec_from_loader('fetch_toolchain', loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class Plan:
    def __init__(self, statuses):
        self.statuses, self.requests = statuses, 0
        self.lock = threading.Lock()

    def next(self):
        with self.lock:
            i = self.requests
            self.requests += 1
        return self.statuses[min(i, len(self.statuses) - 1)]


def serve(plan):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            code = plan.next()
            if code == 200:
                self.send_response(200)
                self.send_header('Content-Length', str(len(BODY)))
                self.end_headers()
                self.wfile.write(BODY)
            else:
                self.send_response(code, 'Transient')
                self.send_header('Content-Length', '0')
                self.end_headers()

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def run_plan(statuses, work):
    plan = Plan(statuses)
    s = serve(plan)
    try:
        url = 'http://127.0.0.1:%d/lupin-0.0.0-target.tar.gz' % s.server_address[1]
        out = Path(work) / 'archive.tar.gz'
        argv = fetcher().curl_argv(url, out, retry_delay=1)
        d = subprocess.run(argv, capture_output=True, text=True, timeout=120)
        return d.returncode, plan.requests, (out.read_bytes() if out.exists() else None), d.stderr.strip(), url, out
    finally:
        s.shutdown(); s.server_close()


def row_618(work):
    code, n, got, err, url, out = run_plan([618, 200], work)
    if code != 0:
        return 'exit %d after %d request(s): %s' % (code, n, err)
    if got != BODY:
        return 'exit 0 but the bytes differ'
    return '' if n == 2 else 'exit 0 after %d requests, wanted 2' % n


def row_gives_up(work):
    code, n, got, err, url, out = run_plan([618], work)
    if code == 0:
        return 'exit 0 from a server that only answers 618'
    return '' if n <= 4 else '%d requests, past one and three retries' % n


def row_named(work):
    mod = fetcher()
    plan = Plan([618])
    s = serve(plan)
    try:
        url = 'http://127.0.0.1:%d/x.tar.gz' % s.server_address[1]
        err = io.StringIO()
        code = None
        with contextlib.redirect_stderr(err):
            try:
                mod.download(url, Path(work) / 'x', retry_delay=1)
            except SystemExit as e:
                code = e.code
    finally:
        s.shutdown(); s.server_close()
    if code != 2:
        return 'exit %r, wanted 2' % (code,)
    return '' if re.search(r'^FETCH-FAILURE %s curl-exit=\d+' % re.escape(url), err.getvalue(), re.M) else 'no named line: %r' % err.getvalue()


def row_argv(work):
    words = ' '.join(fetcher().curl_argv('URL', Path('OUT')))
    miss = [p for p in ('--retry 3', '--retry-all-errors', '--connect-timeout 30', '--max-time 600') if (' %s' % p) not in ' ' + words]
    if not re.search(r'(^| )-[a-zA-Z]*f', words):
        miss.append('-f')
    return ('missing: ' + ', '.join(miss)) if miss else ''


def row_uses(work):
    text = (ROOT / 'tools' / 'fetch-toolchain.py').read_text()
    body = '\n'.join(l for l in text.splitlines() if not l.lstrip().startswith('#'))
    why = []
    if 'download(' not in body:
        why.append('does not call download()')
    if len(re.findall(r"'curl'", body)) != 1:
        why.append('runs curl in %d places, wanted one (curl_argv)' % len(re.findall(r"'curl'", body)))
    return '; '.join(why)


def main():
    rows = [('fetch-retry-618', row_618), ('fetch-retry-gives-up', row_gives_up), ('fetch-failure-named', row_named),
            ('fetch-argv-pinned-flags', row_argv), ('fetch-toolchain-uses-the-ladder', row_uses)]
    failed = 0
    for name, row in rows:
        with tempfile.TemporaryDirectory() as work:
            try:
                got = row(work)
            except Exception as e:
                got = '%s: %s' % (type(e).__name__, e)
        if got:
            failed += 1
            print('FAIL %s %s' % (name, got), flush=True)
        else:
            print('PASS %s' % name, flush=True)
    print('FETCH-RETRY-ROWS rows=%d failed=%d' % (len(rows), failed), flush=True)
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
