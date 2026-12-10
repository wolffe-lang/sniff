#!/usr/bin/env python3
"""The pin checker's QEMU and binary-manifest rules: the image builds the tarball the pin names, copied from the locked
inputs and checked by its digest, with the configure line the pin names; the inputs lock names that tarball by the
pin's source and digest; and every pinned oracle binary is in the measured manifest. Retiring the TLS bootstrap moved
no pin."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('check_pins_tool', ROOT / 'tools/check-pins.py')
pins = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pins)


class QemuPins(unittest.TestCase):
    def setUp(self):
        self.oracle = tomllib.loads((ROOT / 'sniff-oracle.toml').read_text())
        self.q = dict(self.oracle['qemu'])
        self.content = (ROOT / 'ci/oracle.Containerfile').read_text()

    def test_the_tree_passes(self):
        self.assertEqual(pins.qemu_problems(self.q, self.content), [])

    def test_another_tarball_digest_is_refused(self):
        other = self.content.replace(self.q['source_sha256'], '0' * 64)
        self.assertIn('qemu source check differs from pin', pins.qemu_problems(self.q, other))

    def test_another_configure_flag_is_refused(self):
        other = self.content.replace('--disable-docs', '--enable-docs')
        self.assertIn('qemu configure line differs from pin', pins.qemu_problems(self.q, other))

    def test_a_pin_naming_another_release_is_refused(self):
        self.assertIn('qemu pin names another release than its version', pins.qemu_problems(dict(self.q, version='11.1.1'), self.content))

    def test_a_host_path_in_the_pinned_line_is_refused(self):
        q = dict(self.q, configure=self.q['configure'] + ['--prefix=/opt/x'])
        self.assertIn('qemu configure is not a list of options, or names a host path', pins.qemu_problems(q, self.content))

    def test_a_tarball_not_copied_from_the_locked_inputs_is_refused(self):
        other = self.content.replace('COPY ci/inputs/debs/qemu-', 'COPY ci/elsewhere/qemu-')
        self.assertIn('qemu source differs from pin', pins.qemu_problems(self.q, other))

    def test_a_recipe_that_fetches_the_tarball_is_refused(self):
        other = self.content + 'RUN curl -fsSL -o /tmp/qemu.tar.xz %s\n' % self.q['source']
        self.assertIn('qemu tarball is fetched in the image', pins.qemu_problems(self.q, other))

    def test_a_lock_without_the_pinned_tarball_is_refused(self):
        lock = (ROOT / 'ci/oracle-inputs.lock').read_text()
        for wrong in (lock.replace('SHA256:' + self.q['source_sha256'], 'SHA256:' + '0' * 64),
                      lock.replace(self.q['source'], self.q['source'].replace('download.qemu.org', 'example.org'))):
            self.assertIn('qemu lock line differs from pin', pins.qemu_problems(self.q, self.content, wrong))


# Every pin in sniff-oracle.toml as the change that built the image from locked inputs found it, with only the four
# retired bootstrap_* keys of [container] taken out: the canonical JSON of the parsed file, keys sorted. A later
# commit that moves a pin on purpose records the new digest here in the same commit.
PINS_SHA256 = '2a4709e54b667e38efa02749ec82f0bb988e5bb40d29fdf5caf1c48e3bbe2562'


class PinsUnmoved(unittest.TestCase):
    def test_retiring_the_bootstrap_moved_no_pin(self):
        oracle = tomllib.loads((ROOT / 'sniff-oracle.toml').read_text())
        self.assertFalse([k for k in oracle['container'] if k.startswith('bootstrap')], 'the bootstrap keys are retired')
        canonical = json.dumps(oracle, sort_keys=True, separators=(',', ':')).encode()
        self.assertEqual(hashlib.sha256(canonical).hexdigest(), PINS_SHA256, 'a pin moved')


class ManifestPins(unittest.TestCase):
    def setUp(self):
        self.oracle = tomllib.loads((ROOT / 'sniff-oracle.toml').read_text())
        self.manifest = (ROOT / 'ci/oracle-binaries.lock').read_text()

    def test_the_tree_passes(self):
        self.assertEqual(pins.manifest_problems(self.oracle, self.manifest), [])

    def test_a_missing_digest_is_refused(self):
        for name in ('gdbserver', 'qemu', 'gdb'):
            other = self.manifest.replace(self.oracle[name]['sha256'], 'f' * 64)
            self.assertIn('binary manifest omits ' + name, pins.manifest_problems(self.oracle, other), name)


if __name__ == '__main__':
    # unittest's own report, then one `FAIL NAME` line at column 0 per failing test, so a gate or record names it
    result = unittest.main(exit=False).result
    for case, _ in result.failures + result.errors:
        print('FAIL ' + case.id().split('.')[-1], flush=True)
    sys.exit(0 if result.wasSuccessful() else 1)
