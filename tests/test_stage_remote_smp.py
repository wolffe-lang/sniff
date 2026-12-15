#!/usr/bin/env python3
"""Host-side integration: stage independently cloned PAX source trees using Git."""
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class StageInputs(unittest.TestCase):
    def test_stage_two_checkout_roots_from_the_commit_without_touching_either(self):
        temp_root = Path(os.environ.get('TMPDIR', ROOT / 'target/test-tmp'))
        temp_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temp_root) as tmp:
            base = Path(tmp)
            paths = [base / 'source-a', base / 'other checkout' / 'source-b']
            paths[0].mkdir()
            paths[1].parent.mkdir()
            def git(*args):
                env = dict(os.environ, GIT_AUTHOR_DATE='2000-01-01T00:00:00+00:00',
                           GIT_COMMITTER_DATE='2000-01-01T00:00:00+00:00')
                return subprocess.check_output(['git', '-c', 'commit.gpgsign=false', '-c', 'user.name=Test',
                                                '-c', 'user.email=test@example.invalid', *map(str, args)],
                                               cwd=paths[0], env=env, text=True).strip()
            git('init', '-q')
            source = 'kernel/kmain_console.lu'
            (paths[0] / source).parent.mkdir()
            (paths[0] / source).write_text('literal source\n')
            git('add', source)
            git('commit', '-qm', 'Freeze the source')
            commit = git('rev-parse', 'HEAD')
            git('clone', '-q', paths[0], paths[1])
            (paths[1] / source).write_text('uncommitted source is not shipped\n')
            kernel, image = base / 'kernel', base / 'image'
            kernel.write_bytes(b'elf')
            image.write_bytes(b'iso')
            sha = lambda f: hashlib.sha256(f.read_bytes()).hexdigest()
            binding = {'pax_commit': commit, 'source_date_epoch': 946684800,
                       'kernel': {'sha256': sha(kernel), 'size': 3}, 'image': {'sha256': sha(image), 'size': 3}}
            spec = importlib.util.spec_from_file_location('stage_smp', ROOT / 'tools/stage-remote-smp.py')
            stager = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(stager)
            for i, path in enumerate(paths):
                target = base / f'staged-{i}'
                original = path / source
                before = (original.read_bytes(), original.stat().st_mtime_ns)
                stager.stage(path, kernel, image, target, binding)
                self.assertEqual((original.read_bytes(), original.stat().st_mtime_ns), before)
                self.assertEqual((target / 'pax' / source).read_text(), 'literal source\n')
                self.assertEqual((target / 'pax' / source).stat().st_mtime, 946684800)
                self.assertEqual((target / 'kernel.elf').stat().st_mtime, 946684800)
                self.assertEqual(sha(target / 'kernel.elf'), sha(kernel))
                self.assertEqual(sha(target / 'image.iso'), sha(image))
                with self.assertRaisesRegex(ValueError, 'destination already exists'):
                    stager.stage(path, kernel, image, target, binding)
            for wrong, pattern in [({'pax_commit': 'a' * 40}, 'PAX revision'), ({'source_date_epoch': 1}, 'PAX commit time'),
                                   ({'image': {'sha256': '0' * 64, 'size': 3}}, 'image digest')]:
                with self.assertRaisesRegex(ValueError, pattern):
                    stager.stage(paths[0], kernel, image, base / 'invalid', dict(binding, **wrong))
                self.assertFalse((base / 'invalid').exists())

if __name__ == '__main__':
    unittest.main()
