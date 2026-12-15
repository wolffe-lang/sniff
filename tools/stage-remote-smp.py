#!/usr/bin/env python3
"""Stage the pinned PAX commit and dated executable for a read-only /pax mount."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def stage(pax, kernel, image, out, binding):
    pax, kernel, image, out = (Path(p).absolute() for p in (pax, kernel, image, out))
    if out.exists() or out.is_symlink():
        raise ValueError('destination already exists: ' + str(out))
    git = ['git', '-C', str(pax)]
    commit = subprocess.check_output(git + ['rev-parse', '--verify', 'HEAD^{commit}'], text=True, timeout=30).strip()
    if commit != binding['pax_commit']:
        raise ValueError('PAX revision differs from the pin: ' + commit)
    epoch = int(subprocess.check_output(git + ['show', '-s', '--format=%ct', commit], text=True, timeout=30))
    if epoch != binding['source_date_epoch']:
        raise ValueError('PAX commit time differs from the pin')
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        staging = Path(tmp) / 'staging'
        sources = staging / 'pax'
        sources.mkdir(parents=True)
        for name, src, dest in (('kernel', kernel, staging / 'kernel.elf'), ('image', image, staging / 'image.iso')):
            shutil.copyfile(src, dest)
            with dest.open('rb') as f:
                digest = hashlib.file_digest(f, 'sha256').hexdigest()
            if digest != binding[name]['sha256'] or dest.stat().st_size != binding[name]['size']:
                raise ValueError(name + ' digest or size differs from the pin')
        exec_copy = staging / 'kernel.elf'
        exec_copy.chmod(0o755)
        # git archive of a commit dates its files at the commit time. Give the
        # executable copy that same timestamp so GDB will read those files.
        os.utime(exec_copy, (epoch, epoch))
        with tempfile.TemporaryFile(dir=tmp) as archive:
            subprocess.run(git + ['archive', '--format=tar', commit], stdout=archive, check=True, timeout=120)
            archive.seek(0)
            subprocess.run(['tar', '-xmf', '-', '-C', str(sources)], stdin=archive, check=True, timeout=120)
        staging.rename(out)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('pax', 'kernel', 'image', 'out'):
        p.add_argument(name, type=Path)
    a = p.parse_args()
    try:
        binding = json.loads((ROOT / 'tests/s8b-inputs.json').read_text())
        stage(a.pax, a.kernel, a.image, a.out, binding)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f'FAIL remote-smp-stage: {error}')
        return 1
    print(f'PASS remote-smp-stage pax={binding["pax_commit"]} epoch={binding["source_date_epoch"]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
