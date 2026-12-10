#!/usr/bin/env python3
"""Check pin metadata consistency before downloading or executing anything."""
import hashlib
import json
from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def qemu_problems(q, content, lock=None):
    """What is wrong between QEMU's pin, the inputs lock and the image recipe: the lock names the tarball by the pin's
    source and digest, the image copies that locked file in (it fetches nothing) and checks it by the pin's digest,
    and builds it with the configure line the pin names; the pinned line is options only, never a host's path."""
    bad = []
    if lock is None:
        lock = (ROOT / 'ci/oracle-inputs.lock').read_text()
    tarball = q['source'].rsplit('/', 1)[1]
    if q['source'] != 'https://download.qemu.org/qemu-%s.tar.xz' % q['version'] or q['version_line'] != 'QEMU emulator version ' + q['version']:
        bad.append('qemu pin names another release than its version')
    if not any(line.split()[1:3] == [q['source'], tarball] and line.split()[4:5] == ['SHA256:' + q['source_sha256']]
               for line in lock.splitlines() if len(line.split()) == 5 and not line.startswith('#')):
        bad.append('qemu lock line differs from pin')
    code = '\n'.join(line for line in content.splitlines() if not line.lstrip().startswith('#'))
    if 'download.qemu.org' in code or 'curl ' in code or 'wget ' in code:
        bad.append('qemu tarball is fetched in the image')
    if ('COPY ci/inputs/debs/%s /tmp/qemu.tar.xz' % tarball) not in content.splitlines():
        bad.append('qemu source differs from pin')
    if ('printf "%%s  %%s\\n" %s /tmp/qemu.tar.xz | sha256sum -c -' % q['source_sha256']) not in content:
        bad.append('qemu source check differs from pin')
    if ('./configure --prefix=/opt/qemu-%s --python=/usr/bin/python3 %s;' % (q['version'], ' '.join(q['configure']))) not in content:
        bad.append('qemu configure line differs from pin')
    if not all(isinstance(x, str) and x.startswith('--') and x.split('=')[0] not in ('--prefix', '--python') for x in q['configure']):
        bad.append('qemu configure is not a list of options, or names a host path')
    return bad


def manifest_problems(oracle, manifest):
    """Every pinned oracle binary's digest is in the measured binary manifest."""
    return ['binary manifest omits ' + name for name in ('gdb', 'llvm_dwarfdump', 'readelf', 'gcc', 'clang', 'gdbserver', 'qemu')
            if oracle[name]['sha256'] not in manifest]


def main():
    pins = tomllib.loads((ROOT / 'wolf-toolchain.toml').read_text())
    first = json.loads((ROOT / 'tests/pin-read-1.json').read_text())
    second = json.loads((ROOT / 'tests/pin-read-2.json').read_text())
    if first != second: raise ValueError('independent release metadata reads differ')
    for name in ('wolf', 'lupin'):
        pin = pins[name]
        if first[name]['tag'] != 'v' + pin['version']:
            raise ValueError('release tag mismatch: ' + name)
        assets = {a['name']: a for a in first[name]['assets']}
        for target in ('aarch64-apple-darwin', 'x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu'):
            asset = assets[f'{name}-{pin["version"]}-{target}.tar.gz']
            if asset['digest'] != 'sha256:' + pin[target]:
                raise ValueError('archive pin differs from release: ' + name + '/' + target)
    oracle = tomllib.loads((ROOT / 'sniff-oracle.toml').read_text())
    for file, key in [('ci/packages.txt', 'packages_sha256'),
                      ('ci/oracle-binaries.lock', 'binary_manifest_sha256')]:
        if hashlib.sha256((ROOT / file).read_bytes()).hexdigest() != oracle['container'][key]:
            raise ValueError('oracle metadata digest mismatch: ' + file)
    base = (ROOT / 'ci/oracle.Containerfile').read_text().splitlines()[0].removeprefix('FROM ')
    if base != oracle['container']['base']: raise ValueError('container base differs from pin')
    c = oracle['container']
    if (ROOT / 'ci/apt-snapshot').read_text().strip() != c['apt_snapshot']:
        raise ValueError('snapshot differs from pin')
    content = (ROOT / 'ci/oracle.Containerfile').read_text()
    # The image build fetches nothing: every package and QEMU's tarball are ci/oracle-inputs.lock's, copied in.
    if any(line.split()[:1] == ['ADD'] for line in content.splitlines()):
        raise ValueError('image recipe fetches with ADD; lock the file in ci/oracle-inputs.lock')
    # argument vectors are options only: no paths, no shell words
    for key in ('arguments', 'notes_arguments'):
        vector = oracle['readelf'][key]
        if not isinstance(vector, list) or not vector or not all(isinstance(x, str) and x.startswith('--') for x in vector):
            raise ValueError('readelf %s is not a list of options' % key)
    problems = qemu_problems(oracle['qemu'], content) + manifest_problems(oracle, (ROOT / 'ci/oracle-binaries.lock').read_text())
    if problems:
        raise ValueError(problems[0])
    print('PASS pin-metadata toolchains=2 oracle_binaries=7')


if __name__ == '__main__':
    try: main()
    except (ValueError, KeyError, OSError) as error:
        print('FAIL pin-metadata ' + str(error))
        raise SystemExit(1)
