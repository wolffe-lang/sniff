"""A caller may isolate oracle image names."""
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
tmp = root / 'target' / 'tmp'
tmp.mkdir(parents=True, exist_ok=True)


# tools/in-container fetches the image's locked inputs before a build. These rows run it in a scratch tree whose lock
# names one stand-in file already fetched, so that fetch is a cache hit and reaches no network.
STAND_IN = 'x_1.0-1_amd64.deb'


def stand_in_tree(tree):
    """A copy of in-container, the key tool and ci/ (not its fetched inputs), with a one-file inputs lock."""
    import hashlib, shutil
    for rel in ('tools/in-container', 'tools/oracle-image-key'):
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / rel, tree / rel)
    shutil.copytree(root / 'ci', tree / 'ci', ignore=shutil.ignore_patterns('inputs'))
    body = b'a stand-in package\n'
    (tree / 'ci/inputs/debs').mkdir(parents=True)
    (tree / 'ci/inputs/debs' / STAND_IN).write_bytes(body)
    (tree / 'ci/oracle-inputs.lock').write_text('oracle http://127.0.0.1:9/pool/main/x/x/%s %s %d SHA512:%s\n' % (
        STAND_IN, STAND_IN, len(body), hashlib.sha512(body).hexdigest()))
    return tree
with tempfile.TemporaryDirectory(dir=tmp) as work:
    work = Path(work)
    engine, capture = work / 'engine', work / 'capture'
    engine.write_text('#!/bin/sh\nprintf "%s\\n" "$*" > "$CAPTURE"\nexit 1\n')
    engine.chmod(0o755)
    env = dict(os.environ, SNIFF_ENGINE=str(engine), SNIFF_IMAGE_PREFIX='test-oracle', CAPTURE=str(capture))
    tree = stand_in_tree(work / 'tree')
    result = subprocess.run(['bash', str(tree / 'tools/in-container')], cwd=tree, env=env, text=True, capture_output=True)
    assert result.returncode != 0, 'the fake engine must stop the build'
    assert ' -t test-oracle:' in capture.read_text(), capture.read_text()
print('PASS oracle image prefix')
