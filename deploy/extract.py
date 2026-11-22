"""Copy the service tree into its own new local git repository (no remote), for the release rehearsal.

    python deploy/extract.py TARGET_DIR

TARGET_DIR must not exist. The copy is the service root (this directory's parent) without caches,
local env files or anything that matches SKIP. The new repository gets one commit by a fixed local
identity, so the tree hash is the release identity of the rehearsal; no remote is configured and
nothing is pushed. It prints `tree=<hash> files=<count>`.

Moving the service to its own submodule is a later, separate step with the user (plan.md, Q3).
"""
import shutil
import subprocess
import sys
from pathlib import Path

CORE = Path(__file__).resolve().parents[1]
# Never copied: caches, local env files and anything that could hold a credential.
SKIP = ('__pycache__', '*.pyc', '.env', '.env.*', '.mcp.json', '*.log', '.git')
IDENTITY = ['-c', 'user.name=bug-registry-rehearsal', '-c', 'user.email=rehearsal@localhost.invalid', '-c', 'commit.gpgsign=false']


def extract(target):
    target = Path(target)
    if target.exists():
        raise SystemExit('target exists: %s' % target)
    shutil.copytree(CORE, target, ignore=shutil.ignore_patterns(*SKIP))
    git = lambda *args: subprocess.run(['git', *IDENTITY, '-C', str(target), *args], check=True, capture_output=True, text=True).stdout.strip()
    git('init', '-q', '-b', 'main')
    git('add', '-A')
    git('commit', '-q', '-m', 'Bug registry service, extracted for the local release rehearsal')
    if git('remote'):
        raise SystemExit('extracted repository has a remote')
    tree = git('rev-parse', 'HEAD^{tree}')
    files = len(git('ls-files').splitlines())
    return tree, files


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    tree, files = extract(sys.argv[1])
    print('tree=%s files=%d' % (tree, files))
