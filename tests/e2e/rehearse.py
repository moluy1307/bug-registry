"""Local release rehearsal driver (compose project brc-e2e-rh, loopback port 56440 only).

    python tests/e2e/rehearse.py config        # render the merged stack, start nothing
    python tests/e2e/rehearse.py build-relay   # build buzz-relay from the pinned submodule (slow, once)
    python tests/e2e/rehearse.py run           # the rehearsal (tests/e2e/test_release_rehearsal.py)
    python tests/e2e/rehearse.py down          # remove this project, its volumes and its network

The rehearsal itself is tests/e2e/test_release_rehearsal.py, which uses these helpers.
Every value below is a local fixture; no real secret is read or written.
"""
import os
import subprocess
import sys
from pathlib import Path

CORE = Path(__file__).resolve().parents[2]
PROJECT = os.environ.get('BRC_E2E_REHEARSAL_PROJECT', 'brc-e2e-rh')
PORT = os.environ.get('BRC_E2E_REHEARSAL_PORT', '56440')
IMAGE = os.environ.get('BRC_E2E_REHEARSAL_IMAGE', 'brc-e2e-registry:rehearsal')
PROXY = os.environ.get('BRC_E2E_REHEARSAL_ORIGIN', f'http://127.0.0.1:{PORT}')
DB_PASSWORD = 'local-fixture-only'
SERVICE_KEY = (3).to_bytes(32, 'big').hex()
ENV = {
    'BRC_E2E_REHEARSAL_PROJECT': PROJECT,
    'BRC_E2E_REHEARSAL_PORT': PORT,
    'REGISTRY_IMAGE': IMAGE,
    'REGISTRY_DB_PASSWORD': DB_PASSWORD,
    'REGISTRY_RELAY_ORIGIN': PROXY,
    'REGISTRY_SERVICE_KEY': SERVICE_KEY,
    'REGISTRY_RELAY_NETWORK': PROJECT + '-relay-proxy',
}


def compose(*args, env=None, check=True, capture=False, root=None, timeout=None):
    """docker compose for this project only. root is the service tree whose deploy/ is used."""
    root = Path(root) if root else CORE
    files = (root / 'deploy' / 'stack.compose.yaml', CORE / 'tests' / 'e2e' / 'rehearsal.compose.yaml')
    command = ['docker', 'compose', '-p', PROJECT, '--project-directory', str(root / 'deploy')]
    for f in files:
        command += ['-f', str(f)]
    return subprocess.run(command + list(args), env={**os.environ, **ENV, **(env or {})}, check=check,
                          capture_output=capture, text=True, timeout=timeout)


def build_image(root=None, tag=IMAGE):
    root = Path(root) if root else CORE
    subprocess.run(['docker', 'build', '-q', '-f', str(root / 'deploy' / 'Dockerfile'), '-t', tag, str(root)], check=True)


def main(argv):
    action = argv[0] if argv else ''
    if action == 'config':
        compose('--profile', 'build', '--profile', 'ops', 'config', '--quiet')
        print('config ok')
    elif action == 'build-relay':
        compose('--profile', 'build', 'run', '--rm', 'relay-build')
    elif action == 'run':
        # The rehearsal test with its opt-in set, so no shell variable syntax is needed.
        os.environ['BRC_E2E_REHEARSAL'] = '1'
        import unittest
        suite = unittest.defaultTestLoader.discover(str(CORE / 'tests' / 'e2e'), pattern='test_release_rehearsal.py',
                                                    top_level_dir=str(CORE / 'tests' / 'e2e'))
        sys.exit(0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1)
    elif action == 'down':
        compose('--profile', 'build', '--profile', 'ops', 'down', '--volumes', '--remove-orphans', check=False)
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
