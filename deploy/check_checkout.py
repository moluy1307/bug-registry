"""Report whether the Registry's release files exist in the Git index.

This is a local readiness check, not a build, secret scanner or staging command.
Only file names and counts are printed; no file contents or environment values.
Run from any directory: python deploy/check_checkout.py
"""
from __future__ import annotations

import os
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
RUNTIME_DIRS = ('api', 'application', 'domain', 'infrastructure', 'identity',
                'ingest', 'migrations', 'status_message', 'gui/src')
RUNTIME_ROOTS = ('adapter_archon.py', 'adapter_gitlab.py', 'adapter_glitchtip.py',
                 'adapter_payloads.py', 'containment.py', 'dbpool.py',
                 'deploy_link.py', 'deploy_source.py', 'operator_cli.py',
                 'inbox.py', 'membership.py', 'migrate.py',
                 'outbox.py', 'registry.py', 'security.py',
                 'served_identity.py', 'server.py', 'solution_gate.py',
                 'standalone_gui_lab.py', 'gui/package.json', 'gui/package-lock.json',
                 'gui/index.html', 'gui/Dockerfile', 'gui/nginx.conf')
RELEASE_DEPLOY = ('deploy/Dockerfile', 'deploy/Dockerfile.dockerignore',
                  'deploy/requirements.txt', 'deploy/requirements-fastapi.txt', 'deploy/bind.py', 'deploy/stack.compose.yaml',
                  'deploy/check_checkout.py')
OPTIONAL_DEPLOY = ('deploy/Dockerfile.standalone', 'deploy/Dockerfile.standalone.dockerignore',
                   'deploy/standalone-gui.compose.yaml', 'deploy/standalone-review.compose.yaml',
                   'deploy/Dockerfile.fastapi', 'deploy/Dockerfile.fastapi.dockerignore',
                   'deploy/fastapi-runtime.compose.yaml', 'deploy/archon-gateway.example.compose.yaml',
                   'deploy/gui-viewer.compose.yaml', 'deploy/optional-integrations.example.yaml',
                   'deploy/ocr-reconcile.example.yaml', 'deploy/n8n/alert_annotate.py',
                   'deploy/n8n/archon_gateway_caller.cjs', 'deploy/n8n/archon_gateway_caller.py',
                   'deploy/n8n/issue_link_node.py',
                   'deploy/Dockerfile.fastapi-evaluation', 'deploy/Dockerfile.fastapi-evaluation.dockerignore',
                   'deploy/fastapi-evaluation.compose.yaml', 'deploy/requirements-fastapi-experimental.txt')
EXCLUDED_DIRS = {'__pycache__', 'node_modules', 'dist', 'fixtures', '.local', '.lab', 'tests'}
EXTENSIONS = {'.py', '.sql', '.json', '.html', '.ts', '.tsx', '.js', '.mjs', '.css'}
# Keep aligned with the production image and migration profile.  Not all
# names containing "lab" are disposable: standalone_gui_lab.py is the
# currently deployed GUI entry point and migrations 058/060 are required.
LAB_ONLY_MODULES = frozenset({
    'api/goclaw_lab_jobs.py', 'api/goclaw_callback_lab.py',
    'api/goclaw_callback_inbox_lab.py', 'api/goclaw_sender_http_lab.py',
    'api/goclaw_sender_lab.py', 'api/archon_gateway_lab.py',
    'api/archon_gateway_http_lab.py', 'api/gitlab_permission_lab.py',
})
LAB_ONLY_MIGRATIONS = frozenset({
    '047_goclaw_callback_inbox_lab', '048_goclaw_submit_claim_lab',
    '056_goclaw_investigation_queue_lab', '057_goclaw_solution_draft_lab',
    '059_archon_gateway_lab',
})


def production_candidate(path: str) -> bool:
    if path in LAB_ONLY_MODULES:
        return False
    if path.startswith('migrations/') and path.endswith(('.up.sql', '.down.sql')):
        return path.rsplit('/', 1)[-1].rsplit('.', 2)[0] not in LAB_ONLY_MIGRATIONS
    return True


def git(*args: str, input_bytes: bytes | None = None) -> bytes:
    result = subprocess.run(['git', '-C', str(ROOT), *args], input=input_bytes,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if result.returncode and not (args[0] == 'check-ignore' and result.returncode == 1):
        raise RuntimeError('Git inventory command failed')
    return result.stdout


def candidates() -> set[str]:
    files = set(RUNTIME_ROOTS + RELEASE_DEPLOY)
    files.update(path for path in OPTIONAL_DEPLOY if (ROOT / path).is_file())
    for directory in RUNTIME_DIRS:
        base = ROOT / directory
        if not base.exists():
            continue
        for path in base.rglob('*'):
            if (path.is_file() and path.suffix in EXTENSIONS and
                not any(part in EXCLUDED_DIRS for part in path.relative_to(ROOT).parts) and
                not path.name.startswith('test_') and not path.name.endswith(('.test.js', '.test.mjs'))):
                name = path.relative_to(ROOT).as_posix()
                if production_candidate(name):
                    files.add(name)
    return files


def inventory() -> tuple[list[str], list[str], list[str]]:
    tracked = {os.fsdecode(x).replace('\\', '/') for x in git('ls-files', '-z').split(b'\0') if x}
    paths = candidates()
    missing = sorted(p for p in paths if not (ROOT / p).is_file())
    untracked = sorted(p for p in paths if (ROOT / p).is_file() and p not in tracked)
    payload = b''.join(os.fsencode(p) + b'\0' for p in untracked)
    ignored = ({os.fsdecode(x).replace('\\', '/') for x in git('check-ignore', '-z', '--stdin', input_bytes=payload).split(b'\0') if x}
               if payload else set())
    return missing, sorted(set(untracked) - ignored), sorted(ignored)


def main() -> int:
    if sys.argv[1:] not in ([], ['--json']):
        print('usage: python deploy/check_checkout.py [--json]', file=sys.stderr)
        return 2
    try:
        missing, untracked, ignored = inventory()
        paths = candidates()
        unstaged = sorted({os.fsdecode(x).replace('\\', '/') for x in
            git('diff', '--name-only', '-z', '--diff-filter=ACDMRTUXB').split(b'\0') if x} & paths)
    except (OSError, RuntimeError):
        print('Unable to inspect Git index.', file=sys.stderr)
        return 2
    checks=(('missing', missing), ('untracked', untracked), ('ignored_runtime_candidate', ignored), ('unstaged_runtime_change', unstaged))
    if sys.argv[1:] == ['--json']:
        print(json.dumps({'ready':not any(values for _,values in checks),
                          'inventory':dict(checks)},ensure_ascii=False,sort_keys=True))
        return 1 if any(values for _,values in checks) else 0
    for label, values in checks:
        print(f'{label}: {len(values)}')
        for path in values:
            print(f'  {path}')
    if any(values for _,values in checks):
        print('Checkout readiness: FAIL. Review files and stage intended changes; no files were staged.')
        return 1
    print('Checkout readiness: PASS for inventoried files only; verify image and integration separately.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
