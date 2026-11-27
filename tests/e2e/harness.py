"""Shared fixtures for the end-to-end suite: one disposable PostgreSQL per test process.

`dsn()` starts `db.compose.yaml` under a unique `brc-e2e-db-<hex>` project on a free loopback port in
56420-56449, waits until it accepts connections, applies every migration with `migrate.py up` and
returns the URL. The project and its volume are removed when the process exits. Set
`BRC_E2E_DATABASE_URL` to use an already running, migrated local database instead.

Tests isolate themselves with random tenant and project ids, so they can share the database.
In-process stubs (receivers, GitLab, relay membership) bind loopback ports in 56450-56499.
"""
import atexit
import functools
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parents[1]
for path in (str(CORE), str(CORE / 'api'), str(HERE)):
    if path not in sys.path:
        sys.path.insert(0, path)

import psycopg  # noqa: E402

import migrate  # noqa: E402

COMPOSE = HERE / 'db.compose.yaml'
DB_PORTS = range(int(os.environ.get('BRC_E2E_DB_PORT_START', 56420)), int(os.environ.get('BRC_E2E_DB_PORT_END', 56450)))
STUB_PORTS = range(int(os.environ.get('BRC_E2E_STUB_PORT_START', 56450)), int(os.environ.get('BRC_E2E_STUB_PORT_END', 56500)))
_lock = threading.Lock()
_state = {}


def _port_free(port):
    with socket.socket() as s:
        try:
            s.bind(('127.0.0.1', port))
            return True
        except OSError:
            return False


def free_port(ports=STUB_PORTS):
    with _lock:
        used = _state.setdefault('stub_ports', set())
        for port in ports:
            if port not in used and _port_free(port):
                used.add(port)
                return port
    raise RuntimeError('no free loopback port in %s-%s' % (ports.start, ports.stop - 1))


def _wait_connect(url, seconds=60):
    deadline = time.monotonic() + seconds
    while True:
        try:
            with psycopg.connect(url, connect_timeout=2) as db:
                db.execute('SELECT 1')
            return
        except psycopg.OperationalError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)


def _down(cmd, env):
    subprocess.run(cmd + ['down', '--volumes', '--remove-orphans'], env=env, capture_output=True, timeout=120)


def run_migrations(url, action):
    """migrate.run without its per-file progress lines on stdout."""
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):
        migrate.run(url, action, profile='all')


def dsn():
    with _lock:
        if 'dsn' in _state:
            return _state['dsn']
        url = os.environ.get('BRC_E2E_DATABASE_URL', '').strip()
        if not url:
            port = next((p for p in DB_PORTS if _port_free(p)), None)
            if port is None:
                raise RuntimeError('no free port in 56420-56449 for the e2e database')
            project = os.environ.get('BRC_E2E_DB_PROJECT_PREFIX', 'brc-e2e-db-') + uuid.uuid4().hex[:8]
            env = dict(os.environ, BRC_E2E_DB_PORT=str(port))
            cmd = ['docker', 'compose', '-p', project, '-f', str(COMPOSE)]
            atexit.register(_down, cmd, env)
            done = subprocess.run(cmd + ['up', '-d', '--wait'], env=env, capture_output=True, text=True, timeout=300)
            if done.returncode:
                raise RuntimeError('e2e database did not start: ' + done.stderr[-2000:])
            url = 'postgresql://registry:local-fixture-only@127.0.0.1:%d/registry' % port
            _state['project'] = project
        _wait_connect(url)
        run_migrations(url, 'up')
        _state['dsn'] = url
        os.environ['REGISTRY_DATABASE_URL'] = url
        return url


def scratch_database(test):
    """Create an empty database on the e2e server for one test and drop it afterwards; returns its URL."""
    base = dsn()
    name = 'brc_e2e_' + uuid.uuid4().hex[:12]
    with psycopg.connect(base, autocommit=True) as db:
        db.execute('CREATE DATABASE ' + name)

    def drop():
        with psycopg.connect(base, autocommit=True) as db:
            db.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=%s AND pid<>pg_backend_pid()", (name,))
            db.execute('DROP DATABASE IF EXISTS ' + name)
    test.addCleanup(drop)
    return base.rsplit('/', 1)[0] + '/' + name


def scope():
    return 'e2e-t-' + uuid.uuid4().hex[:10], 'e2e-p-' + uuid.uuid4().hex[:10]


