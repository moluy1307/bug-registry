import hashlib
import hmac
import http.cookiejar
import json
import os
import socket
import socketserver
import select
import ipaddress
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import psycopg

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT, ROOT / 'api', ROOT / 'ingest', ROOT / 'tests' / 'buzz_relay'):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import migrate  # noqa: E402
import server  # noqa: E402
from api.ingest_processor import processor  # noqa: E402
from deploy.n8n.alert_annotate import build_test_workflow  # noqa: E402
from ingest.gitlab import delivery_id as gitlab_delivery_id, envelope as gitlab_envelope  # noqa: E402
from registry import Registry  # noqa: E402
from status_message.relay_adapter import RelayPoster  # noqa: E402
from status_message.worker import StatusStore, StatusWorker  # noqa: E402

N8N_IMAGE = 'n8nio/n8n:1.82.3'
N8N_PORT = int(os.environ.get('BRC_N8N_PORT', '56878'))
RELAY_PORT = int(os.environ.get('BRC_N8N_RELAY_PORT', '56860'))
HOOK_PROXY_PORT = int(os.environ.get('BRC_N8N_HOOK_PROXY_PORT', '56861'))
REG_PORT = int(os.environ.get('BRC_N8N_REG_PORT', '56880'))
DB_PORT = int(os.environ.get('BRC_N8N_DB_PORT', '56822'))
N8N_OWNER = {
    'email': 'lab-owner@example.invalid',
    'firstName': 'Lab',
    'lastName': 'Owner',
    'password': 'LabFixturePassword123!',
}


def _http_json(url, method='GET', body=None, headers=None, timeout=10, opener=None):
    data = json.dumps(body).encode('utf8') if isinstance(body, (dict, list)) else body
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    if data is not None and 'Content-Type' not in req.headers:
        req.add_header('Content-Type', 'application/json')
    open_fn = opener.open if opener is not None else urllib.request.urlopen
    try:
        with open_fn(req, timeout=timeout) as resp:
            raw = resp.read().decode('utf8', errors='replace')
            return resp.status, (json.loads(raw) if raw.lstrip().startswith(('{', '[')) else raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode('utf8', errors='replace')
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, raw


def _closed_loopback_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def _wait_n8n_ready(timeout=180):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            st, body = _http_json(f'http://127.0.0.1:{N8N_PORT}/rest/settings', timeout=2)
            if st == 200 and isinstance(body, dict) and 'data' in body:
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError('n8n REST API did not become ready')


def _start_n8n_container(name, env_vars):
    subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
    cmd = [
        'docker', 'run', '-d', '--name', name,
        '-p', f'127.0.0.1:{N8N_PORT}:5678',
        '--add-host=brc-host.internal:' + os.environ.get('BRC_KIRI_HOST_BRIDGE', 'host-gateway'),
        '-e', 'N8N_HOST=127.0.0.1',
        '-e', 'N8N_PORT=5678',
        '-e', 'N8N_PROTOCOL=http',
        '-e', 'N8N_SECURE_COOKIE=false',
        '-e', 'N8N_DIAGNOSTICS_ENABLED=false',
        '-e', 'N8N_PERSONALIZATION_ENABLED=false',
        '-e', 'N8N_BLOCK_ENV_ACCESS_IN_NODE=false',
    ]
    for k, v in env_vars.items():
        cmd.extend(['-e', f"{k}={v.replace('host.docker.internal', 'brc-host.internal')}"])
    cmd.append(N8N_IMAGE)
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    _wait_n8n_ready()


def _import_and_activate_workflow(wf):
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    base = f'http://127.0.0.1:{N8N_PORT}'
    st, setup = _http_json(f'{base}/rest/owner/setup', method='POST', body=N8N_OWNER, opener=opener)
    if st != 200:
        raise RuntimeError(f'n8n owner setup failed: {st} {setup}')
    st, login = _http_json(
        f'{base}/rest/login',
        method='POST',
        body={'emailOrLdapLoginId': N8N_OWNER['email'], 'password': N8N_OWNER['password']},
        opener=opener,
    )
    if st != 200:
        raise RuntimeError(f'n8n login failed: {st} {login}')
    st, created = _http_json(f'{base}/rest/workflows', method='POST', body={**wf, 'active': False}, opener=opener)
    if st not in (200, 201) or 'data' not in created:
        raise RuntimeError(f'n8n create workflow failed: {st} {created}')
    wf_id = created['data']['id']
    ver_id = created['data']['versionId']
    st, activated = _http_json(
        f'{base}/rest/workflows/{wf_id}',
        method='PATCH',
        body={'active': True, 'versionId': ver_id},
        opener=opener,
    )
    if st != 200 or not activated.get('data', {}).get('active'):
        raise RuntimeError(f'n8n activate workflow failed: {st} {activated}')
    return opener, wf_id


def _assert_no_brc_n8n_containers(test):
    out = subprocess.run(
        ['docker', 'ps', '-a', '--filter', 'name=brc-n8n', '--format', '{{.Names}}'],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    test.assertEqual(out, '', f'leftover brc-n8n containers: {out}')


def _start_postgres_container(name, port):
    subprocess.run(['docker', 'rm', '-f', '-v', name], capture_output=True)
    subprocess.run([
        'docker', 'run', '-d', '--name', name,
        '-p', f'127.0.0.1:{port}:5432',
        '-e', 'POSTGRES_USER=registry',
        '-e', 'POSTGRES_PASSWORD=local-fixture-only',
        '-e', 'POSTGRES_DB=registry',
        '--tmpfs', '/var/lib/postgresql/data:rw,noexec,nosuid',
        'postgres:16-alpine',
    ], check=True, capture_output=True, text=True)
    dsn = f'postgresql://registry:local-fixture-only@127.0.0.1:{port}/registry?connect_timeout=5'
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            with psycopg.connect(dsn, connect_timeout=2) as db:
                db.execute('SELECT 1')
            migrate.run(dsn, 'up')
            return dsn
        except Exception:
            time.sleep(0.5)
    raise RuntimeError('brc-n8n-db did not become ready')


def _start_hook_forwarder(proxy_port, relay_port):
    class ProxyHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get('Content-Length', '0'))
            raw = self.rfile.read(length)
            target = f'http://127.0.0.1:{relay_port}{self.path}'
            headers = {
                'Host': f'127.0.0.1:{relay_port}',
                'Content-Type': self.headers.get('Content-Type', 'application/json'),
                'x-webhook-secret': self.headers.get('x-webhook-secret', ''),
            }
            req = urllib.request.Request(target, data=raw, headers=headers, method='POST')
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    body = resp.read()
                    self.send_response(resp.status)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
            except urllib.error.HTTPError as exc:
                body = exc.read()
                self.send_response(exc.code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(('127.0.0.1', proxy_port), ProxyHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _ws_query(ws_url, secret, filter_obj):
    from nostr_bot import NostrBotClient
    with NostrBotClient(ws_url, secret, timeout=5.0) as client:
        client.authenticate()
        client._sub_counter += 1
        sub_id = f'q-{client._sub_counter}'
        client._ws.send_text(json.dumps(['REQ', sub_id, filter_obj], separators=(',', ':')))
        events = []
        while True:
            msg = json.loads(client._ws.recv_text())
            if not isinstance(msg, list) or len(msg) < 2:
                continue
            if msg[0] == 'EVENT' and msg[1] == sub_id and len(msg) >= 3:
                events.append(msg[2])
            elif msg[0] in ('EOSE', 'CLOSED') and msg[1] == sub_id:
                break
        client._ws.send_text(json.dumps(['CLOSE', sub_id], separators=(',', ':')))
        return events


def _wait_ws(ws_url, secret, filter_obj, predicate, timeout=20.0, message='ws condition not met'):
    deadline = time.monotonic() + timeout
    last = []
    while time.monotonic() < deadline:
        try:
            last = _ws_query(ws_url, secret, filter_obj)
            val = predicate(last)
            if val:
                return val
        except Exception:
            pass
        time.sleep(0.3)
    raise AssertionError(f'{message} (last={last!r})')


def _wait_until(predicate, timeout=15.0, message='condition not met'):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = predicate()
        if val:
            return val
        time.sleep(0.2)
    raise AssertionError(message)


class N8nE2ETest(unittest.TestCase):
    def test_workflow_structure_for_reconciliation(self):
        wf = build_test_workflow()
        names = [n['name'] for n in wf['nodes']]
        self.assertEqual(
            names,
            ['Graylog Webhook', 'Prepare Graylog alert', 'Annotate Graylog alert', 'Post to Buzz', 'Bind Buzz message'],
        )
        self.assertIn('Graylog Webhook', wf['connections'])
        self.assertIn('Prepare Graylog alert', wf['connections'])
        self.assertIn('Annotate Graylog alert', wf['connections'])
        self.assertIn('Post to Buzz', wf['connections'])

    @unittest.skipUnless(os.environ.get('BRC_RUN_N8N_E2E') == '1', 'set BRC_RUN_N8N_E2E=1 for live n8n + relay e2e')
    def test_n8n_subset_and_six_flows_twice(self):
        # Kiri's host-gateway is its Linux VM, not the Windows loopback where
        # these fixture servers listen. Bridge only the explicitly supplied
        # private VM-facing host address, never a public interface.
        bridge_host = os.environ.get('BRC_KIRI_HOST_BRIDGE', '')
        if bridge_host:
            address = ipaddress.ip_address(bridge_host)
            if address.version != 4 or not address.is_private or address.is_loopback:
                raise ValueError('BRC_KIRI_HOST_BRIDGE must be a private VM-facing IPv4 address')
            class Proxy(socketserver.BaseRequestHandler):
                def handle(self):
                    try:
                        with socket.create_connection(('127.0.0.1', self.server.server_address[1]), timeout=3) as upstream:
                            peers = [self.request, upstream]
                            while True:
                                ready, _, _ = select.select(peers, [], [], 15)
                                if not ready: break
                                for source in ready:
                                    data = source.recv(65536)
                                    if not data: return
                                    (upstream if source is self.request else self.request).sendall(data)
                    except OSError:
                        return
            class Bridge(socketserver.ThreadingTCPServer):
                allow_reuse_address = True
                daemon_threads = True
            for port in (REG_PORT, HOOK_PROXY_PORT):
                bridge = Bridge((bridge_host, port), Proxy)
                threading.Thread(target=bridge.serve_forever, daemon=True).start()
                self.addCleanup(bridge.server_close)
                self.addCleanup(bridge.shutdown)
        captured = []
        mode = {'kind': 'ok'}

        class StubHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                raw = self.rfile.read(length)
                if self.path.endswith('/annotate'):
                    if mode['kind'] == 'stall':
                        # Exceed the n8n annotation timeout (1.25 seconds).
                        time.sleep(2.0)
                    captured.append(('annotate', json.loads(raw.decode('utf8'))))
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({'bug_id': 'bug-1', 'line': 'BUG-1 · new · 1x'}).encode('utf8'))
                elif self.path.endswith('/hook'):
                    captured.append(('hook', json.loads(raw.decode('utf8'))))
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({'event_id': 'ev-stub-1'}).encode('utf8'))
                elif self.path.endswith('/webhooks/n8n'):
                    captured.append(('ingest', json.loads(raw.decode('utf8'))))
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(b'{"result":"processed","processing":"done"}')
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args):
                pass

        ts_iso = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 5))
        payload = {
            'event': {'id': 'gl-ev-1', 'timestamp': ts_iso, 'message': 'panic: nil pointer'},
            'backlog': [{
                'message': {
                    'id': 'raw-msg-1',
                    'gl2_message_id': 'gl2-msg-1',
                    'timestamp': ts_iso,
                    'filebeat_container_name': 'api-1',
                    'message': 'panic: nil pointer',
                },
            }],
        }

        # Subset (a) line added + binding emitted, and (c) stalled registry fails open within timeout
        srv = ThreadingHTTPServer(('127.0.0.1', REG_PORT), StubHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        cname = 'brc-n8n-subset'
        try:
            _start_n8n_container(cname, {
                'NODE_FUNCTION_ALLOW_BUILTIN': 'crypto',
                'REGISTRY_ANNOTATE_URL': f'http://host.docker.internal:{REG_PORT}/annotate',
                'REGISTRY_INGEST_URL': f'http://host.docker.internal:{REG_PORT}/webhooks/n8n',
                'REGISTRY_INGEST_SECRET': 'fixture-secret',
                'REGISTRY_WEBHOOK_SECRET': 'fixture-secret',
                'REGISTRY_INGEST_SOURCE': 'n8n',
                'REGISTRY_TENANT_ID': 't-sub',
                'REGISTRY_PROJECT_ID': 'p-sub',
                'BUZZ_APP_HOOK_URL': f'http://host.docker.internal:{REG_PORT}/hook',
                'BUZZ_APP_SECRET': 'fixture-app-secret',
                'BUZZ_CHANNEL_ID': 'ch-1',
            })
            _import_and_activate_workflow(build_test_workflow())

            # (a) ok
            mode['kind'] = 'ok'
            st, _ = _http_json(f'http://127.0.0.1:{N8N_PORT}/webhook/graylog-error-alert', method='POST', body=payload)
            self.assertEqual(st, 200)
            try:
                _wait_until(lambda: any(c[0] == 'ingest' for c in captured), message='binding ingest not called in subset (a)')
            except AssertionError:
                raise AssertionError('binding ingest not called; reached fixture endpoints: %s' % ([c[0] for c in captured],)) from None
            hooks = [c[1] for c in captured if c[0] == 'hook']
            self.assertEqual(len(hooks), 1)
            self.assertIn('BUG-1', hooks[0].get('content', ''))
            ingests = [c[1] for c in captured if c[0] == 'ingest']
            self.assertTrue(
                any(
                    i.get('payload', {}).get('alert_event_id') == 'gl2-msg-1'
                    and i.get('payload', {}).get('buzz_event_id') == 'ev-stub-1'
                    for i in ingests
                ),
                ingests,
            )

            # (c) stalled registry falls open
            captured.clear()
            mode['kind'] = 'stall'
            t0 = time.monotonic()
            st, _ = _http_json(f'http://127.0.0.1:{N8N_PORT}/webhook/graylog-error-alert', method='POST', body=payload)
            self.assertEqual(st, 200)
            _wait_until(lambda: any(c[0] == 'hook' for c in captured), message='hook not called in subset (c)')
            self.assertLess(time.monotonic() - t0, 5.0)
            hooks = [c[1] for c in captured if c[0] == 'hook']
            self.assertEqual(len(hooks), 1)
            self.assertNotIn('BUG-1', hooks[0].get('content', ''))
        finally:
            subprocess.run(['docker', 'rm', '-f', cname], capture_output=True)
            srv.shutdown()
            srv.server_close()
        _assert_no_brc_n8n_containers(self)

        # Subset (b) closed registry port leaves text unchanged and counts a failure
        captured.clear()
        closed_port = _closed_loopback_port()
        srv_b = ThreadingHTTPServer(('127.0.0.1', REG_PORT), StubHandler)
        threading.Thread(target=srv_b.serve_forever, daemon=True).start()
        cname_closed = 'brc-n8n-closed'
        try:
            _start_n8n_container(cname_closed, {
                'NODE_FUNCTION_ALLOW_BUILTIN': 'crypto',
                'REGISTRY_ANNOTATE_URL': f'http://host.docker.internal:{closed_port}/annotate',
                'REGISTRY_INGEST_URL': f'http://host.docker.internal:{closed_port}/webhooks/n8n',
                'REGISTRY_INGEST_SECRET': 'fixture-secret',
                'REGISTRY_WEBHOOK_SECRET': 'fixture-secret',
                'REGISTRY_INGEST_SOURCE': 'n8n',
                'REGISTRY_TENANT_ID': 't-sub',
                'REGISTRY_PROJECT_ID': 'p-sub',
                'BUZZ_APP_HOOK_URL': f'http://host.docker.internal:{REG_PORT}/hook',
                'BUZZ_APP_SECRET': 'fixture-app-secret',
                'BUZZ_CHANNEL_ID': 'ch-1',
            })
            opener_b, wf_id_b = _import_and_activate_workflow(build_test_workflow())
            st, _ = _http_json(f'http://127.0.0.1:{N8N_PORT}/webhook/graylog-error-alert', method='POST', body=payload)
            self.assertEqual(st, 200)
            _wait_until(lambda: any(c[0] == 'hook' for c in captured), message='hook not called in subset (b)')
            hooks = [c[1] for c in captured if c[0] == 'hook']
            self.assertEqual(len(hooks), 1)
            self.assertEqual(hooks[0].get('content'), 'panic: nil pointer\npanic: nil pointer')
            st_wf, wf_data = _http_json(f'http://127.0.0.1:{N8N_PORT}/rest/workflows/{wf_id_b}', opener=opener_b)
            self.assertEqual(st_wf, 200)
            static_global = (wf_data.get('data', {}).get('staticData') or {}).get('global') or {}
            self.assertGreaterEqual(static_global.get('annotation_failures', 0), 1, static_global)
        finally:
            subprocess.run(['docker', 'rm', '-f', cname_closed], capture_output=True)
            srv_b.shutdown()
            srv_b.server_close()
        _assert_no_brc_n8n_containers(self)

        # Subset (d) Code node without crypto fails open
        captured.clear()
        srv_d = ThreadingHTTPServer(('127.0.0.1', REG_PORT), StubHandler)
        threading.Thread(target=srv_d.serve_forever, daemon=True).start()
        cname_nocrypto = 'brc-n8n-nocrypto'
        try:
            _start_n8n_container(cname_nocrypto, {
                'REGISTRY_ANNOTATE_URL': f'http://host.docker.internal:{REG_PORT}/annotate',
                'REGISTRY_INGEST_URL': f'http://host.docker.internal:{REG_PORT}/webhooks/n8n',
                'REGISTRY_INGEST_SECRET': 'fixture-secret',
                'REGISTRY_WEBHOOK_SECRET': 'fixture-secret',
                'REGISTRY_INGEST_SOURCE': 'n8n',
                'REGISTRY_TENANT_ID': 't-sub',
                'REGISTRY_PROJECT_ID': 'p-sub',
                'BUZZ_APP_HOOK_URL': f'http://host.docker.internal:{REG_PORT}/hook',
                'BUZZ_APP_SECRET': 'fixture-app-secret',
                'BUZZ_CHANNEL_ID': 'ch-1',
            })
            _import_and_activate_workflow(build_test_workflow())
            st, _ = _http_json(f'http://127.0.0.1:{N8N_PORT}/webhook/graylog-error-alert', method='POST', body=payload)
            self.assertEqual(st, 200)
            _wait_until(lambda: any(c[0] == 'hook' for c in captured), message='hook not called in subset (d)')
            hooks = [c[1] for c in captured if c[0] == 'hook']
            self.assertEqual(len(hooks), 1)
            self.assertNotIn('BUG-1', hooks[0].get('content', ''))
        finally:
            subprocess.run(['docker', 'rm', '-f', cname_nocrypto], capture_output=True)
            srv_d.shutdown()
            srv_d.server_close()
        _assert_no_brc_n8n_containers(self)

        # Full six flows run twice with complete teardown between runs
        for run_idx in (1, 2):
            with self.subTest(run=run_idx):
                self._run_six_flows_once(run_idx)
                _assert_no_brc_n8n_containers(self)

    def _run_six_flows_once(self, run_idx):
        tenant = f't-n8n-{run_idx}'
        project = f'p-n8n-{run_idx}'
        n8n_secret = f'n8n-fixture-secret-{run_idx}'
        gitlab_secret = f'gitlab-fixture-secret-{run_idx}'
        db_name = f'brc-n8n-db-{run_idx}'
        db_port = DB_PORT + run_idx - 1
        wf_name = 'brc-n8n-wf'

        relay_env = {
            'BRC_RELAY_PROJECT': 'brc-n8n-relay',
            'BRC_RELAY_PORT': str(RELAY_PORT),
            'BRC_RELAY_HTTP_ORIGIN': f'http://127.0.0.1:{RELAY_PORT}',
            'BRC_RELAY_WS_URL': f'ws://127.0.0.1:{RELAY_PORT}',
            'REGISTRY_INGEST_N8N': n8n_secret,
            'REGISTRY_INGEST_N8N_TENANT': tenant,
            'REGISTRY_INGEST_N8N_PROJECT': project,
            'REGISTRY_INGEST_N8N_ENVIRONMENT': 'production',
            'REGISTRY_WEBHOOK_N8N': n8n_secret,
            'REGISTRY_WEBHOOK_N8N_TENANT': tenant,
            'REGISTRY_WEBHOOK_N8N_PROJECT': project,
            'REGISTRY_WEBHOOK_GITLAB': gitlab_secret,
            'REGISTRY_WEBHOOK_GITLAB_TENANT': tenant,
            'REGISTRY_WEBHOOK_GITLAB_PROJECT': project,
        }
        import dbpool  # noqa: E402
        import harness as relay_harness  # noqa: E402
        from nostr_bot import KIND_STREAM_MESSAGE, KIND_STREAM_MESSAGE_EDIT, fetch_effective_edit  # noqa: E402

        stop_worker = threading.Event()
        worker_thread = None
        hook_proxy = None
        reg_srv = None
        dsn = None

        with ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, relay_env))
            # Point relay harness module globals at brc-n8n-relay on RELAY_PORT
            stack.enter_context(mock.patch.object(relay_harness, 'PROJECT_NAME', 'brc-n8n-relay'))
            stack.enter_context(mock.patch.object(relay_harness, 'HTTP_ORIGIN', f'http://127.0.0.1:{RELAY_PORT}'))
            stack.enter_context(mock.patch.object(relay_harness, 'WS_URL', f'ws://127.0.0.1:{RELAY_PORT}'))

            def _teardown():
                stop_worker.set()
                if worker_thread is not None:
                    worker_thread.join(timeout=5)
                if reg_srv is not None:
                    try:
                        reg_srv.shutdown()
                        reg_srv.server_close()
                    except Exception:
                        pass
                if hook_proxy is not None:
                    try:
                        hook_proxy.shutdown()
                        hook_proxy.server_close()
                    except Exception:
                        pass
                subprocess.run(['docker', 'rm', '-f', wf_name], capture_output=True)
                relay_harness._compose('--profile', 'build', 'rm', '-s', '-f', '-v', check=False, capture=True)
                relay_harness._compose('--profile', 'build', 'down', '--remove-orphans', check=False, capture=True)
                # Close only this run's pooled connections before its DB container is removed.
                with dbpool._lock:
                    idle = dbpool._idle.pop(dsn, []) if dsn is not None else []
                for connection in idle:
                    connection.close()
                subprocess.run(['docker', 'rm', '-f', '-v', db_name], capture_output=True)

            stack.callback(_teardown)

            dsn = _start_postgres_container(db_name, db_port)
            relay_harness.start_relay(build_if_missing=True)
            seeded = relay_harness.seed_fixture()

            reg = Registry(dsn, tenant, project, inline_containment=False)
            with reg.connect() as db:
                db.execute('SELECT 1')
            reg.bind_channel(seeded.channel_id)

            hook_proxy = _start_hook_forwarder(HOOK_PROXY_PORT, RELAY_PORT)
            reg_srv = server.make_server(dsn, port=REG_PORT, ingest_processor=processor(dsn))
            threading.Thread(target=reg_srv.serve_forever, daemon=True).start()

            worker = StatusWorker(
                StatusStore(dsn, tenant, project),
                reg,
                RelayPoster(seeded.ws_url, seeded.bot_secret.hex()),
                edit_interval=0,
                bot_pubkey=seeded.bot_pubkey,
                # Exercise the same shared budget used by the default deployment.
                rate_per_minute=50,
            )

            def _worker_loop():
                while not stop_worker.is_set():
                    try:
                        res = worker.run_once()
                    except Exception:
                        res = 'error'
                    if res in ('empty', 'error'):
                        stop_worker.wait(0.2)

            worker_thread = threading.Thread(target=_worker_loop, daemon=True)
            worker_thread.start()

            _start_n8n_container(wf_name, {
                'NODE_FUNCTION_ALLOW_BUILTIN': 'crypto',
                'REGISTRY_ANNOTATE_URL': f'http://host.docker.internal:{REG_PORT}/v1/tenants/{tenant}/projects/{project}/alerts/annotate',
                'REGISTRY_INGEST_URL': f'http://host.docker.internal:{REG_PORT}/v1/webhooks/n8n',
                'REGISTRY_INGEST_SECRET': n8n_secret,
                'REGISTRY_WEBHOOK_SECRET': n8n_secret,
                'REGISTRY_INGEST_SOURCE': 'n8n',
                'REGISTRY_WEBHOOK_SOURCE': 'n8n',
                'REGISTRY_TENANT_ID': tenant,
                'REGISTRY_PROJECT_ID': project,
                'BUZZ_APP_HOOK_URL': f'http://host.docker.internal:{HOOK_PROXY_PORT}/hooks/apps/{seeded.app_id}',
                'BUZZ_APP_SECRET': seeded.app_secret_hex,
                'BUZZ_CHANNEL_ID': seeded.channel_id,
                'BUZZ_CHANNEL_NAME': seeded.channel_name,
            })
            _import_and_activate_workflow(build_test_workflow())

            base_ts = time.time() - 10
            t0_iso = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(base_ts))
            t1_iso = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(base_ts + 0.1))
            alert_payload = {
                'event': {'id': f'gl-ev-flow-{run_idx}', 'timestamp': t1_iso, 'message': 'panic: nil pointer'},
                'backlog': [
                    {
                        'message': {
                            'id': f'raw-1-{run_idx}',
                            'gl2_message_id': f'gl2-first-{run_idx}',
                            'timestamp': t0_iso,
                            'filebeat_container_name': 'api-1',
                            'message': 'panic: nil pointer',
                        },
                    },
                    {
                        'message': {
                            'id': f'raw-2-{run_idx}',
                            'gl2_message_id': f'gl2-frame-{run_idx}',
                            'timestamp': t1_iso,
                            'filebeat_container_name': 'api-1',
                            'message': 'main.go:42 +0x1a',
                        },
                    },
                ],
            }

            # Flow 1: Alert lands in Buzz channel with BUG-<n>
            st, _ = _http_json(f'http://127.0.0.1:{N8N_PORT}/webhook/graylog-error-alert', method='POST', body=alert_payload)
            self.assertEqual(st, 200)
            alert_event = _wait_ws(
                seeded.ws_url,
                seeded.member_secret,
                {'kinds': [KIND_STREAM_MESSAGE], '#h': [seeded.channel_id]},
                lambda evs: next((e for e in evs if e['pubkey'] != seeded.bot_pubkey and 'BUG-1' in e['content']), None),
                message=f'run {run_idx}: alert with BUG-1 did not land in Buzz',
            )
            alert_buzz_id = alert_event['id']
            bound_bugs = _wait_until(
                lambda: reg.message_bugs(seeded.channel_id, alert_buzz_id),
                message=f'run {run_idx}: message_bindings did not link buzz alert to bug',
            )
            self.assertEqual(len(bound_bugs), 1)
            bug_id = bound_bugs[0]

            # Flow 2: Bot posts the status reply in that thread
            status_reply = _wait_ws(
                seeded.ws_url,
                seeded.member_secret,
                {'kinds': [KIND_STREAM_MESSAGE], '#h': [seeded.channel_id]},
                lambda evs: next(
                    (
                        e for e in evs
                        if e['pubkey'] == seeded.bot_pubkey
                        and ['e', alert_buzz_id, '', 'reply'] in e['tags']
                        and 'BUG-1' in e['content']
                        and 'Chưa có dữ liệu:' in e['content']
                    ),
                    None,
                ),
                message=f'run {run_idx}: bot thread reply not found',
            )
            status_reply_id = status_reply['id']

            # Flow 3: GitLab merge_request (merged), then deployment (deployed) edit that reply in place with no new message
            gp_id = f'gp-{run_idx}'
            mr_id = '101'
            merge_sha = 'c' * 40
            reg.link_merge_request(bug_id, gp_id, mr_id, 'adapter', 'fixture mr link')

            mr_ts = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 5))
            mr_payload = {
                'kind': 'merge_request',
                'gitlab_project_id': gp_id,
                'mr_id': mr_id,
                'state': 'merged',
                'merge_commit': merge_sha,
                'merged_at': mr_ts,
                'event_time': mr_ts,
            }
            mr_body = gitlab_envelope(tenant, project, mr_payload)
            mr_did = gitlab_delivery_id('merge_request', gp_id, mr_id, 'merged', merge_sha)
            stamp = str(int(time.time()))
            mr_sig = hmac.new(gitlab_secret.encode(), f'{stamp}.'.encode() + mr_body, hashlib.sha256).hexdigest()
            st, mr_resp = _http_json(
                f'http://127.0.0.1:{REG_PORT}/v1/webhooks/gitlab',
                method='POST',
                body=mr_body,
                headers={'X-Delivery-Id': mr_did, 'X-Timestamp': stamp, 'X-Signature': mr_sig},
            )
            self.assertEqual((st, mr_resp.get('result')), (200, 'processed'), mr_resp)

            last_fetch = {}

            def _edit_matching(marker):
                st, body = fetch_effective_edit(seeded.http_origin, seeded.member_secret, seeded.channel_id, status_reply_id)
                last_fetch.update(status=st, body=body)
                if st != 200 or not isinstance(body, dict):
                    return None
                ed = body.get('edit')
                if isinstance(ed, dict) and ed.get('kind') == KIND_STREAM_MESSAGE_EDIT and ed.get('pubkey') == seeded.bot_pubkey and marker in (ed.get('content') or ''):
                    return ed
                return None

            def _diagnose(step):
                with psycopg.connect(dsn) as db:
                    outbox = db.execute(
                        'SELECT state,revision,delivered_revision,attempts,event_id IS NOT NULL FROM status_outbox WHERE tenant_id=%s AND project_id=%s AND bug_id=%s',
                        (tenant, project, bug_id)).fetchone()
                    inbox_rows = db.execute(
                        'SELECT source,kind,status,processed_at IS NOT NULL,last_error FROM inbox WHERE tenant_id=%s AND project_id=%s ORDER BY received_at',
                        (tenant, project)).fetchall()
                axes = [(a['axis'], a['environment'], a['state']) for a in reg.axes(bug_id)]
                return f'run {run_idx}: {step}; axes={axes} outbox={outbox} inbox={inbox_rows} last_fetch={last_fetch}'

            try:
                _wait_until(lambda: _edit_matching('**MR:** merged'), timeout=20.0, message='')
            except AssertionError:
                raise AssertionError(_diagnose('bot edit after MR merged not seen')) from None

            dep_ts = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 2))
            dep_payload = {
                'kind': 'deployment',
                'gitlab_project_id': gp_id,
                'deployment_id': f'dep-{run_idx}',
                'environment': 'production',
                'version': 'v1',
                'commit': merge_sha,
                'event_time': dep_ts,
                'state': 'deployed',
                'native_status': 'success',
            }
            dep_body = gitlab_envelope(tenant, project, dep_payload)
            dep_did = gitlab_delivery_id('deployment', gp_id, dep_payload['deployment_id'], 'deployed', 'success')
            stamp = str(int(time.time()))
            dep_sig = hmac.new(gitlab_secret.encode(), f'{stamp}.'.encode() + dep_body, hashlib.sha256).hexdigest()
            st, dep_resp = _http_json(
                f'http://127.0.0.1:{REG_PORT}/v1/webhooks/gitlab',
                method='POST',
                body=dep_body,
                headers={'X-Delivery-Id': dep_did, 'X-Timestamp': stamp, 'X-Signature': dep_sig},
            )
            self.assertEqual((st, dep_resp.get('result')), (200, 'processed'), dep_resp)

            Registry(dsn, tenant, project, compare=lambda *_: True, check_method='fixture').recheck_deployments(bug_id=bug_id)
            eff_edit = _wait_until(
                lambda: _edit_matching('Triển khai production: deployed'),
                timeout=20.0,
                message=f'run {run_idx}: bot edit after deployment not seen',
            )
            self.assertEqual(eff_edit['kind'], KIND_STREAM_MESSAGE_EDIT)
            bot_kind9 = [e for e in _ws_query(seeded.ws_url, seeded.member_secret, {'kinds': [KIND_STREAM_MESSAGE], '#h': [seeded.channel_id]}) if e['pubkey'] == seeded.bot_pubkey]
            self.assertEqual(len(bot_kind9), 1, bot_kind9)

            # Flow 4: Same alert sent again posts no duplicate status message
            st, _ = _http_json(f'http://127.0.0.1:{N8N_PORT}/webhook/graylog-error-alert', method='POST', body=alert_payload)
            self.assertEqual(st, 200)
            replay_payload = {
                'event': {'id': f'gl-ev-flow-repeat-{run_idx}', 'timestamp': t1_iso, 'message': 'panic: nil pointer'},
                'backlog': alert_payload['backlog'],
            }
            st, _ = _http_json(f'http://127.0.0.1:{N8N_PORT}/webhook/graylog-error-alert', method='POST', body=replay_payload)
            self.assertEqual(st, 200)
            _wait_ws(
                seeded.ws_url,
                seeded.member_secret,
                {'kinds': [KIND_STREAM_MESSAGE], '#h': [seeded.channel_id]},
                lambda evs: len([e for e in evs if e['pubkey'] != seeded.bot_pubkey and 'BUG-1' in e['content']]) >= 2,
                message=f'run {run_idx}: repeat alert did not land in Buzz',
            )
            time.sleep(1.5)
            bot_kind9_after = [e for e in _ws_query(seeded.ws_url, seeded.member_secret, {'kinds': [KIND_STREAM_MESSAGE], '#h': [seeded.channel_id]}) if e['pubkey'] == seeded.bot_pubkey]
            self.assertEqual(len(bot_kind9_after), 1, bot_kind9_after)

            # Flow 5: Registry stopped, alert still lands without BUG-<n> line
            reg_srv.shutdown()
            reg_srv.server_close()
            reg_srv = None
            down_payload = {
                'event': {'id': f'gl-ev-down-{run_idx}', 'timestamp': t1_iso, 'message': 'db pool exhausted'},
                'backlog': [{
                    'message': {
                        'id': f'raw-down-{run_idx}',
                        'gl2_message_id': f'gl2-down-{run_idx}',
                        'timestamp': t1_iso,
                        'filebeat_container_name': 'api-1',
                        'message': 'db pool exhausted',
                    },
                }],
            }
            st, _ = _http_json(f'http://127.0.0.1:{N8N_PORT}/webhook/graylog-error-alert', method='POST', body=down_payload)
            self.assertEqual(st, 200)
            down_ev = _wait_ws(
                seeded.ws_url,
                seeded.member_secret,
                {'kinds': [KIND_STREAM_MESSAGE], '#h': [seeded.channel_id]},
                lambda evs: next((e for e in evs if e['pubkey'] != seeded.bot_pubkey and 'db pool exhausted' in e['content']), None),
                message=f'run {run_idx}: alert did not fail open when registry stopped',
            )
            self.assertNotIn('BUG-', down_ev['content'])

            # Flow 6: Non-member subscription returns nothing
            non_member_events = _ws_query(seeded.ws_url, seeded.non_member_secret, {'kinds': [KIND_STREAM_MESSAGE], '#h': [seeded.channel_id]})
            self.assertEqual(non_member_events, [])


if __name__ == '__main__':
    unittest.main()
