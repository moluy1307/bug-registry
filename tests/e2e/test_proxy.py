import http.client
import json
import os
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / 'deploy/compose.yaml'

@unittest.skip('retired relay-origin proxy and /bug-registry/ route removed')
class ProxyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.project = 'brc-e2e-probe-' + uuid.uuid4().hex[:8]
        override = Path(cls.tmp.name) / 'override.yaml'
        override.write_text('''services:
  proxy:
    environment:
      REGISTRY_UPSTREAM: registry:8081
      RELAY_UPSTREAM: relay:8082
  registry:
    image: caddy:2.8.4-alpine
    command: ["caddy", "respond", "--listen", ":8081", "--body", 'registry|{http.request.uri}|{http.request.host}|{http.request.header.X-Registry-Original-Uri}|{http.request.header.X-Original-Uri}|{http.request.header.Forwarded}|{http.request.header.X-Forwarded-Prefix}|{http.request.header.X-Real-IP}|{http.request.header.True-Client-IP}|{http.request.header.CF-Connecting-IP}']
  relay:
    image: caddy:2.8.4-alpine
    command: ["caddy", "respond", "--listen", ":8082", "--body", 'relay|{http.request.uri}|{http.request.header.X-Registry-Original-Uri}']
''', encoding='utf8')
        cls.cmd = ['docker', 'compose', '-p', cls.project, '-f', str(COMPOSE), '-f', str(override)]
        try:
            subprocess.run(cls.cmd + ['up', '-d'], check=True, capture_output=True, text=True)
            for _ in range(50):
                try:
                    registry = cls.request('/bug-registry/ready')
                    relay = cls.request('/ready')
                    if registry[0] == 200 and registry[1].startswith('registry|') and relay == (200, 'relay|/ready|'):
                        break
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(.2)
            else:
                raise RuntimeError('proxy did not start')
        except BaseException:
            subprocess.run(cls.cmd + ['down', '--remove-orphans'], capture_output=True)
            cls.tmp.cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        subprocess.run(cls.cmd + ['down', '--remove-orphans'], check=True, capture_output=True)
        cls.tmp.cleanup()

    @staticmethod
    def request(path, headers=None, method='GET', body=None, full=False, timeout=3):
        c = http.client.HTTPConnection('127.0.0.1', 56400, timeout=timeout)
        c.request(method, path, body=body, headers=headers or {})
        r = c.getresponse()
        result = (r.status, r.read().decode(), dict(r.getheaders())) if full else (r.status, r.read().decode())
        c.close()
        return result

    def test_capability_probe_is_answered_by_the_proxy(self):
        status, body, headers = self.request('/bug-registry/v1/capabilities', full=True)
        self.assertEqual((status, json.loads(body)), (200, {'bug_registry': True}))
        self.assertEqual(headers.get('Content-Type'), 'application/json')

    def test_registry_metrics_are_not_public(self):
        for path in ['/bug-registry/metrics', '/BUG-REGISTRY/metrics', '/bug-registry//metrics', '/bug-registry/%6detrics', '/bug-registry/metrics?x=1', '/bug-registry/v1/../metrics']:
            with self.subTest(path=path):
                status, body = self.request(path)
                self.assertFalse(body.startswith('registry|'), body)
                self.assertEqual(status, 404)

    def test_registry_down_is_503_and_relay_errors_are_not_rewritten(self):
        subprocess.run(self.cmd + ['stop', 'registry'], check=True, capture_output=True)
        try:
            # A stopped container's name can take seconds to fail in Docker's DNS, hence the longer wait.
            status, body = self.request('/bug-registry/v1/messages/c/e', timeout=20)
            self.assertEqual((status, json.loads(body)), (503, {'error': 'registry_unavailable'}))
            self.assertEqual(self.request('/relay/path'), (200, 'relay|/relay/path|'))
        finally:
            subprocess.run(self.cmd + ['start', 'registry'], check=True, capture_output=True)
            for _ in range(50):
                try:
                    if self.request('/bug-registry/ready')[1].startswith('registry|'): break
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(.2)
        subprocess.run(self.cmd + ['stop', 'relay'], check=True, capture_output=True)
        try:
            self.assertEqual(self.request('/relay/path', timeout=20)[0], 502)
        finally:
            subprocess.run(self.cmd + ['start', 'relay'], check=True, capture_output=True)
            for _ in range(50):
                try:
                    if self.request('/ready')[0] == 200: break
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(.2)

    def test_body_over_64_kib_is_refused_before_the_registry(self):
        status, body = self.request('/bug-registry/v1/webhooks/gitlab', {'Content-Type': 'application/json'}, 'POST', b'x' * (64 * 1024 + 1))
        self.assertEqual(status, 413)
        self.assertFalse(body.startswith('registry|'), body)
        self.assertTrue(self.request('/bug-registry/v1/webhooks/gitlab', {}, 'POST', b'x' * 1024)[1].startswith('registry|'))

    def test_proxy_owned_url_and_header_hygiene(self):
        status, body = self.request('/bug-registry/v1/example?x=1', {'Host': 'evil.example', 'X-Original-Uri': '/spoof', 'X-Registry-Original-Uri': '/spoof', 'Forwarded': 'host=evil', 'X-Forwarded-Prefix': '/spoof', 'X-Real-IP': '6.6.6.6', 'True-Client-IP': '6.6.6.6', 'CF-Connecting-IP': '6.6.6.6'})
        self.assertEqual(status, 200)
        self.assertEqual(body, 'registry|/v1/example?x=1|registry.local|/bug-registry/v1/example?x=1||||||')

    def test_original_uri_preserves_noncanonical_forms(self):
        for path in ['/BUG-REGISTRY/v1/x', '/bug-registry//v1/x', '/x/../bug-registry/v1/x', '/bug-registry/%2e%2e/bug-registry/v1/x', '/bug-registry/v1%2fx', 'http://evil.example/bug-registry/v1/x?q=1']:
            with self.subTest(path=path):
                status, body = self.request(path)
                self.assertEqual(status, 200)
                self.assertTrue(body.startswith('registry|'), body)
                self.assertIn('|' + path + '|', body)

    def test_other_paths_route_to_relay(self):
        self.assertEqual(self.request('/relay/path', {'X-Registry-Original-Uri': '/spoof'}), (200, 'relay|/relay/path|'))
        self.assertEqual(self.request('/bug-registry')[0], 404)

    def test_membership_check_is_not_public(self):
        for path in ['/channel-membership/check', '/channel-membership', '/CHANNEL-MEMBERSHIP/check', '/x/../channel-membership/check', '/channel-membership%2fcheck', '/%63hannel-membership/check', '//channel-membership/check']:
            with self.subTest(path=path):
                status, body = self.request(path)
                self.assertFalse(body.startswith('relay|'), body)
                self.assertEqual(status, 404)

if __name__ == '__main__':
    unittest.main()
