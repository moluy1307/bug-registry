"""Startup wiring of the served process (build_runtime_from_env) and the served NIP-98 path."""
import threading
import time
import unittest
import uuid
from http.server import ThreadingHTTPServer

from coincurve import PublicKeyXOnly

from identity.membership_http import MembershipClient
from membership import MembershipAuthority
from registry import Registry
from served_identity import PgReplay, RateLimiter, ServedVerifier
from server import build_runtime_from_env, make_server
from tests.integration.test_membership import SERVICE_KEY, Relay
from tests.integration.test_registry import DSN
from tests.support import TestKey, free_port, http, serve

PREFIX = '/bug-registry'


class ServedRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.relay = ThreadingHTTPServer(('127.0.0.1', free_port()), Relay)
        threading.Thread(target=cls.relay.serve_forever, daemon=True).start()
        cls.origin = 'http://127.0.0.1:%d' % cls.relay.server_port

    @classmethod
    def tearDownClass(cls):
        cls.relay.shutdown()
        cls.relay.server_close()

    def setUp(self):
        Relay.down = False
        self.addCleanup(setattr, Relay, 'down', False)
        self.tenant, self.project = 't-' + uuid.uuid4().hex[:6], 'p-' + uuid.uuid4().hex
        self.store = Registry(DSN, self.tenant, self.project)
        self.channel = 'ch-' + uuid.uuid4().hex
        self.store.bind_channel(self.channel)
        self.bug = self.store.occurrence('graylog', uuid.uuid4().hex, 'sig', time.time())['bug_id']
        self.store.bind_message('alert-1', self.channel, 'evt-1', self.bug, time.time())
        self.alice, self.bob = TestKey(), TestKey()
        Relay.members = {(self.channel, self.alice.pubkey)}

    def env(self, **extra):
        return dict({'REGISTRY_RELAY_ORIGIN': self.origin, 'REGISTRY_SERVICE_KEY': SERVICE_KEY.hex(), 'REGISTRY_DATABASE_URL': DSN}, **extra)

    def start(self, environ):
        verifier, membership = build_runtime_from_env(environ)
        base, stop = serve(make_server(DSN, verifier, port=free_port(), membership=membership))
        self.addCleanup(stop)
        return base, verifier, membership

    def bug_path(self, tenant=None):
        return '/v1/tenants/%s/projects/%s/bugs/%s' % (tenant or self.tenant, self.project, self.bug)

    def get(self, base, path, key, origin=None, auth=None):
        auth = auth or key.authorization('GET', (origin or self.origin) + PREFIX + path)
        return http(base + path, headers={'Authorization': auth})

    def test_unset_origin_builds_neither_and_bug_reads_answer_503(self):
        with self.assertLogs('registry.server', 'WARNING') as logs:
            base, verifier, membership = self.start({'REGISTRY_DATABASE_URL': DSN})
        self.assertEqual((verifier, membership), (None, None))
        self.assertIn('REGISTRY_RELAY_ORIGIN', logs.output[0])
        self.assertEqual(self.get(base, self.bug_path(), self.alice)[0], 503)
        self.assertEqual(self.get(base, '/v1/messages/%s/evt-1' % self.channel, self.alice)[0], 503)

    def test_origin_and_service_key_build_both_with_that_origin_and_key(self):
        base, verifier, membership = self.start(self.env())
        self.assertIsInstance(verifier, ServedVerifier)
        self.assertEqual((verifier.origin, verifier.prefix, verifier.inner.origin, verifier.inner.prefix), (self.origin, '/bug-registry/', self.origin, '/bug-registry/'))
        self.assertIsInstance(verifier.replay, PgReplay)
        self.assertIsInstance(membership, MembershipAuthority)
        self.assertEqual(membership.origin, self.origin)
        self.assertIsInstance(membership.check, MembershipClient)
        self.assertEqual((membership.check.origin, membership.check.address), (self.origin, '127.0.0.1'))
        self.assertEqual(membership.check.pubkey, PublicKeyXOnly.from_secret(SERVICE_KEY).format().hex())
        # The built objects serve the real path: a signed member read, then the denials.
        self.assertEqual(self.get(base, self.bug_path(), self.alice)[0], 200)
        self.assertEqual(self.get(base, self.bug_path(), self.bob)[0], 404)
        self.assertEqual(self.get(base, self.bug_path(tenant='other'), self.alice)[0], 404)
        self.assertEqual(self.get(base, self.bug_path(), self.alice, origin='http://other.invalid')[0], 401)
        status, body = self.get(base, '/v1/messages/%s/evt-1' % self.channel, self.alice)
        self.assertEqual((status, body), (200, {'bindings': [{'tenant_id': self.tenant, 'project_id': self.project, 'bug_id': self.bug}]}))
        self.assertEqual(self.get(base, '/v1/messages/%s/evt-1' % self.channel, self.bob)[0], 404)
        self.assertEqual(self.get(base, '/v1/messages/unbound-%s/evt-1' % uuid.uuid4().hex[:8], self.alice)[0], 404)

    def test_a_replayed_signature_is_refused(self):
        base, _, _ = self.start(self.env())
        auth = self.alice.authorization('GET', self.origin + PREFIX + self.bug_path())
        self.assertEqual(self.get(base, self.bug_path(), None, auth=auth)[0], 200)
        self.assertEqual(self.get(base, self.bug_path(), None, auth=auth), (401, {'error': 'replay'}))

    def test_an_unanswering_relay_fails_closed(self):
        base, _, _ = self.start(self.env())
        Relay.down = True
        self.assertEqual(self.get(base, self.bug_path(), self.alice), (503, {'error': 'membership_unavailable'}))

    def test_origin_without_service_key_warns_and_answers_503_per_request(self):
        with self.assertLogs('registry.server', 'WARNING') as logs:
            base, verifier, membership = self.start(self.env(REGISTRY_SERVICE_KEY=''))
        self.assertIsInstance(verifier, ServedVerifier)
        self.assertIsNone(membership)
        self.assertIn('REGISTRY_SERVICE_KEY', logs.output[0])
        self.assertEqual(self.get(base, self.bug_path(), self.alice), (503, {'error': 'membership_unavailable'}))
        self.assertEqual(self.get(base, '/v1/messages/%s/evt-1' % self.channel, self.alice)[0], 503)

    def test_malformed_settings_refuse_to_start(self):
        for environ in (self.env(REGISTRY_SERVICE_KEY='zz' * 32), self.env(REGISTRY_SERVICE_KEY='00' * 31),
                        self.env(REGISTRY_RELAY_ORIGIN='http://relay.invalid'), self.env(REGISTRY_DATABASE_URL=''),
                        self.env(REGISTRY_PATH_PREFIX='bug-registry')):
            with self.subTest(environ=environ):
                with self.assertRaises(ValueError):
                    build_runtime_from_env(environ)


class ReplayStoreTests(unittest.TestCase):
    def test_consume_once_and_bounded_purge(self):
        replay, origin = PgReplay(DSN), 'http://replay-%s.invalid' % uuid.uuid4().hex[:8]
        self.assertTrue(replay.consume((origin, 'pk', 'e1'), 100))
        self.assertFalse(replay.consume((origin, 'pk', 'e1'), 100))
        for i in range(3): replay.consume((origin, 'pk', 'old-%d' % i), 50)
        replay.consume((origin, 'pk', 'live'), 10 ** 12)
        self.assertGreaterEqual(replay.purge(now=200, limit=2), 1)
        while replay.purge(now=200, limit=1000): pass
        self.assertFalse(replay.consume((origin, 'pk', 'live'), 10 ** 12))
        self.assertTrue(replay.consume((origin, 'pk', 'e1'), 100))
        with self.assertRaises(ValueError): replay.purge(limit=0)


class RateLimiterTests(unittest.TestCase):
    def test_global_and_per_pubkey_buckets(self):
        clock = [0.0]
        limit = RateLimiter(global_rate=100, pubkey_rate=1, burst=2, clock=lambda: clock[0])
        req = lambda pk: type('R', (), {'event': {'pubkey': pk}})()
        self.assertEqual([limit(req('a')) for _ in range(3)], [True, True, False])
        self.assertTrue(limit(req('b')))
        clock[0] += 1.0
        self.assertTrue(limit(req('a')))
        tight = RateLimiter(global_rate=1, pubkey_rate=10, burst=1, clock=lambda: clock[0])
        self.assertEqual([tight(req('x')), tight(req('y'))], [True, False])


if __name__ == '__main__':
    unittest.main()
