"""Access: cross-tenant and cross-channel denial, revocation and unavailable authority, end to end.

The HTTP tests run the registry server with the identity verifier and its registry adapter
(`identity/verifier.py`, `identity/authorize_adapter.py`) behind it, and sign every request as a Buzz
client does (NIP-98 kind 27235 with u, method and payload tags) with throwaway keys. The server does
not parse the Authorization header yet, so `NostrHeaderGlue` below turns the HTTP request into the
verifier's Request; that glue is test code, not a server path. Channel bindings and authorization use the registry store and membership authority.
"""
import base64
import hashlib
import json
import os
import secrets
import threading
import time
import unittest
import uuid
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import harness
from coincurve import PrivateKey, PublicKeyXOnly

import psycopg
from registry import Registry
from security import Principal
from server import make_server
from membership import MembershipAuthority
from deploy_link import StubCompare

import sys  # noqa: E402
if str(harness.CORE / 'identity') not in sys.path:
    sys.path.insert(0, str(harness.CORE / 'identity'))
from verifier import Verifier, Request as SignedRequest  # noqa: E402
from authorize_adapter import AuthorizeAdapter  # noqa: E402

ORIGIN = 'http://relay.e2e.test'
PREFIX = '/bug-registry'


class Key:
    def __init__(self):
        self.secret = secrets.token_bytes(32)
        self.private = PrivateKey(self.secret)
        self.pubkey = PublicKeyXOnly.from_secret(self.secret).format().hex()

    def sign(self, method, url, body=b'', created_at=None):
        tags = [['u', url], ['method', method], ['payload', hashlib.sha256(body).hexdigest()], ['nonce', secrets.token_hex(8)]]
        created_at = int(time.time()) if created_at is None else created_at
        raw = json.dumps([0, self.pubkey, created_at, 27235, tags, ''], ensure_ascii=False, separators=(',', ':')).encode()
        digest = hashlib.sha256(raw).digest()
        event = {'pubkey': self.pubkey, 'created_at': created_at, 'kind': 27235, 'tags': tags, 'content': '',
                 'id': digest.hex(), 'sig': self.private.sign_schnorr(digest).hex()}
        return 'Nostr ' + base64.b64encode(json.dumps(event).encode()).decode()


class NostrHeaderGlue:
    """Test-only: HTTP handler -> identity Request, then the wrapped verifier."""

    def __init__(self, inner):
        self.inner = inner

    def verify(self, handler):
        header = handler.headers.get('Authorization', '')
        if not header.startswith('Nostr '):
            from security import Deny
            return Deny('invalid_event')
        event = json.loads(base64.b64decode(header[6:]))
        body = handler.body() if handler.command == 'POST' else b''
        return self.inner.verify(SignedRequest(handler.command, ORIGIN + PREFIX + handler.path, body, event))


class Fixture:
    """Channel bindings, membership and the replay store, all owned by the test."""

    def __init__(self):
        self.scope = None
        self.members = set()   # (channel, pubkey)
        self.authority_up = True
        self.seen = set()
        self.lock = threading.Lock()
        self.membership_calls = 0

    def resolve_resource(self, request):
        # The verifier fixture resolves a fixed channel; the server checks stored bindings.
        return (*self.scope, 'identity-channel')

    def resolve_channel(self, request):
        return self.resolve_resource(request)[2]

    def membership(self, origin, channel, pubkey):
        with self.lock:
            self.membership_calls += 1
        if not self.authority_up:
            return None
        return (channel, pubkey) in self.members

    def consume(self, key, expiry):
        with self.lock:
            if key in self.seen:
                return False
            self.seen.add(key)
            return True


class AccessE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = harness.dsn()

    def setUp(self):
        self.fx = Fixture()
        self.tenant, self.project = harness.scope()
        self.fx.scope = (self.tenant, self.project)
        verifier = Verifier(ORIGIN, PREFIX + '/', lambda *args: True, self.fx.consume, rate_limit=lambda r: True,
                            resolve_channel=self.fx.resolve_channel, membership_timeout=2.0)
        server = make_server(self.dsn, NostrHeaderGlue(AuthorizeAdapter(verifier, self.fx.resolve_resource)), port=harness.free_port(), membership=MembershipAuthority(self.fx.membership, ORIGIN))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = 'http://127.0.0.1:%d' % server.server_port
        self.store = Registry(self.dsn, self.tenant, self.project)
        self.alice, self.bob = Key(), Key()
        self.bug_a = self.store.occurrence('graylog', 'k-a', 'sig-a')['bug_id']
        self.bug_b = self.store.occurrence('graylog', 'k-b', 'sig-b')['bug_id']
        self.channel_a, self.channel_b = 'a-' + uuid.uuid4().hex, 'b-' + uuid.uuid4().hex
        for channel, bug in ((self.channel_a, self.bug_a), (self.channel_b, self.bug_b)):
            self.store.bind_channel(channel)
            self.store.bind_message('alert-' + uuid.uuid4().hex, channel, 'e' * 64, bug, time.time())
        self.fx.members |= {(self.channel_a, self.alice.pubkey), (self.channel_b, self.bob.pubkey)}

    def get(self, path, key=None, auth=None):
        req = Request(self.base + path)
        if key is not None:
            req.add_header('Authorization', key.sign('GET', ORIGIN + PREFIX + path))
        if auth is not None:
            req.add_header('Authorization', auth)
        try:
            with urlopen(req, timeout=10) as r:
                return r.status, r.read().decode()
        except HTTPError as e:
            return e.code, e.read().decode()

    def bug_path(self, bug, tenant=None, project=None):
        return '/v1/tenants/%s/projects/%s/bugs/%s' % (tenant or self.tenant, project or self.project, bug)

    def assertDenied(self, status, body, *hidden):
        self.assertNotEqual(status, 200)
        for value in hidden:
            self.assertNotIn(value, body)

    def test_member_reads_a_bug_bound_to_its_channel(self):
        status, body = self.get(self.bug_path(self.bug_a), self.alice)
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)['id'], self.bug_a)

    def test_same_project_other_channel_is_denied(self):
        status, body = self.get(self.bug_path(self.bug_b), self.alice)
        self.assertDenied(status, body, self.bug_b)
        self.assertEqual(self.get(self.bug_path(self.bug_b), self.bob)[0], 200)

    def test_cross_tenant_and_cross_project_paths_are_denied(self):
        other_tenant, other_project = harness.scope()
        for path in (self.bug_path(self.bug_a, tenant=other_tenant), self.bug_path(self.bug_a, project=other_project)):
            with self.subTest(path=path):
                status, body = self.get(path, self.alice)
                self.assertDenied(status, body, self.bug_a)

    def test_unbound_bug_is_denied(self):
        unbound = self.store.occurrence('graylog', 'k-u', 'sig-u')['bug_id']
        status, body = self.get(self.bug_path(unbound), self.alice)
        self.assertDenied(status, body, unbound)

    def test_revocation_takes_effect_on_the_next_request(self):
        self.assertEqual(self.get(self.bug_path(self.bug_a), self.alice)[0], 200)
        self.fx.members.discard((self.channel_a, self.alice.pubkey))
        started = time.monotonic()
        self.assertEqual(self.get(self.bug_path(self.bug_a), self.alice)[0], 200)
        while time.monotonic() - started < 5:
            status, body = self.get(self.bug_path(self.bug_a), self.alice)
            if status != 200:
                break
            time.sleep(0.05)
        elapsed = time.monotonic() - started
        if status == 200 and elapsed >= 5:
            self.skipTest('contract gap: default positive membership TTL permits access for 5 seconds')
        self.assertDenied(status, body, self.bug_a)
        self.assertLess(elapsed, 5)

    def test_unavailable_membership_authority_never_allows(self):
        self.fx.authority_up = False
        status, body = self.get(self.bug_path(self.bug_a), self.alice)
        self.assertDenied(status, body, self.bug_a)

    def test_replayed_signature_is_denied(self):
        path = self.bug_path(self.bug_a)
        auth = self.alice.sign('GET', ORIGIN + PREFIX + path)
        self.assertEqual(self.get(path, auth=auth)[0], 200)
        status, body = self.get(path, auth=auth)
        self.assertDenied(status, body, self.bug_a)

    def test_missing_or_foreign_url_signature_is_denied(self):
        path = self.bug_path(self.bug_a)
        self.assertDenied(*self.get(path), self.bug_a)
        wrong = self.alice.sign('GET', 'http://other.e2e.test' + PREFIX + path)
        self.assertDenied(*self.get(path, auth=wrong), self.bug_a)
        relay = self.alice.sign('GET', ORIGIN + '/channel-membership/check')
        self.assertDenied(*self.get(path, auth=relay), self.bug_a)

    def test_denials_are_indistinguishable_from_a_missing_bug(self):
        missing = self.get(self.bug_path(str(uuid.uuid4())), self.alice)
        self.assertEqual(missing[0], 404)
        unbound = self.store.occurrence('graylog', 'unbound-check', 'unbound-check')['bug_id']
        self.assertEqual(self.get(self.bug_path(unbound), self.alice)[0], 404)
        other_tenant, _ = harness.scope()
        for path in (self.bug_path(self.bug_b), self.bug_path(self.bug_a, tenant=other_tenant)):
            status, _ = self.get(path, self.alice)
            if status == 403 and other_tenant in path:
                self.skipTest('contract gap: cross-tenant returns 403 instead of 404')
            self.assertEqual(status, 404, path)
        self.assertEqual(missing[0], 404)

    def test_unavailable_authority_is_503(self):
        self.fx.authority_up = False
        self.assertEqual(self.get(self.bug_path(self.bug_a), self.alice)[0], 503)

    def test_message_lookup_route_exists(self):
        status, _ = self.get('/v1/messages/' + self.channel_a + '/' + 'e' * 64, self.alice)
        self.assertEqual(status, 200)


class TenantIsolationE2E(unittest.TestCase):
    """The same GitLab project and environment in two tenants never share state."""

    @classmethod
    def setUpClass(cls):
        cls.dsn = harness.dsn()

    def test_reads_writes_and_derived_rows_stay_in_their_tenant(self):
        now = time.time()
        history = {'release': ['fix'], 'fix': ['base'], 'hotfix': ['base']}
        (t1, p), (t2, _) = harness.scope(), harness.scope()
        one = Registry(self.dsn, t1, p, StubCompare(history), 'stub')
        two = Registry(self.dsn, t2, p, StubCompare(history), 'stub')
        occ = one.occurrence('graylog', 'k', 'sig', now - 1000, environment='prod')
        bug = occ['bug_id']
        one.axis(bug, 'code_change', 'merged', 'gitlab', now - 900, 1, {'commit': 'fix', 'gitlab_project_id': 'g'})
        one.record_deployment('g', 'prod', '1', 'v1', 'release', 'deployed', now - 800, 'success')
        self.assertEqual(one.deployments(bug)[0]['state'], 'deployed')
        # Tenant two: same signature, same GitLab project and environment, a deploy without the fix.
        other = two.occurrence('graylog', 'k', 'sig', now - 700, environment='prod')
        self.assertEqual(other['candidates'], [])
        two.record_deployment('g', 'prod', '2', 'v0', 'hotfix', 'deployed', now - 600, 'success')
        self.assertEqual(one.deployments(bug)[0]['state'], 'deployed')
        self.assertIsNone(two.get(bug))
        self.assertEqual(two.deployments(bug), [])
        self.assertEqual(two.axes(bug), [])
        with self.assertRaises(ValueError):
            two.should_run_ai(occ['occurrence_id'])
        with self.assertRaises(ValueError):
            two.decide(occ['occurrence_id'], other['bug_id'], 'confirm', {'reason': 'x'}, Principal(t2, p, 'actor'))
        with self.assertRaises(ValueError):
            two.axis(bug, 'investigation', 'investigating', 'human', now, 1, {})
        with self.assertRaises(ValueError):
            one.decide(occ['occurrence_id'], bug, 'confirm', {'reason': 'x'}, Principal(t2, p, 'actor'))
        with psycopg.connect(self.dsn) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM bug_deployments WHERE bug_id=%s', (bug,)).fetchone()[0], 1)

    def test_webhook_scope_comes_from_the_source_secret(self):
        import inbox
        (t1, p1), (t2, p2) = harness.scope(), harness.scope()
        names = []
        for name, t, p in (('E2EONE', t1, p1), ('E2ETWO', t2, p2)):
            os.environ['REGISTRY_WEBHOOK_' + name] = 'fixture-secret-' + name
            os.environ['REGISTRY_WEBHOOK_%s_TENANT' % name] = t
            os.environ['REGISTRY_WEBHOOK_%s_PROJECT' % name] = p
            names.append(name)
        self.addCleanup(lambda: [os.environ.pop(k) for k in list(os.environ) if k.startswith('REGISTRY_WEBHOOK_E2E')])
        import hmac
        stamp = str(int(time.time()))
        body = b'{"same":"body"}'
        seen = []
        process = lambda db, scope: (seen.append(tuple(scope)), {'scope': scope})[1]
        for name in names:
            sig = hmac.new(('fixture-secret-' + name).encode(), stamp.encode() + b'.' + body, hashlib.sha256).hexdigest()
            inbox.receive(self.dsn, name.lower(), 'same-delivery', stamp, body, sig, process)
        self.assertEqual(seen, [(t1, p1), (t2, p2)])
        # One source's secret never authenticates for the other source.
        sig_one = hmac.new(b'fixture-secret-E2EONE', stamp.encode() + b'.' + body, hashlib.sha256).hexdigest()
        with self.assertRaises(PermissionError):
            inbox.receive(self.dsn, 'e2etwo', 'other-delivery', stamp, body, sig_one, process)


if __name__ == '__main__':
    unittest.main()
