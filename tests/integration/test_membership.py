"""Bug-level membership: cap, deadline, positive cache, revocation, and the HTTP read paths."""
from tests.support import free_port
import base64
import json
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from identity.membership_http import MembershipClient
from identity.verifier import Principal as SignedPrincipal, Request as SignedRequest, Verifier
from membership import ALLOW, DENY, UNAVAILABLE, MembershipAuthority
from registry import Registry
from security import Principal
from server import make_server
from tests.integration.test_registry import DSN

SERVICE_KEY = bytes.fromhex('00' * 31 + '07')


class Recorder:
    """check(origin, channel, pubkey) from a members table; records the order of calls."""

    def __init__(self, members=(), answer=None, delay=0.0):
        self.members, self.answer, self.delay, self.calls = set(members), answer, delay, []

    def __call__(self, origin, channel, pubkey):
        self.calls.append(channel)
        if self.delay:
            time.sleep(self.delay)
        if self.answer is not None or channel in ('down',):
            return None if channel == 'down' else self.answer
        return (channel, pubkey) in self.members


class AuthorityTests(unittest.TestCase):
    def test_fixed_order_and_first_allow_stops(self):
        check = Recorder({('b', 'alice')})
        auth = MembershipAuthority(check, 'http://relay', positive_ttl=0)
        self.assertEqual(auth.any_member('alice', ['c', 'b', 'a', 'b']), ALLOW)
        self.assertEqual(check.calls, ['a', 'b'])

    def test_complete_negative_is_deny_and_unbound_is_deny(self):
        auth = MembershipAuthority(Recorder(), 'http://relay')
        self.assertEqual(auth.any_member('alice', ['a', 'b']), DENY)
        self.assertEqual(auth.any_member('alice', []), DENY)
        self.assertEqual(auth.any_member('', ['a']), DENY)

    def test_an_unanswered_check_without_an_allow_is_unavailable(self):
        auth = MembershipAuthority(Recorder(), 'http://relay')
        self.assertEqual(auth.any_member('alice', ['a', 'down']), UNAVAILABLE)
        # An allow after an unanswered check still allows.
        auth = MembershipAuthority(Recorder({('z', 'alice')}), 'http://relay')
        self.assertEqual(auth.any_member('alice', ['down', 'z']), ALLOW)

    def test_cap_of_32_channels(self):
        check = Recorder()
        auth = MembershipAuthority(check, 'http://relay')
        channels = ['c%02d' % i for i in range(33)]
        self.assertEqual(auth.any_member('alice', channels), UNAVAILABLE)
        self.assertEqual(len(check.calls), 32)
        self.assertEqual(MembershipAuthority(Recorder(), 'http://relay').any_member('alice', channels[:32]), DENY)
        with self.assertRaises(ValueError):
            MembershipAuthority(check, 'http://relay', max_channels=33)

    def test_two_second_deadline_over_the_whole_walk(self):
        check = Recorder(delay=0.8)
        auth = MembershipAuthority(check, 'http://relay')
        start = time.monotonic()
        self.assertEqual(auth.any_member('alice', ['a', 'b', 'c', 'd']), UNAVAILABLE)
        self.assertLess(time.monotonic() - start, 2.4)
        hung = MembershipAuthority(Recorder(delay=10), 'http://relay', deadline=0.3)
        start = time.monotonic()
        self.assertEqual(hung.any_member('alice', ['a']), UNAVAILABLE)
        self.assertLess(time.monotonic() - start, 0.6)
        with self.assertRaises(ValueError):
            MembershipAuthority(check, 'http://relay', deadline=2.5)

    def test_revocation_stops_access_within_five_seconds(self):
        check = Recorder({('a', 'alice')})
        auth = MembershipAuthority(check, 'http://relay')
        self.assertEqual(auth.member('alice', 'a'), ALLOW)
        calls = len(check.calls)
        self.assertEqual(auth.member('alice', 'a'), ALLOW)
        self.assertEqual(len(check.calls), calls)  # served from the positive cache
        check.members.clear()  # removed from the channel on the relay
        revoked = time.monotonic()
        while auth.member('alice', 'a') == ALLOW:
            self.assertLess(time.monotonic() - revoked, 5.5)
            time.sleep(0.2)
        self.assertLessEqual(time.monotonic() - revoked, 5.2)
        with self.assertRaises(ValueError):
            MembershipAuthority(check, 'http://relay', positive_ttl=6)

    def test_negative_answers_are_not_cached(self):
        check = Recorder()
        auth = MembershipAuthority(check, 'http://relay')
        self.assertEqual(auth.member('alice', 'a'), DENY)
        check.members.add(('a', 'alice'))
        self.assertEqual(auth.member('alice', 'a'), ALLOW)


class Relay(BaseHTTPRequestHandler):
    """Loopback stand-in for the relay's POST /channel-membership/check, verifying the service signature."""
    members = set()
    down = False

    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        if Relay.down:
            self.send_error(503)
            return
        event = json.loads(base64.b64decode(self.headers['Authorization'].split(' ', 1)[1]))
        origin = 'http://127.0.0.1:%d' % self.server.server_port
        verifier = Verifier(origin, '/channel-membership/', lambda *a: True, lambda *a: True,
                            rate_limit=lambda req: True, resolve_channel=lambda req: 'service')
        if not isinstance(verifier.verify(SignedRequest('POST', origin + '/channel-membership/check', body, event)), SignedPrincipal):
            self.send_error(401)
            return
        data = json.loads(body)
        out = json.dumps({'member': (data['channel'], data['pubkey']) in Relay.members}).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


class HeaderVerifier:
    """Test-only verifier: the principal comes from headers the test sets."""

    def verify(self, request):
        return Principal(request.headers['X-Test-Tenant'], request.headers['X-Test-Project'], request.headers['X-Test-Pubkey'])


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.relay = ThreadingHTTPServer(('127.0.0.1', free_port()), Relay)
        threading.Thread(target=cls.relay.serve_forever, daemon=True).start()
        origin = 'http://127.0.0.1:%d' % cls.relay.server_port
        client = MembershipClient(origin, '127.0.0.1', 1.0, SERVICE_KEY)
        cls.authority = MembershipAuthority(client, origin, positive_ttl=0)
        cls.server = make_server(DSN, HeaderVerifier(), port=free_port(), membership=cls.authority)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = 'http://127.0.0.1:%d' % cls.server.server_port

    @classmethod
    def tearDownClass(cls):
        for s in (cls.server, cls.relay):
            s.shutdown()
            s.server_close()

    def setUp(self):
        Relay.down = False
        self.tenant, self.project = 't-' + uuid.uuid4().hex[:6], 'p-' + uuid.uuid4().hex
        self.r = Registry(DSN, self.tenant, self.project)
        self.channel, self.other_channel = 'ch-' + uuid.uuid4().hex, 'ch-' + uuid.uuid4().hex
        self.r.bind_channel(self.channel)
        self.r.bind_channel(self.other_channel)
        self.bug = self.r.occurrence('graylog', uuid.uuid4().hex, 'sig', time.time())['bug_id']
        self.unbound = self.r.occurrence('graylog', uuid.uuid4().hex, 'other-sig', time.time())['bug_id']
        self.r.bind_message('alert-1', self.channel, 'evt-1', self.bug, time.time())
        Relay.members = {(self.channel, 'alice')}

    def get(self, path, pubkey='alice', tenant=None, project=None):
        req = urllib.request.Request(self.base + path, headers={'X-Test-Tenant': tenant or self.tenant, 'X-Test-Project': project or self.project, 'X-Test-Pubkey': pubkey})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read() or b'{}')

    def bug_path(self, bug):
        return '/v1/tenants/%s/projects/%s/bugs/%s' % (self.tenant, self.project, bug)

    def test_bug_read_needs_current_membership_of_a_bound_channel(self):
        self.assertEqual(self.get(self.bug_path(self.bug))[0], 200)
        self.assertEqual(self.get(self.bug_path(self.bug), pubkey='bob'), (404, {'error': 'not_found'}))
        self.assertEqual(self.get(self.bug_path(self.unbound)), (404, {'error': 'not_found'}))
        self.assertEqual(self.get(self.bug_path(str(uuid.uuid4()))), (404, {'error': 'not_found'}))
        Relay.members = set()  # revoked; this authority caches nothing
        self.assertEqual(self.get(self.bug_path(self.bug))[0], 404)

    def test_bug_read_fails_closed_when_the_relay_does_not_answer(self):
        Relay.down = True
        self.assertEqual(self.get(self.bug_path(self.bug)), (503, {'error': 'membership_unavailable'}))

    def test_membership_metrics_are_exported(self):
        self.assertEqual(self.get(self.bug_path(self.bug))[0], 200)
        self.assertEqual(self.get(self.bug_path(self.bug), pubkey='bob')[0], 404)
        Relay.down = True
        self.assertEqual(self.get(self.bug_path(self.bug))[0], 503)
        with urllib.request.urlopen(self.base + '/metrics', timeout=10) as resp: text = resp.read().decode()
        for name in ('allow', 'deny', 'unavailable', 'cap_hit', 'timeout', 'cache_hit', 'cache_miss'):
            self.assertIn('registry_membership_%s_total ' % name, text)

    def test_message_lookup(self):
        status, body = self.get('/v1/messages/%s/evt-1' % self.channel)
        self.assertEqual((status, body), (200, {'bindings': [{'tenant_id': self.tenant, 'project_id': self.project, 'bug_id': self.bug}]}))
        self.assertEqual(self.get('/v1/messages/%s/no-such-event' % self.channel), (200, {'bindings': []}))
        self.assertEqual(self.get('/v1/messages/%s/evt-1' % self.channel, pubkey='bob')[0], 404)
        self.assertEqual(self.get('/v1/messages/%s/evt-1' % self.other_channel)[0], 404)
        self.assertEqual(self.get('/v1/messages/unknown-channel/evt-1')[0], 404)
        # A principal of another tenant gets the same 404 even when the relay would allow it.
        self.assertEqual(self.get('/v1/messages/%s/evt-1' % self.channel, tenant='other')[0], 404)
        Relay.down = True
        self.assertEqual(self.get('/v1/messages/%s/evt-1' % self.channel)[0], 503)

    def test_channel_has_one_scope(self):
        with self.assertRaisesRegex(ValueError, 'another scope'):
            Registry(DSN, 'other', self.project).bind_channel(self.channel)
        with self.assertRaises(ValueError):
            Registry(DSN, 'other', self.project).bind_message('a', self.channel, 'e', self.bug, time.time())

    def test_bug_route_without_authority_is_unavailable(self):
        server = make_server(DSN, HeaderVerifier(), port=free_port())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            req = urllib.request.Request('http://127.0.0.1:%d%s' % (server.server_port, self.bug_path(self.bug)), headers={'X-Test-Tenant': self.tenant, 'X-Test-Project': self.project, 'X-Test-Pubkey': 'alice'})
            with self.assertRaises(urllib.error.HTTPError) as err: urllib.request.urlopen(req, timeout=10)
            self.assertEqual(err.exception.code, 503)
        finally:
            server.shutdown(); server.server_close()

    def test_decision_requires_membership_of_both_bugs(self):
        second = self.r.occurrence('graylog', uuid.uuid4().hex, 'sig', time.time())
        self.r.bind_message('alert-2', self.other_channel, 'evt-2', second['bug_id'], time.time())
        path = '/v1/tenants/%s/projects/%s/decisions' % (self.tenant, self.project)
        data = json.dumps({'occurrence_id': second['occurrence_id'], 'bug_id': self.bug, 'decision': 'confirm', 'evidence': {'reason': 'same'}}).encode()
        def post():
            req = urllib.request.Request(self.base + path, data=data, headers={'X-Test-Tenant': self.tenant, 'X-Test-Project': self.project, 'X-Test-Pubkey': 'alice', 'Idempotency-Key': 'decision-1'})
            try:
                with urllib.request.urlopen(req, timeout=10) as resp: return resp.status
            except urllib.error.HTTPError as err: return err.code
        self.assertEqual(post(), 404)
        Relay.members.add((self.other_channel, 'alice'))
        Relay.down = True
        self.assertEqual(post(), 503)
        Relay.down = False
        self.assertEqual(post(), 200)

    def test_without_an_authority_message_lookup_is_unavailable(self):
        server = make_server(DSN, HeaderVerifier(), port=free_port())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            req = urllib.request.Request('http://127.0.0.1:%d/v1/messages/%s/evt-1' % (server.server_port, self.channel),
                                         headers={'X-Test-Tenant': self.tenant, 'X-Test-Project': self.project, 'X-Test-Pubkey': 'alice'})
            with self.assertRaises(urllib.error.HTTPError) as err:
                urllib.request.urlopen(req, timeout=10)
            self.assertEqual(err.exception.code, 503)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == '__main__':
    unittest.main()
