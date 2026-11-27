"""The served routes against api/openapi.yaml: operations, status codes and the main response bodies.

Each scenario runs against a live make_server() and records (path template, method, status). A
status the spec does not list fails the test unless it is in KNOWN_GAPS, and every KNOWN_GAPS
entry must still be absent from the spec and still be produced, so the list stays exact.
"""
import json
import os
import time
import unittest
import uuid
from pathlib import Path

import yaml

import inbox
from registry import Registry
from security import Deny, Principal
from server import make_server
from tests.integration.test_registry import DSN
from tests.support import hmac_headers, http, serve


SPEC = yaml.safe_load((Path(__file__).resolve().parents[2] / 'api' / 'openapi.yaml').read_text(encoding='utf8'))
ANNOTATE = '/v1/tenants/{tenant}/projects/{project}/alerts/annotate'
OCC = '/v1/tenants/{tenant}/projects/{project}/occurrences'
BUG = '/v1/tenants/{tenant}/projects/{project}/bugs/{bug}'
AXES = '/v1/tenants/{tenant}/projects/{project}/bugs/{bug}/axes'
DECISIONS = '/v1/tenants/{tenant}/projects/{project}/decisions'
MESSAGES = '/v1/messages/{channel}/{event}'
WEBHOOKS = '/v1/webhooks/{source}'
CHANNEL_BUGS = '/v1/tenants/{tenant}/projects/{project}/channels/{channel}/bugs'
CHANNEL_SNAPSHOT = '/v1/tenants/{tenant}/projects/{project}/channels/{channel}/bugs/{bug}/snapshot'
IMPLEMENTED = {(ANNOTATE, 'post'), (OCC, 'post'), (BUG, 'get'), (AXES, 'post'), (DECISIONS, 'post'), (MESSAGES, 'get'), (WEBHOOKS, 'post'), (CHANNEL_BUGS, 'get'), (CHANNEL_SNAPSHOT, 'get'), ('/v1/gui-auth-config', 'get'), ('/v1/webhooks/gitlab-native', 'post'), ('/v1/integrations/gitlab-issue-link', 'post'), ('/v1/integrations/issue-dispatch-claim', 'post')}
IMPLEMENTED.add(('/v1/tenants/{tenant}/projects/{project}/channels/{channel}/bugs/{bug}/issue-links','post'))
IMPLEMENTED.add(('/v1/tenants/{tenant}/projects/{project}/channels/{channel}/bugs/{bug}/claims/{claim}/release','post'))
IMPLEMENTED.add(('/v1/integrations/goclaw-mcp-observation','post'))
IMPLEMENTED.add(('/v1/tenants/{tenant}/projects/{project}/channels/{channel}/bugs/{bug}/observations/confirm','post'))
# Served but not in the contract: the axis read used by operators and the loopback metrics.
EXTRA = {(AXES, 'get'), ('/metrics', 'get')}
# Statuses served but missing from the spec. Empty: the spec now lists every status the server returns.
KNOWN_GAPS = {}


class TestVerifier:
    """Principal from test headers; X-Test-Bad gives an invalid identity proof."""

    def verify(self, request):
        if request.headers.get('X-Test-Bad'): return Deny('invalid_signature')
        return Principal(request.headers['X-Test-Tenant'], request.headers['X-Test-Project'], request.headers.get('X-Test-Pubkey', 'alice'))


class Members:
    metrics = staticmethod(lambda *args: None)

    def __init__(self): self.allowed = {'alice'}
    def any_member(self, actor, channels): return 'allow' if actor in self.allowed and channels else 'deny'
    def member(self, actor, channel): return 'allow' if actor in self.allowed else 'deny'


class ConformanceTests(unittest.TestCase):
    seen, ran = set(), set()

    @classmethod
    def tearDownClass(cls):
        # Only a full run of the class has produced every scenario.
        if cls.ran >= {name for name in dir(cls) if name.startswith('test_')}:
            missing = {gap for gap in KNOWN_GAPS if gap not in cls.seen}
            assert not missing, 'known gaps no longer produced: %s' % sorted(missing)

    def setUp(self):
        self.ran.add(self._testMethodName)
        self.tenant, self.project = 't-' + uuid.uuid4().hex[:6], 'p-' + uuid.uuid4().hex
        self.store = Registry(DSN, self.tenant, self.project)
        self.channel = 'ch-' + uuid.uuid4().hex
        self.store.bind_channel(self.channel)
        self.occurrence = self.store.occurrence('graylog', 'k-1', 'sig', time.time())
        self.second = self.store.occurrence('graylog', 'k-2', 'sig', time.time())
        self.bug = self.occurrence['bug_id']
        for bug in (self.bug, self.second['bug_id']):
            self.store.bind_message('alert-' + bug, self.channel, 'evt-' + bug[:8], bug, time.time())
        self.base, stop = serve(make_server(DSN, TestVerifier(), port=0, membership=Members()))
        self.addCleanup(stop)
        self.down, stop = serve(make_server(DSN, TestVerifier(), port=0))
        self.addCleanup(stop)
        self.env('REGISTRY_INGEST_CONFORMANCE', 'fake-ingest-key')
        for source in inbox.CONTRACT_SOURCES:
            prefix = 'REGISTRY_WEBHOOK_' + source.upper()
            self.env(prefix, 'fake-%s-key' % source); self.env(prefix + '_TENANT', self.tenant); self.env(prefix + '_PROJECT', self.project)
        self.env('REGISTRY_INGEST_CONFORMANCE_TENANT', self.tenant); self.env('REGISTRY_INGEST_CONFORMANCE_PROJECT', self.project)

    def env(self, name, value):
        old = os.environ.get(name)
        os.environ[name] = value
        self.addCleanup(lambda: os.environ.__setitem__(name, old) if old is not None else os.environ.pop(name, None))

    def call(self, template, method, url, body=None, headers=None, base=None):
        data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        status, result = http((base or self.base) + url, data, headers, method.upper())
        self.seen.add((template, method, status))
        responses = SPEC['paths'][template][method]['responses']
        if (template, method, status) not in KNOWN_GAPS:
            self.assertIn(str(status), responses, '%s %s answered %d, not in the spec' % (method, template, status))
        return status, result

    def client(self, **extra):
        return dict({'X-Test-Tenant': self.tenant, 'X-Test-Project': self.project}, **extra)

    def scoped(self, suffix):
        return '/v1/tenants/%s/projects/%s%s' % (self.tenant, self.project, suffix)

    def test_every_contract_operation_is_served_and_nothing_else_unlisted(self):
        operations = {(path, method) for path, item in SPEC['paths'].items() for method in item if method in ('get', 'post', 'put', 'patch', 'delete')}
        self.assertEqual(operations, IMPLEMENTED)
        self.assertFalse(EXTRA & operations)
        sources = [p for p in SPEC['paths'][WEBHOOKS]['parameters'] if p.get('name') == 'source'][0]['schema']['enum']
        self.assertEqual(tuple(sources), inbox.CONTRACT_SOURCES)
        for gap in KNOWN_GAPS:
            self.assertNotIn(str(gap[2]), SPEC['paths'][gap[0]][gap[1]]['responses'], 'gap now in the spec, remove it: %s' % (gap,))

    def test_annotation(self):
        self.env('REGISTRY_INGEST_CONFORMANCE_ENVIRONMENT', 'test-env')
        body = json.dumps({'backlog': [{'message': {'gl2_message_id': 'fixture-message', 'message': 'failure', 'timestamp': '2024-01-01T00:00:00Z'}}]}).encode()
        signed = dict(hmac_headers('fake-ingest-key', body), **{'X-Ingest-Source': 'conformance'})
        url = self.scoped('/alerts/annotate')
        status, result = self.call(ANNOTATE, 'post', url, body, signed)
        self.assertEqual(status, 200)
        self.assertTrue(result['line'].startswith('**BUG-'))
        self.assertIn('chưa ghi nhận log', result['line'])
        self.assertIn('lúc gửi', result['line'])
        self.assertIn('xem thread', result['line'])
        self.env('REGISTRY_GUI_ORIGIN', 'https://bugs.example')
        self.env('REGISTRY_GUI_CHANNEL_ID', self.channel)
        status, with_link = self.call(ANNOTATE, 'post', url, body, signed)
        self.assertEqual(status, 200)
        self.assertIn('https://bugs.example/?', with_link['line'])
        self.assertIn('bug=' + with_link['bug_id'], with_link['line'])
        self.env('REGISTRY_GUI_CHANNEL_ID', 'other-channel')
        status, wrong_channel = self.call(ANNOTATE, 'post', url, body, signed)
        self.assertEqual(status, 200)
        self.assertNotIn('https://bugs.example', wrong_channel['line'])
        multi = json.dumps({'backlog': [{'message': {'gl2_message_id': 'multi-%s' % i, 'message': chr(65+i), 'timestamp': '2024-01-01T00:00:00Z'}} for i in range(4)]}).encode()
        multi_headers = dict(hmac_headers('fake-ingest-key', multi), **{'X-Ingest-Source': 'conformance'})
        code, annotated = self.call(ANNOTATE, 'post', url, multi, multi_headers)
        self.assertEqual(code, 200)
        self.assertEqual(annotated['line'].count('**BUG-'), 3)
        self.assertIn('+1 more', annotated['line'])
        self.assertEqual(annotated['line'].splitlines()[-1], '+1 more')
        self.assertEqual(self.call(ANNOTATE, 'post', url, body, {'Authorization': 'Nostr fixture'})[0], 403)
        self.assertEqual(self.call(ANNOTATE, 'post', '/v1/tenants/other/projects/%s/alerts/annotate' % self.project, body, signed)[0], 403)
        self.env('REGISTRY_INGEST_CONFORMANCE_ENVIRONMENT', '')
        self.assertEqual(self.call(ANNOTATE, 'post', url, body, signed)[0], 503)
        self.env('REGISTRY_INGEST_CONFORMANCE_ENVIRONMENT', 'test-env')
        unavailable, stop = serve(make_server('postgresql://fixture:fixture@127.0.0.1:56799/fixture', port=0))
        self.addCleanup(stop)
        started = time.monotonic()
        self.assertEqual(self.call(ANNOTATE, 'post', url, body, signed, base=unavailable)[0], 503)
        self.assertLess(time.monotonic() - started, .3)

    def test_occurrences(self):
        good = json.dumps({'source': 'graylog', 'key': 'k-new', 'signature': 'sig'}).encode()
        signed = dict(hmac_headers('fake-ingest-key', good), **{'X-Ingest-Source': 'conformance'})
        url = self.scoped('/occurrences')
        self.assertEqual(self.call(OCC, 'post', url, good, signed)[0], 201)
        self.assertEqual(self.call(OCC, 'post', url, good, self.client())[0], 401)
        self.assertEqual(self.call(OCC, 'post', url, good, self.client(Authorization='Nostr e30='))[0], 403)
        other = '/v1/tenants/other/projects/%s/occurrences' % self.project
        self.assertEqual(self.call(OCC, 'post', other, good, signed)[0], 403)
        bad = b'{"key": 1}'
        self.assertEqual(self.call(OCC, 'post', url, bad, dict(hmac_headers('fake-ingest-key', bad), **{'X-Ingest-Source': 'conformance'}))[0], 400)

    def test_bug_read(self):
        self.assertEqual(self.call(BUG, 'get', self.scoped('/bugs/' + self.bug), headers=self.client())[0], 200)
        self.assertEqual(self.call(BUG, 'get', self.scoped('/bugs/' + self.bug), headers=self.client(**{'X-Test-Pubkey': 'bob'}))[0], 404)
        self.assertEqual(self.call(BUG, 'get', '/v1/tenants/other/projects/%s/bugs/%s' % (self.project, self.bug), headers=self.client())[0], 404)
        self.assertEqual(self.call(BUG, 'get', self.scoped('/bugs/' + self.bug), headers=self.client(**{'X-Test-Bad': '1'}))[0], 401)
        self.assertEqual(self.call(BUG, 'get', self.scoped('/bugs/' + self.bug), headers=self.client(), base=self.down)[0], 503)
        self.assertEqual(self.call(BUG, 'get', self.scoped('/bugs/not-a-uuid'), headers=self.client())[0], 400)

    def test_message_lookup(self):
        url = '/v1/messages/%s/evt-%s' % (self.channel, self.bug[:8])
        status, body = self.call(MESSAGES, 'get', url, headers=self.client())
        self.assertEqual(status, 200)
        self.assertEqual(body, {'bindings': [{'tenant_id': self.tenant, 'project_id': self.project, 'bug_id': self.bug}]})
        self.assertEqual(self.call(MESSAGES, 'get', '/v1/messages/%s/none' % self.channel, headers=self.client())[1], {'bindings': []})
        self.assertEqual(self.call(MESSAGES, 'get', url, headers=self.client(**{'X-Test-Pubkey': 'bob'}))[0], 404)
        self.assertEqual(self.call(MESSAGES, 'get', url, headers=self.client(**{'X-Test-Bad': '1'}))[0], 401)
        self.assertEqual(self.call(MESSAGES, 'get', url, headers=self.client(), base=self.down)[0], 503)

    def test_axis_observation(self):
        url = self.scoped('/bugs/%s/axes' % self.bug)
        body = {'axis': 'investigation', 'state': 'investigating', 'details': {}}
        key = self.client(**{'Idempotency-Key': 'obs-1'})
        status, result = self.call(AXES, 'post', url, body, key)
        self.assertEqual(status, 200)
        self.assertIn(result['result'], SPEC['paths'][AXES]['post']['responses']['200']['content']['application/json']['schema']['properties']['result']['enum'])
        self.assertEqual(self.call(AXES, 'post', url, body, key)[1], {'result': 'duplicate'})
        status, result = self.call(AXES, 'post', url, dict(body, state='blocked'), key)
        self.assertEqual((status, result), (409, {'code': 'idempotency_conflict'}))
        self.assertEqual(self.call(AXES, 'post', url, body, self.client())[0], 400)
        self.assertEqual(self.call(AXES, 'post', url, body, self.client(**{'X-Test-Pubkey': 'bob', 'Idempotency-Key': 'obs-2'}))[0], 404)
        self.assertEqual(self.call(AXES, 'post', url, body, self.client(**{'X-Test-Bad': '1', 'Idempotency-Key': 'obs-3'}))[0], 401)
        self.assertEqual(self.call(AXES, 'post', url, body, self.client(**{'Idempotency-Key': 'obs-4'}), base=self.down)[0], 503)

    def test_decisions(self):
        url = self.scoped('/decisions')
        body = {'occurrence_id': self.second['occurrence_id'], 'bug_id': self.bug, 'decision': 'confirm', 'evidence': {'reason': 'same'}}
        key = self.client(**{'Idempotency-Key': 'dec-1'})
        self.assertEqual(self.call(DECISIONS, 'post', url, body, key), (200, {'result': 'applied'}))
        self.assertEqual(self.call(DECISIONS, 'post', url, body, key)[1], {'result': 'duplicate'})
        conflict = SPEC['components']['schemas']['DecisionConflict']
        for headers, changed in ((key, dict(body, evidence={'reason': 'other'})), (self.client(**{'Idempotency-Key': 'dec-2'}), dict(body, decision='reject'))):
            status, result = self.call(DECISIONS, 'post', url, changed, headers)
            self.assertEqual(status, 409)
            self.assertIn(result['code'], conflict['properties']['code']['enum'])
            self.assertFalse(set(result) - set(conflict['properties']))
        self.assertEqual(self.call(DECISIONS, 'post', url, dict(body, decision='merge'), self.client(**{'Idempotency-Key': 'dec-3'}))[0], 400)
        self.assertEqual(self.call(DECISIONS, 'post', url, dict(body, bug_id=str(uuid.uuid4())), self.client(**{'Idempotency-Key': 'dec-4'}))[0], 404)
        self.assertEqual(self.call(DECISIONS, 'post', url, body, self.client(**{'X-Test-Bad': '1', 'Idempotency-Key': 'dec-5'}))[0], 401)
        self.assertEqual(self.call(DECISIONS, 'post', url, body, self.client(**{'Idempotency-Key': 'dec-6'}), base=self.down)[0], 503)

    def webhook(self, source, payload, delivery=None, secret=None, body=None):
        body = body or json.dumps({'tenant_id': self.tenant, 'project_id': self.project, 'source': source, 'payload': payload}).encode()
        headers = dict(hmac_headers(secret or 'fake-%s-key' % source, body), **{'X-Delivery-Id': delivery or uuid.uuid4().hex})
        return self.call(WEBHOOKS, 'post', '/v1/webhooks/' + source, body, headers)

    def test_webhooks(self):
        schemas = SPEC['components']['schemas']
        at = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 60))
        deployment = {'kind': 'deployment', 'gitlab_project_id': 'g', 'deployment_id': '1', 'environment': 'prod', 'version': 'v',
                      'commit': 'c', 'event_time': at, 'state': 'deployed', 'native_status': 'success'}
        status, first = self.webhook('gitlab', deployment, delivery='d-1')
        self.assertEqual(status, 200)
        self.assertFalse(set(schemas['DeliveryResult']['required']) - set(first))
        self.assertIn(first['result'], schemas['DeliveryResult']['properties']['result']['enum'])
        status, again = self.webhook('gitlab', deployment, delivery='d-2')
        self.assertEqual((status, again), (200, {'result': 'duplicate', 'receipt_id': first['receipt_id']}))
        self.assertEqual(self.webhook('gitlab', dict(deployment, version='v2'), delivery='d-1')[0], 409)
        status, dead = self.webhook('gitlab', dict(deployment, event_time='soon'))
        self.assertEqual(status, 202)
        self.assertEqual(set(dead) - set(schemas['DeadLetterResult']['properties']), set())
        self.assertFalse(set(schemas['DeadLetterResult']['required']) - set(dead))
        self.assertIn(dead['reason'], schemas['DeadLetterResult']['properties']['reason']['enum'])
        self.assertEqual(self.webhook('gitlab', deployment, secret='wrong')[0], 403)
        missing = self.call(WEBHOOKS, 'post', '/v1/webhooks/gitlab', b'{}', hmac_headers('fake-gitlab-key', b'{}'))
        self.assertEqual(missing[0], 400)
        # Quarantine answers 202 with result quarantined, which DeadLetterResult does not describe
        # yet (requested from the contract owner); only its status is checked here.
        status, quarantined = self.webhook('gitlab', dict(deployment, version='v3'))
        self.assertEqual((status, quarantined['result']), (202, 'quarantined'))


if __name__ == '__main__':
    unittest.main()
