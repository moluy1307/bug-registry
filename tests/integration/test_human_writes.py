"""Human writes: Idempotency-Key, server-assigned order, and the 409 codes of the contract."""
import json
import time
import unittest
import uuid

from registry import Registry
from security import Principal
from server import make_server
from tests.integration.test_registry import DSN
from tests.unit.test_security import Verifier
from tests.support import free_port, http, serve


class ChannelMembership:
    """Allows every bug except those bound to a channel in hidden."""
    metrics = staticmethod(lambda *args: None)

    def __init__(self): self.hidden = set()
    def any_member(self, actor, channels): return 'deny' if set(channels) & self.hidden else 'allow'


class HumanWriteTests(unittest.TestCase):
    def setUp(self):
        self.project = uuid.uuid4().hex
        self.store = Registry(DSN, 'a', self.project)
        self.membership = ChannelMembership()
        base, stop = serve(make_server(DSN, Verifier(Principal('a', self.project, 'alice')), port=free_port(), membership=self.membership))
        self.addCleanup(stop)
        self.prefix = base + '/v1/tenants/a/projects/' + self.project

    def post(self, path, data, key='key-1'):
        headers = {'Idempotency-Key': key} if key is not None else {}
        return http(self.prefix + path, json.dumps(data).encode(), headers)

    def observe(self, bug, data, key='key-1'):
        return self.post('/bugs/%s/axes' % bug, data, key)

    def test_observation_needs_an_idempotency_key_and_replays_by_key_and_body(self):
        bug = self.store.occurrence('s', 'k', 'sig')['bug_id']
        body = {'axis': 'investigation', 'state': 'investigating', 'details': {'note': 'looking'}}
        self.assertEqual(self.observe(bug, body, key=None)[0], 400)
        self.assertEqual(self.observe(bug, body, key='x' * 129)[0], 400)
        self.assertEqual(self.observe(bug, body), (200, {'result': 'applied'}))
        self.assertEqual(self.observe(bug, body), (200, {'result': 'duplicate'}))
        self.assertEqual(self.observe(bug, dict(body, state='blocked')), (409, {'code': 'idempotency_conflict'}))
        self.assertEqual([a['state'] for a in self.store.axes(bug)], ['investigating'])

    def test_order_comes_from_the_server_not_the_client_time(self):
        bug = self.store.occurrence('s', 'k', 'sig')['bug_id']
        self.assertEqual(self.observe(bug, {'axis': 'reproduction', 'state': 'reproduced', 'details': {}, 'client_observed_at': 9e9}, 'k1')[1], {'result': 'applied'})
        self.assertEqual(self.observe(bug, {'axis': 'reproduction', 'state': 'not_reproducible', 'details': {}, 'client_observed_at': 1}, 'k2')[1], {'result': 'applied'})
        axis = self.store.axes(bug)[0]
        self.assertEqual((axis['state'], axis['details']['client_observed_at']), ('not_reproducible', 1))
        self.assertLess(abs(axis['observed_at'] - time.time()), 60)

    def test_an_observation_older_than_stored_evidence_is_stale(self):
        bug = self.store.occurrence('s', 'k', 'sig')['bug_id']
        self.store.axis(bug, 'verification', 'verified_fixed', 'operator', time.time() + 200, 0, {})
        self.assertEqual(self.observe(bug, {'axis': 'verification', 'state': 'suspected_regression', 'details': {}})[1], {'result': 'stale'})
        self.assertEqual(self.store.axes(bug)[0]['state'], 'verified_fixed')

    def test_invalid_observations_are_400(self):
        bug = self.store.occurrence('s', 'k', 'sig')['bug_id']
        for i, body in enumerate(({'axis': 'investigation', 'state': 'merged', 'details': {}},
                                  {'axis': 'reproduction', 'state': 'failed', 'details': {}},
                                  {'axis': 'investigation', 'state': 'new'},
                                  {'axis': 'investigation', 'state': 'new', 'details': {}, 'client_observed_at': 'now'})):
            with self.subTest(body=body):
                self.assertEqual(self.observe(bug, body, 'k%d' % i)[0], 400)
        self.assertEqual(self.store.axes(bug), [])

    def decision(self, occurrence, bug, decision='confirm', reason='same stack', key='key-1'):
        return self.post('/decisions', {'occurrence_id': occurrence, 'bug_id': bug, 'decision': decision, 'evidence': {'reason': reason}}, key)

    def test_decision_needs_a_key_and_replays_by_key_and_body(self):
        a = self.store.occurrence('s', 'a', 'sig'); b = self.store.occurrence('s', 'b', 'sig')
        self.assertEqual(self.decision(b['occurrence_id'], a['bug_id'], key=None)[0], 400)
        self.assertEqual(self.decision(b['occurrence_id'], a['bug_id']), (200, {'result': 'applied'}))
        self.assertEqual(self.decision(b['occurrence_id'], a['bug_id']), (200, {'result': 'duplicate'}))
        self.assertEqual(self.decision(b['occurrence_id'], a['bug_id'], reason='other words'), (409, {'code': 'idempotency_conflict', 'existing_decision': None}))

    def test_a_second_decision_on_a_confirmed_occurrence_is_already_decided(self):
        a = self.store.occurrence('s', 'a', 'sig'); b = self.store.occurrence('s', 'b', 'sig')
        self.decision(b['occurrence_id'], a['bug_id'])
        status, body = self.decision(b['occurrence_id'], a['bug_id'], decision='reject', reason='changed my mind', key='key-2')
        self.assertEqual(status, 409)
        self.assertEqual(body, {'code': 'already_decided', 'existing_decision': {
            'occurrence_id': b['occurrence_id'], 'bug_id': a['bug_id'], 'decision': 'confirm', 'evidence': {'reason': 'same stack'}, 'actor': 'alice'}})

    def test_a_rejected_candidate_is_already_decided(self):
        a = self.store.occurrence('s', 'a', 'sig'); b = self.store.occurrence('s', 'b', 'sig')
        self.decision(b['occurrence_id'], a['bug_id'], decision='reject', reason='other cause')
        status, body = self.decision(b['occurrence_id'], a['bug_id'], key='key-2')
        self.assertEqual((status, body['code'], body['existing_decision']['decision']), (409, 'already_decided', 'reject'))

    def test_a_decision_on_an_unreadable_bug_is_not_revealed(self):
        a = self.store.occurrence('s', 'a', 'sig'); b = self.store.occurrence('s', 'b', 'sig'); c = self.store.occurrence('s', 'c', 'sig')
        hidden = 'hidden-' + uuid.uuid4().hex
        self.store.bind_channel(hidden)
        self.store.bind_message('alert-h', hidden, 'evt-h', a['bug_id'], time.time())
        self.decision(c['occurrence_id'], a['bug_id'])
        self.membership.hidden.add(hidden)
        # A confirmation moves the occurrence to a, which the caller can no longer read: the
        # answer is the same 404 as a missing occurrence, not a 409 naming the decision.
        self.assertEqual(self.decision(c['occurrence_id'], b['bug_id'], key='key-2'), (404, {'error': 'not_found'}))

    def test_decision_body_must_follow_the_schema(self):
        a = self.store.occurrence('s', 'a', 'sig'); b = self.store.occurrence('s', 'b', 'sig')
        for i, body in enumerate(({'occurrence_id': b['occurrence_id'], 'bug_id': a['bug_id'], 'decision': 'merge', 'evidence': {'reason': 'x'}},
                                  {'occurrence_id': b['occurrence_id'], 'bug_id': a['bug_id'], 'decision': 'confirm', 'evidence': {'reason': ' '}},
                                  {'occurrence_id': b['occurrence_id'], 'bug_id': a['bug_id'], 'decision': 'confirm', 'evidence': {'reason': 'x'}, 'actor': 'mallory'},
                                  {'occurrence_id': 'nope', 'bug_id': a['bug_id'], 'decision': 'confirm', 'evidence': {'reason': 'x'}})):
            with self.subTest(body=body):
                self.assertEqual(self.post('/decisions', body, 'k%d' % i)[0], 400)
        self.assertEqual(self.decision(b['occurrence_id'], str(uuid.uuid4()))[0], 404)


if __name__ == '__main__':
    unittest.main()
