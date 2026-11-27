"""Contract webhook inbox: signed Delivery envelope, semantic identity, quarantine and dead letters."""
import datetime
import hashlib
import json
import os
import time
import unittest
import uuid

import psycopg

import inbox
from tests.integration.test_registry import DSN
from tests.support import hmac_headers


def iso(seconds):
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).isoformat().replace('+00:00', 'Z')


class ContractInboxTests(unittest.TestCase):
    def setUp(self):
        self.tenant, self.project = 't-' + uuid.uuid4().hex[:6], 'p-' + uuid.uuid4().hex
        for source in inbox.CONTRACT_SOURCES:
            prefix = 'REGISTRY_WEBHOOK_' + source.upper()
            for name, value in ((prefix, 'fake-%s-key' % source), (prefix + '_TENANT', self.tenant), (prefix + '_PROJECT', self.project)):
                self.addCleanup(os.environ.__setitem__, name, os.environ[name]) if name in os.environ else self.addCleanup(os.environ.pop, name, None)
                os.environ[name] = value
        saved = os.environ.pop('RETENTION_SEMANTIC_IDENTITY_DAYS', None)
        if saved is not None: self.addCleanup(os.environ.__setitem__, 'RETENTION_SEMANTIC_IDENTITY_DAYS', saved)
        self.addCleanup(os.environ.pop, 'RETENTION_SEMANTIC_IDENTITY_DAYS', None)
        self.now = time.time()

    def envelope(self, source, payload, **override):
        return json.dumps(dict({'tenant_id': self.tenant, 'project_id': self.project, 'source': source, 'payload': payload}, **override)).encode()

    def send(self, source, payload=None, delivery=None, body=None, process=None, secret=None):
        body = self.envelope(source, payload) if body is None else body
        headers = hmac_headers(secret or 'fake-%s-key' % source, body)
        return inbox.accept(DSN, source, delivery or uuid.uuid4().hex, headers['X-Timestamp'], body, headers['X-Signature'], process)

    def deployment(self, event_time, deployment_id='41', native_status='success', **extra):
        return dict({'kind': 'deployment', 'gitlab_project_id': 'g', 'deployment_id': deployment_id, 'environment': 'prod', 'version': 'v1',
                     'commit': 'abc', 'event_time': iso(event_time), 'state': 'deployed' if native_status == 'success' else 'unknown',
                     'native_status': native_status}, **extra)

    def alert(self, event_id='alert-1', event_time=None, **extra):
        return dict({'kind': 'alert', 'event_id': event_id, 'event_time': iso(event_time or self.now - 60), 'replay_info': {'query': 'level:ERROR'}}, **extra)

    def rows(self):
        with psycopg.connect(DSN) as db:
            return db.execute('SELECT delivery_id,status,reason,receipt_id,processed_at IS NOT NULL FROM inbox WHERE tenant_id=%s AND project_id=%s ORDER BY received_at,delivery_id',
                              (self.tenant, self.project)).fetchall()

    def identities(self):
        with psycopg.connect(DSN) as db:
            return db.execute('SELECT kind,identity_hash,receipt_id,content_hash,retain_until FROM inbox_identities WHERE tenant_id=%s AND project_id=%s ORDER BY received_at',
                              (self.tenant, self.project)).fetchall()

    def test_new_delivery_gets_a_receipt_and_a_reused_delivery_id_replays_it(self):
        status, first = self.send('n8n', self.alert(), delivery='d-1')
        self.assertEqual(status, 200)
        self.assertEqual((first['result'], first['processing']), ('processed', 'pending'))
        self.assertTrue(first['receipt_id'].startswith('r_'))
        self.assertEqual(self.send('n8n', self.alert(), delivery='d-1'), (200, first))
        self.assertEqual(len(self.rows()), 1)

    def test_changed_body_under_one_delivery_id_is_a_conflict(self):
        self.send('n8n', self.alert(), delivery='d-1')
        with self.assertRaises(inbox.DeliveryConflict):
            self.send('n8n', self.alert(replay_info={'query': 'other'}), delivery='d-1')
        self.assertEqual(len(self.rows()), 1)

    def test_identity_follows_the_runbook_array(self):
        self.send('n8n', self.alert('alert-9'))
        expected = hashlib.sha256(json.dumps(['n8n', 'alert', 'alert-9'], separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
        self.assertEqual(self.identities()[0][1], expected)

    def test_same_identity_and_content_under_a_new_delivery_is_a_duplicate_of_the_first_receipt(self):
        _, first = self.send('n8n', self.alert(), delivery='d-1')
        status, again = self.send('n8n', self.alert(), delivery='d-2')
        self.assertEqual((status, again), (200, {'result': 'duplicate', 'receipt_id': first['receipt_id']}))
        self.assertEqual([r[1] for r in self.rows()], ['processed', 'duplicate'])
        self.assertEqual(len(self.identities()), 1)

    def test_a_rewritten_deployment_event_time_is_quarantined_and_the_identity_kept(self):
        _, first = self.send('gitlab', self.deployment(self.now - 600), delivery='d-1')
        before = self.identities()
        status, result = self.send('gitlab', self.deployment(self.now - 500), delivery='d-2')
        self.assertEqual(status, 202)
        self.assertEqual((result['result'], result['reason'], result['existing_receipt_id']), ('quarantined', 'semantic_conflict', first['receipt_id']))
        self.assertEqual(self.identities(), before)
        self.assertEqual(self.rows()[-1][1:3], ('quarantined', 'semantic_conflict'))
        # A later identical delivery of the quarantined body still meets the conflict, it never resolves it.
        self.assertEqual(self.send('gitlab', self.deployment(self.now - 500), delivery='d-3')[1]['result'], 'quarantined')

    def test_distinct_native_statuses_of_one_deployment_are_distinct_identities(self):
        self.assertEqual(self.send('gitlab', self.deployment(self.now - 600, native_status='running'))[1]['result'], 'processed')
        self.assertEqual(self.send('gitlab', self.deployment(self.now - 500, native_status='failed'))[1]['result'], 'processed')
        self.assertEqual(len(self.identities()), 2)

    def test_merged_re_emitted_later_is_quarantined_but_repeated_opened_transitions_are_not(self):
        mr = {'kind': 'merge_request', 'gitlab_project_id': 'g', 'mr_id': '7'}
        merged = dict(mr, state='merged', merge_commit='m1', event_time=iso(self.now - 300))
        self.assertEqual(self.send('gitlab', merged)[1]['result'], 'processed')
        self.assertEqual(self.send('gitlab', dict(merged, event_time=iso(self.now - 100)))[1]['result'], 'quarantined')
        for at in (self.now - 900, self.now - 800):
            self.assertEqual(self.send('gitlab', dict(mr, state='opened', event_time=iso(at)))[1]['result'], 'processed')
        # Other content at the same opened event_time is still a conflict.
        self.assertEqual(self.send('gitlab', dict(mr, state='opened', event_time=iso(self.now - 900), url='https://gitlab.invalid/g/-/merge_requests/7'))[1]['result'], 'quarantined')

    def test_signed_scope_and_source_must_match_the_secret(self):
        for body in (self.envelope('gitlab', self.deployment(self.now - 60), tenant_id='other'),
                     self.envelope('gitlab', self.deployment(self.now - 60), project_id='other'),
                     self.envelope('n8n', self.deployment(self.now - 60))):
            with self.subTest(body=body):
                with self.assertRaises(PermissionError):
                    self.send('gitlab', body=body)
        with self.assertRaises(PermissionError):
            self.send('gitlab', self.deployment(self.now - 60), secret='not-the-key')
        self.assertEqual(self.rows(), [])

    def test_authenticated_unprocessable_deliveries_are_dead_lettered(self):
        cases = [b'not json', b'[]', json.dumps({'payload': self.alert()}).encode(),
                 self.envelope('gitlab', self.alert()),
                 self.envelope('gitlab', self.deployment(self.now - 60, superseded_by='8')),
                 self.envelope('gitlab', dict(self.deployment(self.now - 60), state='deployed', native_status='failed')),
                 self.envelope('gitlab', {'kind': 'merge_request', 'gitlab_project_id': 'g', 'mr_id': '1', 'state': 'merged', 'event_time': iso(self.now)}),
                 self.envelope('gitlab', dict(self.deployment(self.now - 60), event_time='yesterday')),
                 self.envelope('n8n', dict(self.alert(), event_time='2026-11-22T10:00:00'))]
        for body in cases:
            with self.subTest(body=body):
                status, result = self.send('gitlab' if b'"n8n"' not in body else 'n8n', body=body)
                self.assertEqual(status, 202)
                self.assertEqual(set(result), {'result', 'receipt_id', 'reason'})
                self.assertEqual((result['result'], result['reason']), ('dead_letter', 'unprocessable'))
        self.assertEqual({r[1] for r in self.rows()}, {'dead_letter'})
        self.assertEqual(len(self.rows()), len(cases))
        self.assertEqual(self.identities(), [])

    def test_a_future_event_time_is_dead_lettered_with_its_delta(self):
        status, result = self.send('gitlab', self.deployment(self.now + 3600))
        self.assertEqual((status, result['reason']), (202, 'event_time_in_future'))
        self.assertAlmostEqual(result['event_time_delta_s'], 3600, delta=30)
        self.assertEqual(self.identities(), [])
        self.assertEqual(self.send('gitlab', self.deployment(self.now - 60))[1]['result'], 'processed')

    def test_retention_window_applies_only_when_set(self):
        old = self.deployment(self.now - 3 * 86400)
        self.assertEqual(self.send('gitlab', old)[1]['result'], 'processed')
        self.assertIsNone(self.identities()[0][4])
        os.environ['RETENTION_SEMANTIC_IDENTITY_DAYS'] = '1'
        status, result = self.send('gitlab', self.deployment(self.now - 3 * 86400, deployment_id='42'))
        self.assertEqual((status, result['reason']), (202, 'event_outside_retention_window'))
        self.assertAlmostEqual(result['event_time_delta_s'], -3 * 86400, delta=30)
        self.send('gitlab', self.deployment(self.now - 60, deployment_id='43'))
        self.assertAlmostEqual(self.identities()[-1][4], time.time() + 86400, delta=60)

    def test_a_processor_runs_inside_the_inbox_transaction(self):
        def effect(db, scope, source, body):
            db.execute("INSERT INTO bugs (tenant_id,project_id,id,signature) VALUES (%s,%s,%s,'from-inbox')", (*scope, uuid.uuid4()))
            return {'result': 'processed'}
        def dies(db, scope, source, body):
            effect(db, scope, source, body)
            raise RuntimeError('died before commit')
        with self.assertRaises(RuntimeError):
            self.send('n8n', self.alert(), delivery='d-1', process=dies)
        self.assertEqual((self.rows(), self.identities()), ([], []))
        status, result = self.send('n8n', self.alert(), delivery='d-1', process=effect)
        self.assertEqual((status, result['processing']), (200, 'done'))
        with psycopg.connect(DSN) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM bugs WHERE tenant_id=%s AND project_id=%s AND signature='from-inbox'", (self.tenant, self.project)).fetchone()[0], 1)
        self.assertTrue(self.rows()[0][4])

    def test_a_processor_dead_letter_keeps_no_identity(self):
        status, result = self.send('n8n', self.alert(), process=lambda *args: {'result': 'dead_letter', 'reason': 'deployment changed'})
        self.assertEqual((status, result['result'], result['reason']), (202, 'dead_letter', 'unprocessable'))
        self.assertEqual(self.identities(), [])

    def test_replay_pending_finishes_a_receipt_and_keeps_its_response(self):
        _, first = self.send('n8n', self.alert(), delivery='d-1')
        self.assertEqual(inbox.replay_pending(DSN, self.tenant, self.project, lambda *args: {'result': 'processed', 'applied': []}), 1)
        self.assertEqual(self.send('n8n', self.alert(), delivery='d-1'), (200, dict(first, processing='done')))
        _, second = self.send('n8n', self.alert('alert-2'), delivery='d-2')
        self.assertEqual(inbox.replay_pending(DSN, self.tenant, self.project, lambda *args: {'result': 'dead_letter', 'reason': 'unprocessable'}), 1)
        self.assertEqual(self.send('n8n', self.alert('alert-2'), delivery='d-2'),
                         (202, {'result': 'dead_letter', 'receipt_id': second['receipt_id'], 'reason': 'unprocessable'}))
        self.assertEqual(len(self.identities()), 1)


if __name__ == '__main__':
    unittest.main()
