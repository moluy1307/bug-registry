import json
import os
import time
import unittest
import uuid
from datetime import datetime, timezone
from unittest.mock import patch

import adapter_archon
import inbox
from api.ingest_processor import NotWired, processor
from registry import Registry
from server import make_server
from tests.support import hmac_headers, http, serve

DSN = os.environ.get('REGISTRY_DATABASE_URL') or os.environ.get('BRC_E2E_DATABASE_URL')


@unittest.skipUnless(DSN, 'local registry database required')
class ArchonInboxTest(unittest.TestCase):
    def test_unknown_dispatch_is_persisted_and_replayed_after_registration(self):
        tenant, project = 'archon-pending', uuid.uuid4().hex
        registry = Registry(DSN, tenant, project)
        bug = registry.occurrence('graylog', 'fixture', 'sig', observed_at=time.time()-10)['bug_id']
        key = 'future-' + uuid.uuid4().hex
        payload = {'tenant_id':tenant, 'project_id':project, 'source':'archon', 'payload':{
            'kind':'archon_event', 'event_id':'pending-event', 'event_time':datetime.now(timezone.utc).isoformat(),
            'data':{'dispatch_key':key, 'run_id':'mock-run', 'status':'failed', 'failure_kind':'timeout', 'sequence':1}}}
        body = json.dumps(payload).encode()
        env = {'REGISTRY_WEBHOOK_ARCHON':'fixture-secret', 'REGISTRY_WEBHOOK_ARCHON_TENANT':tenant,
               'REGISTRY_WEBHOOK_ARCHON_PROJECT':project}
        with patch.dict(os.environ, env):
            base, stop = serve(make_server(DSN, port=0, ingest_processor=processor(DSN)))
            self.addCleanup(stop)
            headers = hmac_headers('fixture-secret', body, **{'X-Delivery-Id':'pending-delivery'})
            code, result = http(base + '/v1/webhooks/archon', body, headers, 'POST')
            self.assertEqual((code, result['processing']), (200, 'pending'))
            with registry.connect() as db:
                receipt = db.execute('SELECT processed_at FROM inbox WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s', (tenant,project,'pending-delivery')).fetchone()
                self.assertIsNotNone(receipt)
                self.assertIsNone(receipt['processed_at'])
            class Unanswered:
                def start(self, key, payload): raise adapter_archon.DispatchUnanswered()
            adapter_archon.dispatch(registry, bug, Unanswered(), key=key)
            self.assertEqual(inbox.replay_pending(DSN, tenant, project, processor(DSN)), 1)
        axis = next(x for x in registry.axes(bug) if x['axis'] == 'execution')
        self.assertEqual(axis['state'], 'failed')

    def test_signed_http_event_is_idempotent_and_rejects_other_scope(self):
        tenant, project = 'archon-http', uuid.uuid4().hex
        registry = Registry(DSN, tenant, project)
        bug = registry.occurrence('graylog', 'fixture', 'sig', observed_at=time.time()-10)['bug_id']
        class MockArchon:
            def start(self, key, payload): return {'run_id': 'mock-run', 'status': 'queued'}
        _, key = adapter_archon.dispatch(registry, bug, MockArchon())
        payload = {'tenant_id':tenant, 'project_id':project, 'source':'archon', 'payload':{
            'kind':'archon_event', 'event_id':'event-http', 'event_time':datetime.now(timezone.utc).isoformat(),
            'data':{'dispatch_key':key, 'run_id':'mock-run', 'status':'failed', 'failure_kind':'timeout',
                    'failure_node':'reproduce-gate', 'reason':'demo timeout', 'sequence':1}}}
        body = json.dumps(payload).encode()
        env = {'REGISTRY_WEBHOOK_ARCHON':'fixture-secret', 'REGISTRY_WEBHOOK_ARCHON_TENANT':tenant,
               'REGISTRY_WEBHOOK_ARCHON_PROJECT':project}
        with patch.dict(os.environ, env):
            base, stop = serve(make_server(DSN, port=0, ingest_processor=processor(DSN)))
            self.addCleanup(stop)
            headers = hmac_headers('fixture-secret', body, **{'X-Delivery-Id':'fixture-delivery'})
            first, result = http(base + '/v1/webhooks/archon', body, headers, 'POST')
            self.assertEqual((first, result['result']), (200, 'processed'))
            second, _ = http(base + '/v1/webhooks/archon', body, headers, 'POST')
            self.assertEqual(second, 200)
            altered = json.dumps({**payload, 'tenant_id':'other-tenant'}).encode()
            forged = hmac_headers('fixture-secret', altered, **{'X-Delivery-Id':'other-delivery'})
            self.assertEqual(http(base + '/v1/webhooks/archon', altered, forged, 'POST')[0], 403)
        axis = next(x for x in registry.axes(bug) if x['axis'] == 'execution')
        self.assertEqual((axis['state'], axis['details']['failure_node']), ('failed', 'reproduce-gate'))

    def test_scoped_known_dispatch_updates_run_and_preserves_failure_evidence(self):
        tenant, project = 'archon-test', uuid.uuid4().hex
        registry = Registry(DSN, tenant, project)
        bug = registry.occurrence('graylog', 'fixture', 'sig', observed_at=time.time()-10)['bug_id']
        class MockArchon:
            def start(self, key, payload):
                return {'run_id': 'mock-run', 'status': 'queued'}
        _, key = adapter_archon.dispatch(registry, bug, MockArchon())
        event = {'tenant_id': tenant, 'project_id': project, 'source': 'archon', 'payload': {
            'kind': 'archon_event', 'event_id': 'event-1', 'event_time': datetime.now(timezone.utc).isoformat(),
            'data': {'dispatch_key': key, 'run_id': 'mock-run', 'status': 'failed', 'failure_kind': 'timeout',
                     'failure_node': 'reproduce-gate', 'reason': 'demo timeout', 'sequence': 1}}}
        apply = processor(DSN)
        result = apply(None, (tenant, project), 'archon', json.dumps(event).encode())
        self.assertEqual(result['result'], 'processed')
        axis = next(x for x in registry.axes(bug) if x['axis'] == 'execution')
        self.assertEqual(axis['state'], 'failed')
        self.assertEqual(axis['details']['failure_node'], 'reproduce-gate')
        self.assertEqual(axis['details']['reason'], 'demo timeout')
        self.assertEqual(apply(None, (tenant, project), 'archon', json.dumps(event).encode())['outcome'], 'stale')
        bad = json.loads(json.dumps(event))
        bad['payload']['data'].update(run_id='different-run', sequence=2)
        self.assertEqual(apply(None, (tenant, project), 'archon', json.dumps(bad).encode())['result'], 'dead_letter')
        bad['payload']['data'].update(run_id='mock-run', sequence=-1)
        self.assertEqual(apply(None, (tenant, project), 'archon', json.dumps(bad).encode())['result'], 'dead_letter')
        with self.assertRaises(NotWired):
            apply(None, ('other-tenant', project), 'archon', json.dumps({**event, 'tenant_id':'other-tenant'}).encode())
