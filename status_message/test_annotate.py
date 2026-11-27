import time
import unittest
import socket
import os
import uuid
import threading
from unittest.mock import patch
from datetime import datetime, timezone

from api.alert_annotation import annotate
from registry import Registry, OccurrenceRejected
from ingest.graylog import ingest, StubClient

MESSAGE = {'gl2_message_id': 'test-message', 'message': 'failure', 'timestamp': '2024-01-01T00:00:00Z'}
PAYLOAD = {'backlog': [{'message': MESSAGE}]}


class RegistryStub:
    tenant_id = 'test'
    project_id = 'test'
    def connect(self):
        class Connection:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def execute(self, *args): return self
            def fetchone(self): return {'bug_number': 1}
        return Connection()
    def occurrence(self, source, key, signature, **kwargs):
        return {'bug_id': 'test-bug', 'occurrence_id': 'test-occurrence'}
    def should_run_ai(self, occurrence_id):
        return True, 'no confirmed duplicate'


class AnnotationTest(unittest.TestCase):
    def test_groups_render_status_count_and_truncate(self):
        for count in (1, 3, 5):
            registry = Registry(os.environ['REGISTRY_DATABASE_URL'], 'test', uuid.uuid4().hex)
            messages = [{'message': {**MESSAGE, 'gl2_message_id': 'msg-%s' % i, 'message': chr(65+i)}} for i in range(count)]
            status, body = annotate(registry, {'backlog': messages})
            self.assertEqual(status, 200)
            lines = body['line'].splitlines()
            self.assertEqual(len(lines), min(count, 3) + (count > 3))
            self.assertTrue(all(' \u00b7 unknown \u00b7 0 l\u1ea7n' in line for line in lines[:3]))
            if count > 3: self.assertEqual(lines[-1], '+2 more')

    def test_unavailable_database_returns_503(self):
        class Down(RegistryStub):
            def occurrence(self, *args, **kwargs):
                raise OSError('unavailable')
        start = time.monotonic()
        status, _ = annotate(Down(), PAYLOAD)
        self.assertEqual(status, 503)
        self.assertLess(time.monotonic() - start, .3)

    def test_empty_or_malformed_backlog_returns_400(self):
        self.assertEqual(annotate(RegistryStub(), {'backlog': [{}, {}]})[0], 400)

    def test_replay_after_timeout_and_late_commit_keeps_one_occurrence(self):
        registry = Registry(os.environ['REGISTRY_DATABASE_URL'], 'test', uuid.uuid4().hex)
        started, release, committed = threading.Event(), threading.Event(), threading.Event()
        original = registry.occurrence
        def delayed(*args, **kwargs):
            started.set()
            if not release.wait(3):
                raise RuntimeError('test timed out')
            result = original(*args, **kwargs)
            committed.set()
            return result
        registry.occurrence = delayed
        try:
            with patch.dict(os.environ, {'REGISTRY_ANNOTATION_TIMEOUT_SECONDS':'0.25'}):
                status, _ = annotate(registry, PAYLOAD, environment='test-env')
            self.assertTrue(started.is_set())
            self.assertEqual(status, 503)
        finally:
            release.set()
        self.assertTrue(committed.wait(5))
        registry.occurrence = original
        self.assertEqual(annotate(registry, PAYLOAD, environment='test-env')[0], 200)
        with registry.connect() as db:
            count = db.execute("SELECT count(*) AS n FROM occurrences WHERE tenant_id=%s AND project_id=%s AND source='graylog_alert'", ('test', registry.project_id)).fetchone()['n']
        self.assertEqual(count, 1)

    def test_refused_local_database_returns_503_promptly(self):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
            registry = Registry(f'postgresql://registry:fixture@127.0.0.1:{port}/registry', 'test', 'test')
            start = time.monotonic()
            status, _ = annotate(registry, PAYLOAD)
            self.assertEqual(status, 503)
            self.assertLess(time.monotonic() - start, .3)

    def test_invalid_timestamp_and_occurrence_rejection(self):
        for timestamp in (None, 'invalid', '2024-01-01T00:00:00'):
            payload = {'backlog': [{'message': {**MESSAGE, 'timestamp': timestamp}}]}
            self.assertEqual(annotate(RegistryStub(), payload)[0], 400)
        class Rejected(RegistryStub):
            def occurrence(self, *args, **kwargs):
                raise OccurrenceRejected('changed')
        self.assertEqual(annotate(Rejected(), PAYLOAD)[0], 409)

    def test_annotation_and_replay_in_either_order(self):
        replay = {'event': {'id': 'test-event', 'replay_info': {'streams': ['test-stream'],
                  'timerange_start': '2023-12-31T23:59:00Z', 'timerange_end': '2024-01-01T00:01:00Z'}}}
        for annotation_first in (True, False):
            with self.subTest(annotation_first=annotation_first):
                registry = Registry(os.environ['REGISTRY_DATABASE_URL'], 'test', uuid.uuid4().hex)
                def annotation():
                    status, result = annotate(registry, PAYLOAD, environment='test-env')
                    self.assertEqual(status, 200)
                    return result
                def replay_ingest():
                    result = ingest(replay, StubClient([{'message': MESSAGE}]), registry, environment='test-env')
                    self.assertEqual(len(result), 1)
                    self.assertNotIn('registry_error', result[0])
                    return result[0]['registry_result']
                first, second = (annotation(), replay_ingest()) if annotation_first else (replay_ingest(), annotation())
                with registry.connect() as db:
                    rows = db.execute('SELECT source, observed_at, environment FROM occurrences WHERE tenant_id=%s AND project_id=%s ORDER BY received_at, id', ('test', registry.project_id)).fetchall()
                    candidates = db.execute('SELECT count(*) AS n FROM candidates WHERE tenant_id=%s AND project_id=%s', ('test', registry.project_id)).fetchone()['n']
                self.assertNotEqual(first['bug_id'], second['bug_id'])
                self.assertEqual(candidates, 1)
                self.assertEqual([row['source'] for row in rows], ['graylog_alert', 'graylog'] if annotation_first else ['graylog', 'graylog_alert'])
                self.assertTrue(rows)
                for row in rows:
                    self.assertEqual(row['observed_at'], datetime(2024, 1, 1, tzinfo=timezone.utc).timestamp())
                    self.assertEqual(row['environment'], 'test-env')
