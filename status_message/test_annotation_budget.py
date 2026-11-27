"""Annotation deadline and safe retries after an ambiguous timeout."""
import os
import threading
import time
import unittest
from unittest.mock import patch

from api.alert_annotation import annotate

PAYLOAD = {'backlog': [{'message': {'gl2_message_id': 'fixture-1',
                                    'message': 'fixture failure',
                                    'timestamp': '2024-01-01T00:00:00Z'}}]}


class FakeConnection:
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def execute(self, query, args=None):
        if 'WITH RECURSIVE' in query:
            self.row = {'id':'fixture-bug', 'bug_number': 1}
        elif 'count(*)' in query:
            self.row = {'n': 0}
        else:
            self.row = None
        return self
    def fetchone(self): return self.row
    def fetchall(self): return []


class FakeRegistry:
    tenant_id = 'fixture-tenant'
    project_id = 'fixture-project'
    def __init__(self, delay=0): self.delay, self.calls = delay, 0
    def connect(self): return FakeConnection()
    def occurrence(self, *args, **kwargs):
        self.calls += 1
        time.sleep(self.delay)
        return {'bug_id':'fixture-bug', 'occurrence_id':'fixture-occurrence', 'candidates': []}


class AnnotationBudgetTests(unittest.TestCase):
    def test_healthy_database_slower_than_old_200ms_is_not_reported_unavailable(self):
        registry = FakeRegistry(delay=.3)
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('REGISTRY_ANNOTATION_TIMEOUT_SECONDS', None)
            status, result = annotate(registry, PAYLOAD)
        self.assertEqual(status, 200)
        self.assertTrue(result['line'].startswith('**BUG-1**'))

    def test_timeout_can_be_retried_after_late_commit(self):
        started, release, committed = threading.Event(), threading.Event(), threading.Event()
        class Slow(FakeRegistry):
            def occurrence(self, *args, **kwargs):
                self.calls += 1
                if self.calls == 1:
                    started.set()
                    if not release.wait(3): raise RuntimeError('test timeout')
                    committed.set()
                return {'bug_id':'fixture-bug', 'occurrence_id':'fixture-occurrence', 'candidates': []}
        registry = Slow()
        try:
            with patch.dict(os.environ, {'REGISTRY_ANNOTATION_TIMEOUT_SECONDS':'0.25'}):
                status, _ = annotate(registry, PAYLOAD)
            self.assertTrue(started.is_set())
            self.assertEqual(status, 503)
        finally:
            release.set()
        self.assertTrue(committed.wait(3))
        self.assertEqual(annotate(registry, PAYLOAD)[0], 200)
        self.assertEqual(registry.calls, 2)

    def test_invalid_timeout_fails_closed(self):
        with patch.dict(os.environ, {'REGISTRY_ANNOTATION_TIMEOUT_SECONDS':'invalid'}):
            self.assertEqual(annotate(FakeRegistry(), PAYLOAD)[0], 503)

    def test_stalled_database_preflight_fails_fast_without_late_occurrence(self):
        entered, release, finished = threading.Event(), threading.Event(), threading.Event()
        class Stalled(FakeRegistry):
            def connect(self):
                class Connection(FakeConnection):
                    def __enter__(self):
                        entered.set()
                        try:
                            if not release.wait(3): raise RuntimeError('test timeout')
                        finally:
                            finished.set()
                        return self
                return Connection()
        registry = Stalled()
        try:
            start = time.monotonic()
            status, _ = annotate(registry, PAYLOAD)
            self.assertEqual(status, 503)
            self.assertLess(time.monotonic()-start,.3)
            self.assertTrue(entered.is_set())
        finally:
            release.set()
        self.assertTrue(finished.wait(3))
        time.sleep(.05)
        self.assertEqual(registry.calls, 0)


if __name__ == '__main__': unittest.main()
