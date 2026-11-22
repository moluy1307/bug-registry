import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

CORE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(CORE / "api"))
from graylog_sweep import Sweep

class GraylogSweepTest(unittest.TestCase):
    def test_restart_keeps_watermark(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "watermark.sqlite")
            seen = []
            class Registry:
                def occurrence(self, source, key, signature, **kwargs):
                    seen.append((source, key))
            class Search:
                def search(self, replay, offset):
                    return {"messages": [{"message": {"timestamp":"2026-01-01T00:00:10Z", "gl2_message_id":"one", "message":"error"}}], "total_results":1}
            clock = datetime(2026, 1, 1, 0, 10, tzinfo=timezone.utc)
            sweep = Sweep(path, "tenant", "project", "stream", "2026-01-01T00:00:00+00:00", Search(), Registry(), settle_seconds=0)
            self.assertEqual(sweep.run_once(clock), "ok")
            self.assertEqual(sweep.watermark(), "2026-01-01T00:05:00+00:00")
            restarted = Sweep(path, "tenant", "project", "stream", "2026-01-01T00:00:00+00:00", Search(), Registry(), settle_seconds=0)
            self.assertEqual(restarted.watermark(), sweep.watermark())
            self.assertEqual(restarted.run_once(clock), "window_open")
            self.assertEqual(seen, [("graylog", "one")])

    def test_failed_search_keeps_watermark(self):
        with tempfile.TemporaryDirectory() as tmp:
            class Search:
                def search(self, replay, offset): raise OSError("unavailable")
            sweep = Sweep(os.path.join(tmp, "db"), "t", "p", "s", "2026-01-01T00:00:00+00:00", Search(), object())
            self.assertEqual(sweep.run_once(datetime(2026, 1, 1, 1, tzinfo=timezone.utc)), "search_error")
            self.assertEqual(sweep.watermark(), "2026-01-01T00:00:00+00:00")
            self.assertEqual(sweep.outcomes["search_error"], 1)

    def test_every_adapter_failure_keeps_watermark(self):
        from unittest.mock import patch
        from graylog_sweep import REASONS
        for reason in REASONS:
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as tmp:
                sweep = Sweep(os.path.join(tmp, 'db'), 't', 'p', 's', '2026-01-01T00:00:00+00:00', object(), object())
                def fail(*args, **kwargs):
                    kwargs['failures'].append({'reason': reason})
                    raise ValueError(reason)
                with patch('graylog_sweep.graylog.ingest', side_effect=fail):
                    self.assertEqual(sweep.run_once(), 'dead_letter' if reason in ('window_truncated', 'invalid_bounds', 'chain_exceeds_lookback') else reason)
                self.assertEqual(sweep.watermark(), '2026-01-01T00:05:00+00:00' if reason in ('window_truncated', 'invalid_bounds', 'chain_exceeds_lookback') else '2026-01-01T00:00:00+00:00')
                self.assertEqual(sweep.outcomes[reason], 1)

class JobsHooksTest(unittest.TestCase):
    def test_sweep_and_reconcile_hooks_run_and_report_metrics(self):
        from unittest.mock import patch
        import jobs
        calls = []
        class SweepStub:
            outcomes = {"search_error": 2}
            metrics = {"groups_capped": 3}
            def run_once(self): calls.append("sweep"); return "window_open"
        runner = jobs.Jobs('dsn', 't', 'p', env={}, sweep=SweepStub(), reconcile=lambda: calls.append("reconcile"))
        with patch.object(jobs.retention, 'purge', return_value={}):
            runner.run_once()
        self.assertEqual(calls, ["sweep", "reconcile"])
        self.assertIn('registry_graylog_sweep_outcomes_total{reason="search_error"} 2', runner.metrics())
        self.assertIn('registry_graylog_groups_capped_total 3', runner.metrics())

class SweepRecoveryTest(unittest.TestCase):
    def test_failed_window_is_parked_and_later_window_runs(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            sweep = Sweep(os.path.join(tmp, 'db'), 't', 'p', 's', '2026-01-01T00:00:00+00:00', object(), object(), max_attempts=2)
            def ingest(payload, *args, **kw):
                if payload['event']['replay_info']['timerange_start'].startswith('2026-01-01T00:00'):
                    kw['failures'].append({'reason': 'window_truncated'})
                    raise ValueError('window_truncated')
            with patch('graylog_sweep.graylog.ingest', side_effect=ingest):
                self.assertEqual(sweep.run_once(), 'dead_letter')
                self.assertEqual(sweep.dead_letters(), 1)
                self.assertEqual(sweep.run_once(), 'ok')
                self.assertEqual(sweep.replay_dead_letter(1), 'window_truncated')

    def test_jobs_catches_up_and_records_failure(self):
        from unittest.mock import patch
        import jobs
        with tempfile.TemporaryDirectory() as tmp:
            class Search:
                def search(self, replay, offset): return {'messages': [], 'total_results': 0}
            from datetime import timedelta
            from unittest.mock import patch as mock_patch
            now = datetime.now(timezone.utc)
            initial = (now - timedelta(seconds=1600)).isoformat()
            sweep = Sweep(os.path.join(tmp, 'db'), 't', 'p', 's', initial, Search(), object(), settle_seconds=600)
            runner = jobs.Jobs('dsn', 't', 'p', env={}, sweep=sweep)
            with patch.object(jobs.retention, 'purge', return_value={}):
                self.assertEqual(runner.run_once()['graylog_sweep'], 'ok')
            self.assertEqual(datetime.fromisoformat(sweep.watermark()), datetime.fromisoformat(initial) + timedelta(seconds=900))

class GraylogHttpE2E(unittest.TestCase):
    def test_overlap_restart_and_partial_failure_are_idempotent(self):
        import json
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import harness
        import psycopg
        from registry import Registry
        from graylog_search import GraylogSearch
        rows = [{'message': {'timestamp': '2026-01-01T00:04:50Z', 'gl2_message_id': 'first', 'message': 'first error'}},
                {'message': {'timestamp': '2026-01-01T00:04:51Z', 'gl2_message_id': 'second', 'message': 'second error'}}]
        calls = []
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                calls.append((self.path, self.headers.get('Authorization')))
                body = json.dumps({'messages': rows, 'total_results': len(rows)}).encode()
                self.send_response(200); self.end_headers(); self.wfile.write(body)
            def log_message(self, *args): pass
        server = ThreadingHTTPServer(('127.0.0.1', harness.free_port()), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close); self.addCleanup(server.shutdown)
        client = GraylogSearch('http://127.0.0.1:%s' % server.server_port, 'fixture-token')
        dsn = harness.dsn(); tenant, project = harness.scope()
        real = Registry(dsn, tenant, project, inline_containment=False)
        class FailSecond:
            failed = False
            def occurrence(self, source, key, signature, **kw):
                if key == 'second' and not self.failed:
                    self.failed = True
                    raise ValueError('fixture failure')
                return real.occurrence(source, key, signature, **kw)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'state')
            sweep = Sweep(path, tenant, project, 'abc', '2026-01-01T00:00:00+00:00', client, FailSecond(), settle_seconds=0)
            now = datetime(2026, 1, 1, 0, 11, tzinfo=timezone.utc)
            self.assertEqual(sweep.run_once(now), 'registry_error')
            self.assertEqual(sweep.run_once(now), 'ok')
            restarted = Sweep(path, tenant, project, 'abc', '2026-01-01T00:00:00+00:00', client, real, settle_seconds=0)
            self.assertEqual(restarted.run_once(now), 'ok')
            with psycopg.connect(dsn) as db:
                count = db.execute("SELECT count(*) FROM occurrences WHERE tenant_id=%s AND project_id=%s AND source='graylog'", (tenant, project)).fetchone()[0]
            self.assertEqual(count, 2)
            self.assertEqual(len(calls), 3)
            self.assertTrue(all(auth.startswith('Basic ') for _, auth in calls))
            self.assertTrue(all('fixture-token' not in path for path, _ in calls))

class SweepMonitoringTest(unittest.TestCase):
    def test_age_and_job_failure_metrics(self):
        from unittest.mock import patch
        import jobs
        with tempfile.TemporaryDirectory() as tmp:
            class Broken:
                def search(self, *args): raise OSError('offline')
            sweep = Sweep(os.path.join(tmp, 'state'), 't', 'p', 'stream', '2026-01-01T00:00:00+00:00', Broken(), object())
            runner = jobs.Jobs('dsn', 't', 'p', env={}, sweep=sweep)
            with patch.object(jobs.retention, 'purge', return_value={}): runner.run_once()
            metrics = runner.metrics()
            age = next(float(line.split()[-1]) for line in metrics.splitlines() if line.startswith('registry_graylog_sweep_watermark_age_seconds{stream="stream"}'))
            self.assertGreater(age, 1800)
            self.assertIn('registry_job_runs_total{job="graylog_sweep",outcome="failed"} 1', metrics)
            self.assertIn('# TYPE registry_graylog_search_errors_total counter', metrics)

    def test_partial_configuration_is_rejected(self):
        import jobs
        with self.assertRaises(ValueError): jobs.sweeps_from_env({'REGISTRY_GRAYLOG_URL': 'https://example.invalid'})

class SweepExclusivityTest(unittest.TestCase):
    def test_competing_sweep_cannot_search_while_first_holds_lock(self):
        import threading
        entered, release = threading.Event(), threading.Event()
        calls = []
        class Search:
            def search(self, replay, offset):
                calls.append(1); entered.set(); release.wait(5)
                return {'messages': [], 'total_results': 0}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'state')
            first = Sweep(path, 't', 'p', 's', '2026-01-01T00:00:00+00:00', Search(), object())
            second = Sweep(path, 't', 'p', 's', '2026-01-01T00:00:00+00:00', Search(), object())
            now = datetime(2026, 1, 1, 1, tzinfo=timezone.utc)
            thread = threading.Thread(target=first.run_once, args=(now,))
            thread.start()
            try:
                self.assertTrue(entered.wait(5))
                with self.assertRaises(Exception): second.run_once(now)
                self.assertEqual(len(calls), 1)
            finally:
                release.set(); thread.join(10)

class SweepReviewTest(unittest.TestCase):
    def test_settle_defers_and_recovers_late_indexed_message(self):
        from datetime import timedelta
        with tempfile.TemporaryDirectory() as tmp:
            seen = []
            class Search:
                def search(self, replay, offset):
                    return {"messages": [{"message": {"timestamp": "2026-01-01T00:04:00Z", "gl2_message_id": "late", "message": "error"}}], "total_results": 1}
            class Registry:
                def occurrence(self, source, key, signature, **kw): seen.append(key)
            sweep = Sweep(os.path.join(tmp, 'db'), 't', 'p', 's', '2026-01-01T00:00:00+00:00', Search(), Registry(), settle_seconds=600)
            self.assertEqual(sweep.run_once(datetime(2026, 1, 1, 0, 7, tzinfo=timezone.utc)), 'window_open')
            self.assertEqual(seen, [])
            self.assertEqual(sweep.run_once(datetime(2026, 1, 1, 0, 16, tzinfo=timezone.utc)), 'ok')
            self.assertEqual(seen, ['late'])

    def test_replay_with_increased_limit_recovers_parked_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            seen = []
            rows = [{'message': {'timestamp': '2026-01-01T00:04:00Z', 'gl2_message_id': str(i), 'message': 'error'}} for i in range(3)]
            class Search:
                def search(self, replay, offset): return {'messages': rows[offset:], 'total_results': len(rows)}
            class Registry:
                def occurrence(self, source, key, signature, **kw): seen.append(key)
            path = os.path.join(tmp, 'db')
            now = datetime(2026, 1, 1, 1, tzinfo=timezone.utc)
            sweep = Sweep(path, 't', 'p', 's', '2026-01-01T00:00:00+00:00', Search(), Registry(), max_rows=2, settle_seconds=0)
            self.assertEqual(sweep.run_once(now), 'dead_letter')
            replay = Sweep(path, 't', 'p', 's', '2026-01-01T00:00:00+00:00', Search(), Registry(), max_rows=4, settle_seconds=0)
            self.assertEqual(replay.replay_dead_letter(1, now), 'ok')
            self.assertCountEqual(seen, ['0', '1', '2'])
            self.assertEqual(replay.dead_letters(), 0)

    def test_explicit_disable_and_metric_family_grouping(self):
        import jobs
        with self.assertRaises(ValueError): jobs.sweeps_from_env({})
        self.assertEqual(jobs.sweeps_from_env({'REGISTRY_GRAYLOG_SWEEP': 'disabled'}), [])
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'db')
            sweeps = [Sweep(path, 't', 'p', stream, '2026-01-01T00:00:00+00:00', object(), object()) for stream in ('a', 'b')]
            metrics = jobs.Jobs('dsn', 't', 'p', env={}, sweep=sweeps).metrics()
            lines = [line.split('{')[0] for line in metrics.splitlines() if line.startswith('registry_graylog_sweep_') and ('watermark_age' in line or 'dead_letters' in line)]
            self.assertEqual(lines, sorted(lines, reverse=True))


class ReviewRegressionTest(unittest.TestCase):
    def test_backend_result_window_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                Sweep(os.path.join(tmp, 'db'), 't', 'p', 's', '2026-01-01T00:00:00Z', object(), object(), max_rows=10001)

    def test_invalid_sweep_mode_is_rejected_even_with_configuration(self):
        import jobs
        from unittest.mock import patch
        env = {'REGISTRY_GRAYLOG_URL': 'http://localhost', 'REGISTRY_GRAYLOG_TOKEN': 'x', 'REGISTRY_GRAYLOG_STREAMS': 's', 'REGISTRY_GRAYLOG_STATE_FILE': 'state', 'REGISTRY_GRAYLOG_INITIAL': '2026-01-01T00:00:00Z', 'REGISTRY_DATABASE_URL': 'dsn', 'REGISTRY_TENANT_ID': 't', 'REGISTRY_PROJECT_ID': 'p'}
        with patch('graylog_search.GraylogSearch'), patch('registry.Registry'), patch('graylog_sweep.Sweep'):
            for mode in ('off', 'Disabled', ''):
                with self.subTest(mode=mode), self.assertRaises(ValueError):
                    jobs.sweeps_from_env(dict(env, REGISTRY_GRAYLOG_SWEEP=mode))

    def test_metric_type_immediately_precedes_own_family(self):
        import jobs
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'db')
            sweeps = [Sweep(path, 't', 'p', x, '2026-01-01T00:00:00Z', object(), object()) for x in ('a', 'b')]
            lines = jobs.Jobs('dsn', 't', 'p', env={}, sweep=sweeps).metrics().splitlines()
            family = None
            for line in lines:
                if line.startswith('# TYPE '): family = line.split()[2]
                elif line and not line.startswith('#'):
                    self.assertEqual(line.split('{')[0].split()[0], family)

    def test_late_indexing_is_missed_without_settle_and_seen_with_it(self):
        class Search:
            now = None
            def search(self, replay, offset):
                rows = ([{'message': {'timestamp': '2026-01-01T00:04:00Z', 'gl2_message_id': 'late', 'message': 'error'}}]
                        if self.now >= datetime(2026, 1, 1, 0, 10, tzinfo=timezone.utc) else [])
                return {'messages': rows, 'total_results': len(rows)}
        class Registry:
            def __init__(self): self.seen = []
            def occurrence(self, source, key, signature, **kw): self.seen.append(key)
        with tempfile.TemporaryDirectory() as tmp:
            search = Search(); early = Registry(); settled = Registry()
            a = Sweep(os.path.join(tmp, 'a'), 't', 'p', 's', '2026-01-01T00:00:00Z', search, early, settle_seconds=0)
            b = Sweep(os.path.join(tmp, 'b'), 't', 'p', 's', '2026-01-01T00:00:00Z', search, settled, settle_seconds=600)
            search.now = datetime(2026, 1, 1, 0, 6, tzinfo=timezone.utc)
            self.assertEqual(a.run_once(search.now), 'ok')
            self.assertEqual(b.run_once(search.now), 'window_open')
            search.now = datetime(2026, 1, 1, 0, 16, tzinfo=timezone.utc)
            self.assertEqual(b.run_once(search.now), 'ok')
            self.assertEqual(early.seen, [])
            self.assertEqual(settled.seen, ['late'])
