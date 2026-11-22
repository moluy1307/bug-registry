"""The service code in api/: GitLab ancestry client, stale thresholds, retention purge and the jobs process."""
import json
import os
import subprocess
import sys
import threading
import time
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

import psycopg

import harness
import freshness
import jobs
import retention
from gitlab_compare import CompareUnavailable, GitLabCompare, from_env

A, B, C = 'a' * 40, 'b' * 40, 'c' * 40
TOKEN_ENV = 'REGISTRY_GITLAB_TOKEN_E2E_API'
LABELS = [label for label, *_ in retention.TARGETS]


class GitLabStub:
    """merge_base answers from `bases`, with optional delay, status or body override."""

    def __init__(self, test, bases):
        self.bases, self.calls, self.delay, self.status, self.body = bases, [], 0.0, 200, None
        self.lock = threading.Lock()
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                url = urlsplit(self.path)
                refs = tuple(parse_qs(url.query).get('refs[]', []))
                with stub.lock:
                    stub.calls.append((url.path, refs, self.headers.get('PRIVATE-TOKEN')))
                time.sleep(stub.delay)
                payload = stub.body if stub.body is not None else json.dumps({'id': stub.bases.get(refs)}).encode()
                try:
                    self.send_response(stub.status)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(payload)
                except OSError:
                    pass

            def log_message(self, *args):
                pass
        self.server = ThreadingHTTPServer(('127.0.0.1', harness.free_port()), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        test.addCleanup(self.server.server_close)
        test.addCleanup(self.server.shutdown)
        self.url = 'http://127.0.0.1:%d' % self.server.server_port


class GitLabCompareTest(unittest.TestCase):
    def setUp(self):
        os.environ[TOKEN_ENV] = 'fixture-token-value'
        self.addCleanup(os.environ.pop, TOKEN_ENV, None)
        self.stub = GitLabStub(self, {(A, B): A, (B, A): A, (C, B): A})

    def client(self, **kw):
        kw.setdefault('timeout', 2)
        return GitLabCompare(self.stub.url, 'group/app', token_env=TOKEN_ENV, **kw)

    def test_answers_from_the_merge_base_and_memoizes(self):
        compare = self.client()
        self.assertIs(compare(A, B), True)
        self.assertIs(compare(C, B), False)
        self.assertIs(compare(A, B), True)
        self.assertEqual(len(self.stub.calls), 2)
        path, refs, token = self.stub.calls[0]
        self.assertEqual(path, '/api/v4/projects/group%2Fapp/repository/merge_base')
        self.assertEqual((refs, token), ((A, B), 'fixture-token-value'))
        self.assertIs(compare(A, A), True)
        self.assertEqual(len(self.stub.calls), 2)

    def test_every_failure_raises_and_never_guesses(self):
        compare = self.client()
        for status, body in ((500, None), (404, None), (200, b'not json'), (200, b'{"id": "abc"}'), (200, b'[]')):
            with self.subTest(status=status, body=body):
                self.stub.status, self.stub.body = status, body
                with self.assertRaises(CompareUnavailable):
                    self.client()(A, B)
        self.stub.status, self.stub.body = 200, None
        for bad in ('abc', A.upper(), None, A[:39]):
            with self.assertRaises(CompareUnavailable):
                compare(bad, B)

    def test_timeout_raises_within_the_deadline(self):
        self.stub.delay = 3
        compare = self.client(timeout=0.5)
        started = time.monotonic()
        with self.assertRaises(CompareUnavailable):
            compare(A, B)
        self.assertLess(time.monotonic() - started, 2.5)

    def test_missing_token_raises_and_no_request_is_sent(self):
        os.environ.pop(TOKEN_ENV)
        with self.assertRaises(CompareUnavailable):
            self.client()(A, B)
        self.assertEqual(self.stub.calls, [])

    def test_token_never_appears_in_an_error(self):
        self.stub.status = 500
        try:
            self.client()(A, B)
        except CompareUnavailable as exc:
            self.assertNotIn('fixture-token-value', repr(exc))
            self.assertIsNone(exc.__cause__)
        refused = GitLabCompare('http://127.0.0.1:%d' % harness.free_port(), 'g', token_env=TOKEN_ENV, timeout=1)
        with self.assertRaises(CompareUnavailable) as caught:
            refused(A, B)
        self.assertNotIn('fixture-token-value', str(caught.exception))

    def test_concurrent_callers_of_one_fact_share_one_request(self):
        self.stub.delay = 0.5
        compare = self.client()
        results, barrier = [], threading.Barrier(6)

        def ask():
            barrier.wait()
            results.append(compare(A, B))
        threads = [threading.Thread(target=ask) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(results, [True] * 6)
        self.assertEqual(len(self.stub.calls), 1)
        self.assertEqual(compare.stats['shared_waits'], 5)

    def test_a_failed_shared_request_fails_every_waiter_and_is_not_memoized(self):
        self.stub.delay, self.stub.status = 0.3, 500
        compare = self.client()
        errors, barrier = [], threading.Barrier(3)

        def ask():
            barrier.wait()
            try:
                compare(A, B)
            except CompareUnavailable:
                errors.append(1)
        threads = [threading.Thread(target=ask) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(len(errors), 3)
        self.stub.delay, self.stub.status = 0, 200
        self.assertIs(compare(A, B), True)

    def test_redirect_never_forwards_token(self):
        target = GitLabStub(self, {})
        class Redirect(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header('Location', target.url + '/stolen')
                self.end_headers()
            def log_message(self, *args): pass
        server = ThreadingHTTPServer(('127.0.0.1', harness.free_port()), Redirect)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        client = GitLabCompare('http://127.0.0.1:%s' % server.server_port, 'g', token_env=TOKEN_ENV)
        with self.assertRaises(CompareUnavailable): client(A, B)
        self.assertEqual(target.calls, [])

    def test_project_clients_share_cap_and_reuse_memo(self):
        root = self.client()
        one, two = root.for_project('other'), root.for_project('other')
        self.assertIs(one, two)
        self.assertIs(one.slots, root.slots)
        self.assertTrue(one(A, B))
        self.assertTrue(two(A, B))
        self.assertEqual(len(self.stub.calls), 1)
        self.assertIn('registry_gitlab_compare_requests_total 1', root.metrics())
        self.assertIn('registry_gitlab_compare_memo_hits_total 1', root.metrics())

    def test_settings_are_validated(self):
        for url in ('ftp://x', 'http://gitlab.example', 'http://user@127.0.0.1', 'https://h/?q=1'):
            with self.assertRaises(ValueError, msg=url):
                GitLabCompare(url, 'g')
        GitLabCompare('https://gitlab.example', 'g')
        self.assertEqual(from_env({}), (None, ''))
        with self.assertRaises(ValueError):
            from_env({'REGISTRY_GITLAB_URL': 'https://gitlab.example'})
        compare, method = from_env({'REGISTRY_GITLAB_URL': 'https://gitlab.example', 'REGISTRY_GITLAB_PROJECT_ID': '7'})
        self.assertEqual((compare.project, method), ('7', 'gitlab_merge_base'))
        self.assertEqual(compare.for_project('group/app').project, 'group%2Fapp')
        self.assertIn('registry_gitlab_compare_requests_total 0', compare.metrics())


class FreshnessTest(unittest.TestCase):
    def test_future_and_missing_times_and_nonfinite_threshold(self):
        self.assertEqual(freshness.freshness('execution', 'running', 10000, 5000, env={}, received_at=1000), (4600, True))
        self.assertEqual(freshness.freshness('execution', 'running', None, 5000, env={}, received_at=1000), (None, True))
        with self.assertRaises(ValueError):
            freshness.threshold('execution', 'running', {'REGISTRY_STALE_AFTER_SECONDS': 'inf'})

    def test_thresholds_and_defaults(self):
        self.assertEqual(freshness.freshness('execution', 'running', 1000, 1000 + 3600, env={}), (4600, False))
        self.assertEqual(freshness.freshness('execution', 'running', 1000, 1000 + 3601, env={}), (4600, True))
        self.assertEqual(freshness.freshness('investigation', 'investigating', 0, 10 ** 9, env={}), (None, False))
        env = {'REGISTRY_STALE_AFTER_SECONDS': '100', 'REGISTRY_STALE_AFTER_SECONDS_CODE_CHANGE': '50',
               'REGISTRY_STALE_AFTER_SECONDS_CODE_CHANGE_OPEN': '10'}
        self.assertEqual(freshness.threshold('code_change', 'open', env), 10)
        self.assertEqual(freshness.threshold('code_change', 'merged', env), 50)
        self.assertEqual(freshness.threshold('verification', 'unverified', env), 100)
        self.assertEqual(freshness.freshness('code_change', 'open', 0, 11, env), (10, True))
        for bad in ('0', '-5', 'abc'):
            with self.assertRaises(ValueError):
                freshness.threshold('execution', 'running', {'REGISTRY_STALE_AFTER_SECONDS_EXECUTION': bad})


class RetentionE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = harness.dsn()

    def setUp(self):
        self.tenant, self.project = harness.scope()
        self.other = harness.scope()
        with psycopg.connect(self.dsn) as db:
            for tenant, project in ((self.tenant, self.project), self.other):
                for n, (processed, parked) in enumerate(((400, None), (1, None), (None, 400), (None, None))):
                    # A NULL age gives a NULL time: processed_at or parked_at stays unset.
                    db.execute('''INSERT INTO inbox (tenant_id,project_id,source,delivery_id,body_hash,body,processed_at,parked_at)
                        VALUES (%s,%s,'s',%s,'h','\\x7b7d',now()-make_interval(days=>%s::int),now()-make_interval(days=>%s::int))''',
                               (tenant, project, 'd%d' % n, processed, parked))
                for n, delivered in enumerate((400, 1, None)):
                    db.execute('''INSERT INTO outbox (tenant_id,project_id,delivery_key,url,payload,delivered_at)
                        VALUES (%s,%s,%s,'http://127.0.0.1:9/','{}',CASE WHEN %s::int IS NULL THEN NULL ELSE now()-make_interval(days=>%s::int) END)''',
                               (tenant, project, '%s-%s-%d' % (tenant, project, n), delivered, delivered))
                db.execute('''INSERT INTO dead_letters (id,tenant_id,project_id,delivery_key,url,payload,attempts,failed_at)
                    VALUES ((SELECT coalesce(max(id),0)+1 FROM dead_letters),%s,%s,%s,'u','{}',5,now()-interval '400 days')''', (tenant, project, 'dl-' + tenant))

    def counts(self, scope):
        with psycopg.connect(self.dsn) as db:
            return tuple(db.execute('SELECT count(*) FROM %s WHERE tenant_id=%%s AND project_id=%%s' % t, scope).fetchone()[0]
                         for t in ('inbox', 'outbox', 'dead_letters'))

    def test_no_period_set_deletes_nothing(self):
        before = self.counts((self.tenant, self.project))
        self.assertEqual(retention.purge(self.dsn, self.tenant, self.project, env={}), dict.fromkeys(LABELS, 0))
        self.assertEqual(self.counts((self.tenant, self.project)), before)

    def test_set_periods_delete_only_expired_rows_of_the_scope(self):
        other_before = self.counts(self.other)
        env = {'RETENTION_INBOX_DAYS': '30', 'RETENTION_DEAD_LETTER_DAYS': '30', 'RETENTION_OUTBOX_DAYS': '30'}
        deleted = retention.purge(self.dsn, self.tenant, self.project, env=env, batch=1)
        self.assertEqual(deleted, dict(dict.fromkeys(LABELS, 0), inbox=1, inbox_parked=1, outbox_dead_letters=1, outbox_delivered=1))
        # Left: a recent processed delivery, a pending delivery, a recent and an undelivered outbox row.
        self.assertEqual(self.counts((self.tenant, self.project)), (2, 2, 0))
        self.assertEqual(self.counts(self.other), other_before)
        self.assertEqual(retention.purge(self.dsn, self.tenant, self.project, env=env), dict.fromkeys(deleted, 0))
        self.assertIn('retention_purged_total{table="inbox"} 1', retention.metrics(deleted))

    def receipts(self):
        """Old contract receipts (dead letter, quarantined, processed), identities and idempotency keys."""
        scope = (self.tenant, self.project)
        with psycopg.connect(self.dsn) as db:
            for n, status in enumerate(('dead_letter', 'quarantined', 'processed')):
                db.execute('''INSERT INTO inbox (tenant_id,project_id,source,delivery_id,body_hash,body,processed_at,status,receipt_id)
                    VALUES (%s,%s,'gitlab',%s,'h','\\x7b7d',now()-interval '400 days',%s,%s)''', (*scope, 'r%d' % n, status, 'r_%s%d' % (self.project, n)))
            for n, retain in enumerate(('extract(epoch FROM now()) - 10', 'extract(epoch FROM now()) + 3600', 'NULL')):
                db.execute('''INSERT INTO inbox_identities (tenant_id,project_id,source,kind,identity_hash,receipt_id,content_hash,received_at,retain_until)
                    VALUES (%s,%s,'gitlab','deployment',%s,'r','c',0,''' + retain + ')', (*scope, 'i%d' % n))
            for n, age in enumerate((400, 1)):
                db.execute('''INSERT INTO idempotency_keys VALUES (%s,%s,'alice','axes','bug',%s,'h','{}',extract(epoch FROM now()) - %s * 86400)''', (*scope, 'k%d' % n, age))

    def statuses(self):
        with psycopg.connect(self.dsn) as db:
            inbox = sorted(r[0] for r in db.execute("SELECT status FROM inbox WHERE tenant_id=%s AND project_id=%s AND status IS NOT NULL", (self.tenant, self.project)))
            identities = sorted(r[0] for r in db.execute('SELECT identity_hash FROM inbox_identities WHERE tenant_id=%s AND project_id=%s', (self.tenant, self.project)))
            keys = sorted(r[0] for r in db.execute('SELECT idempotency_key FROM idempotency_keys WHERE tenant_id=%s AND project_id=%s', (self.tenant, self.project)))
        return inbox, identities, keys

    def test_receipts_held_for_an_operator_follow_their_own_period(self):
        self.receipts()
        # The inbox period alone never removes a dead letter or a quarantined receipt.
        deleted = retention.purge(self.dsn, self.tenant, self.project, env={'RETENTION_INBOX_DAYS': '30'})
        self.assertEqual(deleted['inbox'], 2)  # the old fixture delivery and the processed receipt
        self.assertEqual(self.statuses()[0], ['dead_letter', 'quarantined'])
        deleted = retention.purge(self.dsn, self.tenant, self.project, env={'RETENTION_DEAD_LETTER_DAYS': '30', 'RETENTION_QUARANTINE_DAYS': '30'})
        self.assertEqual((deleted['inbox_dead_letters'], deleted['inbox_quarantined']), (1, 1))
        self.assertEqual(self.statuses()[0], [])

    def test_identities_go_only_after_retain_until_and_only_with_the_period_set(self):
        self.receipts()
        before = self.statuses()
        self.assertEqual(retention.purge(self.dsn, self.tenant, self.project, env={'RETENTION_INBOX_DAYS': '30'})['semantic_identities'], 0)
        self.assertEqual(self.statuses()[1], before[1])
        deleted = retention.purge(self.dsn, self.tenant, self.project, env={'RETENTION_SEMANTIC_IDENTITY_DAYS': '30', 'RETENTION_IDEMPOTENCY_DAYS': '30'})
        self.assertEqual((deleted['semantic_identities'], deleted['idempotency_keys']), (1, 1))
        # Not yet past retain_until, and stored without one (no period at receipt): kept.
        self.assertEqual(self.statuses()[1:], (['i1', 'i2'], ['k1']))
        other = harness.scope()
        self.assertEqual(retention.purge(self.dsn, *other, env={'RETENTION_SEMANTIC_IDENTITY_DAYS': '1'}), dict.fromkeys(LABELS, 0))

    def test_invalid_settings_refuse_and_delete_nothing(self):
        before = self.counts((self.tenant, self.project))
        for env in ({'RETENTION_INBOX_DAYS': '0'}, {'RETENTION_OUTBOX_DAYS': '1.5'}, {'RETENTION_DEAD_LETTER_DAYS': '-1'},
                    {'RETENTION_INBOX_DAYS': '10', 'RETENTION_SEMANTIC_IDENTITY_DAYS': '20'}):
            with self.subTest(env=env):
                with self.assertRaises(ValueError):
                    retention.purge(self.dsn, self.tenant, self.project, env=env)
        with self.assertRaises(ValueError):
            retention.purge(self.dsn, '', self.project, env={})
        self.assertEqual(self.counts((self.tenant, self.project)), before)


class JobsE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = harness.dsn()

    def test_run_once_replays_the_inbox_and_counts_each_job(self):
        tenant, project = harness.scope()
        with psycopg.connect(self.dsn) as db:
            db.execute("INSERT INTO inbox (tenant_id,project_id,source,delivery_id,body_hash,body) VALUES (%s,%s,'s','d1','h','\\x7b7d')", (tenant, project))
        seen = []
        runner = jobs.Jobs(self.dsn, tenant, project, replay_process=lambda db, scope, source, body: (seen.append(tuple(scope)), {'processing': 'done'})[1], env={})
        self.assertEqual(runner.run_once(), {'inbox_replay': 'ok', 'retention_purge': 'ok'})
        self.assertEqual(seen, [(tenant, project)])
        text = runner.metrics()
        self.assertIn('registry_inbox_replayed_total 1', text)
        self.assertIn('registry_job_runs_total{job="retention_purge",outcome="ok"} 1', text)
        bare = jobs.Jobs(self.dsn, tenant, project, env={})
        self.assertEqual(bare.run_once()['inbox_replay'], 'skipped')

    def test_a_failing_job_does_not_stop_the_other(self):
        tenant, project = harness.scope()
        with psycopg.connect(self.dsn) as db:
            db.execute("INSERT INTO inbox (tenant_id,project_id,source,delivery_id,body_hash,body) VALUES (%s,%s,'s','d1','h','\\x7b7d')", (tenant, project))
        # connect_timeout bounds the inbox replay, which opens its connection without one.
        broken = jobs.Jobs('postgresql://registry:local-fixture-only@127.0.0.1:%d/none?connect_timeout=2' % harness.free_port(), tenant, project,
                           replay_process=lambda *a: {'processing': 'done'}, env={})
        outcomes = broken.run_once()
        self.assertTrue(outcomes['inbox_replay'].startswith('failed:'))
        self.assertTrue(outcomes['retention_purge'].startswith('failed:'))
        self.assertIn('registry_job_runs_total{job="inbox_replay",outcome="failed"} 1', broken.metrics())

    def run_main(self, env, seconds=30):
        script = str(harness.CORE / 'api' / 'jobs.py')
        base = {k: v for k, v in os.environ.items() if not k.startswith(('REGISTRY_', 'RETENTION_'))}
        return subprocess.Popen([sys.executable, script], env={**base, 'REGISTRY_GRAYLOG_SWEEP': 'disabled', **env}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def test_the_process_refuses_without_a_scope_or_with_a_bad_setting(self):
        for env, needle in (({'REGISTRY_DATABASE_URL': self.dsn, 'REGISTRY_PROJECT_ID': 'p'}, 'REGISTRY_TENANT_ID'),
                            ({'REGISTRY_DATABASE_URL': self.dsn, 'REGISTRY_TENANT_ID': 't', 'REGISTRY_PROJECT_ID': ' '}, 'REGISTRY_PROJECT_ID'),
                            ({'REGISTRY_DATABASE_URL': self.dsn, 'REGISTRY_TENANT_ID': 't', 'REGISTRY_PROJECT_ID': 'p', 'RETENTION_INBOX_DAYS': 'x'}, 'RETENTION_INBOX_DAYS'),
                            ({'REGISTRY_DATABASE_URL': self.dsn, 'REGISTRY_TENANT_ID': 't', 'REGISTRY_PROJECT_ID': 'p', 'RECHECK_INTERVAL_SECONDS': '0'}, 'RECHECK_INTERVAL_SECONDS')):
            with self.subTest(needle=needle):
                proc = self.run_main(env)
                out, err = proc.communicate(timeout=30)
                self.assertNotEqual(proc.returncode, 0)
                self.assertNotIn('ready', out)
                self.assertIn('registry jobs not started', err)
                self.assertIn(needle, err)

    def test_process_refuses_an_unchosen_replay_or_an_unwired_reconcile(self):
        base = {'REGISTRY_DATABASE_URL': self.dsn, 'REGISTRY_TENANT_ID': 't', 'REGISTRY_PROJECT_ID': 'p'}
        for env, needle in ((base, 'REGISTRY_INBOX_REPLAY'), (dict(base, REGISTRY_INBOX_REPLAY='on'), 'REGISTRY_INBOX_REPLAY'),
                            (dict(base, REGISTRY_INBOX_REPLAY='disabled', REGISTRY_BUZZ_RECONCILE='enabled'), 'REGISTRY_BUZZ_RECONCILE')):
            with self.subTest(env=env):
                proc = self.run_main(env)
                out, err = proc.communicate(timeout=30)
                self.assertNotEqual(proc.returncode, 0)
                self.assertNotIn('ready', out)
                self.assertIn(needle, err)

    def test_the_process_replays_gitlab_receipts_when_enabled(self):
        import inbox
        tenant, project = harness.scope()
        at = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 60))
        body = json.dumps({'tenant_id': tenant, 'project_id': project, 'source': 'gitlab', 'payload': {
            'kind': 'deployment', 'gitlab_project_id': 'g', 'deployment_id': '7', 'environment': 'prod', 'version': 'v',
            'commit': 'c' * 40, 'event_time': at, 'state': 'deployed', 'native_status': 'success'}}).encode()
        names = {'REGISTRY_WEBHOOK_GITLAB': 'fixture-jobs', 'REGISTRY_WEBHOOK_GITLAB_TENANT': tenant, 'REGISTRY_WEBHOOK_GITLAB_PROJECT': project}
        old = {k: os.environ.get(k) for k in names}
        os.environ.update(names)
        try:
            import hashlib, hmac
            stamp = str(int(time.time()))
            status, receipt = inbox.accept(self.dsn, 'gitlab', 'd-jobs', stamp, body, hmac.new(b'fixture-jobs', stamp.encode() + b'.' + body, hashlib.sha256).hexdigest())
        finally:
            for k, v in old.items():
                os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
        self.assertEqual((status, receipt['processing']), (200, 'pending'))
        port = harness.free_port()
        proc = self.run_main({'REGISTRY_DATABASE_URL': self.dsn, 'REGISTRY_TENANT_ID': tenant, 'REGISTRY_PROJECT_ID': project,
                              'REGISTRY_JOBS_METRICS_PORT': str(port), 'REGISTRY_INBOX_REPLAY': 'enabled', 'RECHECK_INTERVAL_SECONDS': '60'})
        try:
            self.assertEqual(proc.stdout.readline().strip(), 'ready metrics_port=%d' % port)
            self.assertTrue(proc.stdout.readline().startswith('run inbox_replay=ok retention_purge=ok'))
            self.assertIn('registry_inbox_replayed_total 1', urlopen('http://127.0.0.1:%d/metrics' % port, timeout=10).read().decode())
        finally:
            proc.terminate()
            proc.communicate(timeout=30)
        with psycopg.connect(self.dsn) as db:
            self.assertEqual(db.execute('SELECT processed_at IS NOT NULL FROM inbox WHERE tenant_id=%s AND project_id=%s', (tenant, project)).fetchone()[0], True)
            self.assertEqual(db.execute('SELECT count(*) FROM deployments WHERE tenant_id=%s AND project_id=%s', (tenant, project)).fetchone()[0], 1)

    def test_the_process_serves_metrics_and_stops_on_terminate(self):
        tenant, project = harness.scope()
        port = harness.free_port()
        proc = self.run_main({'REGISTRY_DATABASE_URL': self.dsn, 'REGISTRY_TENANT_ID': tenant, 'REGISTRY_PROJECT_ID': project,
                              'REGISTRY_JOBS_METRICS_PORT': str(port), 'REGISTRY_INBOX_REPLAY': 'disabled', 'RECHECK_INTERVAL_SECONDS': '1'})
        try:
            self.assertEqual(proc.stdout.readline().strip(), 'ready metrics_port=%d' % port)
            self.assertTrue(proc.stdout.readline().startswith('run inbox_replay=skipped retention_purge=ok'))
            text = urlopen('http://127.0.0.1:%d/metrics' % port, timeout=10).read().decode()
            self.assertIn('registry_job_runs_total{job="retention_purge",outcome="ok"}', text)
            self.assertIn('retention_purged_total{table="inbox"} 0', text)
        finally:
            proc.terminate()
            proc.communicate(timeout=30)


if __name__ == '__main__':
    unittest.main()
