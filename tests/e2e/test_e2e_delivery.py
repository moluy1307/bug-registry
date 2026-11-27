"""Delivery faults end to end: worker crash after send before ack, inbox crash, webhook missing,
duplicate and out of order.

The outbox tests run the real `outbox.py` worker processes, one per tenant/project as the stack runs
them, against a loopback receiver that honors `Idempotency-Key`. The webhook tests go through the
registry HTTP server with contract Delivery envelopes (sources gitlab and n8n) and are applied by
`api/ingest_processor.py`, the processor the jobs process runs; the native GitLab and Archon adapters
are covered by their owners.
"""
import hashlib
import hmac
import json
import os
import threading
import time
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import psycopg

import harness
import inbox
from registry import Registry
from server import make_server
from tests.support import WINDOW, start_worker, stop_worker

SECRET = 'fixture-secret-e2e-delivery'


class Receiver:
    """Loopback receiver that records one effect per Idempotency-Key and can hold a request open."""

    def __init__(self, test):
        self.effects, self.calls, self.lock = {}, [], threading.Lock()
        self.hold = set()           # delivery keys whose first request waits for release
        self.arrived = threading.Event()
        self.release = threading.Event()
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                payload = self.rfile.read(int(self.headers['Content-Length']))
                key = self.headers['Idempotency-Key']
                with receiver.lock:
                    receiver.calls.append(key)
                    first = key not in receiver.effects
                    receiver.effects.setdefault(key, json.loads(payload))
                if first and key in receiver.hold:
                    receiver.arrived.set()
                    receiver.release.wait(WINDOW)
                try:
                    self.send_response(204)
                    self.end_headers()
                except OSError:
                    pass

            def log_message(self, *args):
                pass
        self.server = ThreadingHTTPServer(('127.0.0.1', harness.free_port()), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        test.addCleanup(self.server.server_close)
        test.addCleanup(self.server.shutdown)
        test.addCleanup(self.release.set)
        self.url = 'http://127.0.0.1:%d/' % self.server.server_port


def wait_for(predicate, seconds=WINDOW):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.1)
    return False


class OutboxCrashE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = harness.dsn()

    def enqueue(self, tenant, project, key, url):
        with psycopg.connect(self.dsn) as db:
            db.execute('INSERT INTO outbox (tenant_id,project_id,delivery_key,url,payload) VALUES (%s,%s,%s,%s,%s)',
                       (tenant, project, key, url, json.dumps({'key': key})))

    def delivered(self, key):
        with psycopg.connect(self.dsn) as db:
            row = db.execute('SELECT delivered_at IS NOT NULL FROM outbox WHERE delivery_key=%s', (key,)).fetchone()
        return bool(row and row[0])

    def worker(self, tenant, project):
        env = dict(os.environ, REGISTRY_DATABASE_URL=self.dsn, REGISTRY_TENANT_ID=tenant, REGISTRY_PROJECT_ID=project,
                   REGISTRY_METRICS_PORT=str(harness.free_port()))
        proc, port = start_worker(env)
        self.addCleanup(stop_worker, proc)
        return proc, port

    def test_crash_after_send_before_ack_gives_one_effect_and_leaves_other_scopes_alone(self):
        receiver = Receiver(self)
        (t1, p1), (t2, p2) = harness.scope(), harness.scope()
        k1, k2 = 'e2e-' + uuid.uuid4().hex, 'e2e-' + uuid.uuid4().hex
        receiver.hold.add(k1)
        self.enqueue(t1, p1, k1, receiver.url)
        self.enqueue(t2, p2, k2, receiver.url)
        first, _ = self.worker(t1, p1)
        other, other_port = self.worker(t2, p2)
        self.assertTrue(receiver.arrived.wait(WINDOW), 'scope one never sent')
        # The receiver has applied the effect but not answered: the worker dies before its ack.
        first.kill()
        first.wait(timeout=10)
        receiver.release.set()
        self.assertTrue(wait_for(lambda: self.delivered(k2)), 'scope two stalled behind scope one')
        self.assertFalse(self.delivered(k1))
        with psycopg.connect(self.dsn) as db:
            db.execute("UPDATE outbox SET lease_until=now()-interval '1 second' WHERE delivery_key=%s", (k1,))
        _, port = self.worker(t1, p1)
        self.assertTrue(wait_for(lambda: self.delivered(k1)), 'restart did not deliver')
        self.assertEqual(receiver.calls.count(k1), 2)
        self.assertEqual(receiver.calls.count(k2), 1)
        self.assertEqual(set(receiver.effects), {k1, k2})
        with psycopg.connect(self.dsn) as db:
            attempts = db.execute('SELECT attempts, generation FROM outbox WHERE delivery_key=%s', (k1,)).fetchone()
        self.assertEqual(attempts, (2, 2))
        metrics = urlopen('http://127.0.0.1:%d/metrics' % port, timeout=10).read().decode()
        self.assertIn('registry_outbox_delivered_total 1', metrics)
        other_metrics = urlopen('http://127.0.0.1:%d/metrics' % other_port, timeout=10).read().decode()
        self.assertIn('registry_outbox_delivered_total 1', other_metrics)
        self.assertIn('registry_outbox_lease_lost_total 0', other_metrics)

    def test_fenced_ack_after_lease_loss_never_marks_delivered_twice(self):
        from outbox import Outbox
        tenant, project = harness.scope()
        key = 'e2e-' + uuid.uuid4().hex
        self.enqueue(tenant, project, key, 'http://127.0.0.1:9/')
        box = Outbox(self.dsn, tenant, project)
        a = box.claim('a', 30)
        with psycopg.connect(self.dsn) as db:
            db.execute("UPDATE outbox SET lease_until=now()-interval '1 second' WHERE delivery_key=%s", (key,))
        b = box.claim('b', 30)
        self.assertEqual(b['generation'], a['generation'] + 1)
        self.assertFalse(box.ack(a, 'a'))
        self.assertEqual(box.fail(a, 'a', 5), 'lease_lost')
        self.assertTrue(box.ack(b, 'b'))
        self.assertFalse(box.ack(b, 'b'))


def sign(stamp, body, secret=SECRET):
    return hmac.new(secret.encode(), stamp.encode() + b'.' + body, hashlib.sha256).hexdigest()


def iso(at):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(at))


class WebhookE2E(unittest.TestCase):
    """Contract source deliveries (POST /v1/webhooks/gitlab and n8n with Delivery envelopes), stored
    pending by the API and applied by the jobs' inbox processor, as the stack runs them."""

    @classmethod
    def setUpClass(cls):
        cls.dsn = harness.dsn()

    def setUp(self):
        import ingest_processor
        self.tenant, self.project = harness.scope()
        for source in ('gitlab', 'n8n'):
            prefix = 'REGISTRY_WEBHOOK_' + source.upper()
            for name, value in ((prefix, SECRET + source), (prefix + '_TENANT', self.tenant), (prefix + '_PROJECT', self.project)):
                old = os.environ.get(name)
                os.environ[name] = value
                self.addCleanup(lambda n=name, o=old: os.environ.__setitem__(n, o) if o is not None else os.environ.pop(n, None))
        server = make_server(self.dsn, None, port=harness.free_port())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = 'http://127.0.0.1:%d/v1/webhooks/' % server.server_port
        self.store = Registry(self.dsn, self.tenant, self.project)
        self.bug = self.store.occurrence('graylog', 'k', 'sig')['bug_id']
        self.mr = 'mr-' + uuid.uuid4().hex[:6]
        self.process = ingest_processor.processor(self.dsn)

    def link(self):
        self.store.link_merge_request(self.bug, 'g', self.mr, 'e2e', 'fixture link')

    def envelope(self, payload, source='gitlab'):
        return json.dumps({'tenant_id': self.tenant, 'project_id': self.project, 'source': source, 'payload': payload}, sort_keys=True).encode()

    def mr_event(self, state, at, **extra):
        payload = {'kind': 'merge_request', 'gitlab_project_id': 'g', 'mr_id': self.mr, 'state': state, 'event_time': iso(at)}
        if state in ('merged', 'reverted'):
            payload['merge_commit'] = 'fix'
        payload.update(extra)
        return self.envelope(payload)

    def post(self, delivery, body, stamp=None, signature=None, source='gitlab'):
        stamp = str(int(time.time())) if stamp is None else stamp
        headers = {'X-Delivery-Id': delivery, 'X-Timestamp': stamp, 'X-Signature': signature or sign(stamp, body, SECRET + source),
                   'Content-Type': 'application/json'}
        try:
            with urlopen(Request(self.base + source, data=body, headers=headers), timeout=10) as r:
                return r.status, json.load(r)
        except HTTPError as e:
            return e.code, json.load(e)

    def inbox_rows(self):
        with psycopg.connect(self.dsn) as db:
            return db.execute('SELECT delivery_id, processed_at IS NOT NULL, attempts, parked_at IS NOT NULL FROM inbox WHERE tenant_id=%s AND project_id=%s ORDER BY delivery_id',
                              (self.tenant, self.project)).fetchall()

    def code_change(self):
        return {a['axis']: a for a in self.store.axes(self.bug)}.get('code_change', {}).get('state')

    def test_bad_signature_stale_timestamp_and_another_sources_secret_are_refused_and_not_stored(self):
        body = self.mr_event('opened', time.time() - 100)
        self.assertEqual(self.post('d-1', body, signature='0' * 64)[0], 403)
        old = str(int(time.time()) - 301)
        self.assertEqual(self.post('d-2', body, stamp=old, signature=sign(old, body, SECRET + 'gitlab'))[0], 403)
        self.assertEqual(self.post('d-3', body, signature=sign(str(int(time.time())), body, SECRET + 'n8n'))[0], 403)
        self.assertEqual(self.inbox_rows(), [])

    def test_duplicate_delivery_returns_the_stored_result_once(self):
        self.link()
        body =self.mr_event('opened', time.time() - 100)
        status, first = self.post('d-1', body)
        self.assertEqual((status, first['result'], first['processing']), (200, 'processed', 'pending'))
        self.assertEqual(self.post('d-1', body), (200, first))
        # The same event under another delivery ID is a semantic duplicate of the first receipt.
        self.assertEqual(self.post('d-2', body), (200, {'result': 'duplicate', 'receipt_id': first['receipt_id']}))
        self.assertEqual([r[0] for r in self.inbox_rows()], ['d-1', 'd-2'])
        self.assertEqual(inbox.replay_pending(self.dsn, self.tenant, self.project, self.process), 1)
        self.assertEqual(self.code_change(), 'open')

    def test_changed_body_under_the_same_delivery_is_409(self):
        self.post('d-1', self.mr_event('opened', time.time() - 100))
        self.assertEqual(self.post('d-1', self.mr_event('merged', time.time() - 50))[0], 409)
        self.assertEqual(len(self.inbox_rows()), 1)

    def test_out_of_order_deliveries_end_in_event_time_order(self):
        self.link()
        now = time.time()
        # replay_pending processes in delivery-id order, so these ids make the newest event go first.
        sends = [('d-a', self.mr_event('merged', now - 100)), ('d-b', self.mr_event('opened', now - 300)),
                 ('d-c', self.mr_event('closed', now - 200)), ('d-a', self.mr_event('merged', now - 100))]
        for delivery, body in sends:
            self.assertEqual(self.post(delivery, body)[0], 200)
        self.assertEqual(inbox.replay_pending(self.dsn, self.tenant, self.project, self.process), 3)
        self.assertEqual(self.code_change(), 'merged')
        self.assertTrue(all(row[1] for row in self.inbox_rows()))

    def test_crash_after_the_effect_before_the_inbox_ack_applies_once(self):
        self.link()
        self.post('d-1', self.mr_event('merged', time.time() - 100))
        calls = []

        def dying_once(db, scope, source, body):
            result = self.process(db, scope, source, body)
            calls.append(result)
            if len(calls) == 1:
                raise RuntimeError('process died after the effect, before the inbox ack')
            return result
        self.assertEqual(inbox.replay_pending(self.dsn, self.tenant, self.project, dying_once), 0)
        self.assertEqual(self.inbox_rows(), [('d-1', False, 1, False)])
        self.assertEqual(self.code_change(), 'merged')
        self.assertEqual(inbox.replay_pending(self.dsn, self.tenant, self.project, dying_once), 1)
        self.assertEqual(self.inbox_rows(), [('d-1', True, 2, False)])
        # The second application is the same event: still one merge, nothing undone.
        self.assertEqual(self.code_change(), 'merged')
        self.assertEqual(calls[1]['result'], 'processed')

    def test_a_kind_without_a_consumer_parks_and_is_counted(self):
        alert = self.envelope({'kind': 'alert', 'event_id': 'ev-1', 'event_time': iso(time.time() - 60), 'replay_info': {}}, source='n8n')
        self.assertEqual(self.post('d-1', alert, source='n8n')[0], 200)
        for _ in range(5):
            inbox.replay_pending(self.dsn, self.tenant, self.project, self.process)
        self.assertEqual(self.inbox_rows(), [('d-1', False, 5, True)])
        with psycopg.connect(self.dsn) as db:
            self.assertEqual(db.execute('SELECT last_error FROM inbox WHERE tenant_id=%s AND project_id=%s', (self.tenant, self.project)).fetchone()[0], 'NotWired')
        from outbox import Outbox
        self.assertEqual(Outbox(self.dsn, self.tenant, self.project).gauges()['registry_inbox_parked'], 1)

    def test_a_gitlab_deployment_is_stored_by_the_jobs_processor(self):
        now = time.time()
        deployment = {'kind': 'deployment', 'gitlab_project_id': 'g', 'deployment_id': '1', 'environment': 'prod', 'version': 'v1',
                      'commit': 'c' * 40, 'event_time': iso(now - 60), 'state': 'deployed', 'native_status': 'success'}
        self.assertEqual(self.post('d-1', self.envelope(deployment))[0], 200)
        self.assertEqual(inbox.replay_pending(self.dsn, self.tenant, self.project, self.process), 1)
        self.assertEqual(self.store.deployments(self.bug), [])  # no merged MR yet: no row for the bug
        with psycopg.connect(self.dsn) as db:
            stored = db.execute("SELECT count(*) FROM deployments WHERE tenant_id=%s AND project_id=%s", (self.tenant, self.project)).fetchone()[0]
        self.assertEqual(stored, 1)

    def test_crash_inside_the_inbox_before_commit_stores_nothing_and_the_retry_applies(self):
        body = self.mr_event('opened', time.time() - 100)
        stamp = str(int(time.time()))

        def dying(db, scope, source, raw):
            raise RuntimeError('died before commit')
        with self.assertRaises(RuntimeError):
            inbox.accept(self.dsn, 'gitlab', 'd-1', stamp, body, sign(stamp, body, SECRET + 'gitlab'), dying)
        self.assertEqual(self.inbox_rows(), [])
        self.assertEqual(self.post('d-1', body)[0], 200)
        self.assertEqual(len(self.inbox_rows()), 1)

    def test_missing_merge_webhook_leaves_no_deployed_claim_until_it_is_reconciled(self):
        from deploy_link import StubCompare
        now = time.time()
        store = Registry(self.dsn, self.tenant, self.project, StubCompare({'release': ['fix'], 'fix': ['base']}), 'stub')
        store.axis(self.bug, 'code_change', 'open', 'gitlab', now - 500, 1, {})
        store.record_deployment('g', 'prod', '1', 'v1', 'release', 'deployed', now - 300, 'success')
        # The merged hook never arrived: the bug has no deployed row, so nothing claims the fix runs.
        self.assertNotIn('deployed', [d['state'] for d in store.get(self.bug)['deployments']])
        # Reconciliation re-reads the MR from GitLab and supplies the missing event with its own time.
        store.axis(self.bug, 'code_change', 'merged', 'gitlab', now - 400, 2, {'commit': 'fix', 'gitlab_project_id': 'g'})
        self.assertEqual([d['state'] for d in store.get(self.bug)['deployments']], ['deployed'])


if __name__ == '__main__':
    unittest.main()
