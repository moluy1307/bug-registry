import os
import unittest
import uuid

from registry import Registry
from status_message.poster import MemoryPoster
from status_message.worker import StatusStore, StatusWorker


DSN = os.environ['REGISTRY_DATABASE_URL']


class WorkerTest(unittest.TestCase):
    def setUp(self):
        self.registry = Registry(DSN, 'test', uuid.uuid4().hex)
        self.bug = self.registry.occurrence('test', 'first', 'sig', observed_at=100)['bug_id']
        self.store = StatusStore(DSN, 'test', self.registry.project_id)
        self.poster = MemoryPoster()
        self.worker = StatusWorker(self.store, self.registry, self.poster, edit_interval=0, bot_pubkey=uuid.uuid4().hex, rate_per_minute=1000000)

    def bind(self):
        with self.registry.connect() as db:
            db.execute('INSERT INTO channel_scopes(channel_id,tenant_id,project_id,created_at) VALUES (%s,%s,%s,0)', ('channel-'+self.registry.project_id, 'test', self.registry.project_id))
            db.execute('INSERT INTO message_bindings VALUES (%s,%s,%s,%s,%s,%s,%s,%s)', ('test', self.registry.project_id, 'channel-'+self.registry.project_id, 'root', self.bug, 'alert', 1, 1))

    def test_confirmed_link_and_merge_use_one_earliest_thread(self):
        from security import Principal
        r = self.registry
        last = r.occurrence('graylog', 'log-two', 'same', observed_at=103)
        first = r.occurrence('graylog', 'log-one', 'same', observed_at=102)
        alert = r.occurrence('graylog_alert', 'alert-evidence', 'same', observed_at=101)
        channel = 'channel-' + r.project_id
        r.bind_channel(channel)
        r.bind_message('alert-early', channel, 'early-root', alert['bug_id'], 10)
        r.bind_message('alert-late', channel, 'late-root', last['bug_id'], 20)
        principal = Principal('test', r.project_id, 'reviewer')
        r.decide(alert['occurrence_id'], first['bug_id'], 'confirm', {'reason': 'same'}, principal)
        r.decide(first['occurrence_id'], last['bug_id'], 'confirm', {'reason': 'same'}, principal)
        with r.connect() as db:
            db.execute('DELETE FROM status_outbox WHERE bug_id=%s', (self.bug,))
        for _ in range(10):
            if self.worker.run_once() == 'empty':
                break
        self.assertEqual(len(self.poster.events), 1)
        self.assertEqual(next(iter(self.poster.events.values()))['root'], 'early-root')
        with r.connect() as db:
            rows = db.execute('SELECT bug_id FROM status_outbox WHERE tenant_id=%s AND project_id=%s', ('test', r.project_id)).fetchall()
        self.assertEqual([str(row['bug_id']) for row in rows], [last['bug_id']])

    def test_confirm_after_both_posts_preserves_retired_evidence(self):
        from security import Principal
        r = self.registry
        canonical = r.occurrence('graylog', 'log', 'same', observed_at=100)
        alert = r.occurrence('graylog_alert', 'alert', 'same', observed_at=101)
        channel = 'channel-' + r.project_id
        r.bind_channel(channel)
        r.bind_message('log-alert', channel, 'log-root', canonical['bug_id'], 1)
        r.bind_message('alert', channel, 'alert-root', alert['bug_id'], 2)
        with r.connect() as db:
            db.execute('DELETE FROM status_outbox WHERE bug_id=%s', (self.bug,))
        self.assertEqual(self.worker.run_once(), 'delivered')
        self.assertEqual(self.worker.run_once(), 'delivered')
        self.assertEqual(len(self.poster.events), 2)
        edits = []
        edit = self.poster.edit
        def record_edit(channel, event_id, content, *, timeout):
            edits.append(event_id)
            return edit(channel, event_id, content, timeout=timeout)
        self.poster.edit = record_edit
        with r.connect() as db:
            survivor = db.execute('SELECT event_id FROM status_outbox WHERE bug_id=%s', (canonical['bug_id'],)).fetchone()['event_id']
        r.decide(alert['occurrence_id'], canonical['bug_id'], 'confirm', {'reason': 'same'}, Principal('test', r.project_id, 'reviewer'))
        self.assertEqual(self.worker.run_once(), 'delivered')
        self.assertEqual(len(self.poster.events), 2)
        self.assertEqual(edits, [survivor])
        with r.connect() as db:
            alias = db.execute('SELECT state,event_id FROM status_outbox WHERE bug_id=%s', (alert['bug_id'],)).fetchone()
        self.assertEqual(alias['state'], 'idle')
        self.assertIsNotNone(alias['event_id'])

    def test_confirm_with_unsent_survivor_creates_its_message(self):
        from security import Principal
        r = self.registry
        canonical = r.occurrence('graylog', 'log', 'same', observed_at=100)
        alert = r.occurrence('graylog_alert', 'alert', 'same', observed_at=101)
        channel = 'channel-' + r.project_id
        r.bind_channel(channel)
        r.bind_message('log-alert', channel, 'log-root', canonical['bug_id'], 1)
        r.bind_message('alert', channel, 'alert-root', alert['bug_id'], 2)
        with r.connect() as db:
            db.execute('DELETE FROM status_outbox WHERE bug_id=%s', (self.bug,))
            db.execute("UPDATE status_outbox SET available_at=now()+interval '1 hour' WHERE bug_id=%s", (alert['bug_id'],))
        send = self.poster.send
        def unavailable(event, *, timeout):
            raise OSError('relay unavailable')
        self.poster.send = unavailable
        self.assertEqual(self.worker.run_once(), 'retried')
        with r.connect() as db:
            survivor = db.execute('SELECT event_id,delivered_hash FROM status_outbox WHERE bug_id=%s', (canonical['bug_id'],)).fetchone()
            db.execute("UPDATE status_outbox SET available_at=now() WHERE bug_id=%s", (alert['bug_id'],))
            db.execute("UPDATE status_outbox SET available_at=now()+interval '1 hour' WHERE bug_id=%s", (canonical['bug_id'],))
        self.assertIsNotNone(survivor['event_id'])
        self.assertIsNone(survivor['delivered_hash'])
        self.poster.send = send
        self.assertEqual(self.worker.run_once(), 'delivered')
        self.assertEqual(len(self.poster.events), 1)
        r.decide(alert['occurrence_id'], canonical['bug_id'], 'confirm', {'reason': 'same'}, Principal('test', r.project_id, 'reviewer'))
        self.assertEqual(self.worker.run_once(), 'delivered')
        self.assertEqual(len(self.poster.events), 2)
        self.assertIn(survivor['event_id'], self.poster.events)
        with r.connect() as db:
            row = db.execute('SELECT state,delivered_hash FROM status_outbox WHERE bug_id=%s', (canonical['bug_id'],)).fetchone()
        self.assertNotEqual(row['state'], 'dead_letter')
        self.assertIsNotNone(row['delivered_hash'])

    def test_confirm_while_alias_is_leased_does_not_block_decision(self):
        from security import Principal
        r = self.registry
        canonical = r.occurrence('graylog', 'log', 'same', observed_at=100)
        alert = r.occurrence('graylog_alert', 'alert', 'same', observed_at=101)
        channel = 'channel-' + r.project_id
        r.bind_channel(channel)
        r.bind_message('alert', channel, 'root', alert['bug_id'], 1)
        with r.connect() as db:
            db.execute("UPDATE status_outbox SET lease_owner='other',lease_until=now()+interval '30 seconds' WHERE bug_id=%s", (alert['bug_id'],))
        r.decide(alert['occurrence_id'], canonical['bug_id'], 'confirm', {'reason': 'same'}, Principal('test', r.project_id, 'reviewer'))
        with r.connect() as db:
            db.execute('DELETE FROM status_outbox WHERE bug_id=%s', (self.bug,))
        self.assertIsNone(self.store.claim('worker', 30, 5, 0))
        with r.connect() as db:
            db.execute("UPDATE status_outbox SET lease_until=now()-interval '1 second' WHERE bug_id=%s", (alert['bug_id'],))
        item = self.store.claim('worker', 30, 5, 0)
        self.assertEqual(str(item['bug_id']), canonical['bug_id'])

    def test_concurrent_confirmation_and_claim_finishes(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from security import Principal
        r = self.registry
        canonical = r.occurrence('graylog', 'log', 'same', observed_at=100)
        alert = r.occurrence('graylog_alert', 'alert', 'same', observed_at=101)
        channel = 'channel-' + r.project_id
        r.bind_channel(channel)
        r.bind_message('alert', channel, 'root', alert['bug_id'], 1)
        with r.connect() as db:
            db.execute('DELETE FROM status_outbox WHERE bug_id=%s', (self.bug,))
        start = Barrier(2)
        def confirm():
            start.wait()
            r.decide(alert['occurrence_id'], canonical['bug_id'], 'confirm', {'reason': 'same'}, Principal('test', r.project_id, 'reviewer'))
        def claim():
            start.wait()
            return self.store.claim('worker', 30, 5, 0)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(confirm), pool.submit(claim)]
            for future in futures:
                future.result(timeout=10)
        with r.connect() as db:
            db.execute("UPDATE status_outbox SET lease_until=now()-interval '1 second' WHERE tenant_id=%s AND project_id=%s", ('test', r.project_id))
        item = self.store.claim('next', 30, 5, 0)
        self.assertEqual(str(item['bug_id']), canonical['bug_id'])

    def test_collapse_does_not_wait_if_another_scope_collapse_is_active(self):
        self.bind()
        with self.store.connect() as holder:
            holder.execute('SELECT pg_advisory_xact_lock(hashtextextended(json_build_array(%s::text,%s::text)::text,739))',
                           (self.store.tenant, self.store.project))
            holder.execute('SELECT bug_id FROM status_outbox WHERE tenant_id=%s AND project_id=%s FOR UPDATE',
                           (self.store.tenant, self.store.project)).fetchall()
            with self.store.connect() as contender:
                contender.execute("SET LOCAL statement_timeout='500ms'")
                contender.execute('SELECT collapse_status_aliases(%s,%s)', (self.store.tenant, self.store.project))

    def test_claim_waits_until_scope_collapse_has_finished(self):
        self.bind()
        with self.store.connect() as holder:
            holder.execute('SELECT pg_advisory_xact_lock(hashtextextended(json_build_array(%s::text,%s::text)::text,739))',
                           (self.store.tenant, self.store.project))
            self.assertIsNone(self.store.claim('contender', 30, 5, 0))
        self.assertIsNotNone(self.store.claim('contender', 30, 5, 0))

    def test_workers_share_bot_budget_and_fail_closed(self):
        self.bind()
        other = Registry(DSN, 'test', uuid.uuid4().hex)
        bug = other.occurrence('graylog', 'other', 'sig', observed_at=100)['bug_id']
        other.bind_channel('channel-' + other.project_id)
        other.bind_message('alert', 'channel-' + other.project_id, 'root', bug, 1)
        key = uuid.uuid4().hex
        self.worker.bot_pubkey = key
        self.worker.rate_per_minute = 1
        second = StatusWorker(StatusStore(DSN, 'test', other.project_id), other, self.poster, edit_interval=0, bot_pubkey=key, rate_per_minute=1)
        self.assertEqual(self.worker.run_once(), 'delivered')
        self.assertEqual(second.run_once(), 'rate_limited')
        self.assertEqual(len(self.poster.events), 1)
        with other.connect() as db: db.execute('UPDATE status_outbox SET available_at=now() WHERE bug_id=%s', (bug,))
        def unavailable(*args): raise OSError('database unavailable')
        second.store.take_token = unavailable
        self.assertEqual(second.run_once(), 'rate_limited')
        self.assertEqual(len(self.poster.events), 1)

    def test_restart_fetches_with_persisted_channel(self):
        self.bind()
        self.assertEqual(self.worker.run_once(), 'delivered')
        self.registry.axis(self.bug, 'investigation', 'investigating', 'test', 200, 1, {})
        poster = self.poster
        class RestartedPoster:
            def fetch(self, channel, event_id, *, timeout):
                self_channel = 'channel-' + self_project
                if channel != self_channel:
                    raise ValueError('wrong channel')
                return poster.fetch(channel, event_id, timeout=timeout)
            def edit(self, *args, **kwargs):
                return poster.edit(*args, **kwargs)
        self_project = self.registry.project_id
        self.worker.poster = RestartedPoster()
        self.assertEqual(self.worker.run_once(), 'delivered')

    def test_rate_limit_retries_without_consuming_attempt(self):
        from status_message.relay_adapter import RetryableRelayError
        self.bind()
        def limited(*args, **kwargs):
            raise RetryableRelayError('rate limited')
        self.poster.send = limited
        self.assertEqual(self.worker.run_once(), 'rate_limited')
        with self.store.connect() as db:
            row = db.execute('''SELECT state,attempts,
                EXTRACT(EPOCH FROM (available_at - now())) AS delay
                FROM status_outbox WHERE bug_id=%s''', (self.bug,)).fetchone()
        self.assertEqual((row['state'], row['attempts']), ('pending', 0))
        self.assertGreater(float(row['delay']), 50)
        self.assertEqual(self.worker.metrics['rate_limited'], 1)

    def test_shared_budget_retries_after_token_refill_not_a_full_minute(self):
        self.bind()
        self.worker.rate_per_minute = 50
        self.store.take_token = lambda *_: False
        self.assertEqual(self.worker.run_once(), 'rate_limited')
        with self.store.connect() as db:
            row = db.execute('''SELECT EXTRACT(EPOCH FROM (available_at - now())) AS delay, attempts
                FROM status_outbox WHERE bug_id=%s''', (self.bug,)).fetchone()
        self.assertGreater(float(row['delay']), 0)
        self.assertLess(float(row['delay']), 5)
        self.assertEqual(row['attempts'], 0)

    def test_first_post_and_coalesced_changes(self):
        self.bind()
        for _ in range(20):
            self.store.enqueue(self.bug)
        self.assertEqual(self.worker.run_once(), 'delivered')
        self.assertEqual(len(self.poster.events), 1)
        self.store.enqueue(self.bug)
        self.assertEqual(self.worker.run_once(), 'unchanged')
        self.assertEqual(len(self.poster.events), 1)

    def test_unbound_root_waits_without_consuming_attempts_until_binding_arrives(self):
        self.store.enqueue(self.bug)
        self.assertEqual(self.worker.run_once(), 'empty')
        with self.store.connect() as db:
            row = db.execute('SELECT state,attempts FROM status_outbox WHERE bug_id=%s', (self.bug,)).fetchone()
        self.assertEqual((row['state'], row['attempts']), ('pending', 0))
        self.bind()
        self.assertEqual(self.worker.run_once(), 'delivered')

    def test_lost_ack_reuses_prepared_event(self):
        self.bind()
        self.store.enqueue(self.bug)
        send = self.poster.send
        def lost_ack(event, *, timeout):
            send(event, timeout=timeout)
            raise OSError('lost acknowledgement')
        self.poster.send = lost_ack
        self.assertEqual(self.worker.run_once(), 'retried')
        with self.store.connect() as db:
            row = db.execute('SELECT event_id,signed_event FROM status_outbox WHERE bug_id=%s', (self.bug,)).fetchone()
            db.execute('UPDATE status_outbox SET available_at=now() WHERE bug_id=%s', (self.bug,))
        self.poster.send = send
        self.assertEqual(self.worker.run_once(), 'delivered')
        self.assertEqual(len(self.poster.events), 1)
        with self.store.connect() as db:
            saved = db.execute('SELECT event_id,signed_event FROM status_outbox WHERE bug_id=%s', (self.bug,)).fetchone()
        self.assertEqual(row, saved)

    def test_changed_snapshot_edits_existing_message(self):
        self.bind()
        self.store.enqueue(self.bug)
        self.assertEqual(self.worker.run_once(), 'delivered')
        self.registry.axis(self.bug, 'verification', 'suspected_regression', 'test', 200, 1, {})
        self.store.enqueue(self.bug)
        self.assertEqual(self.worker.run_once(), 'delivered')
        self.assertEqual(len(self.poster.events), 1)
        self.assertIn('suspected_regression', next(iter(self.poster.events.values()))['content'])

    def test_twenty_changes_coalesce_and_obey_minimum_interval(self):
        self.bind()
        self.store.enqueue(self.bug)
        self.assertEqual(self.worker.run_once(), 'delivered')
        self.worker.edit_interval = 30
        for number in range(20):
            self.registry.axis(self.bug, 'investigation', 'investigating', 'test', 300 + number, number + 1, {'reason': str(number)})
            self.store.enqueue(self.bug)
        self.assertEqual(self.worker.run_once(), 'empty')
        with self.store.connect() as db:
            db.execute("UPDATE status_outbox SET last_sent_at=now()-interval '31 seconds' WHERE bug_id=%s", (self.bug,))
        self.assertEqual(self.worker.run_once(), 'delivered')
        self.assertEqual(len(self.poster.events), 1)
        self.assertIn('lý do: 19', next(iter(self.poster.events.values()))['content'])

    def test_stale_worker_does_not_edit_after_lease_is_reclaimed(self):
        import threading
        self.bind()
        self.store.enqueue(self.bug)
        self.assertEqual(self.worker.run_once(), 'delivered')
        self.registry.axis(self.bug, 'investigation', 'investigating', 'test', 200, 1, {})
        self.store.enqueue(self.bug)
        waiting, resume = threading.Event(), threading.Event()
        fetch = self.poster.fetch
        def stalled_fetch(channel, event_id, *, timeout):
            waiting.set()
            self.assertTrue(resume.wait(5))
            return fetch(channel, event_id, timeout=timeout)
        self.poster.fetch = stalled_fetch
        results = []
        a = threading.Thread(target=lambda: results.append(self.worker.run_once()))
        a.start()
        self.assertTrue(waiting.wait(5))
        with self.store.connect() as db:
            db.execute("UPDATE status_outbox SET lease_until=now()-interval '1 second' WHERE bug_id=%s", (self.bug,))
        self.poster.fetch = fetch
        self.registry.axis(self.bug, 'investigation', 'blocked', 'test', 201, 2, {})
        self.store.enqueue(self.bug)
        other = StatusWorker(self.store, self.registry, self.poster, edit_interval=0, bot_pubkey=uuid.uuid4().hex, rate_per_minute=1000000)
        self.assertEqual(other.run_once(), 'delivered')
        resume.set()
        a.join(5)
        self.assertFalse(a.is_alive())
        self.assertEqual(results, ['lease_lost'])
        self.assertIn('blocked', next(iter(self.poster.events.values()))['content'])
