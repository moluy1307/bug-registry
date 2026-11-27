"""Scoped durable status queue and one delivery step for an injected poster."""
from status_message.relay_adapter import RetryableRelayError
import hashlib
import logging
import traceback
import uuid

import psycopg
from psycopg.rows import dict_row

from status_message.render import render
from status_message.snapshot import read_snapshot


class SharedBudgetPending(RetryableRelayError):
    """The local shared token bucket needs time to replenish."""

def metrics_text(counters):
    return ''.join('# TYPE registry_status_%s_total counter\nregistry_status_%s_total %d\n' % (k, k, v) for k, v in counters.items())


class StatusStore:
    def __init__(self, dsn, tenant, project):
        if not all(isinstance(x, str) and x.strip() for x in (dsn, tenant, project)):
            raise ValueError('database and scope required')
        self.dsn, self.tenant, self.project = dsn, tenant, project

    def connect(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=2)

    def enqueue(self, bug_id):
        with self.connect() as db:
            db.execute('''INSERT INTO status_outbox(tenant_id,project_id,bug_id) VALUES (%s,%s,status_canonical(%s,%s,%s))
                ON CONFLICT (tenant_id,project_id,bug_id) DO UPDATE SET
                revision=status_outbox.revision+1, state=CASE WHEN status_outbox.state='idle' THEN 'pending' ELSE status_outbox.state END,
                available_at=CASE WHEN status_outbox.state='idle' THEN now() ELSE status_outbox.available_at END''',
                (self.tenant, self.project, self.tenant, self.project, bug_id))

    def take_token(self, pubkey, rate_per_minute):
        with self.connect() as db:
            db.execute("INSERT INTO status_bot_buckets VALUES (%s,1,clock_timestamp()) ON CONFLICT DO NOTHING", (pubkey,))
            row = db.execute('''UPDATE status_bot_buckets SET
                tokens=LEAST(1.0,tokens+GREATEST(0,EXTRACT(EPOCH FROM (clock_timestamp()-updated_at)))*%s/60.0),
                updated_at=clock_timestamp() WHERE pubkey=%s RETURNING tokens''', (rate_per_minute,pubkey)).fetchone()
            if row['tokens'] < 1:
                return False
            db.execute('UPDATE status_bot_buckets SET tokens=tokens-1 WHERE pubkey=%s', (pubkey,))
            return True

    def claim(self, owner, lease, max_attempts, edit_interval):
        with self.connect() as db:
            # Do not claim a canonical message while another transaction is
            # collapsing aliases; that could create a second thread reply.
            locked = db.execute('SELECT pg_try_advisory_xact_lock(hashtextextended(json_build_array(%s::text,%s::text)::text,739)) AS acquired',
                                (self.tenant, self.project)).fetchone()['acquired']
            if not locked:
                return None
            db.execute('SELECT collapse_status_aliases(%s,%s)', (self.tenant, self.project))
            db.execute('''UPDATE status_outbox SET state='dead_letter',lease_owner=NULL,lease_until=NULL
                WHERE tenant_id=%s AND project_id=%s AND state='pending' AND attempts >= %s
                AND (lease_until IS NULL OR lease_until < now())''', (self.tenant, self.project, max_attempts))
            return db.execute('''WITH candidate AS (SELECT bug_id FROM status_outbox WHERE tenant_id=%s AND project_id=%s
                AND state='pending' AND NOT retired AND status_canonical(tenant_id,project_id,bug_id)=bug_id
                AND (event_id IS NOT NULL OR EXISTS (SELECT 1 FROM message_bindings m
                    WHERE m.tenant_id=status_outbox.tenant_id AND m.project_id=status_outbox.project_id
                    AND status_canonical(m.tenant_id,m.project_id,m.bug_id)=status_outbox.bug_id))
                AND NOT EXISTS (SELECT 1 FROM status_outbox a WHERE a.tenant_id=status_outbox.tenant_id
                    AND a.project_id=status_outbox.project_id AND a.bug_id<>status_outbox.bug_id
                    AND NOT a.retired AND status_canonical(a.tenant_id,a.project_id,a.bug_id)=status_outbox.bug_id
                    AND a.lease_until>now())
                AND available_at<=now() AND (lease_until IS NULL OR lease_until<now())
                AND (last_sent_at IS NULL OR last_sent_at+(%s * interval '1 second')<=now())
                ORDER BY available_at,bug_id FOR UPDATE SKIP LOCKED LIMIT 1)
                UPDATE status_outbox s SET lease_owner=%s,lease_until=now()+(%s * interval '1 second'),
                generation=generation+1,attempts=attempts+1 FROM candidate c WHERE s.tenant_id=%s
                AND s.project_id=%s AND s.bug_id=c.bug_id RETURNING s.*''',
                (self.tenant, self.project, edit_interval, owner, lease, self.tenant, self.project)).fetchone()

    def fenced_update(self, item, owner, sql, args):
        with self.connect() as db:
            return db.execute('UPDATE status_outbox SET '+sql+''' WHERE tenant_id=%s AND project_id=%s
                AND bug_id=%s AND lease_owner=%s AND generation=%s AND lease_until>now() AND state='pending' RETURNING bug_id''',
                (*args, self.tenant, self.project, item['bug_id'], owner, item['generation'])).fetchone() is not None


class StatusWorker:
    def __init__(self, store, registry, poster, edit_interval=30, max_attempts=5, lease=30, *, bot_pubkey, rate_per_minute=50):
        if edit_interval < 0 or max_attempts < 1 or lease <= 0 or not bot_pubkey or rate_per_minute <= 0:
            raise ValueError('invalid worker settings')
        self.store, self.registry, self.poster = store, registry, poster
        self.edit_interval, self.max_attempts, self.lease = edit_interval, max_attempts, lease
        self.call_timeout = min(10.0, lease / 3)
        self.bot_pubkey, self.rate_per_minute = bot_pubkey, rate_per_minute
        self.owner = uuid.uuid4().hex
        self.metrics = {k: 0 for k in ('delivered', 'unchanged', 'retried', 'dead_lettered', 'lease_lost', 'rate_limited')}

    def run_once(self):
        item = self.store.claim(self.owner, self.lease, self.max_attempts, self.edit_interval)
        if not item:
            return 'empty'
        update = lambda sql, args: self.store.fenced_update(item, self.owner, sql, args)
        try:
            binding = None
            channel_id = item['channel_id']
            if item['event_id'] is None:
                with self.store.connect() as db:
                    binding = db.execute('''SELECT channel_id,buzz_event_id FROM message_bindings WHERE tenant_id=%s
                        AND project_id=%s AND status_canonical(tenant_id,project_id,bug_id)=%s ORDER BY event_time,buzz_event_id LIMIT 1''',
                        (self.store.tenant, self.store.project, item['bug_id'])).fetchone()
                if not binding:
                    raise ValueError('thread root unavailable')
                channel_id = binding['channel_id']
            snapshot = read_snapshot(self.registry, item['bug_id'], channel_id=channel_id)
            if snapshot is None:
                raise ValueError('bug unavailable')
            text = render(snapshot)
            digest = hashlib.sha256(text.encode('utf-8')).hexdigest()
            if item['event_id'] is None:
                event_id, serialized = self.poster.prepare(binding['channel_id'], binding['buzz_event_id'], text, timeout=self.call_timeout)
                if not update('channel_id=%s,root_id=%s,event_id=%s,signed_event=%s,prepared_hash=%s',
                              (binding['channel_id'], binding['buzz_event_id'], event_id, serialized, digest)):
                    return self._count('lease_lost')
                item.update(channel_id=binding['channel_id'], event_id=event_id, signed_event=serialized, prepared_hash=digest)
            if item['delivered_hash'] is None:
                if self.poster.fetch(item['channel_id'], item['event_id'], timeout=self.call_timeout) is None:
                    if not update("lease_until=now()+(%s * interval '1 second')", (self.lease,)):
                        return self._count('lease_lost')
                    self._take_token()
                    self.poster.send(bytes(item['signed_event']), timeout=self.call_timeout)
                sent_hash = item['prepared_hash']
            elif item['delivered_hash'] != digest:
                if self.poster.fetch(item['channel_id'], item['event_id'], timeout=self.call_timeout) is None:
                    raise ValueError('status message unavailable')
                if not update("lease_until=now()+(%s * interval '1 second')", (self.lease,)):
                    return self._count('lease_lost')
                self._take_token()
                self.poster.edit(item['channel_id'], item['event_id'], text, timeout=self.call_timeout)
                sent_hash = digest
            else:
                sent_hash = digest
            unchanged = item['delivered_hash'] == digest
            # A prepared create may have an older snapshot than the one read on retry.
            complete = sent_hash == digest
            ok = update('''delivered_hash=%s,delivered_revision=%s, last_sent_at=CASE WHEN %s THEN last_sent_at ELSE now() END,
                state=CASE WHEN revision=%s AND %s THEN 'idle' ELSE 'pending' END,
                attempts=0,lease_owner=NULL,lease_until=NULL,available_at=now()''',
                (sent_hash, item['revision'], unchanged, item['revision'], complete))
            return self._count(('unchanged' if unchanged else 'delivered') if ok else 'lease_lost')
        except RetryableRelayError as exc:
            # Relay-imposed limits may have their own backoff; only the local
            # one-token bucket has a known refill interval.
            delay = max(1.0, min(300.0, 60.0 / self.rate_per_minute)) if isinstance(exc, SharedBudgetPending) else 60.0
            ok = update("state='pending',attempts=GREATEST(0,attempts-1),lease_owner=NULL,lease_until=NULL,available_at=now()+(%s * interval '1 second')", (delay,))
            return self._count('rate_limited' if ok else 'lease_lost')
        except Exception as exc:
            # Exception text can contain tokens or endpoints. Log only its type
            # and the final Python function/line for operational diagnosis.
            frames = traceback.extract_tb(exc.__traceback__)
            location = '%s:%s' % (frames[-1].name, frames[-1].lineno) if frames else 'unknown'
            logging.warning('status delivery failed: %s at %s', type(exc).__name__, location)
            dead = item['attempts'] >= self.max_attempts
            ok = update('''state=%s,lease_owner=NULL,lease_until=NULL,
                available_at=now()+(%s * interval '1 second')''',
                ('dead_letter' if dead else 'pending', min(300, 2**min(item['attempts'], 8))))
            return self._count(('dead_lettered' if dead else 'retried') if ok else 'lease_lost')

    def _take_token(self):
        try:
            allowed = self.store.take_token(self.bot_pubkey, self.rate_per_minute)
        except Exception:
            raise RetryableRelayError('shared bot budget unavailable') from None
        if not allowed:
            raise SharedBudgetPending('shared bot budget awaiting refill')

    def _count(self, outcome):
        self.metrics[outcome] += 1
        return outcome
