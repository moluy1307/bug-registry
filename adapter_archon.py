"""Archon adapter: dispatch, run events and reconciliation into the execution axis.

dispatch() starts one run for a bug through an injected client, with a stable dispatch key sent as
Idempotency-Key. When the call times out or fails without an answer the run may or may not exist,
so the axis becomes start_unknown, never queued or failed. reconcile() asks the client for runs by
dispatch key and settles start_unknown from what Archon reports; a run Archon does not know after
the grace period is failed (error), and a run it cannot be asked about stays start_unknown.

Run events arrive as OtherSourceEvent (kind archon_event) with data {run_id, dispatch_key, status,
failure_kind, sequence}. Ordering is by event_time, then sequence, as for every axis.

The run and event shapes are this adapter's fixture contract; they are not checked against a real
Archon instance (see the report).
"""
import time
import uuid
from psycopg.types.json import Jsonb

STATUSES = ('queued', 'running', 'failed', 'done')
FAILURE_KINDS = ('timeout', 'quota', 'context', 'error')
SOURCE = 'archon'


class DispatchUnanswered(Exception):
    """The dispatch call gave no answer (timeout, connection reset): the run may exist."""


def _record(registry, db, key, bug_id, state, event_time, sequence, run_id=None, failure_kind=None, reconciled=False, event_id=None):
    scope = (registry.tenant_id, registry.project_id)
    row = db.execute('SELECT state,event_time,sequence,run_id FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND dispatch_key=%s FOR UPDATE', (*scope, key)).fetchone()
    if row and (event_time, sequence) <= (row['event_time'], row['sequence']) and not (row['state'] == 'start_unknown' and state != 'start_unknown'):
        details = {'dispatch_key': key, 'run_id': run_id, 'event_id': event_id}
        if failure_kind: details['kind'] = failure_kind
        db.execute("INSERT INTO axis_events (tenant_id,project_id,bug_id,axis,environment,state,source,observed_at,received_at,sequence,details,outcome) VALUES (%s,%s,%s,'execution','',%s,%s,%s,%s,%s,%s,'stale')", (*scope, bug_id, state, SOURCE, event_time, time.time(), sequence, Jsonb(details)))
        return False
    db.execute('''INSERT INTO archon_runs (tenant_id,project_id,dispatch_key,bug_id,run_id,state,failure_kind,dispatched_at,event_time,sequence,reconciled_at)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (tenant_id,project_id,dispatch_key) DO UPDATE SET run_id=coalesce(excluded.run_id,archon_runs.run_id),
        state=excluded.state, failure_kind=excluded.failure_kind, event_time=greatest(archon_runs.event_time,excluded.event_time), sequence=excluded.sequence,
        reconciled_at=coalesce(excluded.reconciled_at,archon_runs.reconciled_at)''',
               (*scope, key, bug_id, run_id, state, failure_kind, time.time(), event_time, sequence, time.time() if reconciled else None))
    details = {'dispatch_key': key, 'run_id': run_id or (row or {}).get('run_id')}
    if failure_kind:
        details['kind'] = failure_kind
    registry._axis(db, bug_id, 'execution', state, SOURCE, event_time, sequence, details, '')
    return True


def dispatch(registry, bug_id, client, payload=None, key=None):
    """Start a run. Returns (state, dispatch_key). client.start(key, payload) -> {'run_id', 'status'}."""
    key = key or 'dispatch-' + uuid.uuid4().hex
    now = time.time()
    try:
        answer = client.start(key, dict(payload or {}, bug_id=str(bug_id)))
    except DispatchUnanswered:
        answer = None
    except Exception:
        answer = None
    if not isinstance(answer, dict) or answer.get('status') not in STATUSES or not answer.get('run_id'):
        state, run_id = 'start_unknown', None
    else:
        state, run_id = answer['status'], str(answer['run_id'])
    with registry.connect() as db:
        _record(registry, db, key, bug_id, state, now, 0, run_id)
    return state, key


def apply_event(registry, event):
    """One archon_event: {'event_id', 'event_time', 'data': {...}}. Returns applied or stale."""
    data = event['data']
    status, kind = data.get('status'), data.get('failure_kind')
    if status not in STATUSES or (status == 'failed' and kind not in FAILURE_KINDS) or not data.get('dispatch_key'):
        raise ValueError('invalid archon event')
    with registry.connect() as db:
        run = db.execute('SELECT bug_id FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND dispatch_key=%s',
                         (registry.tenant_id, registry.project_id, data['dispatch_key'])).fetchone()
        if run is None:
            raise ValueError('unknown dispatch key')
        applied = _record(registry, db, data['dispatch_key'], run['bug_id'], status, float(event['event_time']), int(data.get('sequence', 0)),
                          data.get('run_id'), kind if status == 'failed' else None, event_id=event.get('event_id'))
    return 'applied' if applied else 'stale'


def reconcile(registry, client, grace_seconds=300):
    """Settle start_unknown runs. client.find(dispatch_key) -> run dict or None, raising when it cannot answer."""
    with registry.connect() as db:
        rows = db.execute("SELECT dispatch_key,bug_id,dispatched_at,event_time,sequence FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND state='start_unknown' ORDER BY dispatched_at",
                          (registry.tenant_id, registry.project_id)).fetchall()
    result = {'checked': 0, 'settled': 0, 'unanswered': 0}
    for row in rows:
        result['checked'] += 1
        try:
            run = client.find(row['dispatch_key'])
        except Exception:
            result['unanswered'] += 1
            continue
        now = time.time()
        with registry.connect() as db:
            if run and run.get('status') in STATUSES:
                kind = run.get('failure_kind') if run['status'] == 'failed' else None
                if run['status'] == 'failed' and kind not in FAILURE_KINDS:
                    kind = 'error'
                _record(registry, db, row['dispatch_key'], row['bug_id'], run['status'], max(now, row['event_time']), row['sequence'] + 1,
                        str(run.get('run_id') or '') or None, kind, reconciled=True)
                result['settled'] += 1
            elif run is None and now - row['dispatched_at'] >= grace_seconds:
                _record(registry, db, row['dispatch_key'], row['bug_id'], 'failed', max(now, row['event_time']), row['sequence'] + 1,
                        None, 'error', reconciled=True)
                result['settled'] += 1
    return result
