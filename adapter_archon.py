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
import math
import os
from psycopg.types.json import Jsonb
from solution_gate import SolutionUnverified, check_locked, validated_payload, _event as _solution_event
from registry import issue_link_review_required, lock_issue_evidence_scope

STATUSES = ('queued', 'running', 'failed', 'done')
FAILURE_KINDS = ('timeout', 'quota', 'context', 'error')
SOURCE = 'archon'


class DispatchUnanswered(Exception):
    """The dispatch call gave no answer (timeout, connection reset): the run may exist."""


class DispatchAlreadyActive(Exception):
    """Another dispatch for this bug may still be running."""

class DispatchNeedsReview(Exception):
    """An existing MR association depends on ambiguous issue evidence."""


def _record(registry, db, key, bug_id, state, event_time, sequence, run_id=None, failure_kind=None, reconciled=False, event_id=None, evidence=None):
    scope = (registry.tenant_id, registry.project_id)
    # Lock the bug before the run/outbox rows, matching lifecycle updates and
    # avoiding a lock-order inversion with the status-enqueue trigger.
    if not db.execute('SELECT id FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE', (*scope, bug_id)).fetchone():
        raise ValueError('bug unavailable')
    row = db.execute('SELECT bug_id,state,event_time,sequence,run_id FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND dispatch_key=%s FOR UPDATE', (*scope, key)).fetchone()
    if row and str(row['bug_id']) != str(bug_id):
        raise ValueError('dispatch key belongs to another bug')
    if row and row['run_id'] and run_id and row['run_id'] != run_id:
        raise ValueError('run identity mismatch')
    if row and (event_time, sequence) <= (row['event_time'], row['sequence']) and not (row['state'] == 'start_unknown' and state != 'start_unknown'):
        details = {'dispatch_key': key, 'run_id': run_id, 'event_id': event_id}
        if failure_kind: details['kind'] = failure_kind
        db.execute("INSERT INTO axis_events (tenant_id,project_id,bug_id,axis,environment,state,source,observed_at,received_at,sequence,details,outcome) VALUES (%s,%s,%s,'execution','',%s,%s,%s,%s,%s,%s,'stale')", (*scope, bug_id, state, SOURCE, event_time, time.time(), sequence, Jsonb(details)))
        return False
    source_event_time = event_time
    if row and row['state'] == 'start_unknown' and state != 'start_unknown' and event_time <= row['event_time']:
        # A run event can predate local registration after a lost dispatch ACK.
        # Keep the source time as evidence while advancing the local axis.
        event_time = row['event_time']
        sequence = max(sequence, row['sequence'] + 1)
    db.execute('''INSERT INTO archon_runs (tenant_id,project_id,dispatch_key,bug_id,run_id,state,failure_kind,dispatched_at,event_time,sequence,reconciled_at)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (tenant_id,project_id,dispatch_key) DO UPDATE SET run_id=coalesce(excluded.run_id,archon_runs.run_id),
        state=excluded.state, failure_kind=excluded.failure_kind, event_time=greatest(archon_runs.event_time,excluded.event_time), sequence=excluded.sequence,
        reconciled_at=coalesce(excluded.reconciled_at,archon_runs.reconciled_at)''',
               (*scope, key, bug_id, run_id, state, failure_kind, time.time(), event_time, sequence, time.time() if reconciled else None))
    details = {'dispatch_key': key, 'run_id': run_id or (row or {}).get('run_id')}
    if source_event_time != event_time:
        details['source_event_time'] = source_event_time
    if evidence:
        details.update(evidence)
    if failure_kind:
        details['kind'] = failure_kind
    registry._axis(db, bug_id, 'execution', state, SOURCE, event_time, sequence, details, '')
    return True


def dispatch(registry, bug_id, client, payload=None, key=None):
    """Start a run. Returns (state, dispatch_key). client.start(key, payload) -> {'run_id', 'status'}."""
    policy = os.environ.get('REGISTRY_SOLUTION_GATE', 'disabled')
    if policy not in ('disabled','required'): raise SolutionUnverified('invalid solution gate policy')
    # Snapshot before validation; the caller may mutate its dict while we wait
    # for the database lock. The exact validated snapshot is sent to Archon.
    dispatch_payload = dict(payload) if policy == 'required' and isinstance(payload, dict) else payload
    digest = validated_payload(dispatch_payload) if policy == 'required' else None
    key = key or 'dispatch-' + uuid.uuid4().hex
    now = time.time()
    # Persist the uncertain intent before any network I/O. Repeated calls with
    # this key must reconcile the original intent rather than starting again.
    with registry.connect() as db:
        scope = (registry.tenant_id, registry.project_id)
        lock_issue_evidence_scope(db,*scope)
        if not db.execute('SELECT id FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE', (*scope, bug_id)).fetchone():
            raise ValueError('bug unavailable')
        columns = 'bug_id,state,solution_sha256' if policy == 'required' else 'bug_id,state'
        existing = db.execute('SELECT '+columns+' FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND dispatch_key=%s', (*scope, key)).fetchone()
        if existing:
            if str(existing['bug_id']) != str(bug_id):
                raise ValueError('dispatch key belongs to another bug')
            if policy == 'required' and (not existing['solution_sha256'] or
                                         dispatch_payload.get('solution_sha256') != existing['solution_sha256']):
                raise SolutionUnverified('dispatch key belongs to another solution')
            return existing['state'], key
        if issue_link_review_required(db,*scope,bug_id):
            raise DispatchNeedsReview('issue evidence ambiguous; review MR association')
        # The bug lock serializes this check with other dispatch attempts for
        # the same scoped bug, including attempts with different keys.
        active = db.execute("SELECT 1 FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND state IN ('start_unknown','queued','running') LIMIT 1", (*scope, bug_id)).fetchone()
        if active:
            raise DispatchAlreadyActive('bug already has an active or uncertain dispatch')
        revision = check_locked(db,scope,bug_id,digest) if policy == 'required' else None
        _record(registry, db, key, bug_id, 'start_unknown', now, 0)
        if revision is not None:
            db.execute('UPDATE archon_runs SET solution_revision=%s,solution_sha256=%s WHERE tenant_id=%s AND project_id=%s AND dispatch_key=%s',
                       (revision,digest,*scope,key))
            _solution_event(db,scope,bug_id,revision,digest,'dispatch','registry-dispatcher',{'dispatch_key':key})
    try:
        answer = client.start(key, dict(dispatch_payload or {}, bug_id=str(bug_id)))
    except DispatchUnanswered:
        answer = None
    except Exception:
        answer = None
    if not isinstance(answer, dict) or answer.get('status') not in STATUSES or not answer.get('run_id'):
        state, run_id = 'start_unknown', None
    else:
        state, run_id = answer['status'], str(answer['run_id'])
    if state != 'start_unknown':
        with registry.connect() as db:
            _record(registry, db, key, bug_id, state, now, 1, run_id)
            # An independently delivered run event can win the race with the ACK.
            state = db.execute('SELECT state FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND dispatch_key=%s',
                               (registry.tenant_id, registry.project_id, key)).fetchone()['state']
    return state, key


def apply_event(registry, event):
    """One archon_event: {'event_id', 'event_time', 'data': {...}}. Returns applied or stale."""
    data = event['data']
    status, kind = data.get('status'), data.get('failure_kind')
    sequence = data.get('sequence', 0)
    observed_at = float(event['event_time'])
    if (status not in STATUSES or (status == 'failed' and kind not in FAILURE_KINDS)
            or not isinstance(data.get('dispatch_key'), str) or not data['dispatch_key']
            or isinstance(sequence, bool) or not isinstance(sequence, int) or not 0 <= sequence <= 9223372036854775807
            or (data.get('run_id') is not None and (not isinstance(data['run_id'], str) or not data['run_id']))
            or not math.isfinite(observed_at) or observed_at > time.time() + 300):
        raise ValueError('invalid archon event')
    with registry.connect() as db:
        run = db.execute('SELECT bug_id,run_id FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND dispatch_key=%s',
                         (registry.tenant_id, registry.project_id, data['dispatch_key'])).fetchone()
        if run is None:
            raise ValueError('unknown dispatch key')
        if data.get('run_id') and (not isinstance(data['run_id'], str) or (run['run_id'] and run['run_id'] != data['run_id'])):
            raise ValueError('run identity mismatch')
        evidence = {key: data[key] for key in ('failure_node', 'reason') if isinstance(data.get(key), str) and data[key]}
        applied = _record(registry, db, data['dispatch_key'], run['bug_id'], status, observed_at, sequence,
                          data.get('run_id'), kind if status == 'failed' else None, event_id=event.get('event_id'), evidence=evidence)
    return 'applied' if applied else 'stale'


def reconcile(registry, client, grace_seconds=300):
    """Reconcile active runs; do not overwrite a webhook received during lookup."""
    with registry.connect() as db:
        rows = db.execute("SELECT dispatch_key,bug_id,dispatched_at,event_time,sequence,state,run_id FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND state IN ('start_unknown','queued','running') ORDER BY dispatched_at",
                          (registry.tenant_id, registry.project_id)).fetchall()
    result = {'checked': 0, 'settled': 0, 'unanswered': 0}
    for row in rows:
        result['checked'] += 1
        try:
            run = client.find(row['dispatch_key'])
        except Exception:
            result['unanswered'] += 1
            continue
        if run is not None and (not isinstance(run, dict) or not isinstance(run.get('run_id'), str) or not run['run_id'] or (row['run_id'] and row['run_id'] != run['run_id'])):
            result['unanswered'] += 1
            continue
        now = time.time()
        with registry.connect() as db:
            scope = (registry.tenant_id, registry.project_id)
            db.execute('SELECT id FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE', (*scope, row['bug_id']))
            current = db.execute('SELECT state,event_time,sequence FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND dispatch_key=%s FOR UPDATE', (*scope, row['dispatch_key'])).fetchone()
            if not current or any(current[k] != row[k] for k in ('state','event_time','sequence')):
                continue
            if run and run.get('status') in STATUSES:
                # A stale remote snapshot cannot move an already running run
                # backwards to queued or back into an uncertain start.
                if (row['state'] == 'running' and run['status'] in ('queued','start_unknown')) or (row['state'] == 'queued' and run['status'] == 'start_unknown'):
                    continue
                kind = run.get('failure_kind') if run['status'] == 'failed' else None
                if run['status'] == 'failed' and kind not in FAILURE_KINDS:
                    kind = 'error'
                _record(registry, db, row['dispatch_key'], row['bug_id'], run['status'], max(now, row['event_time']), row['sequence'] + 1,
                        str(run.get('run_id') or '') or None, kind, reconciled=True)
                result['settled'] += 1
            elif run is None and row['state'] == 'start_unknown' and now - row['dispatched_at'] >= grace_seconds:
                _record(registry, db, row['dispatch_key'], row['bug_id'], 'failed', max(now, row['event_time']), row['sequence'] + 1,
                        None, 'error', reconciled=True)
                result['settled'] += 1
    return result
