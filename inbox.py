"""Transactional webhook inbox, with authenticated replay and scoped results.

accept() is the contract path of POST /v1/webhooks/{source} for the sources named in openapi.yaml:
a signed Delivery envelope, a semantic identity per scoped source and kind, quarantine of a
conflicting re-emission, and a durable dead letter for an authenticated delivery that cannot be
processed. receive() is the raw path: it stores the signed body as it is, for replay_pending.
"""
import datetime
import hashlib
import json
import os
import re
import psycopg
from psycopg.types.json import Jsonb
from security import authenticate_webhook

CONTRACT_SOURCES = ('n8n', 'gitlab', 'archon', 'glitchtip')
SOURCE_KINDS = {'n8n': ('alert', 'message_binding'), 'gitlab': ('merge_request', 'pipeline', 'deployment'),
                'archon': ('archon_event', 'glitchtip_event'), 'glitchtip': ('archon_event', 'glitchtip_event')}
FUTURE_SKEW_S = 300
DAY_S = 86400

class DeliveryConflict(ValueError):
    pass

class Unprocessable(ValueError):
    """An authenticated delivery that fails the Delivery schema."""

class DeferredProcessing(Exception):
    """A valid delivery needs evidence that is not available yet."""

def _webhook_config(source):
    prefix = 'REGISTRY_WEBHOOK_' + source.upper()
    tenant_id = os.environ.get(prefix + '_TENANT', '')
    project_id = os.environ.get(prefix + '_PROJECT', '')
    if not tenant_id or not project_id: raise PermissionError('webhook scope unavailable')
    return os.environ.get(prefix, ''), tenant_id, project_id

def retention_seconds(environ=None):
    """RETENTION_SEMANTIC_IDENTITY_DAYS in seconds, or None when unset (no lower event_time cutoff)."""
    raw = (os.environ if environ is None else environ).get('RETENTION_SEMANTIC_IDENTITY_DAYS', '').strip()
    if not raw: return None
    days = float(raw)
    if not days > 0 or days != days or days == float('inf'): raise RuntimeError('invalid RETENTION_SEMANTIC_IDENTITY_DAYS')
    return days * DAY_S

def _text(payload, name, required=True, min_length=0):
    value = payload.get(name)
    if value is None and not required: return None
    if not isinstance(value, str) or len(value) < min_length: raise Unprocessable(name)
    return value

def _time(payload, name, required=True):
    value = payload.get(name)
    if value is None and not required: return None
    if not isinstance(value, str): raise Unprocessable(name)
    try: parsed = datetime.datetime.fromisoformat(value)
    except ValueError: raise Unprocessable(name)
    if parsed.tzinfo is None or 'T' not in value.upper(): raise Unprocessable(name)
    return parsed.timestamp()

def _closed(payload, allowed):
    if set(payload) - set(allowed): raise Unprocessable('unknown field')

def validate_delivery(source, envelope):
    """Check one Delivery envelope against openapi.yaml. Returns (kind, identity, event_time).

    identity is the source identity tuple of the runbook ("Source identity and deduplication"),
    without the leading [source, kind].
    """
    if not isinstance(envelope, dict): raise Unprocessable('envelope')
    _closed(envelope, ('tenant_id', 'project_id', 'source', 'payload'))
    for name in ('tenant_id', 'project_id', 'source'): _text(envelope, name, min_length=1)
    payload = envelope.get('payload')
    if not isinstance(payload, dict): raise Unprocessable('payload')
    kind = payload.get('kind')
    if kind not in SOURCE_KINDS.get(source, ()): raise Unprocessable('kind')
    if kind == 'alert':
        _closed(payload, ('kind', 'event_id', 'event_time', 'replay_info'))
        if not isinstance(payload.get('replay_info'), dict): raise Unprocessable('replay_info')
        identity = [_text(payload, 'event_id')]
    elif kind == 'message_binding':
        _closed(payload, ('kind', 'alert_event_id', 'channel_id', 'buzz_event_id', 'event_time'))
        identity = [_text(payload, 'alert_event_id'), _text(payload, 'channel_id'), _text(payload, 'buzz_event_id')]
    elif kind == 'merge_request':
        _closed(payload, ('kind', 'gitlab_project_id', 'mr_id', 'state', 'merge_commit', 'revert_commit', 'event_time', 'merged_at', 'url'))
        state = payload.get('state')
        if state not in ('opened', 'merged', 'closed', 'reverted', 'unknown'): raise Unprocessable('state')
        terminal = state in ('merged', 'reverted')
        merge_commit = _text(payload, 'merge_commit', required=terminal, min_length=1 if terminal else 0)
        _text(payload, 'revert_commit', required=state == 'reverted', min_length=1 if state == 'reverted' else 0)
        _time(payload, 'merged_at', required=False)
        _text(payload, 'url', required=False)
        gp, mr = _text(payload, 'gitlab_project_id'), _text(payload, 'mr_id')
        identity = [gp, mr, state, merge_commit] if terminal else [gp, mr, _text(payload, 'event_time'), state]
    elif kind == 'pipeline':
        _closed(payload, ('kind', 'gitlab_project_id', 'pipeline_id', 'mr_id', 'state', 'native_status', 'event_time', 'url'))
        state = payload.get('state')
        if state not in ('pending', 'running', 'passed', 'failed', 'canceled', 'unknown'): raise Unprocessable('state')
        _text(payload, 'mr_id', required=False, min_length=1)
        native = _text(payload, 'native_status', required=False, min_length=1)
        native_states = {'created':'pending', 'waiting_for_resource':'pending', 'preparing':'pending', 'pending':'pending',
                         'scheduled':'pending', 'running':'running', 'success':'passed', 'failed':'failed', 'canceled':'canceled'}
        if native is not None and native_states.get(native, 'unknown') != state: raise Unprocessable('native_status')
        _text(payload, 'url', required=False)
        identity = [_text(payload, 'gitlab_project_id'), _text(payload, 'pipeline_id'), _text(payload, 'event_time'), state]
    elif kind == 'deployment':
        _closed(payload, ('kind', 'gitlab_project_id', 'deployment_id', 'environment', 'version', 'commit', 'event_time', 'state', 'native_status'))
        for name in ('environment', 'version', 'commit'): _text(payload, name, min_length=1)
        native = _text(payload, 'native_status', min_length=1)
        state = payload.get('state')
        if state != ('deployed' if native == 'success' else 'unknown'): raise Unprocessable('state')
        identity = [_text(payload, 'gitlab_project_id', min_length=1), _text(payload, 'deployment_id', min_length=1), state, native]
    else:
        if not isinstance(payload.get('data'), dict): raise Unprocessable('data')
        identity = [_text(payload, 'event_id')]
    return kind, identity, _time(payload, 'event_time')

def _digest(value):
    return hashlib.sha256(json.dumps(value, separators=(',', ':'), ensure_ascii=False, sort_keys=True).encode('utf-8')).hexdigest()

def accept(dsn, source, delivery_id, timestamp, body, signature, process=None, now=None):
    """Store one signed contract delivery. Returns (http_status, response body).

    Authentication comes first; a delivery that fails it, or whose signed tenant, project or source
    differs from the configured secret's, raises PermissionError and stores nothing. A reused
    delivery ID returns the stored response, or raises DeliveryConflict for another body. Then, in
    one transaction: a payload that fails the schema or the event_time window is a dead letter
    (202); a semantic identity seen before is a duplicate of its first receipt (200) or, with other
    content, quarantined (202); a new identity is stored and, when process is given, processed in
    the same transaction (process(db, scope, source, body), as for replay_pending). Without process
    the receipt stays pending for replay_pending.
    """
    if source not in CONTRACT_SOURCES or not delivery_id or len(delivery_id) > 200: raise ValueError('invalid source or delivery')
    secret, tenant_id, project_id = _webhook_config(source)
    if not authenticate_webhook(secret, timestamp, body, signature, now=now): raise PermissionError('invalid webhook authentication')
    try:
        envelope = json.loads(body.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        envelope = None
    if isinstance(envelope, dict) and any(k in envelope for k in ('tenant_id', 'project_id', 'source')):
        if (envelope.get('tenant_id'), envelope.get('project_id'), envelope.get('source')) != (tenant_id, project_id, source):
            raise PermissionError('delivery scope mismatch')
    window = retention_seconds()
    scope = (tenant_id, project_id)
    key = (tenant_id, project_id, source, delivery_id)
    body_hash = hashlib.sha256(body).hexdigest()
    receipt_id = 'r_' + _digest(list(key))[:32]
    with psycopg.connect(dsn, connect_timeout=5) as db:
        db.execute("SET LOCAL statement_timeout = '10s'")
        db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))', ('|'.join(('inbox', *key)),))
        row = db.execute('SELECT body_hash,result FROM inbox WHERE tenant_id=%s AND project_id=%s AND source=%s AND delivery_id=%s', key).fetchone()
        if row is not None:
            if row[0] != body_hash: raise DeliveryConflict('delivery body changed')
            stored = row[1] or {}
            return (202 if stored.get('result') in ('dead_letter', 'quarantined') else 200), stored
        received_at = float(db.execute('SELECT extract(epoch FROM now())').fetchone()[0])
        kind = identity_hash = content_hash = delta = None
        try:
            kind, identity, event_time = validate_delivery(source, envelope)
            delta = int(round(event_time - received_at))
            if delta > FUTURE_SKEW_S: raise Unprocessable('event_time_in_future')
            if window is not None and delta < -window: raise Unprocessable('event_outside_retention_window')
        except Unprocessable as exc:
            reason = str(exc) if str(exc) in ('event_time_in_future', 'event_outside_retention_window') else 'unprocessable'
            response = {'result': 'dead_letter', 'receipt_id': receipt_id, 'reason': reason}
            if reason != 'unprocessable': response['event_time_delta_s'] = delta
            _store(db, key, body_hash, body, receipt_id, 'dead_letter', kind, reason, delta if reason != 'unprocessable' else None, None, None, received_at, response, True)
            return 202, response
        identity_hash = _digest([source, kind, *identity])
        content_hash = _digest(envelope['payload'])
        db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))', ('|'.join(('identity', tenant_id, project_id, source, kind, identity_hash)),))
        first = db.execute('SELECT receipt_id,content_hash FROM inbox_identities WHERE tenant_id=%s AND project_id=%s AND source=%s AND kind=%s AND identity_hash=%s',
                           (tenant_id, project_id, source, kind, identity_hash)).fetchone()
        if first is not None and first[1] == content_hash:
            response = {'result': 'duplicate', 'receipt_id': first[0]}
            _store(db, key, body_hash, body, receipt_id, 'duplicate', kind, None, delta, identity_hash, content_hash, received_at, response, True)
            return 200, response
        if first is not None:
            response = {'result': 'quarantined', 'receipt_id': receipt_id, 'reason': 'semantic_conflict', 'existing_receipt_id': first[0]}
            _store(db, key, body_hash, body, receipt_id, 'quarantined', kind, 'semantic_conflict', delta, identity_hash, content_hash, received_at, response, True)
            return 202, response
        response = {'result': 'processed', 'receipt_id': receipt_id, 'processing': 'pending'}
        finished = False
        if process is not None:
            try:
                outcome = process(db, [tenant_id, project_id], source, body)
            except DeferredProcessing:
                outcome = {'result': 'pending'}
            if not isinstance(outcome, dict): raise TypeError('adapter returned no result')
            if outcome.get('result') == 'dead_letter':
                reason = outcome.get('reason') if outcome.get('reason') in ('event_time_in_future', 'event_outside_retention_window') else 'unprocessable'
                response = {'result': 'dead_letter', 'receipt_id': receipt_id, 'reason': reason}
                _store(db, key, body_hash, body, receipt_id, 'dead_letter', kind, reason, None, None, None, received_at, response, True)
                return 202, response
            if outcome.get('result') != 'pending':
                finished = True
                response = {'result': 'processed', 'receipt_id': receipt_id, 'processing': 'done'}
        retain_until = max(event_time, received_at) + window if window is not None else None
        db.execute('''INSERT INTO inbox_identities (tenant_id,project_id,source,kind,identity_hash,receipt_id,content_hash,received_at,retain_until)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)''', (tenant_id, project_id, source, kind, identity_hash, receipt_id, content_hash, received_at, retain_until))
        _store(db, key, body_hash, body, receipt_id, 'processed', kind, None, delta, identity_hash, content_hash, received_at, response, finished)
        return 200, response

def _store(db, key, body_hash, body, receipt_id, status, kind, reason, delta, identity_hash, content_hash, received_at, response, finished):
    """Insert the receipt. finished rows carry processed_at, so replay_pending never picks them up."""
    db.execute('''INSERT INTO inbox (tenant_id,project_id,source,delivery_id,body_hash,body,result,processed_at,receipt_id,status,kind,reason,
        event_time_delta_s,identity_hash,content_hash,received_at) VALUES (%s,%s,%s,%s,%s,%s,%s,CASE WHEN %s THEN now() END,%s,%s,%s,%s,%s,%s,%s,%s)''',
        (*key, body_hash, body, Jsonb(response), finished, receipt_id, status, kind, reason, delta, identity_hash, content_hash, received_at))

def receive(dsn, source, delivery_id, timestamp, body, signature, process, now=None):
    if not re.fullmatch(r'[a-zA-Z0-9_]+', source) or not delivery_id: raise ValueError('invalid source or delivery')
    prefix = 'REGISTRY_WEBHOOK_' + source.upper()
    secret = os.environ.get(prefix, '')
    tenant_id = os.environ.get(prefix + '_TENANT', '')
    project_id = os.environ.get(prefix + '_PROJECT', '')
    if not tenant_id or not project_id: raise PermissionError('webhook scope unavailable')
    if not authenticate_webhook(secret,timestamp,body,signature,now=now): raise PermissionError('invalid webhook authentication')
    digest = hashlib.sha256(body).hexdigest()
    with psycopg.connect(dsn, connect_timeout=5) as db:
        inserted = db.execute('''INSERT INTO inbox (tenant_id,project_id,source,delivery_id,body_hash,body)
            VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING source''',
            (tenant_id,project_id,source,delivery_id,digest,body)).fetchone()
        if inserted:
            result = process(db, [tenant_id, project_id])
            db.execute('UPDATE inbox SET result=%s, processed_at=CASE WHEN %s THEN now() ELSE NULL END WHERE tenant_id=%s AND project_id=%s AND source=%s AND delivery_id=%s',
                (Jsonb(result),result.get('processing') != 'pending',tenant_id,project_id,source,delivery_id))
            return result
        row = db.execute('SELECT body_hash,result FROM inbox WHERE tenant_id=%s AND project_id=%s AND source=%s AND delivery_id=%s',
            (tenant_id,project_id,source,delivery_id)).fetchone()
        if row is None: raise PermissionError('delivery scope mismatch')
        if row[0] != digest: raise DeliveryConflict('delivery body changed')
        return row[1]

def replay_pending(dsn, tenant_id, project_id, process, limit=100, max_attempts=5):
    """Process each pending row once per batch, each in its own transaction.

    The attempt is counted and committed before the adapter runs, so a delivery that kills the
    process still reaches the park limit. A session advisory lock per row keeps two replayers
    off the same row across those two transactions, and is released if the connection drops.
    """
    if not tenant_id or not project_id or not 1 <= limit <= 1000 or max_attempts < 1:
        raise ValueError('invalid scope or batch limit')
    count=0
    pending='processed_at IS NULL AND parked_at IS NULL'
    with psycopg.connect(dsn, autocommit=True, connect_timeout=5) as db:
        rows=db.execute('SELECT source,delivery_id FROM inbox WHERE tenant_id=%s AND project_id=%s AND '+pending+
            ' ORDER BY source,delivery_id LIMIT %s',(tenant_id,project_id,limit)).fetchall()
        for source,delivery_id in rows:
            key=(tenant_id,project_id,source,delivery_id)
            lock='|'.join(('inbox',*key))
            if not db.execute('SELECT pg_try_advisory_lock(hashtextextended(%s,0))',(lock,)).fetchone()[0]: continue
            try:
                with db.transaction():
                    row=db.execute('SELECT attempts,body FROM inbox WHERE tenant_id=%s AND project_id=%s AND source=%s AND delivery_id=%s AND '+pending+' FOR UPDATE',key).fetchone()
                    if row is None: continue
                    if row[0] >= max_attempts:
                        # Every allowed attempt was used without a recorded outcome: the process died mid-row.
                        db.execute("UPDATE inbox SET parked_at=now(),last_error=coalesce(last_error,'interrupted') WHERE tenant_id=%s AND project_id=%s AND source=%s AND delivery_id=%s",key)
                        continue
                    db.execute("UPDATE inbox SET attempts=attempts+1,last_error='interrupted' WHERE tenant_id=%s AND project_id=%s AND source=%s AND delivery_id=%s",key)
                    body=bytes(row[1])
                try:
                    with db.transaction():
                        result=process(db,[tenant_id,project_id],source,body)
                        if not isinstance(result,dict) or result.get('processing') == 'pending':
                            raise ValueError('adapter did not process delivery')
                        receipt=db.execute('SELECT receipt_id,result FROM inbox WHERE tenant_id=%s AND project_id=%s AND source=%s AND delivery_id=%s',key).fetchone()
                        if receipt[0] is None:
                            db.execute('UPDATE inbox SET result=%s,processed_at=now(),last_error=NULL WHERE tenant_id=%s AND project_id=%s AND source=%s AND delivery_id=%s',(Jsonb(result),*key))
                        elif result.get('result') == 'dead_letter':
                            # The sender keeps getting its receipt; the receipt itself becomes a dead
                            # letter and gives up its semantic identity, so an operator replay can claim it.
                            reason=result.get('reason') if result.get('reason') in ('event_time_in_future','event_outside_retention_window') else 'unprocessable'
                            response={'result':'dead_letter','receipt_id':receipt[0],'reason':reason}
                            db.execute("DELETE FROM inbox_identities WHERE tenant_id=%s AND project_id=%s AND source=%s AND receipt_id=%s",(tenant_id,project_id,source,receipt[0]))
                            db.execute("UPDATE inbox SET result=%s,status='dead_letter',reason=%s,processed_at=now(),last_error=NULL WHERE tenant_id=%s AND project_id=%s AND source=%s AND delivery_id=%s",(Jsonb(response),reason,*key))
                        else:
                            # A contract receipt keeps the response its sender got, now marked done.
                            db.execute('UPDATE inbox SET result=%s,processed_at=now(),last_error=NULL WHERE tenant_id=%s AND project_id=%s AND source=%s AND delivery_id=%s',(Jsonb(dict(receipt[1],processing='done')),*key))
                    count += 1
                except Exception as exc:
                    db.execute('''UPDATE inbox SET last_error=%s,parked_at=CASE WHEN attempts >= %s THEN now() ELSE NULL END
                        WHERE tenant_id=%s AND project_id=%s AND source=%s AND delivery_id=%s''',(type(exc).__name__,max_attempts,*key))
            finally:
                db.execute('SELECT pg_advisory_unlock(hashtextextended(%s,0))',(lock,))
    return count
