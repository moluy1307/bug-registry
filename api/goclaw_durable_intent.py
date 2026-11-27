"""Internal correlation primitive, not an authorization or dispatch API.

Callers must authorize the actor, channel, project and agent before invoking.
The GoClaw response assigns call_id; it is not inferred from AI output.
"""
import re
import uuid
import psycopg
from contextlib import nullcontext
from psycopg.rows import dict_row

class IntentConflict(Exception):
    pass

def _scope(tenant, project):
    if not all(isinstance(x,str) and x.strip() and len(x)<=200 for x in (tenant,project)):
        raise ValueError('scope required')

def _uuid(value):
    return str(uuid.UUID(value))

def _row(row):
    return {'bug_id':str(row['bug_id']), 'agent_id':str(row['agent_id']),
            'request_sha256':row['request_sha256'],
            'call_id':str(row['call_id']) if row['call_id'] else None,
            'status':'bound' if row['call_id'] else 'pending'}

def create_intent(dsn, *, tenant, project, bug, agent, key, request_hash, db=None):
    _scope(tenant,project)
    bug,agent,key=map(_uuid,(bug,agent,key))
    if not isinstance(request_hash,str) or not re.fullmatch(r'[0-9a-f]{64}',request_hash):
        raise ValueError('request hash required')
    with (psycopg.connect(dsn,row_factory=dict_row,connect_timeout=3) if db is None else nullcontext(db)) as db:
        db.execute('''INSERT INTO goclaw_durable_intents
          (tenant_id,project_id,idempotency_key,bug_id,agent_id,request_sha256)
          VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING''',
          (tenant,project,key,bug,agent,request_hash))
        row=db.execute('''SELECT bug_id,agent_id,request_sha256,call_id FROM goclaw_durable_intents
          WHERE tenant_id=%s AND project_id=%s AND idempotency_key=%s''',(tenant,project,key)).fetchone()
        if not row or (str(row['bug_id']),str(row['agent_id']),row['request_sha256'])!=(bug,agent,request_hash):
            raise IntentConflict('idempotency key already used for a different intent')
        return _row(row)

def bind_call(dsn,tenant,project,key,call_id):
    _scope(tenant,project);key,call_id=map(_uuid,(key,call_id))
    try:
        with psycopg.connect(dsn,row_factory=dict_row,connect_timeout=3) as db:
            row=db.execute('''SELECT bug_id,agent_id,request_sha256,call_id FROM goclaw_durable_intents
              WHERE tenant_id=%s AND project_id=%s AND idempotency_key=%s FOR UPDATE''',(tenant,project,key)).fetchone()
            if not row: raise LookupError('intent not found')
            if row['call_id'] and str(row['call_id'])!=call_id: raise IntentConflict('intent already bound to another call')
            if not row['call_id']:
                db.execute('''UPDATE goclaw_durable_intents SET call_id=%s,bound_at=now()
                  WHERE tenant_id=%s AND project_id=%s AND idempotency_key=%s''',(call_id,tenant,project,key))
                row['call_id']=call_id
            return _row(row)
    except psycopg.errors.UniqueViolation as exc:
        raise IntentConflict('call already bound to another intent') from exc
