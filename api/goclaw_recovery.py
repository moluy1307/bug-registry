"""Recover a GoClaw call only from an independently authenticated resolver."""
import uuid
import psycopg
from api.goclaw_durable_intent import bind_call

class SubmissionUncertain(Exception): pass

def reconcile_submission(dsn,tenant,project,key,resolver,*,production=False):
    table='goclaw_submit_claim' if production else 'goclaw_submit_claim_lab'
    with psycopg.connect(dsn,connect_timeout=3) as db:
        row=db.execute('''SELECT i.agent_id,i.request_sha256,i.call_id FROM goclaw_durable_intents i
          JOIN '''+table+''' c USING (tenant_id,project_id,idempotency_key)
          WHERE i.tenant_id=%s AND i.project_id=%s AND i.idempotency_key=%s''',(tenant,project,key)).fetchone()
    if not row:raise SubmissionUncertain('claimed intent unavailable')
    try:
        observed=resolver.lookup(key)
        if (not isinstance(observed,dict) or observed.get('key')!=key or
            observed.get('request_sha256')!=row[1] or observed.get('agent_id')!=str(row[0])):
            raise ValueError('mismatched upstream evidence')
        call=str(uuid.UUID(observed['call_id']))
        if row[2] and str(row[2])!=call:raise ValueError('call identity changed')
        result=bind_call(dsn,tenant,project,key,call)['call_id']
        if production:
            with psycopg.connect(dsn,connect_timeout=3) as db:
                db.execute('''UPDATE goclaw_investigation_queue SET state='submitted',call_id=%s,updated_at=now()
                  WHERE tenant_id=%s AND project_id=%s AND request_id=%s AND state IN ('claimed','uncertain')''',
                  (result,tenant,project,key))
        return result
    except Exception as exc:
        raise SubmissionUncertain('upstream identity not established') from exc
