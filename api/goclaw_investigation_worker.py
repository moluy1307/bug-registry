"""Scoped GoClaw worker, run by the configured jobs process.

Entries must be inserted by trusted ingest or an operator. A crash after claiming is
uncertain and requires reconciliation, never a blind automatic retry.
"""
import os
from api.goclaw_investigation import investigate_once

def run_one(registry,agent,callback_url,client,*,production=False):
    scope=(registry.tenant_id,registry.project_id)
    table='goclaw_investigation_queue' if production else 'goclaw_investigation_queue_lab'
    with registry.connect() as db:
        row=db.execute('''WITH candidate AS (SELECT q.request_id FROM '''+table+''' q
          WHERE q.tenant_id=%s AND q.project_id=%s AND q.state='pending' AND EXISTS (
            SELECT 1 FROM occurrences o JOIN alert_display_evidence e ON (o.tenant_id,o.project_id,o.id)=(e.tenant_id,e.project_id,e.occurrence_id)
            WHERE (o.tenant_id,o.project_id,o.bug_id)=(q.tenant_id,q.project_id,q.bug_id) AND e.title<>'')
          -- A candidate is not a confirmed duplicate. Investigation is read-only
          -- and must not be suppressed while a human has yet to review it.
          AND EXISTS (SELECT 1 FROM bugs b WHERE (b.tenant_id,b.project_id,b.id)=(q.tenant_id,q.project_id,q.bug_id) AND b.superseded_by IS NULL)
          ORDER BY q.created_at
          FOR UPDATE SKIP LOCKED LIMIT 1)
          UPDATE '''+table+''' q SET state='claimed',updated_at=now()
          FROM candidate c WHERE q.tenant_id=%s AND q.project_id=%s AND q.request_id=c.request_id
          RETURNING q.bug_id,q.request_id''',(*scope,*scope)).fetchone()
    if not row:return None
    try:
        with registry.connect() as db:
            ev=db.execute('''SELECT e.title,o.environment,e.graylog_index,e.graylog_message_id,o.id AS occurrence_id FROM occurrences o
              JOIN alert_display_evidence e ON (o.tenant_id,o.project_id,o.id)=(e.tenant_id,e.project_id,e.occurrence_id)
              WHERE o.tenant_id=%s AND o.project_id=%s AND o.bug_id=%s AND e.title<>'' ORDER BY e.observed_at LIMIT 1''',(*scope,row['bug_id'])).fetchone()
        if not ev:raise ValueError('evidence unavailable')
        evidence={'title':ev['title'],'environment':ev['environment'] or '',
                  'graylog_index':ev['graylog_index'] or '','graylog_id':ev['graylog_message_id'] or ''}
        from api.display_evidence import graylog_link,safe_stack_locations
        evidence['graylog_url']=graylog_link(os.environ.get('REGISTRY_GRAYLOG_PUBLIC_ORIGIN',''),evidence['graylog_index'],evidence['graylog_id']) or ''
        if os.environ.get('REGISTRY_STORE_ALERT_STACK_LOCATIONS')=='enabled':
            with registry.connect() as db:
                stack=db.execute('''SELECT frames FROM alert_stack_evidence WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s''',
                                 (*scope,ev['occurrence_id'])).fetchone()
            evidence['stack_locations']=safe_stack_locations(stack['frames']) if stack else []
        call=investigate_once(registry,row['bug_id'],agent,row['request_id'],callback_url,client=client,evidence=evidence,
                              claim_table='goclaw_submit_claim' if production else 'goclaw_submit_claim_lab')
    except Exception:
        with registry.connect() as db:
            db.execute('UPDATE '+table+''' SET state='uncertain',updated_at=now()
              WHERE tenant_id=%s AND project_id=%s AND request_id=%s AND state='claimed' ''',(*scope,row['request_id']))
        return 'uncertain'
    with registry.connect() as db:
        db.execute('UPDATE '+table+''' SET state='submitted',call_id=%s,updated_at=now()
          WHERE tenant_id=%s AND project_id=%s AND request_id=%s AND state='claimed' ''',(call,*scope,row['request_id']))
    return 'submitted'
