"""PostgreSQL occurrence repository. One call owns one transaction.

Lock acquisition order and idempotency are intentionally preserved here.
"""
import os
import time
import uuid
from psycopg.types.json import Jsonb
from domain.occurrence import OccurrenceRejected, validate_replay, graylog_counterpart

class PostgresOccurrenceRepository:
    def __init__(self,scope,connect,regression_delta):
        self.scope,self.connect,self.regression_delta=scope,connect,regression_delta

    def record(self, source, key, signature, observed_at, environment, group_key):
        from infrastructure.locking import lock_bugs as _lock_bugs
        scope=self.scope
        with self.connect() as db:
            if source in ('graylog', 'graylog_alert'):
                # Serialize the two views of the exact same Graylog message ID.
                db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))', ('|'.join(('graylog_identity',*scope,key)),))
            db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))', ('|'.join((*scope,source,key)),))
            existing=db.execute('SELECT id,bug_id,signature,environment,observed_at,group_key FROM occurrences WHERE tenant_id=%s AND project_id=%s AND source=%s AND occurrence_key=%s',(*scope,source,key)).fetchone()
            if existing:
                validate_replay(existing,signature,environment,group_key)
                oid=existing['id']; bid=existing['bug_id']; observed_at=existing['observed_at']
            else:
                bid=uuid.uuid4(); oid=uuid.uuid4()
                counterpart = None
                if source in ('graylog', 'graylog_alert'):
                    other = graylog_counterpart(source)
                    counterpart = db.execute('''SELECT status_canonical(o.tenant_id,o.project_id,COALESCE(l.bug_id,o.bug_id)) AS bug_id
                        FROM occurrences o LEFT JOIN confirmed_alert_links l ON
                        (l.tenant_id,l.project_id,l.occurrence_id)=(o.tenant_id,o.project_id,o.id)
                        WHERE o.tenant_id=%s AND o.project_id=%s AND o.source=%s AND o.occurrence_key=%s''', (*scope, other, key)).fetchone()
                    if counterpart:
                        if counterpart['bug_id'] is None: raise OccurrenceRejected('canonical bug unavailable')
                        bid = counterpart['bug_id']
                # Serialize first occurrences of one signature so concurrent ones see each other's bug.
                # Lock order is always key, then signature, so this cannot deadlock.
                db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))', ('|'.join(('signature',*scope,signature)),))
                prior=db.execute('SELECT id FROM bugs WHERE tenant_id=%s AND project_id=%s AND signature=%s AND superseded_by IS NULL AND id<>%s ORDER BY created_at DESC, id LIMIT 5',(*scope,signature,bid)).fetchall()
                if not counterpart:
                    db.execute('INSERT INTO bugs (tenant_id,project_id,id,signature) VALUES (%s,%s,%s,%s)',(*scope,bid,signature))
                    # Explicitly scoped isolated lab only. Enqueue in this same
                    # transaction, so a crash cannot lose the first request.
                    if (source in ('graylog','graylog_alert') and os.environ.get('REGISTRY_GOC_LAB_AUTO')=='enabled'
                        and os.environ.get('REGISTRY_GOC_LAB_TENANT')==scope[0]
                        and os.environ.get('REGISTRY_GOC_LAB_PROJECT')==scope[1]):
                        if os.environ.get('REGISTRY_MIGRATION_PROFILE')=='production':
                            raise ValueError('GoClaw lab mode is unavailable in production image')
                        db.execute('''INSERT INTO goclaw_investigation_queue_lab
                          (tenant_id,project_id,bug_id,request_id) VALUES (%s,%s,%s,%s)
                          ON CONFLICT (tenant_id,project_id,bug_id) DO NOTHING''',(*scope,bid,uuid.uuid4()))
                    if (source in ('graylog','graylog_alert') and os.environ.get('REGISTRY_GOCLAW_INVESTIGATION')=='enabled'
                        and os.environ.get('REGISTRY_GOCLAW_READONLY_POLICY_CONFIRMED')=='enabled'
                        and os.environ.get('REGISTRY_GOCLAW_SCOPE_TENANT')==scope[0]
                        and os.environ.get('REGISTRY_GOCLAW_SCOPE_PROJECT')==scope[1]):
                        db.execute('''INSERT INTO goclaw_investigation_queue
                          (tenant_id,project_id,bug_id,request_id) VALUES (%s,%s,%s,%s)
                          ON CONFLICT (tenant_id,project_id,bug_id) DO NOTHING''',(*scope,bid,uuid.uuid4()))
                grouped=[]
                if group_key is not None:
                    db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))', ('|'.join(('group',*scope,group_key)),))
                    grouped=db.execute('''SELECT DISTINCT b.id,b.created_at FROM occurrences o JOIN bugs b ON b.tenant_id=o.tenant_id AND b.project_id=o.project_id AND b.id=o.bug_id
                        WHERE o.tenant_id=%s AND o.project_id=%s AND o.group_key=%s AND b.superseded_by IS NULL ORDER BY b.created_at DESC, b.id LIMIT 5''',(*scope,group_key)).fetchall()
                db.execute('INSERT INTO occurrences (tenant_id,project_id,id,bug_id,source,occurrence_key,signature,observed_at,environment,group_key) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(*scope,oid,bid,source,key,signature,observed_at,environment,group_key))
                for candidate in prior:
                    db.execute('INSERT INTO candidates (tenant_id,project_id,occurrence_id,bug_id,score,reason) VALUES (%s,%s,%s,%s,%s,%s)',(*scope,oid,candidate['id'],0.8,'exact normalized signature; root cause unconfirmed'))
                for candidate in grouped:
                    if candidate['id'] == bid: continue
                    # Same bug by signature and by grouping: one candidate that names both reasons.
                    db.execute('''INSERT INTO candidates (tenant_id,project_id,occurrence_id,bug_id,score,reason) VALUES (%s,%s,%s,%s,%s,%s)
                        ON CONFLICT (tenant_id,project_id,occurrence_id,bug_id) DO UPDATE SET reason=candidates.reason||'; '||excluded.reason''',
                        (*scope,oid,candidate['id'],0.6,'grouped by %s; grouping is evidence, not confirmation' % source))
            candidates=db.execute('SELECT bug_id,score,reason,decision FROM candidates WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s ORDER BY bug_id',(*scope,oid)).fetchall()
            # A deployment recheck holds the bug row FOR UPDATE while it writes bug_deployments and
            # flags late regressions. Sharing the row lock here serializes with it, so either this
            # read sees the new deploy state or the recheck sees this occurrence.
            _lock_bugs(db,scope,[c['bug_id'] for c in candidates],'SHARE')
            for c in candidates:
                delta=self.regression_delta(db,c['bug_id'],observed_at,environment)
                c['candidate_regression']=delta is not None
                if delta is not None and not existing:
                    db.execute("INSERT INTO axis_events (tenant_id,project_id,bug_id,axis,environment,state,source,observed_at,received_at,sequence,details,outcome,delta_s) VALUES (%s,%s,%s,'verification','','suspected_regression','occurrence',%s,%s,0,%s,'candidate',%s)",(*scope,c['bug_id'],observed_at,time.time(),Jsonb({'occurrence_id':str(oid)}),delta))
                c['bug_id']=str(c['bug_id'])
            return {'occurrence_id':str(oid),'bug_id':str(bid),'candidates':candidates}
