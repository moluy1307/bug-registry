"""PostgreSQL correlation repository operating in its caller's transaction."""
from psycopg.types.json import Jsonb
from domain.correlation import decision_effect

class PostgresCorrelationRepository:
    def __init__(self,scope,confirmed_regression):
        self.scope,self.confirmed_regression=scope,confirmed_regression

    def decide(self, db, occurrence_id, bug_id, decision, evidence, principal, expected_occurrence_bug=None):
        from infrastructure.locking import lock_bugs as _lock_bugs
        scope=self.scope
        occurrence=db.execute('SELECT bug_id,observed_at,environment,source FROM occurrences WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE',(*scope,occurrence_id)).fetchone()
        if not occurrence or (expected_occurrence_bug is not None and occurrence['bug_id'] != expected_occurrence_bug): raise ValueError('occurrence unavailable')
        if db.execute("SELECT 1 FROM candidates WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s AND decision='confirm'",(*scope,occurrence_id)).fetchone():
            raise ValueError('occurrence already confirmed')
        # Both bugs change below; lock them in id order, the same order occurrence() uses.
        _lock_bugs(db,scope,[bug_id,occurrence['bug_id']],'UPDATE')
        target=db.execute('SELECT superseded_by FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s',(*scope,bug_id)).fetchone()
        if not target or (decision == 'confirm' and target['superseded_by'] is not None): raise ValueError('target is not canonical')
        row=db.execute("UPDATE candidates SET decision=%s,evidence=%s,actor=%s WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s AND bug_id=%s AND decision IS NULL RETURNING bug_id", (decision,Jsonb(evidence),principal.actor,*scope,occurrence_id,bug_id)).fetchone()
        if not row: raise ValueError('candidate unavailable')
        effect=decision_effect(decision,occurrence['source'])
        if effect == 'link_alert':
            db.execute('INSERT INTO confirmed_alert_links (tenant_id,project_id,occurrence_id,bug_id,actor) VALUES (%s,%s,%s,%s,%s)', (*scope,occurrence_id,bug_id,principal.actor))
            db.execute("UPDATE candidates SET decision='superseded' WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s AND decision IS NULL",(*scope,occurrence_id))
        elif effect == 'reassign_occurrence':
            db.execute('UPDATE occurrences SET bug_id=%s WHERE tenant_id=%s AND project_id=%s AND id=%s',(bug_id,*scope,occurrence_id))
            db.execute("UPDATE candidates SET decision='superseded' WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s AND decision IS NULL",(*scope,occurrence_id))
            db.execute("UPDATE bugs SET superseded_by=%s WHERE tenant_id=%s AND project_id=%s AND id=%s AND NOT EXISTS (SELECT 1 FROM occurrences WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND source<>'graylog_alert')",(bug_id,*scope,occurrence['bug_id'],*scope,occurrence['bug_id']))
            self.confirmed_regression(db,bug_id,occurrence_id,occurrence['observed_at'],occurrence['environment'])
