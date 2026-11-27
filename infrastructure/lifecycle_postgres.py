"""PostgreSQL lifecycle event projection in caller-owned transaction."""
import time
from psycopg.types.json import Jsonb

class PostgresLifecycleRepository:
    def __init__(self,scope):
        self.scope=scope

    def apply(self,db,bug_id,axis,state,source,observed_at,sequence,details,environment):
        from domain.lifecycle import apply
        bug=db.execute('SELECT id FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE',(*self.scope,bug_id)).fetchone()
        if not bug: raise ValueError('bug unavailable')
        row=db.execute('SELECT state,source,observed_at,sequence,details FROM axes WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND axis=%s AND environment=%s',(self.scope[0],self.scope[1],bug_id,axis,environment)).fetchone()
        axes={axis:row} if row else {}
        now=time.time()
        try:
            applied=apply(axes,axis,state,source,observed_at,sequence,details)
            outcome='tie_kept' if applied == 'tie_kept' else ('applied' if applied else 'stale')
        except (ValueError, TypeError):
            applied=False
            outcome='future' if observed_at > now+300 else 'invalid'
        db.execute('INSERT INTO axis_events (tenant_id,project_id,bug_id,axis,environment,state,source,observed_at,received_at,sequence,details,outcome,delta_s) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(self.scope[0],self.scope[1],bug_id,axis,environment,state,source,observed_at,now,sequence,Jsonb(details),outcome,observed_at-now if outcome=='future' else None))
        if not applied: return outcome
        details=axes[axis]['details']
        db.execute('''INSERT INTO axes VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (tenant_id,project_id,bug_id,axis,environment) DO UPDATE SET
            state=excluded.state,source=excluded.source,observed_at=excluded.observed_at,sequence=excluded.sequence,details=excluded.details''',
            (self.scope[0],self.scope[1],bug_id,axis,environment,axes[axis]['state'],axes[axis]['source'],axes[axis]['observed_at'],axes[axis]['sequence'],Jsonb(details)))
        return outcome
