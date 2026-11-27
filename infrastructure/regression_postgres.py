"""PostgreSQL regression observations within the caller transaction."""
import time
from psycopg.types.json import Jsonb

class PostgresRegressionRepository:
    def __init__(self,scope,axis_writer):
        self.scope,self.axis_writer=scope,axis_writer

    def confirmed_regression(self,db,bug_id,occurrence_id,observed_at,environment):
        scope=self.scope
        delta=self.regression_delta(db,bug_id,observed_at,environment)
        if delta is None: return
        details={'occurrence_id':str(occurrence_id),'delta_s':delta}
        if abs(delta) <= 300:
            details['needs_reconcile']=True
            db.execute("INSERT INTO axis_events (tenant_id,project_id,bug_id,axis,environment,state,source,observed_at,received_at,sequence,details,outcome,delta_s) VALUES (%s,%s,%s,'verification','','suspected_regression','occurrence',%s,%s,0,%s,'ambiguous',%s)",(*scope,bug_id,observed_at,time.time(),Jsonb(details),delta))
        elif delta > 0:
            self.axis_writer(db,bug_id,'verification','suspected_regression','occurrence',observed_at,0,details,'')
    def regression_delta(self,db,bug_id,observed_at,environment):
        scope=(*self.scope,bug_id)
        triggers=[x['observed_at'] for x in db.execute("SELECT observed_at FROM axes WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND axis='verification' AND state='verified_fixed'",scope).fetchall()
                  if observed_at >= x['observed_at']-300]
        if environment:
            # A deploy counts only while the bug's counted merge requests were effective in the
            # occurrence's environment. The windows are rewritten by every containment job, so a
            # change of the linked MRs replaces them.
            rows=db.execute("""SELECT d.contained_windows FROM bug_deployments d
                WHERE d.tenant_id=%s AND d.project_id=%s AND d.bug_id=%s AND d.environment=%s""",(*scope,environment)).fetchall()
            for row in rows:
                for start,end in row['contained_windows']:
                    if observed_at >= start-300 and (end is None or observed_at < end): triggers.append(start)
        return observed_at-max(triggers) if triggers else None
