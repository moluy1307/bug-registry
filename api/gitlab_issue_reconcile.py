"""Refresh only already-trusted issue links from a project-pinned GitLab API."""
import time
from ingest.gitlab import gitlab_time, unix


class IssueReconciler:
    def __init__(self,registry,client,limit=50,deadline_seconds=10):
        if not 1<=limit<=100 or not 0 < deadline_seconds <= 30: raise ValueError('invalid issue batch limit')
        self.registry,self.client,self.limit,self.deadline_seconds=registry,client,limit,deadline_seconds

    def run_once(self):
        scope=(self.registry.tenant_id,self.registry.project_id,self.client.project)
        with self.registry.connect() as db:
            lock='issue-reconcile|'+ '|'.join(scope)
            if not db.execute('SELECT pg_try_advisory_lock(hashtextextended(%s,0)) AS acquired',(lock,)).fetchone()['acquired']:
                return {'checked':0,'updated':0,'unanswered':0}
            try:
                return self._run_locked(db,scope)
            finally:
                db.rollback()
                db.execute('SELECT pg_advisory_unlock(hashtextextended(%s,0))',(lock,))

    def _run_locked(self,db,scope):
        db.execute('''INSERT INTO gitlab_issue_reconcile_cursor (tenant_id,project_id,gitlab_project_id)
            VALUES (%s,%s,%s) ON CONFLICT DO NOTHING''',scope)
        cursor=db.execute('''SELECT issue_iid FROM gitlab_issue_reconcile_cursor
            WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s''',scope).fetchone()['issue_iid']
        db.commit()
        with self.registry.connect() as query:
            rows=query.execute('''SELECT DISTINCT issue_iid FROM gitlab_issue_links
                WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND issue_iid>%s
                ORDER BY issue_iid LIMIT %s''',(*scope,cursor,self.limit)).fetchall()
        if not rows:
            db.execute('''UPDATE gitlab_issue_reconcile_cursor SET issue_iid='',updated_at=now()
                WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s''',scope)
            db.commit()
            return {'checked':0,'updated':0,'unanswered':0}
        result={'checked':0,'updated':0,'unanswered':0}
        deadline=time.monotonic()+self.deadline_seconds
        for row in rows:
            if time.monotonic()>=deadline: break
            iid=row['issue_iid']; result['checked']+=1
            try:
                data=self.client.issue(self.client.project,iid)
                stamp=unix(gitlab_time(data['updated_at']))
                if stamp is None or stamp>time.time()+300: raise ValueError('invalid source timestamp')
                with self.registry.connect() as db:
                    from registry import lock_issue_evidence_scope
                    lock_issue_evidence_scope(db,*scope[:2])
                    changed=db.execute('''UPDATE gitlab_issue_links SET state=%s,event_time=%s
                        WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND issue_iid=%s AND event_time<%s''',
                        (data['state'],stamp,*scope,iid,stamp)).rowcount
                result['updated']+=changed
            except Exception:
                result['unanswered']+=1
            db.execute('''UPDATE gitlab_issue_reconcile_cursor SET issue_iid=%s,updated_at=now()
                WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s''',(iid,*scope))
            db.commit()
        if result['checked']==len(rows) and len(rows)<self.limit:
            db.execute('''UPDATE gitlab_issue_reconcile_cursor SET issue_iid='',updated_at=now()
                WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s''',scope)
            db.commit()
        return result
