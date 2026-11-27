"""PostgreSQL read projections; each public read retains its own transaction."""

class PostgresRegistryReads:
    def __init__(self,scope,connect,links):
        self.scope,self.connect,self.links=scope,connect,links

    def get(self, bug_id):
        from application.views import deployment_view as _deployment_view
        with self.connect() as db:
            result=db.execute('''SELECT b.id,count(o.id) AS occurrences FROM bugs b LEFT JOIN occurrences o
                ON o.tenant_id=b.tenant_id AND o.project_id=b.project_id AND o.bug_id=b.id AND o.source='graylog'
                WHERE b.tenant_id=%s AND b.project_id=%s AND b.id=%s GROUP BY b.id''', (*self.scope,bug_id)).fetchone()
            if result is not None:
                result['regression_candidates']=db.execute("SELECT observed_at,details,delta_s FROM axis_events WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND outcome='candidate' ORDER BY id",(*self.scope,bug_id)).fetchall()
                result['deployments']=[_deployment_view(x) for x in self._deployment_rows(db,bug_id)]
                result['merge_requests']=self._merge_request_views(db,bug_id)
            return result
    def _merge_request_views(self,db,bug_id):
        """BugView.merge_requests: linked MRs with supersession and their events in event_time order."""
        from application.views import iso as _iso
        out=[]
        for link in self.links(db,bug_id):
            events=db.execute('''SELECT state,merge_commit,revert_commit,merged_at,event_time,outcome FROM merge_request_events WHERE tenant_id=%s AND project_id=%s
                AND gitlab_project_id=%s AND mr_id=%s ORDER BY event_time,id''',(self.scope[0],self.scope[1],link['gitlab_project_id'],link['mr_id'])).fetchall()
            out.append({'gitlab_project_id':link['gitlab_project_id'],'mr_id':link['mr_id'],'superseded_by':link['superseded_by'],'superseded_at':_iso(link['superseded_at']),
                'events':[{'kind':'merge_request','gitlab_project_id':link['gitlab_project_id'],'mr_id':link['mr_id'],'state':e['state'],'merge_commit':e['merge_commit'],
                    'revert_commit':e['revert_commit'],'merged_at':_iso(e['merged_at']),'event_time':_iso(e['event_time']),'outcome':e['outcome']} for e in events]})
        return out
    def deployments(self, bug_id):
        with self.connect() as db:
            return self._deployment_rows(db,bug_id)
    def _deployment_rows(self,db,bug_id):
        return db.execute('''SELECT b.gitlab_project_id,b.environment,b.state,b.containment,b.reason,b.fix_commit,b.deployment_id,b.version,b.commit,b.event_time,b.check_method,b.contained_merge_commit,
            b.contained_revert_commit,b.contained_windows,b.checked_at,b.evaluated_at,b.fresh_until,b.recheck_pending,b.unchecked_since,
            (SELECT d.received_at FROM deployments d WHERE d.tenant_id=b.tenant_id AND d.project_id=b.project_id AND d.gitlab_project_id=b.gitlab_project_id
              AND d.deployment_id=b.deployment_id AND d.state='deployed') AS received_at
            FROM bug_deployments b WHERE b.tenant_id=%s AND b.project_id=%s AND b.bug_id=%s ORDER BY b.gitlab_project_id,b.environment''',(*self.scope,bug_id)).fetchall()
    def resolve_alert_bugs(self, alert_event_id):
        """Read-only lookup: resolve canonical bug IDs from graylog_alert evidence for alert_event_id."""
        if not isinstance(alert_event_id, str) or not alert_event_id:
            return []
        with self.connect() as db:
            rows = db.execute('''WITH RECURSIVE seed AS (
                SELECT o.id AS occ_id, COALESCE(cal.bug_id, o.bug_id) AS bug_id
                FROM occurrences o
                LEFT JOIN confirmed_alert_links cal
                    ON cal.tenant_id=o.tenant_id AND cal.project_id=o.project_id AND cal.occurrence_id=o.id
                WHERE o.tenant_id=%s AND o.project_id=%s AND o.source='graylog_alert' AND o.occurrence_key=%s
            ), chain AS (
                SELECT b.id, b.superseded_by, ARRAY[b.id] AS visited
                FROM seed s JOIN bugs b ON b.tenant_id=%s AND b.project_id=%s AND b.id=s.bug_id
                UNION ALL
                SELECT b.id, b.superseded_by, c.visited||b.id
                FROM chain c JOIN bugs b ON b.tenant_id=%s AND b.project_id=%s AND b.id=c.superseded_by
                WHERE NOT b.id=ANY(c.visited)
            )
            SELECT DISTINCT id::text AS bug_id FROM chain WHERE superseded_by IS NULL ORDER BY bug_id''',
            (self.scope[0], self.scope[1], alert_event_id, self.scope[0], self.scope[1], self.scope[0], self.scope[1])).fetchall()
        return [r['bug_id'] for r in rows]
    def bound_channels(self, bug_id):
        with self.connect() as db:
            return [r['channel_id'] for r in db.execute('SELECT DISTINCT channel_id FROM message_bindings WHERE tenant_id=%s AND project_id=%s AND bug_id=%s ORDER BY channel_id',(*self.scope,bug_id)).fetchall()]
    def message_bugs(self, channel_id, buzz_event_id):
        with self.connect() as db:
            return [str(r['bug_id']) for r in db.execute('SELECT bug_id FROM message_bindings WHERE tenant_id=%s AND project_id=%s AND channel_id=%s AND buzz_event_id=%s ORDER BY bug_id',(self.scope[0],self.scope[1],channel_id,buzz_event_id)).fetchall()]
    def axes(self, bug_id):
        with self.connect() as db:
            return db.execute('SELECT axis,environment,state,source,observed_at,sequence,details FROM axes WHERE tenant_id=%s AND project_id=%s AND bug_id=%s ORDER BY axis,environment',(*self.scope,bug_id)).fetchall()
