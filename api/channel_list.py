"""Channel-scoped list query matching the legacy HTTP boundary."""

def list_channel(store, tenant, project, channel, before, limit):
    with store.connect() as db:
        rows=db.execute('''WITH visible AS (
            SELECT DISTINCT b.id,b.bug_number FROM message_bindings m
            JOIN bugs b ON b.tenant_id=m.tenant_id AND b.project_id=m.project_id
            AND b.id=status_canonical(m.tenant_id,m.project_id,m.bug_id)
            WHERE m.tenant_id=%s AND m.project_id=%s AND m.channel_id=%s AND b.bug_number<%s
            ORDER BY b.bug_number DESC LIMIT %s)
            SELECT v.id::text AS id,v.bug_number,
              (SELECT count(*) FROM occurrences o WHERE o.tenant_id=%s AND o.project_id=%s
                  AND o.bug_id=v.id AND o.source='graylog') AS occurrences,
              COALESCE((SELECT jsonb_object_agg(a.axis,a.state) FROM axes a
                  WHERE a.tenant_id=%s AND a.project_id=%s AND a.bug_id=v.id AND a.environment=''
                  AND COALESCE(a.details->>'needs_reconcile','false') <> 'true'), '{}'::jsonb) AS states,
              EXISTS (SELECT 1 FROM bug_merge_requests l JOIN merge_requests mr
                  ON (mr.tenant_id,mr.project_id,mr.gitlab_project_id,mr.mr_id)=
                     (l.tenant_id,l.project_id,l.gitlab_project_id,l.mr_id)
                  WHERE l.tenant_id=%s AND l.project_id=%s AND l.bug_id=v.id
                    AND l.superseded_by_mr_id IS NULL AND mr.state IN ('open','opened')) AS has_open_mr
              ,(SELECT NULLIF(e.title,'') FROM alert_display_evidence e
                  JOIN occurrences o ON (o.tenant_id,o.project_id,o.id)=(e.tenant_id,e.project_id,e.occurrence_id)
                  JOIN message_bindings m ON (m.tenant_id,m.project_id,m.alert_event_id)=(o.tenant_id,o.project_id,o.occurrence_key)
                  WHERE o.tenant_id=%s AND o.project_id=%s AND o.source='graylog_alert' AND m.channel_id=%s
                    AND status_canonical(m.tenant_id,m.project_id,m.bug_id)=v.id
                  ORDER BY e.observed_at DESC LIMIT 1) AS title
            FROM visible v ORDER BY v.bug_number DESC''',
            (tenant,project,channel,before,limit+1,tenant,project,tenant,project,tenant,project,tenant,project,channel)).fetchall()
    more=len(rows)>limit
    rows=rows[:limit]
    return {"bugs":rows,"next_before":rows[-1]["bug_number"] if more else None}
