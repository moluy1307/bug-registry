"""Read a scoped status snapshot from registry tables."""
from datetime import datetime, timezone
import math
import os
import time
from api.display_evidence import graylog_link


def _time(value):
    if value is None or not math.isfinite(float(value)):
        return None
    try:
        return datetime.fromtimestamp(float(value), timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def read_snapshot(registry, bug_id, *, channel_id=None):
    scope = (registry.tenant_id, registry.project_id, bug_id)
    with registry.connect() as db:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        bug = db.execute('''WITH RECURSIVE chain AS (
            SELECT b.id,b.bug_number,b.superseded_by,ARRAY[b.id] AS visited FROM bugs b WHERE b.tenant_id=%s AND b.project_id=%s AND b.id=COALESCE(
            (SELECT l.bug_id FROM confirmed_alert_links l JOIN occurrences o ON (o.tenant_id,o.project_id,o.id)=(l.tenant_id,l.project_id,l.occurrence_id)
             WHERE o.tenant_id=b.tenant_id AND o.project_id=b.project_id AND o.bug_id=%s
             AND NOT EXISTS (SELECT 1 FROM occurrences x WHERE (x.tenant_id,x.project_id,x.bug_id)=(o.tenant_id,o.project_id,o.bug_id) AND x.source='graylog')
             ORDER BY l.confirmed_at,l.occurrence_id LIMIT 1),%s::uuid)
            UNION ALL SELECT b.id,b.bug_number,b.superseded_by,c.visited||b.id FROM chain c JOIN bugs b
            ON b.tenant_id=%s AND b.project_id=%s AND b.id=c.superseded_by WHERE NOT b.id=ANY(c.visited))
            SELECT id,bug_number FROM chain WHERE superseded_by IS NULL''', (registry.tenant_id,registry.project_id,bug_id,bug_id,registry.tenant_id,registry.project_id)).fetchone()
        if not bug:
            return None
        scope = (registry.tenant_id, registry.project_id, bug['id'])
        claim = None
        if os.environ.get('REGISTRY_OPERATOR_CLAIM_RELEASE')=='enabled' and channel_id:
            claim=db.execute('''SELECT claim_id,run_state FROM issue_dispatch_claims
                WHERE tenant_id=%s AND project_id=%s AND bug_id=%s''',scope).fetchone()
        observations=[]
        if os.environ.get('REGISTRY_OPERATOR_ISSUE_LINK')=='enabled' and channel_id:
            observations=db.execute('''SELECT o.call_id,o.tool_call_id,o.gitlab_project_id,o.issue_iid,o.received_at
              FROM mcp_observation_inbox o
              JOIN goclaw_durable_intents i ON (i.tenant_id,i.project_id,i.call_id)=(o.tenant_id,o.project_id,o.call_id)
              JOIN goclaw_intent_scopes s USING (tenant_id,project_id,idempotency_key)
              WHERE i.tenant_id=%s AND i.project_id=%s AND i.bug_id=%s AND s.channel_id=%s
                AND o.agent_id=i.agent_id AND o.gitlab_project_id::text=s.gitlab_project_id
                AND o.source_tenant=%s::uuid AND o.webhook_id=%s::uuid AND o.server_id=%s::uuid
              ORDER BY o.received_at DESC LIMIT 20''',(*scope,channel_id,
                os.environ.get('REGISTRY_MCP_OBSERVATION_SOURCE_TENANT','00000000-0000-0000-0000-000000000000'),
                os.environ.get('REGISTRY_MCP_OBSERVATION_WEBHOOK','00000000-0000-0000-0000-000000000000'),
                os.environ.get('REGISTRY_MCP_OBSERVATION_SERVER','00000000-0000-0000-0000-000000000000'))).fetchall()
        occurrences = db.execute("SELECT id, observed_at FROM occurrences WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND source='graylog' ORDER BY observed_at,id", scope).fetchall()
        axes = db.execute('SELECT axis,state,source,observed_at,details FROM axes WHERE tenant_id=%s AND project_id=%s AND bug_id=%s ORDER BY axis,environment', scope).fetchall()
        deployments = db.execute('SELECT environment,state,unchecked_since,event_time FROM bug_deployments WHERE tenant_id=%s AND project_id=%s AND bug_id=%s ORDER BY environment,gitlab_project_id', scope).fetchall()
        candidates = db.execute('''SELECT c.bug_id,c.reason,b.bug_number FROM candidates c JOIN occurrences o
            ON (c.tenant_id,c.project_id,c.occurrence_id)=(o.tenant_id,o.project_id,o.id)
            JOIN bugs b ON (b.tenant_id,b.project_id,b.id)=(c.tenant_id,c.project_id,c.bug_id)
            WHERE o.tenant_id=%s AND o.project_id=%s AND o.bug_id=%s AND c.decision IS NULL
            AND %s::text IS NOT NULL AND EXISTS (
                SELECT 1 FROM message_bindings visible
                WHERE visible.tenant_id=c.tenant_id AND visible.project_id=c.project_id
                  AND visible.channel_id=%s
                  AND status_canonical(visible.tenant_id,visible.project_id,visible.bug_id)=
                      status_canonical(c.tenant_id,c.project_id,c.bug_id))
            ORDER BY c.bug_id,c.reason''', (*scope, channel_id, channel_id)).fetchall()
        issues = db.execute('''SELECT gitlab_project_id,issue_iid,state,event_time FROM trusted_gitlab_issue_links
            WHERE tenant_id=%s AND project_id=%s AND bug_id=%s ORDER BY gitlab_project_id,issue_iid''', scope).fetchall()
        link_review = db.execute('''SELECT EXISTS (
            SELECT 1 FROM gitlab_issue_links raw WHERE (raw.tenant_id,raw.project_id,raw.bug_id)=(%s,%s,%s)
            AND NOT EXISTS (SELECT 1 FROM trusted_gitlab_issue_links trusted
              WHERE (trusted.tenant_id,trusted.project_id,trusted.gitlab_project_id,trusted.issue_iid,trusted.bug_id)=
                    (raw.tenant_id,raw.project_id,raw.gitlab_project_id,raw.issue_iid,raw.bug_id))
            AND EXISTS (SELECT 1 FROM bug_merge_requests mr WHERE
              (mr.tenant_id,mr.project_id,mr.bug_id)=(raw.tenant_id,raw.project_id,raw.bug_id))
            ) AS required''',scope).fetchone()['required']
        mrs = db.execute('''SELECT m.gitlab_project_id,m.mr_id,m.state,m.event_time,m.url,m.url_event_time,l.superseded_by_mr_id
            FROM bug_merge_requests l JOIN merge_requests m ON
              (m.tenant_id,m.project_id,m.gitlab_project_id,m.mr_id)=
              (l.tenant_id,l.project_id,l.gitlab_project_id,l.mr_id)
            WHERE l.tenant_id=%s AND l.project_id=%s AND l.bug_id=%s
            ORDER BY m.gitlab_project_id,m.mr_id''', scope).fetchall()
        ci = db.execute('''SELECT p.state,p.url,p.pipeline_id,p.event_time,p.gitlab_project_id,p.mr_id FROM gitlab_pipelines p
            JOIN bug_merge_requests l ON (l.tenant_id,l.project_id,l.gitlab_project_id,l.mr_id)=
              (p.tenant_id,p.project_id,p.gitlab_project_id,p.mr_id)
            WHERE l.tenant_id=%s AND l.project_id=%s AND l.bug_id=%s
            ORDER BY p.event_time DESC,p.gitlab_project_id,p.pipeline_id LIMIT 1''', scope).fetchone()
        archon = db.execute('''SELECT run_id,state,failure_kind,event_time FROM archon_runs
            WHERE tenant_id=%s AND project_id=%s AND bug_id=%s
            ORDER BY event_time DESC,sequence DESC,dispatch_key DESC LIMIT 1''', scope).fetchone()
        timeline = db.execute('''SELECT axis,state,source,observed_at,outcome,details FROM axis_events
            WHERE tenant_id=%s AND project_id=%s AND bug_id=%s
            ORDER BY received_at DESC, id DESC LIMIT 50''', scope).fetchall()
        ocr = db.execute('''SELECT o.state,o.head_sha,o.source,o.observed_at,o.fresh_until,o.mr_id,o.gitlab_project_id
            FROM ocr_review_status o JOIN bug_merge_requests l
              ON (l.tenant_id,l.project_id,l.gitlab_project_id,l.mr_id)=
                 (o.tenant_id,o.project_id,o.gitlab_project_id,o.mr_id)
            WHERE l.tenant_id=%s AND l.project_id=%s AND l.bug_id=%s
              AND l.superseded_by_mr_id IS NULL ORDER BY o.observed_at DESC LIMIT 1''', scope).fetchone()
        display = db.execute('''SELECT e.title,e.graylog_index,e.graylog_message_id
            FROM alert_display_evidence e JOIN occurrences o ON
              (o.tenant_id,o.project_id,o.id)=(e.tenant_id,e.project_id,e.occurrence_id)
            JOIN message_bindings m ON (m.tenant_id,m.project_id,m.alert_event_id)=
              (o.tenant_id,o.project_id,o.occurrence_key)
            WHERE o.tenant_id=%s AND o.project_id=%s AND o.source='graylog_alert' AND m.channel_id=%s
              AND status_canonical(m.tenant_id,m.project_id,m.bug_id)=%s
            ORDER BY e.observed_at DESC LIMIT 1''', (registry.tenant_id,registry.project_id,channel_id,bug['id'])).fetchone()
    timestamps = ([x['observed_at'] for x in occurrences] + [x['observed_at'] for x in axes]
                  + [x['event_time'] for x in deployments] + [x['event_time'] for x in issues]
                  + [x['event_time'] for x in mrs] + [x['url_event_time'] for x in mrs] + ([ci['event_time']] if ci else [])
                  + ([archon['event_time']] if archon else []) + ([ocr['observed_at']] if ocr else []))
    timestamps = [value for value in timestamps if value is not None and math.isfinite(float(value))]
    ai_reason = None
    if occurrences:
        should_run, reason = registry.should_run_ai(occurrences[-1]['id'])
        if not should_run:
            ai_reason = reason
    return {'bug_id': 'BUG-' + str(bug['bug_number']),
            'title': (display['title'] or None) if display else None,
            'graylog_url': graylog_link(os.environ.get('REGISTRY_GRAYLOG_PUBLIC_ORIGIN',''),display['graylog_index'],display['graylog_message_id']) if display else None,
            'occurrences': len(occurrences),
            'first_seen': _time(occurrences[0]['observed_at']) if occurrences else None,
            'last_seen': _time(occurrences[-1]['observed_at']) if occurrences else None,
            'axes': {x['axis']: {**x['details'], 'state': x['state'], 'source': x['source'],
                                 'observed_at': _time(x['observed_at'])} for x in axes},
            'deployments': [{'environment': x['environment'], 'state': x['state'],
                             'stale_since': _time(x['unchecked_since'])} for x in deployments],
            'candidates': [{'bug_id': 'BUG-' + str(x['bug_number']), 'reason': x['reason']} for x in candidates],
            'issues': [{'gitlab_project_id': x['gitlab_project_id'], 'issue_iid': x['issue_iid'], 'state': x['state']} for x in issues],
            'mr_link_review_required': link_review,
            'dispatch_claim': {'claim_id':str(claim['claim_id']),'state':claim['run_state']} if claim else None,
            'issue_observations': [{'call_id':str(o['call_id']),'tool_call_id':o['tool_call_id'],
                'project_id':str(o['gitlab_project_id']),'issue_iid':str(o['issue_iid']),'received_at':o['received_at'].isoformat()} for o in observations],
            'merge_requests': [{'gitlab_project_id': x['gitlab_project_id'], 'mr_id': x['mr_id'], 'state': x['state'], 'url': x['url'],
                                'superseded_by_mr_id': x['superseded_by_mr_id']} for x in mrs],
            'ci': {'state': ci['state'], 'pipeline_id': ci['pipeline_id'], 'url': ci['url'],
                   'gitlab_project_id': ci['gitlab_project_id'], 'mr_id': ci['mr_id']} if ci else None,
            'archon_run': {'run_id': archon['run_id'], 'state': archon['state'],
                           'failure_kind': archon['failure_kind'], 'observed_at': _time(archon['event_time'])} if archon else None,
            'ocr': {'state': 'unknown' if ocr['fresh_until'] <= time.time() or ocr['observed_at'] > time.time() else ocr['state'],
                    'head_sha': ocr['head_sha'], 'observed_at': _time(ocr['observed_at']),
                    'mr_id': ocr['mr_id'], 'gitlab_project_id': ocr['gitlab_project_id'],
                    'stale_since': _time(min(ocr['fresh_until'],time.time())) if ocr['state'] == 'unknown' or ocr['fresh_until'] <= time.time() or ocr['observed_at'] > time.time() else None,
                    'source': ocr['source']} if ocr else None,
            'timeline': [{'axis': x['axis'], 'state': x['state'], 'source': x['source'],
                          'observed_at': _time(x['observed_at']), 'outcome': x['outcome'],
                          'reason': x['details'].get('reason') if isinstance(x['details'], dict)
                          and isinstance(x['details'].get('reason'), str) else None}
                         for x in timeline],
            'ai_skip_reason': ai_reason, 'updated_at': _time(max(timestamps)) if timestamps else None}
