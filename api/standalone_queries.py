import os
import uuid
import re
from status_message.snapshot import read_snapshot
from registry import Registry

def list_parameters(params):
    if set(params)-{'before','limit','q','channel'} or any(len(v)!=1 for v in params.values()):raise ValueError()
    raw=params.get('before',['9223372036854775807'])[0]
    if not re.fullmatch(r'[1-9][0-9]{0,17}',raw) and raw!='9223372036854775807':raise ValueError()
    limit_raw=params.get('limit',['100'])[0]
    if not re.fullmatch(r'[1-9][0-9]{0,2}',limit_raw) or int(limit_raw)>100:raise ValueError()
    search=params.get('q',[''])[0].strip()
    if len(search)>128 or any(ord(c)<32 for c in search):raise ValueError()
    channel=params.get('channel',[''])[0]
    if channel and not re.fullmatch(r'[A-Za-z0-9_-]{1,200}',channel):raise ValueError()
    return raw,channel,search,int(limit_raw)

def overview(dsn,tenant,project,channel_names):
    store=Registry(dsn,tenant,project)
    with store.connect() as db:
        stats=db.execute('''SELECT count(*) AS total,
            count(*) FILTER (WHERE EXISTS(SELECT 1 FROM axes a WHERE
              (a.tenant_id,a.project_id,a.bug_id,a.axis,a.state)=(b.tenant_id,b.project_id,b.id,'execution','failed')
              AND COALESCE(a.details->>'needs_reconcile','false')<>'true')) AS failed,
            count(*) FILTER (WHERE EXISTS(SELECT 1 FROM bug_merge_requests l JOIN merge_requests m
              USING(tenant_id,project_id,gitlab_project_id,mr_id) WHERE
              (l.tenant_id,l.project_id,l.bug_id)=(b.tenant_id,b.project_id,b.id)
              AND l.superseded_by_mr_id IS NULL AND m.state IN ('open','opened'))) AS awaiting_merge,
            count(*) FILTER (WHERE EXISTS(SELECT 1 FROM axes a WHERE
              (a.tenant_id,a.project_id,a.bug_id,a.axis,a.state)=(b.tenant_id,b.project_id,b.id,'verification','suspected_regression')
              AND COALESCE(a.details->>'needs_reconcile','false')<>'true')) AS suspected_regression
            FROM bugs b WHERE b.tenant_id=%s AND b.project_id=%s AND b.superseded_by IS NULL''',(tenant,project)).fetchone()
        channels=db.execute('''SELECT m.channel_id AS id,count(DISTINCT status_canonical(m.tenant_id,m.project_id,m.bug_id)) AS bug_count
            FROM message_bindings m WHERE m.tenant_id=%s AND m.project_id=%s
            GROUP BY m.channel_id ORDER BY m.channel_id''',(tenant,project)).fetchall()
    return {'project':project,'counts':stats,'channels':[{**row,'name':channel_names.get(row['id'])} for row in channels]}


def list_bugs(dsn,tenant,project,raw,channel,search,limit):
    store = Registry(dsn, tenant, project)
    with store.connect() as db:
        rows = db.execute('''WITH scoped AS (SELECT b.id::text AS id,b.bug_number,
            (SELECT count(*) FROM occurrences o WHERE o.tenant_id=b.tenant_id AND o.project_id=b.project_id AND o.bug_id=b.id AND o.source='graylog') AS occurrences,
            COALESCE((SELECT jsonb_object_agg(a.axis,a.state) FROM axes a WHERE a.tenant_id=b.tenant_id AND a.project_id=b.project_id AND a.bug_id=b.id AND a.environment='' AND COALESCE(a.details->>'needs_reconcile','false') <> 'true'),'{}'::jsonb) AS states,
            EXISTS (SELECT 1 FROM bug_merge_requests l JOIN merge_requests m USING (tenant_id,project_id,gitlab_project_id,mr_id) WHERE l.tenant_id=b.tenant_id AND l.project_id=b.project_id AND l.bug_id=b.id AND l.superseded_by_mr_id IS NULL AND m.state IN ('open','opened')) AS has_open_mr,
            (SELECT NULLIF(e.title,'') FROM alert_display_evidence e JOIN occurrences o ON (o.tenant_id,o.project_id,o.id)=(e.tenant_id,e.project_id,e.occurrence_id) WHERE o.tenant_id=b.tenant_id AND o.project_id=b.project_id AND o.bug_id=b.id ORDER BY e.observed_at DESC LIMIT 1) AS title,
            (SELECT max(o.observed_at) FROM occurrences o WHERE (o.tenant_id,o.project_id,o.bug_id)=(b.tenant_id,b.project_id,b.id) AND o.source='graylog') AS last_seen,
            (SELECT count(DISTINCT m.channel_id) FROM message_bindings m WHERE (m.tenant_id,m.project_id)=(b.tenant_id,b.project_id) AND status_canonical(m.tenant_id,m.project_id,m.bug_id)=b.id) AS channel_count
            FROM bugs b WHERE b.tenant_id=%s AND b.project_id=%s AND b.superseded_by IS NULL AND b.bug_number<%s
              AND (%s='' OR EXISTS (SELECT 1 FROM message_bindings m WHERE (m.tenant_id,m.project_id)=(b.tenant_id,b.project_id)
                  AND m.channel_id=%s AND status_canonical(m.tenant_id,m.project_id,m.bug_id)=b.id)))
            SELECT * FROM scoped WHERE %s='' OR POSITION(lower(%s) IN lower(COALESCE(title,'')))>0
              OR POSITION(lower(%s) IN ('bug-'||bug_number::text))>0
            ORDER BY bug_number DESC LIMIT %s''', (tenant, project, int(raw),channel,channel,search,search,search,limit+1)).fetchall()
    more = len(rows) > limit
    rows = rows[:limit]
    return {'bugs': rows, 'next_before': rows[-1]['bug_number'] if more else None}


def snapshot(dsn,tenant,project,bug,is_operator,has_operator):
    bug = str(uuid.UUID(bug))
    store = Registry(dsn, tenant, project)
    result = read_snapshot(store, bug)
    if result:
        result['solution_review_allowed'] = bool(is_operator)
        for axis in result['axes'].values():
            if axis.get('needs_reconcile', False): axis['state'] = None
        from api.display_evidence import graylog_link
        with store.connect() as db:
            canonical=db.execute('''SELECT id FROM bugs WHERE tenant_id=%s AND project_id=%s AND bug_number=%s AND superseded_by IS NULL''',
                (tenant,project,int(result['bug_id'].removeprefix('BUG-')))).fetchone()
            if not canonical: return None
            canonical_id=canonical['id']
            result['id']=str(canonical_id)
            display = db.execute('''SELECT e.title,e.graylog_index,e.graylog_message_id
                FROM alert_display_evidence e JOIN occurrences o
                  ON (o.tenant_id,o.project_id,o.id)=(e.tenant_id,e.project_id,e.occurrence_id)
                WHERE o.tenant_id=%s AND o.project_id=%s
                  AND status_canonical(o.tenant_id,o.project_id,o.bug_id)=status_canonical(o.tenant_id,o.project_id,%s::uuid)
                ORDER BY e.observed_at DESC LIMIT 1''', (tenant, project, str(canonical_id))).fetchone()
            candidates = db.execute('''SELECT DISTINCT b.id::text AS id,b.bug_number,c.reason,
                  (SELECT count(*) FROM occurrences co WHERE (co.tenant_id,co.project_id,co.bug_id)=(b.tenant_id,b.project_id,b.id) AND co.source='graylog') AS occurrences,
                  (SELECT max(co.observed_at) FROM occurrences co WHERE (co.tenant_id,co.project_id,co.bug_id)=(b.tenant_id,b.project_id,b.id) AND co.source='graylog') AS last_seen,
                  COALESCE((SELECT jsonb_object_agg(a.axis,a.state) FROM axes a WHERE
                    (a.tenant_id,a.project_id,a.bug_id)=(b.tenant_id,b.project_id,b.id) AND a.environment=''
                    AND COALESCE(a.details->>'needs_reconcile','false')<>'true'),'{}'::jsonb) AS states
                FROM candidates c JOIN occurrences o
                ON (c.tenant_id,c.project_id,c.occurrence_id)=(o.tenant_id,o.project_id,o.id)
                JOIN bugs b ON (b.tenant_id,b.project_id,b.id)=
                  (c.tenant_id,c.project_id,status_canonical(c.tenant_id,c.project_id,c.bug_id))
                WHERE o.tenant_id=%s AND o.project_id=%s
                  AND status_canonical(o.tenant_id,o.project_id,o.bug_id)=%s::uuid
                  AND b.id<>%s::uuid AND c.decision IS NULL
                ORDER BY b.bug_number''', (tenant, project, canonical_id, canonical_id)).fetchall()
            excerpt=None
            if db.execute("SELECT to_regclass('alert_error_excerpt') IS NOT NULL AS available").fetchone()['available']:
                excerpt=db.execute('''SELECT e.excerpt FROM alert_error_excerpt e JOIN occurrences o
                    ON (o.tenant_id,o.project_id,o.id)=(e.tenant_id,e.project_id,e.occurrence_id)
                    WHERE o.tenant_id=%s AND o.project_id=%s AND status_canonical(o.tenant_id,o.project_id,o.bug_id)=%s::uuid
                    ORDER BY e.captured_at DESC LIMIT 1''',(tenant,project,canonical_id)).fetchone()
        if has_operator:
            from api.solution_review import read_proposal
            result['solution_proposal'] = read_proposal(store, str(canonical_id))
        if display:
            result['title'] = display['title'] or None
            result['graylog_url'] = graylog_link(os.environ.get('REGISTRY_GRAYLOG_PUBLIC_ORIGIN',''),display['graylog_index'],display['graylog_message_id'])
        result['candidates'] = [{'id':row['id'],'bug_id': 'BUG-' + str(row['bug_number']), 'reason': row['reason'],
            'occurrences':row['occurrences'],'last_seen':row['last_seen'],'states':row['states']} for row in candidates]
        result['error_excerpt']=excerpt['excerpt'] if excerpt else None
        result['error_excerpt_source']='graylog_redacted' if excerpt else None
    return result
