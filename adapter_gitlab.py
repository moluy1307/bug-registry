"""GitLab adapter: native webhooks (issue, merge request, pipeline, deployment) into the registry.

normalize() turns one native hook body into normalized events (the MergeRequest, Pipeline and
DeploymentEvent shapes of api/openapi.yaml, plus an internal issue event). apply() writes them:

- a merge request event goes to Registry.merge_request_event, which keeps event_time order per MR
  and feeds the code_change axis and the containment jobs;
- an MR is linked to a bug when its title or description names the bug (`bug-registry:<uuid>`),
  or when it closes a GitLab issue that names the bug (`Closes #12`);
- a pipeline is CI evidence for its MR. A passed pipeline of an open MR moves code_change to
  awaiting_merge and a failed one back to open; neither is ever verification;
- a deployment goes to Registry.record_deployment with the native status kept.

reconcile() re-reads the linked MRs that are not merged or reverted from a GitLab API client and
feeds what it finds as normalized events, so a lost merge hook is repaired. The client is
injected (a loopback stub in tests); this module makes no network call of its own.

The merge time is GitLab's merged_at, or updated_at on a merge action.
"""
import datetime
import re
import uuid
import hashlib
import json
import time

BUG_REF = re.compile(r'bug-registry:([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})')
CLOSES = re.compile(r'\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s*:?\s*#(\d+)', re.IGNORECASE)
MR_STATE = {'opened': 'opened', 'reopened': 'opened', 'merged': 'merged', 'closed': 'closed', 'locked': 'unknown'}
PIPELINE_STATE = {'created': 'pending', 'waiting_for_resource': 'pending', 'preparing': 'pending', 'pending': 'pending',
                  'scheduled': 'pending', 'running': 'running', 'success': 'passed', 'failed': 'failed', 'canceled': 'canceled'}
SOURCE = 'gitlab'


def stamp(value):
    """GitLab times: ISO 8601 or '2026-11-20 10:00:00 UTC'."""
    if value is None:
        return None
    text = str(value).strip().replace(' UTC', '+00:00')
    if text.endswith('Z'):
        text = text[:-1] + '+00:00'
    if ' ' in text and 'T' not in text:
        date, _, rest = text.partition(' ')
        text = date + 'T' + rest.replace(' ', '')
    parsed = datetime.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.timestamp()


def bug_refs(*texts):
    out = []
    for text in texts:
        for match in BUG_REF.finditer(text or ''):
            ref = str(uuid.UUID(match.group(1)))
            if ref not in out:
                out.append(ref)
    return out


def closed_issues(*texts):
    return sorted({m.group(1) for text in texts for m in CLOSES.finditer(text or '')})


def normalize(event_header, payload, delivery_id=None, commits=None):
    """Return a list of normalized events for one native GitLab hook. Unknown hooks give []."""
    kind = payload.get('object_kind') or ''
    project = str((payload.get('project') or {}).get('id') or payload.get('project_id') or '')
    if not project:
        raise ValueError('hook without project id')
    if event_header == 'Merge Request Hook' or kind == 'merge_request':
        a = payload['object_attributes']
        state = MR_STATE.get(a.get('state'), 'unknown')
        action = a.get('action')
        if state == 'merged':
            when = a.get('merged_at') or a.get('updated_at')
        elif state == 'closed':
            when = a.get('closed_at') or a.get('updated_at')
        else:
            when = a.get('updated_at') or a.get('created_at')
        event = {'kind': 'merge_request', 'gitlab_project_id': project, 'mr_id': str(a['iid']), 'state': state,
                 'merge_commit': (a.get('merge_commit_sha') or None) if state == 'merged' else None,
                 'event_time': stamp(when), 'url': a.get('url'),
                 'action': action, 'merged_at': stamp(a.get('merged_at')), 'squash_commit': a.get('squash_commit_sha'),
                 'delivery': delivery_id or hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest(),
                 'bug_refs': bug_refs(a.get('title'), a.get('description')),
                 'closes': closed_issues(a.get('title'), a.get('description'))}
        last_commit = a.get('last_commit') if isinstance(a.get('last_commit'), dict) else {}
        text = ' '.join([a.get('title') or '', a.get('description') or '', last_commit.get('message') or ''] + [(c.get('message') or '') for c in (payload.get('commits', []) + (commits or [])) if isinstance(c, dict)])
        match = re.search(r'\breverts? commit\s+([0-9a-fA-F]{7,40})\b', text, re.IGNORECASE)
        if match and state == 'merged' and event['merge_commit']:
            event['reverts_commit'] = match.group(1)
        iid_match = re.search(r'\breverts? merge request\s+!(\d+)\b', text, re.IGNORECASE)
        if iid_match and state == 'merged' and event['merge_commit']:
            event['reverts_mr_id'] = iid_match.group(1)
        if state == 'merged' and not event['merge_commit']:
            # GitLab sends merge_commit_sha on the merge; without it the merge cannot be checked.
            event['state'] = 'unknown'
        return [event]
    if event_header == 'Issue Hook' or kind == 'issue':
        a = payload['object_attributes']
        return [{'kind': 'issue', 'gitlab_project_id': project, 'issue_iid': str(a['iid']), 'state': a.get('state') or 'unknown',
                 'event_time': stamp(a.get('updated_at') or a.get('created_at')), 'bug_refs': bug_refs(a.get('title'), a.get('description'))}]
    if event_header == 'Pipeline Hook' or kind == 'pipeline':
        a = payload['object_attributes']
        mr = payload.get('merge_request') or {}
        native = a.get('status') or 'unknown'
        return [{'kind': 'pipeline', 'gitlab_project_id': project, 'pipeline_id': str(a['id']), 'state': PIPELINE_STATE.get(native, 'unknown'),
                 'native_status': native, 'mr_id': str(mr['iid']) if mr.get('iid') is not None else None,
                 'event_time': stamp(a.get('finished_at') or a.get('updated_at') or a.get('created_at')), 'url': a.get('url')}]
    if event_header == 'Deployment Hook' or kind == 'deployment':
        native = payload.get('status') or 'unknown'
        commit = payload.get('commit_sha') or payload.get('sha')
        return [{'kind': 'deployment', 'gitlab_project_id': project, 'deployment_id': str(payload['deployment_id']),
                 'environment': payload['environment'], 'version': payload.get('ref') or payload.get('short_sha') or commit,
                 'commit': commit, 'native_status': native,
                 'state': 'deployed' if native == 'success' else 'unknown', 'event_time': stamp(payload.get('status_changed_at'))}]
    return []


def apply(registry, events, actor='gitlab-adapter'):
    """Write normalized events. Returns one outcome per event."""
    out = []
    for e in events:
        if e['kind'] == 'mr_update':
            out.append('evidence')
        elif e['kind'] == 'merge_request':
            out.append(_apply_mr(registry, e, actor))
        elif e['kind'] == 'issue':
            out.append(_apply_issue(registry, e))
        elif e['kind'] == 'pipeline':
            out.append(_apply_pipeline(registry, e))
        elif e['kind'] == 'deployment':
            stored = registry.record_deployment(e['gitlab_project_id'], e['environment'], e['deployment_id'], e['version'], e['commit'],
                                                e['state'], e['event_time'], e['native_status'])
            out.append('applied' if stored else 'duplicate')
        else:
            raise ValueError('unknown event kind')
    return out


def _existing_bugs(registry, bug_ids):
    if not bug_ids:
        return []
    with registry.connect() as db:
        rows = db.execute('SELECT id FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=ANY(%s::uuid[])',
                          (registry.tenant_id, registry.project_id, list(bug_ids))).fetchall()
    return sorted(str(r['id']) for r in rows)


def _apply_mr(registry, e, actor):
    is_update = e.get('action') == 'update'
    with registry.connect() as db:
        current = db.execute('SELECT state FROM merge_requests WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND mr_id=%s', (registry.tenant_id, registry.project_id, e['gitlab_project_id'], e['mr_id'])).fetchone()
    recover_merge = is_update and e['state'] == 'merged' and e.get('merged_at') and (not current or current['state'] not in ('merged','reverted'))
    if is_update and not recover_merge and current:
        with registry.connect() as db:
            scope = (registry.tenant_id, registry.project_id, e['gitlab_project_id'], e['mr_id'])
            db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))', ('|'.join(('mr', *scope)),))
            if not db.execute('''SELECT 1 FROM merge_request_events WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND mr_id=%s AND state=%s AND event_time=%s''', (*scope,e['state'],e['event_time'])).fetchone():
                db.execute('''INSERT INTO merge_request_events (tenant_id,project_id,gitlab_project_id,mr_id,state,event_time,received_at,outcome)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,'evidence')''', (*scope,e['state'],e['event_time'],time.time()))
        outcome = 'evidence'
    else:
        outcome = registry.merge_request_event(e['gitlab_project_id'], e['mr_id'], e['state'], e['event_time'], e.get('merge_commit'), url=e.get('url'))
    with registry.connect() as db:
        if e.get('squash_commit'):
            db.execute('UPDATE merge_requests SET squash_commit=%s WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND mr_id=%s', (e['squash_commit'],registry.tenant_id,registry.project_id,e['gitlab_project_id'],e['mr_id']))
        if e.get('reverts_commit') or e.get('reverts_mr_id'):
            db.execute('''INSERT INTO revert_claims (tenant_id,project_id,gitlab_project_id,revert_mr_id,reverted_prefix,revert_commit,event_time,delivery)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING''', (registry.tenant_id,registry.project_id,e['gitlab_project_id'],e['mr_id'],('mr:' + e['reverts_mr_id']) if e.get('reverts_mr_id') else e['reverts_commit'],e['merge_commit'],e['event_time'],e['delivery']))
    bugs = set(_existing_bugs(registry, e.get('bug_refs', [])))
    if e.get('closes'):
        with registry.connect() as db:
            for row in db.execute('SELECT bug_id FROM trusted_gitlab_issue_links WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND issue_iid=ANY(%s)',
                                  (registry.tenant_id, registry.project_id, e['gitlab_project_id'], e['closes'])).fetchall():
                bugs.add(str(row['bug_id']))
    for bug in sorted(bugs):
        registry.link_merge_request(bug, e['gitlab_project_id'], e['mr_id'], actor, 'named in the merge request or its closed issue')
    _resolve_reverts(registry, e['gitlab_project_id'])
    return outcome


def _resolve_reverts(registry, project, limit=100):
    if not 1 <= limit <= 1000:
        raise ValueError('invalid revert resolution batch limit')
    scope = (registry.tenant_id, registry.project_id, project)
    cursor = None
    while True:
        with registry.connect() as db:
            if cursor is None:
                claims = db.execute(
                    'SELECT * FROM revert_claims WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND resolved_mr_id IS NULL ORDER BY event_time, revert_mr_id, revert_commit LIMIT %s',
                    (*scope, limit),
                ).fetchall()
            else:
                claims = db.execute(
                    'SELECT * FROM revert_claims WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND resolved_mr_id IS NULL AND (event_time, revert_mr_id, revert_commit) > (%s, %s, %s) ORDER BY event_time, revert_mr_id, revert_commit LIMIT %s',
                    (*scope, *cursor, limit),
                ).fetchall()
        if not claims:
            break
        cursor = (claims[-1]['event_time'], claims[-1]['revert_mr_id'], claims[-1]['revert_commit'])
        for claim in claims:
            prefix = claim['reverted_prefix']
            if len(prefix) < 7 and not prefix.startswith('mr:'):
                with registry.connect() as db:
                    db.execute('UPDATE revert_claims SET unresolved_reason=%s WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND revert_mr_id=%s AND revert_commit=%s', ('prefix_too_short', *scope, claim['revert_mr_id'], claim['revert_commit']))
                continue
            with registry.connect() as db:
                matches = db.execute('''SELECT m.mr_id,m.merge_commit,(SELECT min(t.merged_at) FROM mr_merge_times t
                  WHERE t.tenant_id=m.tenant_id AND t.project_id=m.project_id AND t.gitlab_project_id=m.gitlab_project_id AND t.mr_id=m.mr_id AND t.source='merged_event_time') AS merged_at
                  FROM merge_requests m WHERE m.tenant_id=%s AND m.project_id=%s AND m.gitlab_project_id=%s AND m.mr_id<>%s
                  AND m.state IN ('merged','reverted') AND (m.mr_id=%s OR left(m.merge_commit,length(%s))=%s OR left(m.squash_commit,length(%s))=%s)''', (*scope,claim['revert_mr_id'],prefix[3:] if prefix.startswith('mr:') else '',prefix,prefix,prefix,prefix)).fetchall()
            if len(matches) != 1:
                reason = 'target_not_found' if len(matches) == 0 else 'ambiguous_target'
                with registry.connect() as db:
                    db.execute('UPDATE revert_claims SET unresolved_reason=%s WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND revert_mr_id=%s AND revert_commit=%s', (reason, *scope, claim['revert_mr_id'], claim['revert_commit']))
                continue
            original = matches[0]
            registry.merge_request_event(project, original['mr_id'], 'reverted', claim['event_time'], original['merge_commit'], claim['revert_commit'], original['merged_at'])
            with registry.connect() as db:
                db.execute('UPDATE revert_claims SET resolved_mr_id=%s, unresolved_reason=NULL WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND revert_mr_id=%s AND revert_commit=%s', (original['mr_id'],*scope,claim['revert_mr_id'],claim['revert_commit']))
        if len(claims) < limit:
            break


def gauges(registry):
    with registry.connect() as db:
        row = db.execute('SELECT count(*) AS n FROM revert_claims WHERE tenant_id=%s AND project_id=%s AND resolved_mr_id IS NULL', (registry.tenant_id, registry.project_id)).fetchone()
    return {'registry_gitlab_unresolved_revert_claims': int(row['n'])}


def receive_webhook(dsn, registry, event_header, delivery_id, timestamp, body, signature, now=None):
    import inbox
    def _process(db, scope):
        payload = json.loads(body.decode('utf-8'))
        events = normalize(event_header, payload, delivery_id=delivery_id)
        return {'outcomes': apply(registry, events)}
    return inbox.receive(dsn, SOURCE, delivery_id, timestamp, body, signature, _process, now=now)


def _apply_issue(registry, e):
    from registry import lock_issue_evidence_scope
    added = 0
    bugs = _existing_bugs(registry, e['bug_refs'])
    with registry.connect() as db:
        lock_issue_evidence_scope(db,registry.tenant_id,registry.project_id)
        for bug in bugs:
            added += db.execute('''INSERT INTO gitlab_issue_links (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,state,event_time) VALUES (%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id) DO UPDATE SET state=excluded.state, event_time=excluded.event_time
                WHERE gitlab_issue_links.event_time < excluded.event_time RETURNING 1''',
                                (registry.tenant_id, registry.project_id, e['gitlab_project_id'], e['issue_iid'], bug, e['state'], e['event_time'])).fetchone() is not None
    return 'applied' if added else 'evidence'


def _apply_pipeline(registry, e):
    scope = (registry.tenant_id, registry.project_id)
    with registry.connect() as db:
        if e.get('mr_id'):
            # The outbox trigger and axis update both touch linked bugs; lock
            # bugs in a stable order before either to avoid lock inversion.
            db.execute('''SELECT b.id FROM bugs b JOIN bug_merge_requests l
                ON (b.tenant_id,b.project_id,b.id)=(l.tenant_id,l.project_id,l.bug_id)
                WHERE l.tenant_id=%s AND l.project_id=%s AND l.gitlab_project_id=%s AND l.mr_id=%s
                ORDER BY b.id FOR UPDATE OF b''', (*scope, e['gitlab_project_id'], e['mr_id'])).fetchall()
        row = db.execute('''INSERT INTO gitlab_pipelines (tenant_id,project_id,gitlab_project_id,pipeline_id,mr_id,state,native_status,event_time,url) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (tenant_id,project_id,gitlab_project_id,pipeline_id) DO UPDATE SET state=excluded.state,native_status=excluded.native_status,event_time=excluded.event_time,
            mr_id=coalesce(excluded.mr_id,gitlab_pipelines.mr_id),url=coalesce(excluded.url,gitlab_pipelines.url) WHERE gitlab_pipelines.event_time < excluded.event_time RETURNING 1''',
                         (*scope, e['gitlab_project_id'], e['pipeline_id'], e.get('mr_id'), e['state'], e['native_status'], e['event_time'], e.get('url'))).fetchone()
        if not row:
            return 'evidence'
        if not e.get('mr_id') or e['state'] not in ('passed', 'failed'):
            return 'applied'
        mr = db.execute('SELECT state FROM merge_requests WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND mr_id=%s',
                        (*scope, e['gitlab_project_id'], e['mr_id'])).fetchone()
        bugs = [r['bug_id'] for r in db.execute('SELECT bug_id FROM bug_merge_requests WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND mr_id=%s',
                                                (*scope, e['gitlab_project_id'], e['mr_id'])).fetchall()]
        if mr is None or mr['state'] != 'opened':
            return 'applied'
        for bug in bugs:
            state = 'awaiting_merge' if e['state'] == 'passed' else 'open'
            registry._axis(db, bug, 'code_change', state, SOURCE, e['event_time'], 0,
                           {'gitlab_project_id': e['gitlab_project_id'], 'mr_id': e['mr_id'], 'pipeline_id': e['pipeline_id']}, '')
    return 'applied'


def ci_status(registry, bug_id):
    """BugView.ci: the newest pipeline of the bug's linked MRs, or None (unknown)."""
    with registry.connect() as db:
        row = db.execute('''SELECT p.state,p.url,p.event_time,p.pipeline_id FROM gitlab_pipelines p JOIN bug_merge_requests l ON l.tenant_id=p.tenant_id AND l.project_id=p.project_id
            AND l.gitlab_project_id=p.gitlab_project_id AND l.mr_id=p.mr_id WHERE l.tenant_id=%s AND l.project_id=%s AND l.bug_id=%s ORDER BY p.event_time DESC LIMIT 1''',
                         (registry.tenant_id, registry.project_id, bug_id)).fetchone()
    return None if row is None else {'status': row['state'], 'reference': row['url'], 'pipeline_id': row['pipeline_id'], 'event_time': row['event_time']}


class GitLabMergeRequestApi:
    """GET /api/v4/projects/:id/merge_requests/:iid with a read-only token. Raises when it cannot answer."""

    def __init__(self, base_url, token, timeout=10.0):
        import urllib.parse
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.path not in ('', '/'):
            raise ValueError('invalid GitLab base URL')
        if parsed.scheme == 'http' and parsed.hostname not in ('127.0.0.1', 'localhost'):
            raise ValueError('plaintext GitLab only on loopback')
        self.base, self.token, self.timeout = base_url.rstrip('/'), token, timeout

    def merge_request(self, gitlab_project_id, iid):
        import json
        import urllib.parse
        import urllib.request
        url = '%s/api/v4/projects/%s/merge_requests/%s' % (self.base, urllib.parse.quote(str(gitlab_project_id), safe=''), urllib.parse.quote(str(iid), safe=''))
        req = urllib.request.Request(url, headers={'PRIVATE-TOKEN': self.token})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = json.loads(resp.read())
        if not isinstance(body, dict) or str(body.get('iid')) != str(iid):
            raise ValueError('unexpected merge request answer')
        return body


def reconcile(registry, api, actor='gitlab-reconcile'):
    """Re-read every linked MR that is not merged or reverted; feed what GitLab says now.

    api.merge_request(gitlab_project_id, iid) returns the native MR JSON of the GitLab REST API or
    raises. A failure leaves the MR as it is and is counted in the result.
    """
    with registry.connect() as db:
        rows = db.execute('''SELECT DISTINCT m.gitlab_project_id,m.mr_id FROM merge_requests m JOIN bug_merge_requests l ON l.tenant_id=m.tenant_id AND l.project_id=m.project_id
            AND l.gitlab_project_id=m.gitlab_project_id AND l.mr_id=m.mr_id WHERE m.tenant_id=%s AND m.project_id=%s AND m.state NOT IN ('merged','reverted')
            AND m.mr_id NOT LIKE 'commit:%%' ORDER BY 1,2''', (registry.tenant_id, registry.project_id)).fetchall()
    result = {'checked': 0, 'applied': 0, 'failed': 0}
    for row in rows:
        result['checked'] += 1
        try:
            native = api.merge_request(row['gitlab_project_id'], row['mr_id'])
            hook = {'object_kind': 'merge_request', 'project': {'id': row['gitlab_project_id']}, 'object_attributes': native}
            outcome = apply(registry, normalize('Merge Request Hook', hook), actor)[0]
        except Exception:
            result['failed'] += 1
            continue
        result['applied'] += outcome == 'applied'
    return result
