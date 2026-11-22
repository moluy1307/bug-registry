"""GlitchTip adapter: read issues and their events through the GlitchTip API into occurrences.

Each GlitchTip event becomes one occurrence (source glitchtip, key the event id), with the
registry's own normalized signature and the GlitchTip issue as group_key. GlitchTip's grouping is
evidence: occurrences of one GlitchTip issue get duplicate candidates with that reason, and
nothing is merged until a human confirms with evidence. Re-reading the same events is idempotent.

GlitchTipClient talks to a GlitchTip 7.0.0 instance over HTTP with an API token; only a local
instance is used here (compose profile glitchtip). It sends events with the Sentry store API.
"""
import hashlib
import json
import re
import time
import urllib.parse
import urllib.request

SOURCE = 'glitchtip'
_NUMBERS = re.compile(r'\b\d+\b')
from containment import count
from registry import OccurrenceRejected
count('glitchtip_truncated_runs_total', 0)
_HEX = re.compile(r'\b[0-9a-f]{8,}\b', re.IGNORECASE)


def signature(issue):
    """Registry signature of a GlitchTip issue: its type and title with numbers and ids masked.

    It does not reuse GlitchTip's own fingerprint, so a grouping change on the GlitchTip side
    never silently rewrites the registry's identity.
    """
    title = _NUMBERS.sub('<n>', _HEX.sub('<id>', (issue.get('title') or '').strip().lower()))
    culprit = (issue.get('culprit') or '').strip().lower()
    return 'glitchtip:' + hashlib.sha256(json.dumps([issue.get('type') or '', title, culprit]).encode()).hexdigest()[:32]


def event_time(event):
    value = event.get('date_created') or event.get('date_received') or event.get('dateCreated') or event.get('dateReceived')
    from adapter_gitlab import stamp
    if not value: raise ValueError('event time required')
    return stamp(value)


def environment(event):
    for tag in event.get('tags') or []:
        if isinstance(tag, dict) and tag.get('key') == 'environment':
            return tag.get('value') or ''
    return ''


def sync(registry, client, organization, project=None, limit=100, max_pages=10):
    """Read bounded issue and event pages, persisting cursors after each processed page."""
    if not 1 <= max_pages <= 100: raise ValueError('invalid page bound')
    out = {'issues': 0, 'events': 0, 'new_occurrences': 0, 'candidates': 0}
    paged = hasattr(client, 'issue_page') and hasattr(client, 'event_page')
    truncated = 0
    scope = (registry.tenant_id, registry.project_id, organization, str(project or ''))
    def cursor(resource):
        with registry.connect() as db:
            row = db.execute('SELECT cursor FROM glitchtip_cursors WHERE tenant_id=%s AND project_id=%s AND organization=%s AND project_filter=%s AND resource=%s', (*scope, resource)).fetchone()
        return row['cursor'] if row else None
    def save(resource, value):
        with registry.connect() as db:
            if value is None:
                db.execute('DELETE FROM glitchtip_cursors WHERE tenant_id=%s AND project_id=%s AND organization=%s AND project_filter=%s AND resource=%s', (*scope, resource))
            else:
                db.execute('INSERT INTO glitchtip_cursors VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (tenant_id,project_id,organization,project_filter,resource) DO UPDATE SET cursor=excluded.cursor', (*scope, resource, value))
    def process_issue(issue):
        nonlocal truncated
        out['issues'] += 1
        group = 'glitchtip-issue:%s' % issue['id']
        resource = 'issue:' + str(issue['id'])
        position = cursor(resource) if paged else None
        for page in range(max_pages if paged else 1):
            events, next_cursor = client.event_page(issue['id'], limit, position) if paged else (client.issue_events(issue['id'], limit), None)
            for event in events:
                out['events'] += 1
                sig = signature(dict(issue, title=event.get('title') or issue.get('title'), culprit=event.get('culprit') or issue.get('culprit')))
                key = str(event.get('event_id') or event.get('eventID') or event.get('id'))
                with registry.connect() as db:
                    known = db.execute('SELECT 1 FROM occurrences WHERE tenant_id=%s AND project_id=%s AND source=%s AND occurrence_key=%s', (registry.tenant_id, registry.project_id, SOURCE, key)).fetchone()
                try:
                    observed = event_time(event)
                except (ValueError, TypeError, OverflowError):
                    reason = 'invalid_event_time'
                else:
                    reason = 'future_occurrence' if observed > time.time() + 300 else None
                result = None
                if not reason:
                    try:
                        result = registry.occurrence(SOURCE, key, sig, observed, environment(event), group_key=group)
                    except OccurrenceRejected as exc:
                        reason = {'occurrence changed': 'occurrence_changed', 'future occurrence': 'future_occurrence',
                                  'missing fields': 'missing_fields', 'invalid group key': 'invalid_group_key'}.get(str(exc), 'invalid_occurrence')
                if reason:
                    with registry.connect() as db:
                        inserted = db.execute('''INSERT INTO glitchtip_rejections
                            (tenant_id,project_id,organization,issue_id,event_id,reason)
                            VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING 1''',
                            (registry.tenant_id, registry.project_id, organization, str(issue['id']), key, reason)).fetchone()
                    if inserted: count('glitchtip_rejected_events_total', reason=reason)
                    continue
                if not known:
                    out['new_occurrences'] += 1
                    out['candidates'] += len(result['candidates'])
            if paged: save(resource, next_cursor)
            if not next_cursor: break
            position = next_cursor
        if paged and next_cursor: truncated += 1
    position = cursor('issues') if paged else None
    for page in range(max_pages if paged else 1):
        issues, next_cursor = client.issue_page(organization, project, limit, position) if paged else (client.issues(organization, project, limit), None)
        for issue in issues: process_issue(issue)
        if paged: save('issues', next_cursor)
        if not next_cursor: break
        position = next_cursor
    if paged and next_cursor: truncated += 1
    if paged:
        out['truncated'] = truncated
        if truncated:
            count('glitchtip_truncated_runs_total')
    return out


class GlitchTipClient:
    def __init__(self, base_url, token, timeout=10.0):
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.hostname not in ('127.0.0.1', 'localhost'):
            raise ValueError('only a local GlitchTip is used here')
        self.base, self.token, self.timeout = base_url.rstrip('/'), token, timeout

    def _req(self, path, body=None, auth=True, headers=None, with_link=False):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method='POST' if body is not None else 'GET')
        req.add_header('Content-Type', 'application/json')
        if auth:
            req.add_header('Authorization', 'Bearer ' + self.token)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read()
            link = resp.headers.get('Link', '')
        result = json.loads(raw) if raw else None
        return (result, link) if with_link else result

    def _page(self, path, query, cursor):
        if cursor: query['cursor'] = cursor
        items, link = self._req(path + '?' + urllib.parse.urlencode(query), with_link=True)
        next_cursor = None
        for part in link.split(','):
            if re.search(r'rel="?next"?', part) and re.search(r'results="?true"?', part):
                match = re.search(r'<([^>]+)>', part)
                if not match: raise ValueError('invalid pagination link')
                values = urllib.parse.parse_qs(urllib.parse.urlsplit(match.group(1)).query).get('cursor', [])
                if len(values) != 1: raise ValueError('invalid pagination cursor')
                next_cursor = values[0]
        return items or [], next_cursor

    def issue_page(self, organization, project=None, limit=100, cursor=None):
        query = {'limit': str(limit)}
        if project: query['project'] = str(project)
        return self._page('/api/0/organizations/%s/issues/' % urllib.parse.quote(str(organization), safe=''), query, cursor)

    def event_page(self, issue_id, limit=100, cursor=None):
        return self._page('/api/0/issues/%s/events/' % urllib.parse.quote(str(issue_id), safe=''), {'limit': str(limit)}, cursor)

    def issues(self, organization, project=None, limit=100):
        query = {'limit': str(limit)}
        if project:
            query['project'] = str(project)
        return self._req('/api/0/organizations/%s/issues/?%s' % (organization, urllib.parse.urlencode(query))) or []

    def issue_events(self, issue_id, limit=100):
        return self._req('/api/0/issues/%s/events/?limit=%d' % (issue_id, limit)) or []

    def project_keys(self, organization, project):
        return self._req('/api/0/projects/%s/%s/keys/' % (organization, project)) or []

    def store(self, project_id, public_key, event):
        """Send one event through the Sentry store API, as an SDK would."""
        return self._req('/api/%s/store/?sentry_key=%s' % (project_id, public_key), event, auth=False,
                         headers={'X-Sentry-Auth': 'Sentry sentry_version=7, sentry_key=%s' % public_key})
