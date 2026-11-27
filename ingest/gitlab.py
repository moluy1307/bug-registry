"""GitLab webhook normalizer: native merge request, push, pipeline and deployment hooks to the
registry's normalized webhook payloads, each with a deterministic delivery ID.

Times come only from GitLab server fields and are normalized to whole UTC seconds, so a webhook
and an API read of the same fact give the same event_time (GitLab writes "2026-11-20 10:00:00 UTC"
in hooks and "2026-11-20T10:00:00.123Z" in the API). A merged event carries GitLab's merged_at;
when neither the hook nor the API gives it, nothing is emitted and the caller retries, because a
later re-emission with another time is a quarantined conflict on the registry side.

Supersession (a new MR that reverts the revert of an old MR) is returned as evidence for the
operator command, never put into a payload.
"""
import hashlib
import json
import re
from datetime import datetime, timezone

SOURCE = 'gitlab'
REVERTS = re.compile(r'This reverts commit ([0-9a-f]{7,40})', re.I)
PIPELINE_STATES = {'created': 'pending', 'waiting_for_resource': 'pending', 'preparing': 'pending', 'pending': 'pending',
                   'scheduled': 'pending', 'running': 'running', 'success': 'passed', 'failed': 'failed', 'canceled': 'canceled'}
TERMINAL_PIPELINE = {'success', 'failed', 'canceled', 'skipped'}


class Held(Exception):
    """The event cannot be normalized yet (for example no merge time); retry the same hook later."""


def delivery_id(kind, *identity):
    """Lowercase hex SHA-256 of the compact UTF-8 JSON array [source, kind, ...identity]."""
    text = json.dumps([SOURCE, kind, *identity], separators=(',', ':'), ensure_ascii=False)
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def gitlab_time(value):
    """RFC 3339 UTC with whole seconds from a GitLab hook or API time; None when absent."""
    if value in (None, ''):
        return None
    text = str(value).strip()
    if text.endswith(' UTC'):
        text = text[:-4] + '+00:00'
    text = text.replace('Z', '+00:00')
    m = re.fullmatch(r'(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(\.\d+)?\s*([+-]\d{2}:?\d{2})?', text)
    if not m:
        raise ValueError('unrecognized time')
    zone = m.group(4)
    if zone is None:
        raise ValueError('time without zone')
    if ':' not in zone:
        zone = zone[:3] + ':' + zone[3:]
    parsed = datetime.fromisoformat(m.group(1) + 'T' + m.group(2) + zone)
    return parsed.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def envelope(tenant_id, project_id, payload):
    """The signed request body for /v1/webhooks/gitlab. Supersession never travels in a payload."""
    if 'superseded_by' in payload:
        raise ValueError('superseded_by is not an ingest field')
    return json.dumps({'tenant_id': tenant_id, 'project_id': project_id, 'source': SOURCE, 'payload': payload},
                      separators=(',', ':'), ensure_ascii=False, sort_keys=True).encode('utf-8')


def unix(rfc3339):
    return datetime.fromisoformat(rfc3339.replace('Z', '+00:00')).timestamp()


def _project(hook):
    pid = (hook.get('project') or {}).get('id', hook.get('project_id'))
    if pid in (None, ''):
        raise ValueError('project id missing')
    return str(pid)


class MergeIndex:
    """What the adapter knows about merged MRs of one GitLab project, keyed by merge commit.

    The service keeps this in its own store; tests use this in-memory one. Each entry is
    (gitlab_project_id, mr_id, merged_at, revert_commit or None).
    """

    def __init__(self, max_pending=1000, store=None):
        if max_pending < 1:
            raise ValueError('max_pending must be positive')
        self.store = store
        state = store.load() if store is not None else None
        self.by_commit = state[0] if state else {}
        self.pending_reverts = state[1] if state else {}
        self.max_pending = max_pending
        self.metrics = {'pending_evicted': 0, 'ambiguous_reverts': 0}

    def save(self):
        if self.store is not None:
            self.store.save((self.by_commit, self.pending_reverts))

    def defer(self, key, value):
        if key not in self.pending_reverts and len(self.pending_reverts) >= self.max_pending:
            raise Held('pending revert store full')
        self.pending_reverts[key] = value
        self.save()
        return 0

    def ambiguous(self, gp, sha):
        return sum(1 for p, commit in self.by_commit if p == gp and
                   (commit == sha or (len(sha) >= 7 and commit.startswith(sha)))) > 1

    def merged(self, gp, mr_id, merge_commit, merged_at):
        # A redelivered merge hook must not forget a revert already seen.
        self.by_commit.setdefault((gp, merge_commit), {'mr_id': mr_id, 'merged_at': merged_at, 'revert_commit': None})
        self.save()

    def find(self, gp, sha):
        """Entry whose merge commit is sha or starts with the abbreviated sha."""
        matches = [(commit, entry) for (p, commit), entry in self.by_commit.items()
                   if p == gp and (commit == sha or (len(sha) >= 7 and commit.startswith(sha)))]
        return matches[0] if len(matches) == 1 else (None, None)

    def find_revert(self, gp, sha):
        matches = [(commit, entry) for (p, commit), entry in self.by_commit.items()
                   if p == gp and entry['revert_commit'] and
                   (entry['revert_commit'] == sha or (len(sha) >= 7 and entry['revert_commit'].startswith(sha)))]
        return matches[0] if len(matches) == 1 else (None, None)



class Normalizer:
    """api is an optional client with merge_request(gp, mr_id) -> dict and
    merge_request_commits(gp, mr_id) -> [{'id','message'}]; it may raise when GitLab is down."""

    def __init__(self, index=None, api=None, default_branches=None):
        self.index = index if index is not None else MergeIndex()
        self.api = api
        self.default_branches = default_branches or {}

    # Each method returns {'deliveries': [(delivery_id, payload)], 'supersessions': [...]}.
    def handle(self, hook):
        kind = hook.get('object_kind')
        if kind == 'merge_request':
            return self.merge_request(hook)
        if kind == 'push':
            return self.push(hook)
        if kind == 'pipeline':
            return self.pipeline(hook)
        if kind == 'deployment':
            return self.deployment(hook)
        return {'deliveries': [], 'supersessions': [], 'ignored': str(kind)}

    def merge_request(self, hook):
        gp = _project(hook)
        attrs = hook['object_attributes']
        mr_id = str(attrs['iid'])
        native = attrs.get('state')
        out = {'deliveries': [], 'supersessions': []}
        url = attrs.get('url')
        if native == 'merged':
            merge_commit = attrs.get('merge_commit_sha') or attrs.get('squash_commit_sha')
            merged_at = gitlab_time(attrs.get('merged_at'))
            if (not merge_commit or not merged_at) and self.api is not None:
                try:
                    full = self.api.merge_request(gp, mr_id)
                except Exception as exc:
                    raise Held('merge request read failed: ' + type(exc).__name__)
                merge_commit = merge_commit or full.get('merge_commit_sha') or full.get('squash_commit_sha')
                merged_at = merged_at or gitlab_time(full.get('merged_at'))
            if not merge_commit or not merged_at:
                raise Held('merge commit or merged_at unknown')
            payload = {'kind': 'merge_request', 'gitlab_project_id': gp, 'mr_id': mr_id, 'state': 'merged',
                       'merge_commit': merge_commit, 'event_time': merged_at}
            if url:
                payload['url'] = url
            out['deliveries'].append((delivery_id('merge_request', gp, mr_id, 'merged', merge_commit), payload))
            commits = attrs.get('commits')
            if commits is None and self.api is not None:
                try:
                    commits = self.api.merge_request_commits(gp, mr_id)
                except Exception as exc:
                    raise Held('merge request commits read failed: ' + type(exc).__name__)
            if commits is None:
                out["revert_check_skipped"] = True
            self.index.merged(gp, mr_id, merge_commit, merged_at)
            for (project, target, landed), info in list(self.index.pending_reverts.items()):
                if project == gp and merge_commit.startswith(target):
                    self._reverts(gp, [{'message': 'This reverts commit ' + target}], landed, info['mr_id'], info['event_time'], out)
            self._reverts(gp, commits or [], merge_commit, mr_id, merged_at, out)
            return out
        if native in ('opened', 'reopened') and attrs.get('action') not in ('open', 'reopen'):
            return out
        if native in ('opened', 'closed', 'locked', 'reopened'):
            state = 'opened' if native in ('opened', 'reopened', 'locked') else 'closed'
            if state == 'closed':
                # Closed after a merge does not erase the merge: only report closed without merge evidence.
                commit = attrs.get('merge_commit_sha')
                if commit and self.index.find(gp, commit)[1]:
                    return out
            stamp = attrs.get('closed_at') if state == 'closed' else None
            if not stamp and attrs.get('action') == 'open':
                stamp = attrs.get('created_at')
            event_time = gitlab_time(stamp or attrs.get('updated_at'))
        else:
            state = 'unknown'
            event_time = gitlab_time(attrs.get('updated_at'))
        if not event_time:
            raise ValueError('event time missing')
        payload = {'kind': 'merge_request', 'gitlab_project_id': gp, 'mr_id': mr_id, 'state': state, 'event_time': event_time}
        if url:
            payload['url'] = url
        out['deliveries'].append((delivery_id('merge_request', gp, mr_id, event_time, state), payload))
        return out

    def push(self, hook):
        """A direct push to the default branch that reverts a merge has no GitLab server time per
        commit (commit timestamps are the author's clock), so it is reported for an operator and
        never emitted as reverted. A revert merged through an MR is emitted from the MR hook."""
        gp = _project(hook)
        out = {'deliveries': [], 'supersessions': [], 'unconfirmed_reverts': []}
        branch = self.default_branches.get(gp) or (hook.get('project') or {}).get('default_branch')
        if not branch or hook.get('ref') != 'refs/heads/' + branch:
            return out
        for commit in hook.get('commits') or []:
            for sha in REVERTS.findall(commit.get('message') or ''):
                merge_commit, entry = self.index.find(gp, sha)
                if entry is not None and not entry['revert_commit']:
                    out['unconfirmed_reverts'].append({'gitlab_project_id': gp, 'mr_id': entry['mr_id'],
                                                       'merge_commit': merge_commit, 'revert_commit': commit['id']})
        return out

    def _reverts(self, gp, commits, landed_commit, via_mr, landed_at, out):
        """For a merged MR (via_mr, merge commit landed_commit at GitLab time landed_at): emit
        reverted for each tracked MR whose merge commit one of its commits reverts, and report a
        supersession when one of its commits reverts an earlier revert."""
        for commit in commits:
            for sha in REVERTS.findall(commit.get('message') or ''):
                # Reverting the revert of an old MR: the new MR supersedes the old one. The revert
                # MR itself is a tracked merge too, so it is also emitted as reverted below.
                _, old = self.index.find_revert(gp, sha)
                if old is not None and old['mr_id'] != via_mr:
                    out['supersessions'].append({'gitlab_project_id': gp, 'mr_id': old['mr_id'], 'superseded_by': via_mr,
                                                 'evidence_commit': commit.get('id'), 'reverted_revert_commit': old['revert_commit']})
                if self.index.ambiguous(gp, sha):
                    self.index.metrics['ambiguous_reverts'] += 1
                    out.setdefault('ambiguous_reverts', []).append(sha)
                    continue
                merge_commit, entry = self.index.find(gp, sha)
                if entry is None:
                    evicted = self.index.defer((gp, sha, landed_commit), {'mr_id': via_mr, 'event_time': landed_at})
                    if evicted:
                        out['revert_index_evicted'] = out.get('revert_index_evicted', 0) + evicted
                    continue
                if entry['mr_id'] == via_mr or (entry['revert_commit'] and entry['revert_commit'] != landed_commit):
                    continue
                entry['revert_commit'] = landed_commit
                self.index.save()
                payload = {'kind': 'merge_request', 'gitlab_project_id': gp, 'mr_id': entry['mr_id'], 'state': 'reverted',
                           'merge_commit': merge_commit, 'revert_commit': landed_commit,
                           'merged_at': entry['merged_at'], 'event_time': landed_at}
                out['deliveries'].append((delivery_id('merge_request', gp, entry['mr_id'], 'reverted', merge_commit), payload))

    def pipeline(self, hook):
        gp = _project(hook)
        attrs = hook['object_attributes']
        native = attrs.get('status')
        state = PIPELINE_STATES.get(native, 'unknown')
        stamp = attrs.get('finished_at') if native in TERMINAL_PIPELINE else None
        event_time = gitlab_time(stamp or attrs.get('created_at'))
        if not event_time:
            raise ValueError('event time missing')
        pid = str(attrs['id'])
        payload = {'kind': 'pipeline', 'gitlab_project_id': gp, 'pipeline_id': pid, 'state': state,
                   'native_status': str(native or 'unknown'), 'event_time': event_time}
        mr = hook.get('merge_request')
        if isinstance(mr, dict) and mr.get('iid') is not None:
            payload['mr_id'] = str(mr['iid'])
        if attrs.get('url'):
            payload['url'] = str(attrs['url'])
        return {'deliveries': [(delivery_id('pipeline', gp, pid, event_time, state), payload)], 'supersessions': [],
                'native_status': native}

    def deployment(self, hook, version=None):
        gp = _project(hook)
        native = str(hook.get('status') or '')
        if not native:
            raise ValueError('deployment status missing')
        commit = hook.get('sha') or str(hook.get('commit_url') or '').rstrip('/').rsplit('/', 1)[-1]
        if not re.fullmatch(r'[0-9a-f]{40}', commit or ''):
            raise ValueError('full deployment commit missing')
        event_time = gitlab_time(hook.get('status_changed_at'))
        if not event_time:
            raise ValueError('event time missing')
        did = str(hook['deployment_id'])
        state = 'deployed' if native == 'success' else 'unknown'
        payload = {'kind': 'deployment', 'gitlab_project_id': gp, 'deployment_id': did, 'environment': str(hook['environment']),
                   'version': version or commit, 'commit': commit, 'event_time': event_time, 'state': state, 'native_status': native}
        return {'deliveries': [(delivery_id('deployment', gp, did, state, native), payload)], 'supersessions': []}
