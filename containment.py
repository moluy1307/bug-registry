"""Containment jobs: derive each bug's deployment rows from its linked merge requests.

The rule itself is deploy_link.derive. This module keeps its inputs and runs it:

- merge requests, their events in event_time order, merge-time evidence, bug links and
  supersession, each change bumping the bug revision rev(bug) in the same transaction;
- ancestry facts, fetched through the injected compare client outside any transaction, stored
  once per (gitlab project, deployed commit, checked commit) and kept;
- the deployment-set version ver(P) per (gitlab project, environment), bumped with every stored
  successful deployment, which marks the pair's rows pending and queues one fan-out;
- containment_jobs, one pending and one running slot per bug, with a lease, a fence generation,
  bounded attempts and a dead letter that parks later triggers until a replay;
- containment_fanouts, one per pair, walking the bugs in scope by bug id with the cursor written
  in the same transaction as each batch.

A job writes a pair's row only when cur(P), ver(P) and rev(bug) still equal what it read.
"""
import os
import random
import sys
from contextlib import contextmanager
import threading
import time
import uuid

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

import dbpool
from deploy_link import derive, order_key, MERGE_TIME_SOURCES

MAX_ATTEMPTS = 5
LEASE_SECONDS = 30
MAX_JOB_SECONDS = 300
RETRYABLE_REASONS = ('current_undetermined', 'window_undetermined', 'containment_dead_letter', 'recheck_pending')
MR_STATES = ('opened', 'merged', 'closed', 'reverted', 'unknown')
CODE_CHANGE = {'opened': 'open', 'merged': 'merged', 'closed': 'closed_unmerged', 'reverted': 'reverted'}

_LOCK = threading.Lock()
COUNTERS = {}
_INFLIGHT = {}

@contextmanager
def compare_flight(key):
    with _LOCK:
        entry = _INFLIGHT.setdefault(key, [threading.Lock(), 0])
        entry[1] += 1
    try:
        with entry[0]:
            yield
    finally:
        with _LOCK:
            entry[1] -= 1
            if not entry[1]: del _INFLIGHT[key]


def count(name, value=1, **labels):
    key = (name, tuple(sorted(labels.items())))
    with _LOCK:
        COUNTERS[key] = COUNTERS.get(key, 0) + value


def counter(name, **labels):
    with _LOCK:
        return COUNTERS.get((name, tuple(sorted(labels.items()))), 0)


def metrics_text():
    """Prometheus text for the counters of this process. Labels are bounded enums, never ids."""
    with _LOCK:
        items = sorted(COUNTERS.items())
    out, typed = [], set()
    for (name, labels), value in items:
        if name not in typed:
            out.append('# TYPE %s counter' % name)
            typed.add(name)
        label = ','.join('%s="%s"' % kv for kv in labels)
        out.append('%s%s %s' % (name, '{%s}' % label if label else '', value))
    return '\n'.join(out) + ('\n' if out else '')


class StaleFence(Exception):
    """The job lost its lease or fence generation; it wrote nothing."""


class Containment:
    def __init__(self, dsn, tenant_id, project_id, compare=None, check_method='', backoff_max=60.0,
                 lease_seconds=LEASE_SECONDS, max_job_seconds=MAX_JOB_SECONDS, fanout_batch=None):
        if not tenant_id or not project_id:
            raise ValueError('scope required')
        self.dsn, self.tenant_id, self.project_id = dsn, tenant_id, project_id
        self.scope = (tenant_id, project_id)
        self.compare, self.check_method = compare, (check_method or 'none') if compare is not None else 'none'
        self.backoff_max, self.lease_seconds, self.max_job_seconds = backoff_max, lease_seconds, max_job_seconds
        self.fanout_batch = int(fanout_batch or os.environ.get('CONTAINMENT_FANOUT_BATCH', '500'))
        if not 1 <= self.fanout_batch <= 5000:
            raise ValueError('invalid fan-out batch')

    def connect(self, **kw):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5, **kw) if kw else dbpool.connect(self.dsn)

    # ----- triggers -------------------------------------------------------------------------
    def bump_bug(self, db, bug_id, trigger):
        """Bump rev(bug) and queue its job; caller holds the transaction."""
        row = db.execute('UPDATE bugs SET revision=revision+1 WHERE tenant_id=%s AND project_id=%s AND id=%s RETURNING revision',
                         (*self.scope, bug_id)).fetchone()
        if not row:
            raise ValueError('bug unavailable')
        self.enqueue(db, bug_id, row['revision'], trigger)
        self._placeholders(db, bug_id)
        return row['revision']

    def enqueue(self, db, bug_id, revision, trigger):
        """Upsert the bug's pending job. A key with an open dead letter is parked instead."""
        parked = db.execute('''UPDATE containment_jobs SET requested_revision=greatest(requested_revision,%s), parked_triggers=parked_triggers+1
            WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND state='dead_letter' AND resolved_at IS NULL RETURNING id''',
                            (revision, *self.scope, bug_id)).fetchone()
        if parked:
            count('containment_triggers_parked_total', trigger=trigger)
            outcome = 'parked'
        else:
            row = db.execute('''INSERT INTO containment_jobs (tenant_id,project_id,bug_id,state,requested_revision) VALUES (%s,%s,%s,'pending',%s)
                ON CONFLICT (tenant_id,project_id,bug_id) WHERE state='pending'
                DO UPDATE SET requested_revision=greatest(containment_jobs.requested_revision,excluded.requested_revision)
                RETURNING (xmax = 0) AS inserted''', (*self.scope, bug_id, revision)).fetchone()
            if not row['inserted']:
                count('containment_triggers_coalesced_total', trigger=trigger)
            outcome = 'queued' if row['inserted'] else 'coalesced'
        # While a job is pending the rows stay as they are, marked and rendered stale.
        db.execute('''UPDATE bug_deployments SET recheck_pending=true, unchecked_since=coalesce(unchecked_since,extract(epoch from now()))
            WHERE tenant_id=%s AND project_id=%s AND bug_id=%s''', (*self.scope, bug_id))
        return outcome

    def deployment_stored(self, db, gitlab_project_id, environment):
        """In the deployment's transaction: bump ver(P), mark P's rows pending, queue the fan-out."""
        version = db.execute('''INSERT INTO deployment_pairs (tenant_id,project_id,gitlab_project_id,environment,version) VALUES (%s,%s,%s,%s,1)
            ON CONFLICT (tenant_id,project_id,gitlab_project_id,environment) DO UPDATE SET version=deployment_pairs.version+1 RETURNING version''',
                             (*self.scope, gitlab_project_id, environment)).fetchone()['version']
        db.execute('''UPDATE bug_deployments SET recheck_pending=true, unchecked_since=coalesce(unchecked_since,extract(epoch from now()))
            WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND environment=%s''',
                   (*self.scope, gitlab_project_id, environment))
        parked = db.execute('''UPDATE containment_fanouts SET requested_version=greatest(requested_version,%s), parked_triggers=parked_triggers+1
            WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND environment=%s AND state='dead_letter' AND resolved_at IS NULL RETURNING id''',
                            (version, *self.scope, gitlab_project_id, environment)).fetchone()
        if parked:
            count('containment_triggers_parked_total', trigger='deployment')
            return version
        row = db.execute('''INSERT INTO containment_fanouts (tenant_id,project_id,gitlab_project_id,environment,state,requested_version) VALUES (%s,%s,%s,%s,'pending',%s)
            ON CONFLICT (tenant_id,project_id,gitlab_project_id,environment) WHERE state='pending'
            DO UPDATE SET requested_version=greatest(containment_fanouts.requested_version,excluded.requested_version)
            RETURNING (xmax = 0) AS inserted''', (*self.scope, gitlab_project_id, environment, version)).fetchone()
        if not row['inserted']:
            count('containment_triggers_coalesced_total', trigger='deployment')
        return version

    def _current(self, db, gitlab_project_id):
        """cur(P) per environment of one GitLab project."""
        rows = db.execute('''SELECT environment,deployment_id,version,commit,event_time FROM deployments
            WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND state='deployed' AND native_status='success' ''',
                          (*self.scope, gitlab_project_id)).fetchall()
        out = {}
        for r in rows:
            if r['environment'] not in out or order_key(r) > order_key(out[r['environment']]):
                out[r['environment']] = r
        return out

    def _counted_projects(self, db, bug_id):
        return [r['gitlab_project_id'] for r in db.execute('''SELECT DISTINCT l.gitlab_project_id FROM bug_merge_requests l
            JOIN merge_requests m ON m.tenant_id=l.tenant_id AND m.project_id=l.project_id AND m.gitlab_project_id=l.gitlab_project_id AND m.mr_id=l.mr_id
            WHERE l.tenant_id=%s AND l.project_id=%s AND l.bug_id=%s AND m.merge_commit IS NOT NULL AND l.superseded_by_mr_id IS NULL''',
                                                                (*self.scope, bug_id)).fetchall()]

    def _placeholders(self, db, bug_id, only=None):
        """A pair that will get a row but has none yet shows unknown / recheck_pending until its job runs."""
        now = time.time()
        for gp in self._counted_projects(db, bug_id):
            if only and gp != only[0]:
                continue
            for env, cur in self._current(db, gp).items():
                if only and env != only[1]:
                    continue
                db.execute('''INSERT INTO bug_deployments (tenant_id,project_id,bug_id,gitlab_project_id,environment,state,containment,deployment_id,version,commit,event_time,
                    check_method,reason,contained_windows,checked_at,recheck_pending,unchecked_since)
                    VALUES (%s,%s,%s,%s,%s,'unknown','undetermined',%s,%s,%s,%s,%s,'recheck_pending','[]',%s,true,extract(epoch from now())) ON CONFLICT DO NOTHING''',
                           (*self.scope, bug_id, gp, env, cur['deployment_id'], cur['version'], cur['commit'], cur['event_time'], self.check_method, now))

    # ----- merge requests -------------------------------------------------------------------
    def _ensure_mr(self, db, gitlab_project_id, mr_id):
        db.execute('''INSERT INTO merge_requests (tenant_id,project_id,gitlab_project_id,mr_id,state,event_time) VALUES (%s,%s,%s,%s,'unknown','-infinity')
            ON CONFLICT DO NOTHING''', (*self.scope, gitlab_project_id, mr_id))

    def _linked_bugs(self, db, gitlab_project_id, mr_id):
        rows = db.execute('SELECT bug_id FROM bug_merge_requests WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND mr_id=%s ORDER BY bug_id',
                          (*self.scope, gitlab_project_id, mr_id)).fetchall()
        return [r['bug_id'] for r in rows]

    def merge_request_event(self, gitlab_project_id, mr_id, state, event_time, merge_commit=None, revert_commit=None, merged_at=None, url=None):
        """Store one normalized MR event. Returns applied, evidence or duplicate.

        Events apply in event_time order per MR; a late older one is evidence only. merged and
        reverted have one identity per merge commit, so a re-emission with other content raises
        'merge request changed' and changes nothing. A reverted event that arrives before its
        merged event sets reverted directly. merged never leaves reverted, and closed after a merge
        keeps the merge. New merge-time evidence and applied events bump rev of every linked bug.
        """
        if (not all(isinstance(x, str) and x for x in (gitlab_project_id, mr_id)) or state not in MR_STATES
                or (state in ('merged', 'reverted') and not (isinstance(merge_commit, str) and merge_commit))
                or (state == 'reverted' and not (isinstance(revert_commit, str) and revert_commit))):
            raise ValueError('invalid merge request event')
        event_time = float(event_time)
        merged_at = None if merged_at is None else float(merged_at)
        now = time.time()
        if event_time > now + 300:
            raise ValueError('event_time_in_future')
        if state not in ('merged', 'reverted'):
            merge_commit = revert_commit = merged_at = None
        elif state == 'merged':
            revert_commit, merged_at = None, None
        with self.connect() as db:
            from registry import lock_issue_evidence_scope
            lock_issue_evidence_scope(db,*self.scope)
            db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))', ('|'.join(('mr', *self.scope, gitlab_project_id, mr_id)),))
            self._ensure_mr(db, gitlab_project_id, mr_id)
            current = db.execute('SELECT state,event_time FROM merge_requests WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND mr_id=%s FOR UPDATE',
                                 (*self.scope, gitlab_project_id, mr_id)).fetchone()
            if isinstance(url, str) and url and len(url) <= 1000:
                # The signed source supplies the link; never construct it from project IDs.
                # An older delivery must not replace a newer URL, and missing URLs preserve it.
                db.execute('''UPDATE merge_requests SET url=%s,url_event_time=%s
                    WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND mr_id=%s
                    AND (url_event_time IS NULL OR url_event_time < %s)''',
                           (url,event_time,*self.scope,gitlab_project_id,mr_id,event_time))
            if state in ('merged', 'reverted'):
                old = db.execute('''SELECT revert_commit,merged_at,event_time FROM merge_request_events WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s
                    AND mr_id=%s AND state=%s AND merge_commit=%s''', (*self.scope, gitlab_project_id, mr_id, state, merge_commit)).fetchone()
                if old:
                    if (old['revert_commit'], old['merged_at'], old['event_time']) != (revert_commit, merged_at, event_time):
                        raise ValueError('merge request changed')
                    return 'duplicate'
            elif db.execute('''SELECT 1 FROM merge_request_events WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND mr_id=%s AND state=%s AND event_time=%s''',
                            (*self.scope, gitlab_project_id, mr_id, state, event_time)).fetchone():
                return 'duplicate'
            terminal = current['state'] in ('merged', 'reverted')
            newer = event_time > current['event_time']
            applies = newer and not (current['state'] == 'reverted' or (terminal and state in ('opened', 'closed', 'unknown')))
            if state == 'reverted' and terminal and current['state'] == 'merged':
                applies = True  # a revert always ends a merge, whatever the clocks say
            outcome = 'applied' if applies else 'evidence'
            db.execute('''INSERT INTO merge_request_events (tenant_id,project_id,gitlab_project_id,mr_id,state,merge_commit,revert_commit,merged_at,event_time,received_at,outcome)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)''', (*self.scope, gitlab_project_id, mr_id, state, merge_commit, revert_commit, merged_at, event_time, now, outcome))
            if applies:
                db.execute('''UPDATE merge_requests SET state=%s, merge_commit=coalesce(%s,merge_commit), revert_commit=coalesce(%s,revert_commit), event_time=%s
                    WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND mr_id=%s''',
                           (state, merge_commit, revert_commit, event_time, *self.scope, gitlab_project_id, mr_id))
            new_time = False
            for source, value in (('merged_event_time', event_time if state == 'merged' else None), ('reverted_merged_at', merged_at)):
                if value is not None:
                    new_time |= db.execute('''INSERT INTO mr_merge_times (tenant_id,project_id,gitlab_project_id,mr_id,source,merged_at,recorded_at) VALUES (%s,%s,%s,%s,%s,%s,%s)
                        ON CONFLICT DO NOTHING RETURNING 1''', (*self.scope, gitlab_project_id, mr_id, source, value, now)).fetchone() is not None
            if applies or new_time:
                for bug_id in self._linked_bugs(db, gitlab_project_id, mr_id):
                    self.bump_bug(db, bug_id, 'merge_request' if applies else 'merge_time')
                    if applies and state in CODE_CHANGE:
                        self._code_change_axis(db, bug_id, gitlab_project_id, mr_id)
            return outcome

    def _code_change_axis(self, db, bug_id, gitlab_project_id, mr_id):
        mr = db.execute('SELECT state,merge_commit,revert_commit,event_time FROM merge_requests WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND mr_id=%s',
                        (*self.scope, gitlab_project_id, mr_id)).fetchone()
        if mr['state'] not in CODE_CHANGE or self.axis_writer is None:
            return
        details = {'gitlab_project_id': gitlab_project_id, 'mr_id': mr_id, 'commit': mr['merge_commit'], 'revert_commit': mr['revert_commit']}
        self.axis_writer(db, bug_id, 'code_change', CODE_CHANGE[mr['state']], 'gitlab', mr['event_time'], 0, details, '')

    axis_writer = None  # set by Registry: Registry._axis bound method

    def link_mr(self, bug_id, gitlab_project_id, mr_id, actor, reason, source='adapter', db=None):
        if not all(isinstance(x, str) and x.strip() for x in (gitlab_project_id, mr_id, actor, reason)):
            raise ValueError('link requires project, mr, actor and reason')
        own_transaction = db is None
        with (self.connect() if own_transaction else _Nested(db)) as db:
            if own_transaction:
                from registry import lock_issue_evidence_scope
                lock_issue_evidence_scope(db,*self.scope)
            self._ensure_mr(db, gitlab_project_id, mr_id)
            if not db.execute('SELECT 1 FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE', (*self.scope, bug_id)).fetchone():
                raise ValueError('bug unavailable')
            added = db.execute('''INSERT INTO bug_merge_requests (tenant_id,project_id,bug_id,gitlab_project_id,mr_id,linked_at) VALUES (%s,%s,%s,%s,%s,%s)
                ON CONFLICT DO NOTHING RETURNING 1''', (*self.scope, bug_id, gitlab_project_id, mr_id, time.time())).fetchone()
            if not added:
                return False
            self._audit(db, bug_id, gitlab_project_id, mr_id, 'link', None, None, source, actor, reason)
            self.bump_bug(db, bug_id, 'link')
            return True

    def unlink_mr(self, bug_id, gitlab_project_id, mr_id, actor, reason, source='operator', db=None):
        own_transaction = db is None
        with (self.connect() if own_transaction else _Nested(db)) as db:
            if own_transaction:
                from registry import lock_issue_evidence_scope
                lock_issue_evidence_scope(db,*self.scope)
            if not db.execute('SELECT 1 FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE', (*self.scope, bug_id)).fetchone():
                raise ValueError('bug unavailable')
            gone = db.execute('''DELETE FROM bug_merge_requests WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND gitlab_project_id=%s AND mr_id=%s RETURNING superseded_by_mr_id''',
                              (*self.scope, bug_id, gitlab_project_id, mr_id)).fetchone()
            if not gone:
                return False
            self._audit(db, bug_id, gitlab_project_id, mr_id, 'unlink', {'superseded_by': gone['superseded_by_mr_id']}, None, source, actor, reason)
            cleared = db.execute('''UPDATE bug_merge_requests SET superseded_by_mr_id=NULL, superseded_at=NULL WHERE tenant_id=%s AND project_id=%s AND bug_id=%s
                AND gitlab_project_id=%s AND superseded_by_mr_id=%s RETURNING mr_id''', (*self.scope, bug_id, gitlab_project_id, mr_id)).fetchall()
            for row in cleared:
                self._audit(db, bug_id, gitlab_project_id, row['mr_id'], 'supersession', {'superseded_by': mr_id}, {'superseded_by': None}, source, actor, reason)
                count('mr_supersessions_total', source=source, action='cleared_by_unlink')
            self.bump_bug(db, bug_id, 'unlink')
            return True

    def supersede_mr(self, bug_id, gitlab_project_id, mr_id, superseded_by, actor, reason, source='operator'):
        """Set (or with superseded_by None clear) the supersession on one bug link."""
        if not all(isinstance(x, str) and x.strip() for x in (actor, reason)):
            raise ValueError('actor and reason required')
        with self.connect() as db:
            from registry import lock_issue_evidence_scope
            lock_issue_evidence_scope(db,*self.scope)
            if not db.execute('SELECT 1 FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE', (*self.scope, bug_id)).fetchone():
                raise ValueError('bug unavailable')
            links = {(r['gitlab_project_id'], r['mr_id']): r['superseded_by_mr_id'] for r in db.execute(
                'SELECT gitlab_project_id,mr_id,superseded_by_mr_id FROM bug_merge_requests WHERE tenant_id=%s AND project_id=%s AND bug_id=%s', (*self.scope, bug_id)).fetchall()}
            if (gitlab_project_id, mr_id) not in links:
                raise ValueError('not_linked')
            before = links[(gitlab_project_id, mr_id)]
            if superseded_by is not None:
                if superseded_by == mr_id:
                    raise ValueError('cycle')
                if (gitlab_project_id, superseded_by) not in links:
                    raise ValueError('project_mismatch' if any(m == superseded_by for _, m in links) else 'not_linked')
                node, seen = superseded_by, set()
                while node is not None and node not in seen:
                    if node == mr_id:
                        raise ValueError('cycle')
                    seen.add(node)
                    node = links.get((gitlab_project_id, node))
            if before == superseded_by:
                return False
            db.execute('''UPDATE bug_merge_requests SET superseded_by_mr_id=%s, superseded_at=%s WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND gitlab_project_id=%s AND mr_id=%s''',
                       (superseded_by, None if superseded_by is None else time.time(), *self.scope, bug_id, gitlab_project_id, mr_id))
            self._audit(db, bug_id, gitlab_project_id, mr_id, 'supersession', {'superseded_by': before}, {'superseded_by': superseded_by}, source, actor, reason)
            count('mr_supersessions_total', source=source, action='set' if superseded_by is not None else 'clear')
            self.bump_bug(db, bug_id, 'supersession')
            return True

    def set_merge_time(self, gitlab_project_id, mr_id, merged_at, actor, reason):
        """Operator merge-time repair; refused when a GitLab merge time exists for the MR."""
        if not all(isinstance(x, str) and x.strip() for x in (actor, reason)):
            raise ValueError('actor and reason required')
        merged_at = float(merged_at)
        with self.connect() as db:
            db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))', ('|'.join(('mr', *self.scope, gitlab_project_id, mr_id)),))
            if not db.execute('SELECT 1 FROM merge_requests WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND mr_id=%s', (*self.scope, gitlab_project_id, mr_id)).fetchone():
                raise ValueError('merge request unavailable')
            times = {r['source']: r['merged_at'] for r in db.execute('SELECT source,merged_at FROM mr_merge_times WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND mr_id=%s',
                                                                     (*self.scope, gitlab_project_id, mr_id)).fetchall()}
            if any(s in times for s in MERGE_TIME_SOURCES[:2]):
                raise ValueError('gitlab merge time exists')
            db.execute('''INSERT INTO mr_merge_times (tenant_id,project_id,gitlab_project_id,mr_id,source,merged_at,recorded_at) VALUES (%s,%s,%s,%s,'operator_merged_at',%s,%s)
                ON CONFLICT (tenant_id,project_id,gitlab_project_id,mr_id,source) DO UPDATE SET merged_at=excluded.merged_at, recorded_at=excluded.recorded_at''',
                       (*self.scope, gitlab_project_id, mr_id, merged_at, time.time()))
            self._audit(db, None, gitlab_project_id, mr_id, 'set_merge_time', {'merged_at': times.get('operator_merged_at')}, {'merged_at': merged_at}, 'operator', actor, reason)
            count('merge_time_repairs_total')
            for bug_id in self._linked_bugs(db, gitlab_project_id, mr_id):
                self.bump_bug(db, bug_id, 'merge_time')
            return True

    def _audit(self, db, bug_id, gitlab_project_id, mr_id, action, before, after, source, actor, reason):
        db.execute('''INSERT INTO mr_audit (tenant_id,project_id,bug_id,gitlab_project_id,mr_id,action,before,after,source,actor,reason,at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)''',
                   (*self.scope, bug_id, gitlab_project_id, mr_id, action, Jsonb(before), Jsonb(after), source, actor, reason, time.time()))

    def links(self, db, bug_id):
        """The bug's MR links with merge commit, revert commit and merge-time evidence."""
        rows = db.execute('''SELECT l.gitlab_project_id,l.mr_id,l.superseded_by_mr_id AS superseded_by,l.superseded_at,m.state,m.merge_commit,m.revert_commit
            FROM bug_merge_requests l JOIN merge_requests m ON m.tenant_id=l.tenant_id AND m.project_id=l.project_id AND m.gitlab_project_id=l.gitlab_project_id AND m.mr_id=l.mr_id
            WHERE l.tenant_id=%s AND l.project_id=%s AND l.bug_id=%s ORDER BY l.gitlab_project_id,l.mr_id''', (*self.scope, bug_id)).fetchall()
        times = db.execute('''SELECT t.gitlab_project_id,t.mr_id,t.source,t.merged_at FROM mr_merge_times t JOIN bug_merge_requests l ON l.tenant_id=t.tenant_id AND l.project_id=t.project_id
            AND l.gitlab_project_id=t.gitlab_project_id AND l.mr_id=t.mr_id WHERE l.tenant_id=%s AND l.project_id=%s AND l.bug_id=%s''', (*self.scope, bug_id)).fetchall()
        for row in rows:
            for t in times:
                if (t['gitlab_project_id'], t['mr_id']) == (row['gitlab_project_id'], row['mr_id']):
                    row[t['source']] = t['merged_at']
        return rows

    # ----- facts ----------------------------------------------------------------------------
    def fact_source(self, gitlab_project_id, deployed_commits=()):
        """fact(deployed, checked) -> True | False | None, from stored facts or one compare call.

        Stored facts for deployed_commits are read in one query up front. Concurrent callers in
        this process that need the same missing fact wait on one call.
        """
        cache = {}
        store = self
        if deployed_commits:
            with self.connect() as db:
                for row in db.execute('''SELECT deployed_commit,checked_commit,contains FROM ancestry_facts WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s
                        AND deployed_commit=ANY(%s)''', (*self.scope, gitlab_project_id, sorted(set(deployed_commits)))).fetchall():
                    cache[(row['deployed_commit'], row['checked_commit'])] = row['contains']
        prefetched = set(deployed_commits)

        def fact(deployed, checked):
            key = (deployed, checked)
            if key in cache:
                return cache[key]
            if store.compare is None and deployed in prefetched:
                cache[key] = None
                return None
            if deployed not in prefetched:
                with store.connect() as db:
                    row = db.execute('SELECT contains FROM ancestry_facts WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND deployed_commit=%s AND checked_commit=%s',
                                     (*store.scope, gitlab_project_id, deployed, checked)).fetchone()
                if row:
                    cache[key] = row['contains']
                    return cache[key]
            if store.compare is None:
                cache[key] = None
                return None
            flight = (store.dsn, *store.scope, gitlab_project_id, deployed, checked)
            with compare_flight(flight):
                with store.connect() as db:
                    row = db.execute('SELECT contains FROM ancestry_facts WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND deployed_commit=%s AND checked_commit=%s',
                                     (*store.scope, gitlab_project_id, deployed, checked)).fetchone()
                if row:
                    cache[key] = row['contains']
                    return cache[key]
                count('containment_compare_calls_total')
                try:
                    answer = store.compare(checked, deployed)
                except Exception:
                    count('containment_compare_failures_total')
                    answer = None
                if answer is not True and answer is not False:
                    cache[key] = None  # unknown for this job only; a later job asks again
                    return None
                with store.connect() as db:
                    db.execute('''INSERT INTO ancestry_facts (tenant_id,project_id,gitlab_project_id,deployed_commit,checked_commit,contains,method,checked_at)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING''', (*store.scope, gitlab_project_id, deployed, checked, answer, store.check_method, time.time()))
                cache[key] = answer
                return answer
        return fact

    # ----- jobs -----------------------------------------------------------------------------
    def claim_job(self, owner, bug_id=None):
        sql = '''WITH c AS (SELECT j.id FROM containment_jobs j WHERE j.tenant_id=%s AND j.project_id=%s AND j.state='pending' AND j.not_before<=now()
              AND NOT EXISTS (SELECT 1 FROM containment_jobs r WHERE r.tenant_id=j.tenant_id AND r.project_id=j.project_id AND r.bug_id=j.bug_id AND r.state='running')
              {extra} ORDER BY j.enqueued_at, j.id LIMIT 1 FOR UPDATE SKIP LOCKED)
            UPDATE containment_jobs j SET state='running', lease_owner=%s, lease_until=now()+make_interval(secs=>%s), started_at=now(),
              fence_generation=nextval('containment_fence_seq'), attempts=j.attempts+1,
              read_revision=(SELECT b.revision FROM bugs b WHERE b.tenant_id=j.tenant_id AND b.project_id=j.project_id AND b.id=j.bug_id)
            FROM c WHERE j.id=c.id RETURNING j.*'''
        args = [*self.scope]
        extra = ''
        if bug_id is not None:
            extra, args = 'AND j.bug_id=%s', args + [bug_id]
        try:
            with self.connect() as db:
                return db.execute(sql.format(extra=extra), (*args, owner, self.lease_seconds)).fetchone()
        except psycopg.errors.UniqueViolation:
            return None  # another worker started this key first

    def heartbeat(self, job, table='containment_jobs'):
        """Renew the lease under the fence, up to the maximum job duration. False when lost or over time."""
        with self.connect() as db:
            row = db.execute(f'''UPDATE {table} SET lease_until=now()+make_interval(secs=>%s) WHERE id=%s AND state='running' AND lease_owner=%s AND fence_generation=%s
                AND started_at > now()-make_interval(secs=>%s) RETURNING id''', (self.lease_seconds, job['id'], job['lease_owner'], job['fence_generation'], self.max_job_seconds)).fetchone()
        if not row:
            with self.connect() as db:
                still = db.execute(f"SELECT 1 FROM {table} WHERE id=%s AND state='running' AND lease_owner=%s AND fence_generation=%s",
                                   (job['id'], job['lease_owner'], job['fence_generation'])).fetchone()
            if not still:
                count('containment_stale_fence_total')
        return row is not None

    def _read(self, bug_id):
        """Everything a job reads, in one snapshot."""
        with self.connect() as db:
            db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
            bug = db.execute('SELECT revision,superseded_by FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s', (*self.scope, bug_id)).fetchone()
            if not bug:
                return None
            links = self.links(db, bug_id)
            existing = {(r['gitlab_project_id'], r['environment']) for r in db.execute(
                'SELECT gitlab_project_id,environment FROM bug_deployments WHERE tenant_id=%s AND project_id=%s AND bug_id=%s', (*self.scope, bug_id)).fetchall()}
            projects = {l['gitlab_project_id'] for l in links if l['merge_commit'] and not l['superseded_by']} | {gp for gp, _ in existing}
            deployments, versions = {}, {}
            for gp in sorted(projects):
                for d in db.execute('''SELECT environment,deployment_id,version,commit,state,native_status,event_time FROM deployments
                        WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s''', (*self.scope, gp)).fetchall():
                    deployments.setdefault((gp, d.pop('environment')), []).append(d)
                for v in db.execute('SELECT environment,version FROM deployment_pairs WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s', (*self.scope, gp)).fetchall():
                    versions[(gp, v['environment'])] = v['version']
            return {'revision': bug['revision'], 'superseded': bug['superseded_by'] is not None, 'links': links,
                    'existing': existing, 'deployments': deployments, 'versions': versions}

    def run_job(self, job):
        """Derive every pair of the job's bug and write the rows the fence allows.

        Returns {'rows': written, 'fenced': [pairs]}. Raises StaleFence when the job lost its lease.
        """
        started = time.monotonic()
        stop = threading.Event()

        def beat():
            while not stop.wait(max(1.0, self.lease_seconds / 3)):
                if not self.heartbeat(job):
                    return
        threading.Thread(target=beat, daemon=True).start()
        try:
            snap = self._read(job['bug_id'])
            results = {}
            if snap is not None and not snap['superseded']:
                pairs = set(snap['existing'])
                counted_gps = {l['gitlab_project_id'] for l in snap['links'] if l['merge_commit'] and not l['superseded_by']}
                for (gp, env), deps in snap['deployments'].items():
                    if gp in counted_gps and any(d['state'] == 'deployed' and d['native_status'] == 'success' for d in deps):
                        pairs.add((gp, env))
                facts = {}
                for gp, env in sorted(pairs):
                    if gp not in facts:
                        commits = [d['commit'] for (g, _), deps in snap['deployments'].items() if g == gp for d in deps]
                        facts[gp] = self.fact_source(gp, commits)
                    fact = facts[gp]
                    links = [l for l in snap['links'] if l['gitlab_project_id'] == gp]
                    results[(gp, env)] = derive(links, snap['deployments'].get((gp, env), []), fact)
            elif snap is not None:
                results = {p: None for p in snap['existing']}
            return self._write(job, snap, results)
        finally:
            stop.set()
            count('containment_job_duration_seconds_sum', time.monotonic() - started)
            count('containment_job_duration_seconds_count')

    def _write(self, job, snap, results):
        now = time.time()
        with self.connect() as db:
            bug = db.execute('SELECT revision FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE', (*self.scope, job['bug_id'])).fetchone()
            done = db.execute('''UPDATE containment_jobs SET state='done', finished_at=now(), read_revision=%s, lease_until=NULL
                WHERE id=%s AND state='running' AND lease_owner=%s AND fence_generation=%s RETURNING id''',
                              (snap['revision'] if snap else None, job['id'], job['lease_owner'], job['fence_generation'])).fetchone()
            if not done:
                count('containment_stale_fence_total')
                db.rollback()
                raise StaleFence()
            if snap is None:
                return {'rows': 0, 'fenced': []}
            pending = db.execute("SELECT 1 FROM containment_jobs WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND state='pending'", (*self.scope, job['bug_id'])).fetchone() is not None
            written, fenced = 0, []
            for (gp, env), value in sorted(results.items()):
                ver = db.execute('SELECT version FROM deployment_pairs WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND environment=%s FOR SHARE',
                                 (*self.scope, gp, env)).fetchone()
                deps = snap['deployments'].get((gp, env), [])
                read_cur = max((d for d in deps if d['state'] == 'deployed' and d['native_status'] == 'success'), key=order_key, default=None)
                now_cur = self._current(db, gp).get(env)
                same = (bug['revision'] == snap['revision'] and (ver['version'] if ver else 0) == snap['versions'].get((gp, env), 0)
                        and _cur_key(read_cur) == _cur_key(now_cur))
                if not same:
                    fenced.append((gp, env))
                    continue
                if value is None:
                    db.execute('DELETE FROM bug_deployments WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND gitlab_project_id=%s AND environment=%s',
                               (*self.scope, job['bug_id'], gp, env))
                    continue
                if value['cap_hit']:
                    count('containment_window_cap_hits_total')
                self._write_row(db, job['bug_id'], gp, env, value, now, pending)
                written += 1
            count('containment_jobs_total', outcome='fenced' if fenced else 'applied')
            if self.after_write is not None:
                self.after_write(db, job['bug_id'])
            return {'rows': written, 'fenced': fenced}

    after_write = None  # set by Registry: late regression check under the bug lock

    def _write_row(self, db, bug_id, gp, env, value, now, pending):
        cur = value['current']
        retryable = value['reason'] in RETRYABLE_REASONS
        since = bool(pending or retryable)
        state, reason = value['state'], value['reason']
        db.execute('''INSERT INTO bug_deployments (tenant_id,project_id,bug_id,gitlab_project_id,environment,state,containment,fix_commit,deployment_id,version,commit,event_time,
            check_method,reason,contained_merge_commit,contained_revert_commit,contained_windows,checked_at,evaluated_at,fresh_until,recheck_pending,unchecked_since)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NULL,%s,CASE WHEN %s THEN extract(epoch from now()) ELSE NULL END)
            ON CONFLICT (tenant_id,project_id,bug_id,gitlab_project_id,environment) DO UPDATE SET state=excluded.state,containment=excluded.containment,fix_commit=excluded.fix_commit,
            deployment_id=excluded.deployment_id,version=excluded.version,commit=excluded.commit,event_time=excluded.event_time,check_method=excluded.check_method,reason=excluded.reason,
            contained_merge_commit=excluded.contained_merge_commit,contained_revert_commit=excluded.contained_revert_commit,contained_windows=excluded.contained_windows,
            checked_at=excluded.checked_at,evaluated_at=excluded.evaluated_at,fresh_until=NULL,recheck_pending=excluded.recheck_pending,
            unchecked_since=CASE WHEN excluded.unchecked_since IS NULL THEN NULL ELSE coalesce(bug_deployments.unchecked_since,excluded.unchecked_since) END''',
                   (*self.scope, bug_id, gp, env, state, value['containment'], ','.join(value['merge_commits']), cur['deployment_id'], cur['version'], cur['commit'], cur['event_time'],
                    self.check_method, reason, ','.join(value['merge_commits']) if state == 'deployed' else None,
                    ','.join(value['revert_commits']) or None, Jsonb(value['windows']), now, now, pending, since))

    def fail_job(self, job, error):
        """A job that raised: retry with backoff, or dead-letter after MAX_ATTEMPTS."""
        with self.connect() as db:
            row = db.execute("SELECT * FROM containment_jobs WHERE id=%s AND state='running' AND lease_owner=%s AND fence_generation=%s FOR UPDATE",
                             (job['id'], job['lease_owner'], job['fence_generation'])).fetchone()
            if not row:
                count('containment_stale_fence_total')
                return 'stale_fence'
            outcome = self._settle_failed(db, row, error)
            count('containment_jobs_total', outcome='failed' if outcome != 'dead_letter' else 'dead_letter')
            return outcome

    def _settle_failed(self, db, row, error, table='containment_jobs'):
        """Shared by a failed attempt and a reclaimed lease. row is locked and running."""
        key_cols = 'bug_id' if table == 'containment_jobs' else 'gitlab_project_id,environment'
        key_vals = (row['bug_id'],) if table == 'containment_jobs' else (row['gitlab_project_id'], row['environment'])
        key_sql = ' AND '.join('%s=%%s' % c for c in key_cols.split(','))
        pending = db.execute(f"SELECT * FROM {table} WHERE tenant_id=%s AND project_id=%s AND {key_sql} AND state='pending' FOR UPDATE",
                             (*self.scope, *key_vals)).fetchone()
        attempts = max(row['attempts'], pending['attempts'] if pending else 0)
        if attempts >= MAX_ATTEMPTS:
            if pending:
                db.execute(f"DELETE FROM {table} WHERE id=%s", (pending['id'],))
            extra = 'requested_revision=greatest(requested_revision,%s),' % int(pending['requested_revision']) if pending and table == 'containment_jobs' else (
                'requested_version=greatest(requested_version,%s),' % int(pending['requested_version']) if pending else '')
            db.execute(f"""UPDATE {table} SET state='dead_letter', {extra} attempts=%s, last_error=%s, finished_at=now(), lease_until=NULL,
                parked_triggers=parked_triggers+%s WHERE id=%s""", (attempts, error, 1 if pending else 0, row['id']))
            if table == 'containment_jobs':
                self._dead_letter_rows(db, row)
                count('containment_dead_letter_total')
            else:
                count('containment_fanout_dead_letter_total')
            return 'dead_letter'
        if pending:
            db.execute(f"UPDATE {table} SET state='abandoned', last_error=%s, finished_at=now(), lease_until=NULL WHERE id=%s", (error, row['id']))
            db.execute(f"UPDATE {table} SET attempts=%s WHERE id=%s", (attempts, pending['id']))
            return 'abandoned'
        delay = min(self.backoff_max, 2 ** (attempts - 1)) * random.uniform(0.5, 1.0)
        db.execute(f"""UPDATE {table} SET state='pending', lease_owner=NULL, lease_until=NULL, started_at=NULL, last_error=%s,
            not_before=now()+make_interval(secs=>%s) WHERE id=%s""", (error, delay, row['id']))
        return 'pending'

    def _dead_letter_rows(self, db, row):
        """Write unknown / containment_dead_letter with stale evidence, fenced on rev(bug) only.

        Only one job of a bug runs at a time, so no newer job can have written these rows; a newer
        bug-side change since the job read shows in rev(bug) and leaves the rows as they are.
        """
        read = row['read_revision'] if row['read_revision'] is not None else row['requested_revision']
        bug = db.execute('SELECT revision FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE', (*self.scope, row['bug_id'])).fetchone()
        if not bug or bug['revision'] > read:
            return
        now = time.time()
        db.execute('''UPDATE bug_deployments SET state='unknown', reason='containment_dead_letter', containment='undetermined', contained_merge_commit=NULL,
            fresh_until=%s, recheck_pending=false, unchecked_since=coalesce(unchecked_since,extract(epoch from now())) WHERE tenant_id=%s AND project_id=%s AND bug_id=%s''',
                   (now, *self.scope, row['bug_id']))

    def reclaim_expired(self, table='containment_jobs'):
        """Reclaim running rows whose lease ran out. Each expiry counts as an attempt."""
        out = []
        with self.connect() as db:
            rows = db.execute(f"SELECT * FROM {table} WHERE tenant_id=%s AND project_id=%s AND state='running' AND lease_until < now() FOR UPDATE SKIP LOCKED",
                              self.scope).fetchall()
            for row in rows:
                count('containment_leases_reclaimed_total' if table == 'containment_jobs' else 'containment_fanout_leases_reclaimed_total')
                out.append(self._settle_failed(db, row, 'lease expired', table))
        return out

    def replay_dead_letter(self, job_id, actor, reason, table='containment_jobs'):
        """Operator or scheduled replay: resolve the open dead letter and queue a fresh job for its key."""
        if not all(isinstance(x, str) and x.strip() for x in (actor, reason)):
            raise ValueError('actor and reason required')
        with self.connect() as db:
            row = db.execute(f'''UPDATE {table} SET resolved_at=now(), resolved_by=%s, resolve_reason=%s WHERE id=%s AND tenant_id=%s AND project_id=%s
                AND state='dead_letter' AND resolved_at IS NULL RETURNING *''', (actor, reason, job_id, *self.scope)).fetchone()
            if not row:
                return False
            if table == 'containment_jobs':
                self.enqueue(db, row['bug_id'], row['requested_revision'], 'replay')
            else:
                db.execute('''INSERT INTO containment_fanouts (tenant_id,project_id,gitlab_project_id,environment,state,requested_version) VALUES (%s,%s,%s,%s,'pending',%s)
                    ON CONFLICT (tenant_id,project_id,gitlab_project_id,environment) WHERE state='pending' DO NOTHING''',
                           (*self.scope, row['gitlab_project_id'], row['environment'], row['requested_version']))
            return True

    # ----- fan-out --------------------------------------------------------------------------
    def claim_fanout(self, owner):
        try:
            with self.connect() as db:
                return db.execute('''WITH c AS (SELECT f.id FROM containment_fanouts f WHERE f.tenant_id=%s AND f.project_id=%s AND f.state='pending' AND f.not_before<=now()
                      AND NOT EXISTS (SELECT 1 FROM containment_fanouts r WHERE r.tenant_id=f.tenant_id AND r.project_id=f.project_id AND r.gitlab_project_id=f.gitlab_project_id
                        AND r.environment=f.environment AND r.state='running')
                      ORDER BY f.enqueued_at, f.id LIMIT 1 FOR UPDATE SKIP LOCKED)
                    UPDATE containment_fanouts f SET state='running', lease_owner=%s, lease_until=now()+make_interval(secs=>%s), started_at=now(),
                      fence_generation=nextval('containment_fence_seq'), attempts=f.attempts+1 FROM c WHERE f.id=c.id RETURNING f.*''',
                                  (*self.scope, owner, self.lease_seconds)).fetchone()
        except psycopg.errors.UniqueViolation:
            return None

    def run_fanout(self, fanout, stop_after_batches=None, before_batch=None):
        """Queue a job for every bug in the pair's scope, in bug id batches. Returns 'done' or 'stopped'."""
        gp, env = fanout['gitlab_project_id'], fanout['environment']
        batches = 0
        while True:
            if stop_after_batches is not None and batches >= stop_after_batches:
                return 'stopped'
            if before_batch is not None:
                before_batch(batches)
            with self.connect() as db:
                row = db.execute('''UPDATE containment_fanouts SET lease_until=now()+make_interval(secs=>%s) WHERE id=%s AND state='running' AND lease_owner=%s AND fence_generation=%s
                    AND started_at > now()-make_interval(secs=>%s) RETURNING last_bug_id''', (self.lease_seconds, fanout['id'], fanout['lease_owner'], fanout['fence_generation'], self.max_job_seconds)).fetchone()
                if not row:
                    count('containment_stale_fence_total')
                    raise StaleFence()
                bugs = db.execute('''SELECT b.id FROM bugs b WHERE b.tenant_id=%s AND b.project_id=%s AND b.superseded_by IS NULL AND (%s::uuid IS NULL OR b.id > %s::uuid)
                    AND (EXISTS (SELECT 1 FROM bug_merge_requests l JOIN merge_requests m ON m.tenant_id=l.tenant_id AND m.project_id=l.project_id AND m.gitlab_project_id=l.gitlab_project_id AND m.mr_id=l.mr_id
                          WHERE l.tenant_id=b.tenant_id AND l.project_id=b.project_id AND l.bug_id=b.id AND l.gitlab_project_id=%s AND m.merge_commit IS NOT NULL AND l.superseded_by_mr_id IS NULL)
                      OR EXISTS (SELECT 1 FROM bug_deployments d WHERE d.tenant_id=b.tenant_id AND d.project_id=b.project_id AND d.bug_id=b.id AND d.gitlab_project_id=%s AND d.environment=%s))
                    ORDER BY b.id LIMIT %s''', (*self.scope, row['last_bug_id'], row['last_bug_id'], gp, gp, env, self.fanout_batch)).fetchall()
                if not bugs:
                    db.execute("UPDATE containment_fanouts SET state='done', finished_at=now(), lease_until=NULL WHERE id=%s", (fanout['id'],))
                    return 'done'
                for b in bugs:
                    rev = db.execute('SELECT revision FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s', (*self.scope, b['id'])).fetchone()['revision']
                    self.enqueue(db, b['id'], rev, 'deployment')
                    self._placeholders(db, b['id'], only=(gp, env))
                db.execute('UPDATE containment_fanouts SET last_bug_id=%s WHERE id=%s', (bugs[-1]['id'], fanout['id']))
                count('containment_fanout_keys_total', len(bugs))
                count('containment_fanout_batches_total')
            batches += 1

    def fail_fanout(self, fanout, error):
        with self.connect() as db:
            row = db.execute("SELECT * FROM containment_fanouts WHERE id=%s AND state='running' AND lease_owner=%s AND fence_generation=%s FOR UPDATE",
                             (fanout['id'], fanout['lease_owner'], fanout['fence_generation'])).fetchone()
            if not row:
                count('containment_stale_fence_total')
                return 'stale_fence'
            return self._settle_failed(db, row, error, 'containment_fanouts')

    # ----- running --------------------------------------------------------------------------
    def drain(self, owner=None, limit=100000):
        """Run every ready fan-out and job of this scope in this process. Returns rows written."""
        owner = owner or 'inline-' + uuid.uuid4().hex
        written = 0
        for _ in range(limit):
            fanout = self.claim_fanout(owner)
            if fanout:
                try:
                    self.run_fanout(fanout)
                except StaleFence:
                    pass
                except Exception as exc:
                    self.fail_fanout(fanout, type(exc).__name__)
                continue
            job = self.claim_job(owner)
            if not job:
                return written
            try:
                written += self.run_job(job)['rows']
            except StaleFence:
                pass
            except Exception as exc:
                self.fail_job(job, type(exc).__name__)
        return written

    def scheduled_recheck(self, dead_letter_age=None):
        """Queue a job for each bug with an unsettled row, and replay old dead letters.

        Dead letters older than dead_letter_age seconds (default CONTAINMENT_DEAD_LETTER_RECHECK_SECONDS,
        3600) are replayed as actor 'scheduler'. Returns the number of keys queued.
        """
        age = float(dead_letter_age if dead_letter_age is not None else os.environ.get('CONTAINMENT_DEAD_LETTER_RECHECK_SECONDS', '3600'))
        queued = 0
        with self.connect() as db:
            old = db.execute('''SELECT id FROM containment_jobs WHERE tenant_id=%s AND project_id=%s AND state='dead_letter' AND resolved_at IS NULL
                AND finished_at < now()-make_interval(secs=>%s)''', (*self.scope, age)).fetchall()
            old_fanouts = db.execute('''SELECT id FROM containment_fanouts WHERE tenant_id=%s AND project_id=%s AND state='dead_letter' AND resolved_at IS NULL
                AND finished_at < now()-make_interval(secs=>%s)''', (*self.scope, age)).fetchall()
        for row in old:
            queued += self.replay_dead_letter(row['id'], 'scheduler', 'scheduled recheck')
        for row in old_fanouts:
            queued += self.replay_dead_letter(row['id'], 'scheduler', 'scheduled recheck', 'containment_fanouts')
        with self.connect() as db:
            bugs = db.execute('''SELECT DISTINCT d.bug_id FROM bug_deployments d WHERE d.tenant_id=%s AND d.project_id=%s AND d.unchecked_since IS NOT NULL
                AND NOT EXISTS (SELECT 1 FROM containment_jobs j WHERE j.tenant_id=d.tenant_id AND j.project_id=d.project_id AND j.bug_id=d.bug_id
                  AND (j.state IN ('pending','running') OR (j.state='dead_letter' AND j.resolved_at IS NULL)))''', self.scope).fetchall()
            for b in bugs:
                rev = db.execute('SELECT revision FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s', (*self.scope, b['bug_id'])).fetchone()['revision']
                self.enqueue(db, b['bug_id'], rev, 'scheduled')
                queued += 1
        return queued

    def gauges(self):
        with self.connect() as db:
            jobs = db.execute('''SELECT count(*) FILTER (WHERE state IN ('pending','running')) AS backlog,
                count(*) FILTER (WHERE state='dead_letter' AND resolved_at IS NULL) AS dead,
                coalesce(sum(parked_triggers) FILTER (WHERE state='dead_letter' AND resolved_at IS NULL),0) AS parked
                FROM containment_jobs WHERE tenant_id=%s AND project_id=%s''', self.scope).fetchone()
            fan = db.execute('''SELECT count(*) FILTER (WHERE state IN ('pending','running')) AS backlog,
                count(*) FILTER (WHERE state='dead_letter' AND resolved_at IS NULL) AS dead FROM containment_fanouts WHERE tenant_id=%s AND project_id=%s''', self.scope).fetchone()
        return {'containment_backlog': jobs['backlog'], 'containment_dead_letter_backlog': jobs['dead'], 'containment_parked_triggers': int(jobs['parked']),
                'containment_fanout_backlog': fan['backlog'], 'containment_fanout_dead_letter_backlog': fan['dead']}


def _cur_key(d):
    return None if d is None else (d['deployment_id'], d['event_time'])


class _Nested:
    """Use a caller's open connection as a context without closing or committing it."""

    def __init__(self, db):
        self.db = db

    def __enter__(self):
        return self.db

    def __exit__(self, *exc):
        return False


def run_worker():
    """Long-running containment worker for one tenant/project, like the outbox worker."""
    import signal
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    missing = [n for n in ('REGISTRY_DATABASE_URL', 'REGISTRY_TENANT_ID', 'REGISTRY_PROJECT_ID') if not os.environ.get(n, '').strip()]
    if missing:
        sys.exit('containment worker not started: %s missing or empty; run one worker per tenant/project' % ', '.join(missing))
    store = Containment(os.environ['REGISTRY_DATABASE_URL'], os.environ['REGISTRY_TENANT_ID'], os.environ['REGISTRY_PROJECT_ID'],
                        compare=None, check_method='')
    # The service wires a GitLab compare client here; without one every needed fact stays unknown.
    owner = 'worker-' + uuid.uuid4().hex
    stop = threading.Event()
    interval = float(os.environ.get('RECHECK_INTERVAL_SECONDS', '300'))

    class Metrics(BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                data = metrics_text() + ''.join('# TYPE %s gauge\n%s %s\n' % (k, k, v) for k, v in store.gauges().items())
            except psycopg.Error:
                self.send_response(503); self.end_headers(); return
            self.send_response(200); self.send_header('Content-Type', 'text/plain; version=0.0.4'); self.end_headers(); self.wfile.write(data.encode())

        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(('127.0.0.1', int(os.environ.get('REGISTRY_CONTAINMENT_METRICS_PORT', '56204'))), Metrics)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    print('ready metrics_port=%d' % server.server_port, flush=True)
    last_scheduled = 0.0
    try:
        while not stop.is_set():
            try:
                store.reclaim_expired()
                store.reclaim_expired('containment_fanouts')
                if time.monotonic() - last_scheduled >= interval:
                    store.scheduled_recheck()
                    last_scheduled = time.monotonic()
                store.drain(owner, limit=50)
            except psycopg.Error:
                stop.wait(random.uniform(1, 3))
                continue
            stop.wait(1)
    finally:
        server.shutdown(); server.server_close()


if __name__ == '__main__':
    run_worker()
