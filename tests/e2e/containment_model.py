"""Reference model of the deployment containment rule in runbook.md, section "Deployment containment rule".

It derives one bug's deployment row for one (gitlab_project_id, environment) pair from plain data, with
no database and no GitLab. The registry must return the same row as this model for every case in
containment_cases.json; the end-to-end tests compare the two.

Times are any mutually comparable values (the truth table uses integers). A deployment is a dict with
deployment_id, commit, event_time and optionally state and native_status. A linked MR is a dict with
mr_id, gitlab_project_id, merge_commit, revert_commit, merge-time evidence and superseded_by. Facts map
(deployed_commit, checked_commit) to True or False; a missing key is an unknown fact.
"""

WINDOW_CAP = 100
EFFECTIVE, NOT_EFFECTIVE, UNDETERMINED = 'effective', 'not_effective', 'undetermined'
REASONS = ('current_undetermined', 'merge_time_unknown', 'window_cap_exceeded', 'window_undetermined', 'containment_dead_letter')
# Merge-time evidence in order of preference. All are GitLab server times except the operator repair.
# The git committer time of merge_commit is deliberately absent (fast-forward merges carry the author's clock).
MERGE_TIME_SOURCES = ('merged_event_time', 'reverted_merged_at', 'operator_merged_at')


def order_key(deployment):
    """event_time, then deployment_id by length and value (numeric order for GitLab's decimal IDs)."""
    did = str(deployment['deployment_id'])
    return deployment['event_time'], len(did), did


def successful(deployments):
    return sorted((d for d in deployments if d.get('state', 'deployed') == 'deployed' and d.get('native_status', 'success') == 'success'), key=order_key)


def counted(links):
    """Linked MRs that have a merge commit and are not superseded."""
    return [m for m in links if m.get('merge_commit') and not m.get('superseded_by')]


def merge_time(mr):
    for source in MERGE_TIME_SOURCES:
        if mr.get(source) is not None:
            return mr[source]
    return None


def mr_effect(mr, commit, facts):
    has_merge = facts.get((commit, mr['merge_commit']))
    revert = mr.get('revert_commit')
    has_revert = facts.get((commit, revert)) if revert else False
    if has_merge is False or has_revert is True:
        return NOT_EFFECTIVE
    if has_merge is True and has_revert is False:
        return EFFECTIVE
    return UNDETERMINED


def bug_effect(mrs, commit, facts):
    """Three-valued AND over the counted MRs: one not_effective MR decides, else any unknown leaves it open."""
    values = [mr_effect(m, commit, facts) for m in mrs]
    if NOT_EFFECTIVE in values:
        return NOT_EFFECTIVE
    if UNDETERMINED in values:
        return UNDETERMINED
    return EFFECTIVE


def derive_row(links, deployments, facts):
    """Return None (no row) or (state, reason); reason is None for a known state."""
    mrs = counted(links)
    if not mrs:
        return None
    ordered = successful(deployments)
    if not ordered:
        return None
    current = ordered[-1]
    now = bug_effect(mrs, current['commit'], facts)
    if now == UNDETERMINED:
        return 'unknown', 'current_undetermined'
    if now == EFFECTIVE:
        return 'deployed', None
    times = [merge_time(m) for m in mrs]
    if any(t is None for t in times):
        return 'unknown', 'merge_time_unknown'
    anchor = min(times)
    window = [d for d in ordered if d['event_time'] >= anchor]
    recent = window[-WINDOW_CAP:]
    if any(d is not current and bug_effect(mrs, d['commit'], facts) == EFFECTIVE for d in recent):
        return 'rolled_back', None
    if len(window) > WINDOW_CAP:
        return 'unknown', 'window_cap_exceeded'
    if all(bug_effect(mrs, d['commit'], facts) == NOT_EFFECTIVE for d in window):
        return 'not_deployed', None
    return 'unknown', 'window_undetermined'


def validate_supersede(links, mr_id, superseded_by):
    """Return None when supersede-mr may set mr_id -> superseded_by, else the refusal reason."""
    by_id = {m['mr_id']: m for m in links}
    if mr_id not in by_id or superseded_by not in by_id:
        return 'not_linked'
    if by_id[mr_id]['gitlab_project_id'] != by_id[superseded_by]['gitlab_project_id']:
        return 'project_mismatch'
    seen, node = set(), superseded_by
    while node is not None and node not in seen:
        if node == mr_id:
            return 'cycle'
        seen.add(node)
        node = by_id.get(node, {}).get('superseded_by')
    return None


def unlink(links, mr_id):
    """Remove mr_id and clear every supersession that names it. Returns (links, cleared mr_ids)."""
    kept, cleared = [], []
    for m in links:
        if m['mr_id'] == mr_id:
            continue
        if m.get('superseded_by') == mr_id:
            m = {**m, 'superseded_by': None}
            cleared.append(m['mr_id'])
        kept.append(m)
    return kept, cleared


class ContainmentQueue:
    """Containment jobs keyed by (tenant, project, bug) with one pending and one running slot.

    Enqueueing an existing pending key keeps one job, moves its target to the newest versions and keeps the
    earliest enqueue time, so the pending count is bounded by the number of keys, not by the trigger count.

    A key keeps at most one open dead-letter. While it is open the key is parked: a trigger updates the
    dead-letter's target and counts a parked trigger, and no new pending row starts a fresh attempt cycle.
    Only replay (operator command or the scheduled recheck) moves the key back to pending.

    cursor_field names a resumable cursor in the job (the fan-out's last_bug_id). A pending row created
    by a trigger always starts with no cursor, and the abandon branch never copies the expired row's
    cursor into it, so a fan-out that lost to a newer pending one restarts from the beginning; a reclaim
    that returns the expired row itself to pending keeps its cursor, so that fan-out resumes.
    """

    def __init__(self, lease_ttl=30, max_attempts=5, max_duration=300, cursor_field=None):
        self.pending = {}
        self.running = {}
        self.dead_letter = {}
        self.dead_letter_history = []
        self.abandoned = []
        self.done = []
        self.coalesced = 0
        self.parked_triggers = 0
        self.leases_reclaimed = 0
        self.stale_fence = 0
        self.lease_ttl = lease_ttl
        self.max_attempts = max_attempts
        self.max_duration = max_duration
        self.cursor_field = cursor_field
        self._fence = 0

    def enqueue(self, key, target, enqueued_at):
        parked = self.dead_letter.get(key)
        if parked is not None:
            self.parked_triggers += 1
            parked.update(target)
            return 'parked'
        old = self.pending.get(key)
        if old is not None:
            self.coalesced += 1
            enqueued_at = old['enqueued_at']
            attempts = old['attempts']
            cursor = {self.cursor_field: old.get(self.cursor_field)} if self.cursor_field else {}
        else:
            attempts = 0
            cursor = {self.cursor_field: None} if self.cursor_field else {}
        self.pending[key] = {**target, **cursor, 'enqueued_at': enqueued_at, 'attempts': attempts}
        return 'coalesced' if old is not None else 'enqueued'

    def _dead_letter(self, key, job):
        entry = {**job, 'state': 'dead_letter'}
        self.dead_letter[key] = entry
        self.dead_letter_history.append(entry)

    def replay(self, key, now):
        """Re-enqueue a parked key with the newest target it received and a fresh attempt count."""
        job = self.dead_letter.pop(key)
        target = {k: v for k, v in job.items() if k not in ('state', 'attempts', 'lease_owner', 'lease_until', 'started_at', 'fence_generation', 'enqueued_at')}
        if self.cursor_field:
            target[self.cursor_field] = job.get(self.cursor_field)
        self.pending[key] = {**target, 'enqueued_at': now, 'attempts': 0}

    def take(self, key):
        return self.pending.pop(key)

    def claim(self, key, worker_id, now):
        job = self.pending.pop(key)
        self._fence += 1
        claimed = {
            **job,
            'lease_owner': worker_id,
            'lease_until': now + self.lease_ttl,
            'started_at': now,
            'fence_generation': self._fence,
            'attempts': job['attempts'] + 1,
        }
        self.running[key] = claimed
        return claimed

    def heartbeat(self, key, worker_id, fence_generation, now):
        job = self.running.get(key)
        if job is None or job['lease_owner'] != worker_id or job['fence_generation'] != fence_generation:
            self.stale_fence += 1
            return False
        if now - job['started_at'] >= self.max_duration:
            return False
        job['lease_until'] = now + self.lease_ttl
        return True

    def complete(self, key, worker_id, fence_generation):
        job = self.running.get(key)
        if job is None or job['lease_owner'] != worker_id or job['fence_generation'] != fence_generation:
            self.stale_fence += 1
            return False
        self.running.pop(key)
        self.done.append({**job, 'state': 'done'})
        return True

    def reclaim_expired(self, now):
        reclaimed = []
        for key in list(self.running):
            job = self.running[key]
            if job['lease_until'] > now:
                continue
            self.running.pop(key)
            self.leases_reclaimed += 1
            if key in self.pending:
                attempts = max(self.pending[key]['attempts'], job['attempts'])
                if attempts >= self.max_attempts:
                    # The dead-letter carries the newest target, so a replay runs what the pending row asked for.
                    newest = self.pending.pop(key)
                    self._dead_letter(key, {**job, **{k: v for k, v in newest.items() if k not in ('attempts', 'enqueued_at')}, 'attempts': attempts})
                    reclaimed.append((key, 'dead_letter'))
                else:
                    self.pending[key]['attempts'] = attempts
                    self.abandoned.append({**job, 'state': 'abandoned'})
                    reclaimed.append((key, 'abandoned'))
            elif job['attempts'] >= self.max_attempts:
                self._dead_letter(key, job)
                reclaimed.append((key, 'dead_letter'))
            else:
                self.pending[key] = {**job, 'lease_owner': None, 'lease_until': None}
                reclaimed.append((key, 'pending'))
        return reclaimed

    def owns(self, key, worker_id, fence_generation):
        job = self.running.get(key)
        return job is not None and job['lease_owner'] == worker_id and job['fence_generation'] == fence_generation

    def write_cursor(self, key, worker_id, fence_generation, value):
        """Commit the cursor on the running row, conditional on the lease, like every other job-row write."""
        if not self.owns(key, worker_id, fence_generation):
            self.stale_fence += 1
            return False
        self.running[key][self.cursor_field] = value
        return True


def dead_letter_write_allowed(job, current_bug_revision):
    """A reclaim dead-letter writes unknown rows only while rev(bug) is unchanged.

    The expired job held the key's only running slot, so rev(bug) is the one value the reclaimer can
    compare: the per-pair values the job read inside its run are not stored on the job row.
    """
    return job['bug_revision'] == current_bug_revision


def run_fanout(fanout_queue, fanout_key, worker_id, fence_generation, bug_ids, queue, key_fn, target_fn, now,
               batch_size=500, stop_after_batches=None):
    """Run one claimed fan-out from the cursor on its job row.

    Each batch upserts its containment keys and commits last_bug_id on the fan-out row in one step,
    conditional on the fan-out's lease; a lost lease stops the run before the batch. Returns 'done',
    'stopped' (simulated crash after stop_after_batches) or 'lease_lost'.
    """
    cursor = fanout_queue.running[fanout_key].get('last_bug_id')
    ordered = sorted(b for b in bug_ids if cursor is None or b > cursor)
    batches = 0
    for i in range(0, len(ordered), batch_size):
        if stop_after_batches is not None and batches >= stop_after_batches:
            return 'stopped'
        if not fanout_queue.owns(fanout_key, worker_id, fence_generation):
            fanout_queue.stale_fence += 1
            return 'lease_lost'
        batch = ordered[i:i + batch_size]
        for bug_id in batch:
            queue.enqueue(key_fn(bug_id), target_fn(bug_id), now)
        fanout_queue.write_cursor(fanout_key, worker_id, fence_generation, batch[-1])
        batches += 1
    return 'done'


def bump_pair_version(versions, rows, pair, now):
    """Store a successful deployment of pair P: bump ver(P) and, in the same step, mark every existing
    derived row of P recheck_pending with unchecked_since = COALESCE(unchecked_since, now).

    versions maps pair -> ver(P); rows maps (bug_id, pair) -> row dict. Returns (new version, marked bug_ids).
    The marking does not wait for the fan-out, so a row the fan-out never reaches stays stale.
    """
    versions[pair] = versions.get(pair, 0) + 1
    marked = []
    for (bug_id, row_pair), row in rows.items():
        if row_pair != pair:
            continue
        row['recheck_pending'] = True
        if row.get('unchecked_since') is None:
            row['unchecked_since'] = now
        marked.append(bug_id)
    return versions[pair], sorted(marked)


def current_deployment(deployments):
    ordered = successful(deployments)
    return ordered[-1] if ordered else None


def cas_allows(job, current):
    """A job may write the derived row only if every fenced version it evaluated is still current."""
    return all(job[k] == current[k] for k in ('deployment_id', 'event_time', 'deployment_set_version', 'bug_revision'))


def _cas_values(deployments, version, revision):
    cur = current_deployment(deployments)
    return {
        'deployment_id': cur['deployment_id'] if cur else None,
        'event_time': cur['event_time'] if cur else None,
        'deployment_set_version': version,
        'bug_revision': revision,
    }


def derive_bug_pairs(links, read, current, existing_pairs, facts):
    """Derive every pair of a bug for a claimed job, with the per-pair compare-and-set fence.

    read is what the job saw inside its run and current is what the store holds when the job writes; each
    is {'deployments': {pair: [deployment]}, 'versions': {pair: ver(P)}, 'bug_revision': rev(bug)}.
    The pairs are those with a counted MR in the pair's GitLab project and a successful deployment in the
    read set, plus every pair with an existing row. Rows come from the read set; the fence compares
    cur(P), ver(P) and rev(bug) between the two sets. "Successful" is the same rule as derive_row.
    """
    projects = {m['gitlab_project_id'] for m in counted(links)}
    pairs = set(existing_pairs)
    for pair, deps in read['deployments'].items():
        if pair[0] in projects and successful(deps):
            pairs.add(pair)
    results = {}
    for pair in sorted(pairs, key=str):
        deps = read['deployments'].get(pair, [])
        pair_links = [m for m in links if m['gitlab_project_id'] == pair[0]]
        job_cas = _cas_values(deps, read['versions'].get(pair, 0), read['bug_revision'])
        now_cas = _cas_values(current['deployments'].get(pair, []), current['versions'].get(pair, 0), current['bug_revision'])
        results[pair] = {'row': derive_row(pair_links, deps, facts), 'fenced': not cas_allows(job_cas, now_cas)}
    return results
