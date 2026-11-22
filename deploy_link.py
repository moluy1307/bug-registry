"""Deployment containment rule: how one bug's row for one (gitlab_project_id, environment) is derived.

This is the rule of the runbook section "Deployment containment rule", written over registry data
with no database access. A bug counts as running in a deployment only through ancestry facts
"deployed commit contains checked commit", answered by a GitLab compare (a stub in tests) and
three-valued: True, False, or None when nothing could answer. Equal commit strings prove nothing
by themselves. Only successful deployments (state deployed, native status success) take part;
every other GitLab status is evidence only and never becomes the current deployment.
"""

# Event states; native GitLab success maps to deployed and every other native status to unknown.
DEPLOYMENT_EVENT_STATES = ('deployed', 'unknown')
WINDOW_CAP = 100
EFFECTIVE, NOT_EFFECTIVE, UNDETERMINED = 'effective', 'not_effective', 'undetermined'
REASONS = ('current_undetermined', 'merge_time_unknown', 'window_cap_exceeded', 'window_undetermined',
           'containment_dead_letter', 'recheck_pending')
# Merge-time evidence in order of preference: GitLab server times, then an operator repair. The git
# committer time of the merge commit is never used (a fast-forward merge carries the author's clock).
MERGE_TIME_SOURCES = ('merged_event_time', 'reverted_merged_at', 'operator_merged_at')


class CompareUnavailable(Exception):
    """The compare source did not answer; the fact stays unknown."""


def event_state(native_status):
    """The registry state of a native GitLab deployment status."""
    return 'deployed' if native_status == 'success' else 'unknown'


def order_key(deployment):
    """event_time, then deployment_id by length and value (numeric order for GitLab's decimal ids)."""
    did = str(deployment['deployment_id'])
    return deployment['event_time'], len(did), did


def successful(deployments):
    return sorted((d for d in deployments if d.get('state', 'deployed') == 'deployed'
                   and d.get('native_status', 'success') == 'success'), key=order_key)


def counted(links):
    """Linked MRs that have a merge commit and are not superseded."""
    return [m for m in links if m.get('merge_commit') and not m.get('superseded_by')]


def merge_time(mr):
    for source in MERGE_TIME_SOURCES:
        if mr.get(source) is not None:
            return mr[source]
    return None


def mr_effect(mr, commit, fact):
    """fact(deployed_commit, checked_commit) -> True | False | None."""
    has_merge = fact(commit, mr['merge_commit'])
    if has_merge is False:
        return NOT_EFFECTIVE
    revert = mr.get('revert_commit')
    has_revert = fact(commit, revert) if revert else False
    if has_revert is True:
        return NOT_EFFECTIVE
    if has_merge is True and has_revert is False:
        return EFFECTIVE
    return UNDETERMINED


def bug_effect(mrs, commit, fact):
    """Three-valued AND over the counted MRs: one not_effective MR decides, else an unknown leaves it open."""
    seen_undetermined = False
    for mr in mrs:
        value = mr_effect(mr, commit, fact)
        if value == NOT_EFFECTIVE:
            return NOT_EFFECTIVE
        seen_undetermined = seen_undetermined or value == UNDETERMINED
    return UNDETERMINED if seen_undetermined else EFFECTIVE


def derive(links, deployments, fact):
    """Row of one bug in one pair, or None when the pair has no row.

    links are the bug's MR links in this pair's GitLab project (dicts with mr_id, merge_commit,
    revert_commit, superseded_by and merge-time evidence keyed by MERGE_TIME_SOURCES). deployments
    are the stored deployments of the pair. Returns a dict with state, reason (None for a known
    state), containment (effect in the current deployment), current (the current deployment),
    windows ([start, end] event times while the bug was effective, end None while it still is),
    cap_hit, and the merge and revert commits of the counted MRs.
    """
    mrs = counted(links)
    if not mrs:
        return None
    ordered = successful(deployments)
    if not ordered:
        return None
    current = ordered[-1]
    now = bug_effect(mrs, current['commit'], fact)
    times = [merge_time(m) for m in mrs]
    anchor = None if any(t is None for t in times) else min(times)
    window = [d for d in ordered if anchor is not None and d['event_time'] >= anchor]
    recent = window[-WINDOW_CAP:]
    effects = {}

    def effect(d):
        key = order_key(d)
        if key not in effects:
            effects[key] = bug_effect(mrs, d['commit'], fact)
        return effects[key]

    effects[order_key(current)] = now
    result = {'containment': now, 'current': current, 'cap_hit': False,
              'merge_commits': sorted({m['merge_commit'] for m in mrs}),
              'revert_commits': sorted({m['revert_commit'] for m in mrs if m.get('revert_commit')})}
    if now == UNDETERMINED:
        state, reason = 'unknown', 'current_undetermined'
    elif now == EFFECTIVE:
        state, reason = 'deployed', None
    elif anchor is None:
        state, reason = 'unknown', 'merge_time_unknown'
    elif any(d is not current and effect(d) == EFFECTIVE for d in recent):
        state, reason = 'rolled_back', None
    elif len(window) > WINDOW_CAP:
        state, reason = 'unknown', 'window_cap_exceeded'
        result['cap_hit'] = True
    elif all(effect(d) == NOT_EFFECTIVE for d in window):
        state, reason = 'not_deployed', None
    else:
        state, reason = 'unknown', 'window_undetermined'
    # Windows for the regression check, over the recent part of the window (or the current
    # deployment alone when the merge time is unknown). They use only facts already fetched for
    # the state, plus the recent window when the state is deployed.
    span = recent if recent else [current]
    if current not in span:
        span = span + [current]
    windows, start = [], None
    for d in span:
        if effect(d) == EFFECTIVE:
            if start is None:
                start = d['event_time']
        elif start is not None:
            windows.append([start, d['event_time']])
            start = None
    if start is not None:
        windows.append([start, None])
    result.update(state=state, reason=reason, windows=windows)
    return result


class StubCompare:
    """In-memory ancestry for tests: parents maps a commit to its parent commits.

    Called as compare(checked_commit, deployed_commit): does deployed_commit contain checked_commit.
    """

    def __init__(self, parents, available=True):
        self.parents, self.available, self.calls = parents, available, []

    def __call__(self, ancestor, descendant):
        self.calls.append((ancestor, descendant))
        if not self.available:
            raise CompareUnavailable('compare source unavailable')
        seen, todo = set(), [descendant]
        while todo:
            commit = todo.pop()
            if commit == ancestor:
                return True
            if commit not in seen:
                seen.add(commit)
                todo.extend(self.parents.get(commit, ()))
        return False
