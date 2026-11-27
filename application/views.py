"""Stable API projection formatting."""
import datetime
import time

def iso(seconds):
    if seconds is None or seconds in (float('inf'),float('-inf')): return None
    return datetime.datetime.fromtimestamp(seconds,datetime.timezone.utc).isoformat().replace('+00:00','Z')

def deployment_view(row):
    """One BugView.deployments entry: the pair's state with its own linkage evidence.

    stale is recheck_pending (a job for the bug or a fan-out for the pair has not re-evaluated the
    row yet) or a dead-lettered job's write, whose fresh_until is already past.
    """
    stale=bool(row['recheck_pending']) or (row['fresh_until'] is not None and time.time() > row['fresh_until'])
    return {
        'gitlab_project_id': row['gitlab_project_id'], 'environment': row['environment'], 'state': row['state'],
        'version': row['version'], 'commit': row['commit'],
        'evidence': {
            'source': 'deployment', 'event_time': iso(row['event_time']), 'received_at': iso(row.get('received_at')),
            'sequence': None, 'fresh_until': iso(row['fresh_until']), 'stale': stale, 'reference': row['deployment_id'],
            'deployed_commit': row['commit'], 'contained_merge_commit': row['contained_merge_commit'],
            'contained_revert_commit': row['contained_revert_commit'],
            'check_method': row['check_method'], 'containment': row['containment'], 'reason': row['reason'],
            'recheck_pending': bool(row['recheck_pending']), 'unchecked_since': iso(row['unchecked_since']),
            'evaluated_at': iso(row['evaluated_at']),
        },
    }
