"""Lifecycle state values and event ordering, independent of persistence."""
import time

STATES = {
    'investigation': {'new','investigating','root_cause_confirmed','root_cause_unknown','blocked'},
    'reproduction': {'not_tried','reproduced','failed','not_reproducible'},
    'execution': {'none','queued','start_unknown','running','failed','done'},
    'code_change': {'none','open','awaiting_merge','merged','closed_unmerged','reverted'},
    # The registry derives deployment per (gitlab_project_id, environment) in deploy_link and does
    # not store it through apply; the values are kept here so all axes share one vocabulary.
    'deployment': {'unknown','not_deployed','deployed','rolled_back'},
    'verification': {'unverified','verified_fixed','suspected_regression'},
}
TRANSITIONS = {
    'investigation': {'new': {'investigating','blocked'}, 'investigating': {'root_cause_confirmed','root_cause_unknown','blocked'}, 'root_cause_unknown': {'investigating','blocked','root_cause_confirmed'}, 'root_cause_confirmed': {'investigating','blocked'}, 'blocked': {'investigating','root_cause_unknown','root_cause_confirmed'}},
    'reproduction': {'not_tried': {'reproduced','failed','not_reproducible'}, 'failed': {'not_tried','reproduced','not_reproducible'}, 'not_reproducible': {'not_tried','reproduced'}, 'reproduced': {'failed','not_reproducible'}},
    'execution': {'none': {'queued','start_unknown','running'}, 'queued': {'start_unknown','running','failed'}, 'start_unknown': {'running','failed','done'}, 'running': {'failed','done'}, 'failed': {'queued','running'}, 'done': {'queued'}},
    'code_change': {'none': {'open'}, 'open': {'awaiting_merge','merged','closed_unmerged'}, 'awaiting_merge': {'open','merged','closed_unmerged'}, 'closed_unmerged': {'open'}, 'merged': {'reverted'}, 'reverted': {'open'}},
    'deployment': {'unknown': {'deployed','rolled_back','not_deployed'}, 'not_deployed': {'deployed','unknown'}, 'deployed': {'rolled_back','unknown'}, 'rolled_back': {'deployed','unknown'}},
    'verification': {'unverified': {'verified_fixed','suspected_regression'}, 'verified_fixed': {'suspected_regression','unverified'}, 'suspected_regression': {'unverified','verified_fixed'}},
}

def apply(axes, axis, state, source, observed_at, sequence, details):
    if axis not in STATES or state not in STATES[axis] or not source or sequence < 0:
        raise ValueError('invalid event')
    if axis == 'reproduction' and state == 'failed' and not details.get('reason'):
        raise ValueError('failure reason required')
    if axis == 'execution' and state == 'failed' and details.get('kind') not in {'timeout','quota','context','error'}:
        raise ValueError('failure kind required')
    if axis == 'deployment' and state == 'deployed' and not (details.get('version') and details.get('commit')):
        raise ValueError('deployment version and commit required')
    if observed_at > time.time() + 300:
        raise ValueError('future event')
    old = axes.get(axis)
    if old and (observed_at < old['observed_at'] or (observed_at == old['observed_at'] and (source == old['source'] and sequence <= old['sequence']))):
        return False
    if old and observed_at == old['observed_at'] and source != old['source']:
        # Lexical source order is a deterministic tie-break, not an authority ranking.
        if source < old['source']:
            if state != old['state']:
                axes[axis] = dict(old, details=dict(old['details'], needs_reconcile=True))
            return 'tie_kept'
        if state != old['state']:
            details = dict(details, needs_reconcile=True)
    if old and state != old['state'] and state not in TRANSITIONS[axis].get(old['state'], set()):
        details = dict(details, needs_reconcile=True)
    axes[axis] = {'state':state,'source':source,'observed_at':observed_at,'sequence':sequence,'details':dict(details)}
    return True

def should_run_ai(confirmed_duplicate, code_change, execution, deployed_not_disproved, regression):
    if regression:
        return True, 'suspected regression'
    if confirmed_duplicate and (code_change in {'open','awaiting_merge'} or execution == 'running' or deployed_not_disproved):
        return False, 'confirmed duplicate with active fix'
    return True, 'no confirmed duplicate with active fix'
