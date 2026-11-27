"""Apply normalized source payloads to the registry's current Python interface.

The registry API (openapi.yaml) is the target; until the server routes accept these payloads, the
service's inbox calls this processor. The inbox marks a delivery done only after the processor
returns, and this processor returns only after the registry call returned, so a crash before the
deployment recheck finished leaves the delivery pending and it is retried.
"""
import json

from gitlab import unix

CODE_CHANGE = {'opened': 'open', 'merged': 'merged', 'closed': 'closed_unmerged', 'reverted': 'reverted'}
# Sequence breaks a tie between two events of one MR at the same second in lifecycle order.
SEQUENCE = {'open': 0, 'closed_unmerged': 1, 'merged': 2, 'reverted': 3}
DEAD_LETTER = ('event_time_in_future', 'deployment changed', 'merge request changed')


def apply_payload(registry, payload, links):
    """links(gitlab_project_id, mr_id) -> bug IDs linked to that MR in the registry's scope."""
    kind = payload.get('kind')
    if 'superseded_by' in payload:
        return {'result': 'dead_letter', 'reason': 'unprocessable'}
    if kind == 'deployment':
        try:
            stored = registry.record_deployment(payload['gitlab_project_id'], payload['environment'], payload['deployment_id'],
                                                payload['version'], payload['commit'], payload['state'],
                                                unix(payload['event_time']), payload['native_status'])
        except ValueError as exc:
            if str(exc) in DEAD_LETTER:
                return {'result': 'dead_letter', 'reason': str(exc).replace(' ', '_')}
            raise
        return {'result': 'processed', 'stored': bool(stored)}
    if kind == 'merge_request' and hasattr(registry, 'merge_request_event'):
        # The registry stores MR events per MR and derives code_change for every linked bug itself.
        try:
            kwargs = {'url': payload['url']} if payload.get('url') else {}
            outcome = registry.merge_request_event(payload['gitlab_project_id'], payload['mr_id'], payload['state'], unix(payload['event_time']),
                                                   payload.get('merge_commit'), payload.get('revert_commit'),
                                                   unix(payload['merged_at']) if payload.get('merged_at') else None, **kwargs)
        except ValueError as exc:
            if str(exc) in DEAD_LETTER:
                return {'result': 'dead_letter', 'reason': str(exc).replace(' ', '_')}
            raise
        return {'result': 'processed', 'outcome': outcome}
    if kind == 'merge_request':
        state = CODE_CHANGE.get(payload['state'])
        if state is None:
            return {'result': 'processed', 'applied': [], 'evidence_only': True}
        details = {'gitlab_project_id': payload['gitlab_project_id'], 'mr_id': payload['mr_id']}
        if payload.get('merge_commit'):
            details['commit'] = payload['merge_commit']
        for field in ('revert_commit', 'merged_at', 'url'):
            if payload.get(field):
                details[field] = payload[field]
        applied = []
        for bug_id in links(payload['gitlab_project_id'], payload['mr_id']):
            if registry.axis(bug_id, 'code_change', state, 'gitlab', unix(payload['event_time']), SEQUENCE[state], details):
                applied.append(str(bug_id))
        return {'result': 'processed', 'applied': applied}
    if kind == 'pipeline':
        import adapter_gitlab
        event = dict(payload, event_time=unix(payload['event_time']), native_status=payload.get('native_status') or 'unknown')
        return {'result': 'processed', 'outcome': adapter_gitlab.apply(registry, [event])[0]}
    return {'result': 'dead_letter', 'reason': 'unprocessable'}


def inbox_processor(registry_for_scope, links_for_scope):
    """A process(db, scope, source, body) callable for inbox.replay_pending."""
    def process(db, scope, source, body):
        envelope = json.loads(bytes(body).decode('utf-8'))
        if [envelope.get('tenant_id'), envelope.get('project_id')] != list(scope) or envelope.get('source') != source:
            return {'result': 'dead_letter', 'reason': 'unprocessable'}
        return apply_payload(registry_for_scope(*scope), envelope['payload'], links_for_scope(*scope))
    return process
