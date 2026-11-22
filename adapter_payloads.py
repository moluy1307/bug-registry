"""Synthetic native payloads for the adapter tests, shaped like GitLab 16 hooks and REST answers.

They are written by hand from the GitLab webhook documentation, not copied from any real system:
project ids, commits, names and URLs are placeholders. Recorded and sanitized payloads belong
under fixtures/ (owned by the ingest lane); these builders stand in until those exist.
"""

PROJECT = {'id': 4242, 'path_with_namespace': 'fixture/game-server', 'web_url': 'http://gitlab.fixture.test/fixture/game-server'}


def issue_hook(iid, description, updated_at, state='opened'):
    return {'object_kind': 'issue', 'event_type': 'issue', 'project': PROJECT,
            'object_attributes': {'iid': iid, 'title': 'Crash in reward parser', 'description': description, 'state': state,
                                  'created_at': updated_at, 'updated_at': updated_at,
                                  'url': PROJECT['web_url'] + '/-/issues/%d' % iid}}


def mr_attributes(iid, state, updated_at, description='', merge_commit_sha=None, merged_at=None, closed_at=None):
    attrs = {'iid': iid, 'title': 'Fix reward parser', 'description': description, 'state': state,
             'created_at': '2026-11-20T08:00:00Z', 'updated_at': updated_at, 'merge_commit_sha': merge_commit_sha,
             'url': PROJECT['web_url'] + '/-/merge_requests/%d' % iid}
    if merged_at:
        attrs['merged_at'] = merged_at
    if closed_at:
        attrs['closed_at'] = closed_at
    return attrs


def mr_hook(iid, state, updated_at, description='', merge_commit_sha=None, merged_at=None, action=None):
    return {'object_kind': 'merge_request', 'event_type': 'merge_request', 'project': PROJECT,
            'object_attributes': dict(mr_attributes(iid, state, updated_at, description, merge_commit_sha, merged_at), action=action or state)}


def pipeline_hook(pipeline_id, status, finished_at, mr_iid=None):
    body = {'object_kind': 'pipeline', 'project': PROJECT,
            'object_attributes': {'id': pipeline_id, 'status': status, 'created_at': finished_at, 'finished_at': finished_at,
                                  'url': PROJECT['web_url'] + '/-/pipelines/%d' % pipeline_id}}
    if mr_iid is not None:
        body['merge_request'] = {'iid': mr_iid}
    return body


def deployment_hook(deployment_id, status, sha, status_changed_at, environment='production', ref='main'):
    return {'object_kind': 'deployment', 'status': status, 'status_changed_at': status_changed_at, 'deployment_id': deployment_id,
            'environment': environment, 'project': PROJECT, 'ref': ref, 'short_sha': sha[:8], 'commit_sha': sha}


def glitchtip_event(message, environment='fixture-dev', error_type='ValueError', frame='reward/parser.py'):
    """A Sentry store-API event with an exception, as an SDK would send it."""
    import datetime
    import uuid
    return {'event_id': uuid.uuid4().hex, 'timestamp': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'platform': 'python', 'level': 'error', 'environment': environment, 'message': message,
            'exception': {'values': [{'type': error_type, 'value': message,
                                      'stacktrace': {'frames': [{'filename': frame, 'function': 'parse', 'lineno': 42, 'in_app': True}]}}]},
            'tags': {'service': 'fixture-game-server'}}
