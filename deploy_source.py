"""Deployment sources: where trusted deployment status events come from.

A source yields normalized deployment events (the DeploymentEvent shape of api/openapi.yaml with
event_time in Unix seconds). sync() stores them in order; the registry derives the rows. The
GitLab deployment hook is one source (adapter_gitlab); FixtureDeploymentSource replays a recorded
list. No real deployment source is readable from this machine, so outside the fixture every
deployment row stays absent, which BugView shows as unknown, never not_deployed.
"""
from deploy_link import event_state


class DeploymentSource:
    def events(self):
        raise NotImplementedError


class FixtureDeploymentSource(DeploymentSource):
    def __init__(self, events):
        self._events = [dict(e) for e in events]

    def events(self):
        return sorted(self._events, key=lambda e: (e['event_time'], len(str(e['deployment_id'])), str(e['deployment_id'])))


def sync(registry, source):
    """Store every event of the source. Returns (stored, duplicates)."""
    stored = duplicates = 0
    for e in source.events():
        native = e['native_status']
        if registry.record_deployment(e['gitlab_project_id'], e['environment'], str(e['deployment_id']), e['version'], e['commit'],
                                      event_state(native), e['event_time'], native):
            stored += 1
        else:
            duplicates += 1
    return stored, duplicates
