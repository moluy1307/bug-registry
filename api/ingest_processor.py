"""The inbox processor the jobs process wires into inbox.replay_pending (REGISTRY_INBOX_REPLAY=enabled).

A contract receipt the API stored as pending is applied here, in the receipt's own scope:

- source gitlab (merge_request, deployment, pipeline): ingest/apply.apply_payload on a Registry of that
  scope with inline containment off, so the derived deployment rows are left to the scope's containment
  worker. A payload the registry refuses as changed or unprocessable becomes a dead letter.
- every other source or kind raises NotWired. The receipt is not marked done and not dead-lettered:
  replay_pending counts the attempt and parks it after five, which raises RegistryInboxParked. Nothing
  is claimed as applied without a consumer. Today that covers n8n alert and message_binding (the
  occurrences come from the Graylog sweep, and a binding needs the alert's bugs, which the registry
  does not resolve yet) and archon / glitchtip. Keep those senders unconfigured until they are wired.

Applying goes through the registry's own connection, so it is not in the inbox transaction. Every
registry call here is idempotent by event identity, so a crash between the effect and the inbox ack
re-applies the same event, which is recorded as a duplicate or stale event and changes nothing.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (os.path.join(os.path.dirname(HERE), 'ingest'), os.path.dirname(HERE)):
    if _path not in sys.path:
        sys.path.append(_path)

from apply import apply_payload  # noqa: E402
from registry import Registry  # noqa: E402

GITLAB_KINDS = ('merge_request', 'deployment', 'pipeline')


class NotWired(RuntimeError):
    """No consumer for this source or kind yet; the receipt stays pending and parks."""


def processor(dsn, registry_factory=None):
    """process(db, scope, source, body) for inbox.replay_pending."""
    make = registry_factory or (lambda tenant, project: Registry(dsn, tenant, project, inline_containment=False))

    def process(db, scope, source, body):
        envelope = json.loads(bytes(body).decode('utf-8'))
        if (not isinstance(envelope, dict) or [envelope.get('tenant_id'), envelope.get('project_id')] != list(scope)
                or envelope.get('source') != source or not isinstance(envelope.get('payload'), dict)):
            return {'result': 'dead_letter', 'reason': 'unprocessable'}
        kind = envelope['payload'].get('kind')
        if source != 'gitlab' or kind not in GITLAB_KINDS:
            raise NotWired('%s %s' % (source, kind))
        # The registry links MRs to bugs itself, so the link lookup of the older interface is unused.
        return apply_payload(make(*scope), envelope['payload'], lambda *_: [])

    return process
