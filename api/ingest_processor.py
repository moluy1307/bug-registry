"""The inbox processor the jobs process wires into inbox.replay_pending (REGISTRY_INBOX_REPLAY=enabled).

A contract receipt the API stored as pending is applied here, in the receipt's own scope:

- source gitlab (merge_request, deployment, pipeline): ingest/apply.apply_payload on a Registry of that
  scope with inline containment off, so the derived deployment rows are left to the scope's containment
  worker. A payload the registry refuses as changed or unprocessable becomes a dead letter.
- n8n message_binding resolves previously recorded alert evidence within the channel's scope.
- archon_event applies only to a dispatch key already recorded in the authenticated scope. The
  event shape is a fixture contract and remains to be reconciled with the actual Archon integration.
- other sources or kinds raise NotWired; their receipts remain pending and eventually park. A
  Graylog sweep is still required for the full occurrence stream. GlitchTip is not wired here.

Applying goes through the registry's own connection, so it is not in the inbox transaction. Every
registry call here is idempotent by event identity, so a crash between the effect and the inbox ack
re-applies the same event, which is recorded as a duplicate or stale event and changes nothing.
"""
import json
import os
import sys
import hashlib
import hmac
import time

HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (os.path.join(os.path.dirname(HERE), 'ingest'), os.path.dirname(HERE)):
    if _path not in sys.path:
        sys.path.append(_path)

from apply import apply_payload  # noqa: E402
from gitlab import unix, gitlab_time, Normalizer, envelope as gitlab_envelope  # noqa: E402
from registry import Registry, resolve_channel  # noqa: E402
import adapter_archon  # noqa: E402
from inbox import DeferredProcessing  # noqa: E402

GITLAB_KINDS = ('merge_request', 'deployment', 'pipeline')


class NotWired(DeferredProcessing):
    """No consumer for this source or kind yet; the receipt stays pending and parks."""


def processor(dsn, registry_factory=None):
    """process(db, scope, source, body) for inbox.replay_pending."""
    make = registry_factory or (lambda tenant, project: Registry(dsn, tenant, project, inline_containment=False))

    def process(db, scope, source, body):
        if source == 'gitlab_native':
            import inbox
            if os.environ.get('REGISTRY_GITLAB_NATIVE_ENABLED') != 'enabled': raise NotWired('native disabled')
            if (os.environ.get('REGISTRY_WEBHOOK_GITLAB_TENANT'),os.environ.get('REGISTRY_WEBHOOK_GITLAB_PROJECT')) != tuple(scope):
                raise NotWired('normalized scope mismatch')
            raw=json.loads(bytes(body).decode('utf-8'))
            if str((raw.get('project') or {}).get('id')) != os.environ.get('REGISTRY_GITLAB_NATIVE_PROJECT_ID'):
                raise NotWired('pinned GitLab project mismatch')
            if raw.get('object_kind') == 'issue':
                attrs=raw.get('object_attributes')
                if not isinstance(attrs,dict) or type(attrs.get('iid')) is not int or attrs['iid'] < 1:
                    raise ValueError('invalid issue identity')
                state={'opened':'opened','reopened':'opened','closed':'closed'}.get(attrs.get('state'))
                normalized_time=gitlab_time(attrs.get('updated_at') or attrs.get('created_at'))
                timestamp=unix(normalized_time) if normalized_time else None
                if not state or timestamp is None or timestamp > time.time()+300:
                    raise ValueError('invalid issue observation')
                # A GitLab description is not authorization to create an
                # association. Update only links established by trusted means.
                with make(*scope).connect() as issue_db:
                    from registry import lock_issue_evidence_scope
                    lock_issue_evidence_scope(issue_db,*scope)
                    issue_db.execute('''UPDATE gitlab_issue_links SET state=%s,event_time=%s
                        WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s
                          AND issue_iid=%s AND event_time < %s''',
                        (state,timestamp,*scope,str(raw['project']['id']),str(attrs['iid']),timestamp))
                return {'result':'processed'}
            readback=os.environ.get('REGISTRY_GITLAB_READBACK','disabled')
            if readback not in ('enabled','disabled'): raise NotWired('invalid read-back configuration')
            api=None
            if readback == 'enabled':
                from infrastructure.gitlab.readback import GitLabReadback
                api=GitLabReadback(os.environ.get('REGISTRY_GITLAB_READBACK_ORIGIN',''),
                    os.environ.get('REGISTRY_GITLAB_READBACK_TOKEN',''),os.environ.get('REGISTRY_GITLAB_NATIVE_PROJECT_ID',''))
            output=Normalizer(api=api).handle(raw)
            for delivery,payload in output['deliveries']:
                encoded=gitlab_envelope(*scope,payload)
                secret=os.environ.get('REGISTRY_WEBHOOK_GITLAB','')
                if not secret: raise NotWired('normalized secret unavailable')
                stamp=str(int(time.time()))
                signature=hmac.new(secret.encode(),stamp.encode()+b'.'+encoded,hashlib.sha256).hexdigest()
                status,_=inbox.accept(dsn,'gitlab',delivery,stamp,encoded,signature)
                if status != 200: raise NotWired('normalized event quarantined')
            return {'result':'processed'}
        envelope = json.loads(bytes(body).decode('utf-8'))
        if (not isinstance(envelope, dict) or [envelope.get('tenant_id'), envelope.get('project_id')] != list(scope)
                or envelope.get('source') != source or not isinstance(envelope.get('payload'), dict)):
            return {'result': 'dead_letter', 'reason': 'unprocessable'}
        payload = envelope['payload']
        kind = payload.get('kind')
        if source == 'n8n' and kind == 'message_binding':
            alert_event_id = payload.get('alert_event_id')
            channel_id = payload.get('channel_id')
            buzz_event_id = payload.get('buzz_event_id')
            event_time = payload.get('event_time')
            if isinstance(event_time, str):
                event_time = unix(event_time)
            if resolve_channel(dsn, channel_id) != tuple(scope):
                raise NotWired('channel not bound to scope')
            reg = make(*scope)
            bug_ids = reg.resolve_alert_bugs(alert_event_id)
            if not bug_ids:
                raise NotWired('alert bugs not resolved')
            bound = 0
            for bug_id in bug_ids:
                if reg.bind_message(alert_event_id, channel_id, buzz_event_id, bug_id, event_time):
                    bound += 1
            return {'result': 'applied', 'bound': bound}
        if source == 'archon' and kind == 'archon_event':
            event = dict(payload)
            try:
                event['event_time'] = unix(event['event_time'])
                outcome = adapter_archon.apply_event(make(*scope), event)
            except ValueError as exc:
                if str(exc) == 'unknown dispatch key':
                    raise NotWired('unknown scoped dispatch key') from None
                return {'result': 'dead_letter', 'reason': 'unprocessable'}
            except (KeyError, TypeError, OverflowError):
                return {'result': 'dead_letter', 'reason': 'unprocessable'}
            return {'result': 'processed', 'outcome': outcome}
        if source != 'gitlab' or kind not in GITLAB_KINDS:
            raise NotWired('%s %s' % (source, kind))
        # The registry links MRs to bugs itself, so the link lookup of the older interface is unused.
        return apply_payload(make(*scope), payload, lambda *_: [])

    return process
