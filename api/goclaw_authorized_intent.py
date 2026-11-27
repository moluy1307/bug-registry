"""Internal proof of authorized intent creation; not an HTTP API or dispatcher.

Callers provide server-owned project mapping and verified identity. Authorization
must be checked again at any later external side effect; membership can change.
"""
import hashlib
from registry import lock_issue_evidence_scope,lock_message_binding
from api.goclaw_intent_authorization import authorize_intent,check_binding
from api.goclaw_durable_intent import create_intent,IntentConflict

def create_authorized_intent(registry,principal,channel,root,bug,gitlab_project,membership,permission,headers,agent,key,body):
    if not isinstance(body,bytes) or not 0<len(body)<=65536:raise ValueError('bounded request bytes required')
    # Perform network authorization before taking database locks.
    authorize_intent(registry,principal,channel,root,bug,gitlab_project,membership,permission,headers)
    # Recheck binding under the same lock as cooperating message writers. The
    # permissions are point-in-time and are not a durable authorization grant.
    with registry.connect() as db:
        lock_issue_evidence_scope(db,registry.tenant_id,registry.project_id)
        lock_message_binding(db,registry.tenant_id,registry.project_id,channel,root)
        check_binding(registry,channel,root,bug,db)
        result=create_intent(registry.dsn,tenant=registry.tenant_id,project=registry.project_id,bug=bug,
            agent=agent,key=key,request_hash=hashlib.sha256(body).hexdigest(),db=db)
        scope=(registry.tenant_id,registry.project_id,key)
        db.execute('''INSERT INTO goclaw_intent_scopes
          (tenant_id,project_id,idempotency_key,actor,channel_id,buzz_event_id,gitlab_project_id)
          VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING''',
          (*scope,principal.actor,channel,root,gitlab_project))
        saved=db.execute('''SELECT actor,channel_id,buzz_event_id,gitlab_project_id FROM goclaw_intent_scopes
          WHERE tenant_id=%s AND project_id=%s AND idempotency_key=%s''',scope).fetchone()
        if (saved['actor'],saved['channel_id'],saved['buzz_event_id'],saved['gitlab_project_id']) != (principal.actor,channel,root,gitlab_project):
            raise IntentConflict('idempotency key belongs to a different authorized context')
        return result
