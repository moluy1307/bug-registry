"""Internal issue-link primitive; caller must authenticate and authorize actor.

No browser route is provided: Buzz membership alone does not establish GitLab
project permission or prove the caller is authorized to link the two systems.
"""
import time
import psycopg
from security import Principal
from ingest.gitlab import gitlab_time,unix
from registry import lock_message_binding, lock_issue_evidence_scope


class MessageUnavailable(Exception): pass
class MessageAmbiguous(Exception): pass


def link_issue(registry,bug,gitlab_project,iid,actor,evidence,client,*,message=None,request_digest=None):
    if (not isinstance(actor,Principal) or (actor.tenant_id,actor.project_id)!=(registry.tenant_id,registry.project_id)
            or not isinstance(actor.actor,str) or not actor.actor.strip() or len(actor.actor)>200
            or not isinstance(evidence,str) or not evidence.strip() or len(evidence)>1000
            or str(gitlab_project)!=client.project):
        raise ValueError('authorized scope and bounded evidence required')
    observed=client.issue(str(gitlab_project),str(iid))
    if (str(observed.get('project_id'))!=str(gitlab_project) or str(observed.get('iid'))!=str(iid)
            or observed.get('state') not in ('opened','closed')):
        raise ValueError('GitLab issue identity unavailable')
    when=unix(gitlab_time(observed.get('updated_at')))
    if when is None or when>time.time()+300: raise ValueError('invalid GitLab observation')
    for attempt in range(3):
        try:
            return _link_checked(registry,bug,gitlab_project,iid,actor,evidence,observed,when,message,request_digest)
        except (psycopg.errors.SerializationFailure,psycopg.errors.DeadlockDetected):
            if attempt==2: raise


def _link_checked(registry,bug,gitlab_project,iid,actor,evidence,observed,when,message,request_digest):
    scope=(registry.tenant_id,registry.project_id)
    with registry.connect() as db:
        lock_issue_evidence_scope(db,*scope)
        if request_digest:
            db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',('|'.join((*scope,'issue-link',request_digest)),))
            existing=db.execute('''SELECT response FROM idempotency_keys WHERE tenant_id=%s AND project_id=%s
                AND principal=%s AND route='service-issue-link' AND subject='' AND idempotency_key=%s''',
                (*scope,actor.actor,request_digest)).fetchone()
            if existing: return existing['response']['result']
        if message is not None:
            channel,root=message
            expected_bug=str(bug) if bug is not None else None
            lock_message_binding(db,*scope,channel,root)
            rows=db.execute('''SELECT bug_id FROM message_bindings WHERE tenant_id=%s AND project_id=%s
                AND channel_id=%s AND buzz_event_id=%s FOR SHARE''',(*scope,channel,root)).fetchall()
            if not rows: raise MessageUnavailable()
            candidates=set()
            for binding in rows:
                canonical=db.execute('SELECT status_canonical(%s,%s,%s) AS id',(*scope,binding['bug_id'])).fetchone()['id']
                if canonical is None: raise MessageUnavailable()
                candidates.add(str(canonical))
            if len(candidates)!=1: raise MessageAmbiguous()
            bug=next(iter(candidates))
            if expected_bug is not None:
                expected=db.execute('SELECT status_canonical(%s,%s,%s::uuid) AS id',(*scope,expected_bug)).fetchone()['id']
                if expected is None or str(expected)!=bug:raise MessageAmbiguous()
        row=db.execute('SELECT superseded_by FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE',(*scope,bug)).fetchone()
        if not row or row['superseded_by'] is not None: raise ValueError('canonical bug unavailable')
        linked=db.execute('''INSERT INTO gitlab_issue_links (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,state,event_time)
            VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING bug_id''',
            (*scope,str(gitlab_project),str(iid),bug,observed['state'],when)).fetchone()
        outcome='linked' if linked else 'exists'
        # Existing associations can originate from an unverified adapter. A
        # separately authorized confirmation must record its own provenance
        # even when INSERT above finds the same issue/bug relationship.
        db.execute('''INSERT INTO gitlab_issue_link_audit
            (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,actor,evidence,channel_id,buzz_event_id)
            SELECT %s,%s,%s,%s,%s,%s,%s,%s,%s WHERE NOT EXISTS (
             SELECT 1 FROM gitlab_issue_link_audit WHERE
             (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,actor,evidence)=(%s,%s,%s,%s,%s,%s,%s)
             AND channel_id IS NOT DISTINCT FROM %s AND buzz_event_id IS NOT DISTINCT FROM %s)''',
            (*scope,str(gitlab_project),str(iid),bug,actor.actor,evidence,*(message or (None,None)),
             *scope,str(gitlab_project),str(iid),bug,actor.actor,evidence,*(message or (None,None))))
        if request_digest:
            from psycopg.types.json import Jsonb
            db.execute('''INSERT INTO idempotency_keys (tenant_id,project_id,principal,route,subject,idempotency_key,body_hash,response,created_at)
                VALUES (%s,%s,%s,'service-issue-link','',%s,%s,%s,%s)''',
                (*scope,actor.actor,request_digest,request_digest,Jsonb({'result':outcome}),time.time()))
        return outcome
