"""Checks for a trusted intent producer; never authenticates browser input itself.

The caller must supply an already verified Principal and server-owned GitLab
project mapping. This check is not a durable grant: producers must recheck
membership and message binding at the side-effect boundary.
"""
from membership import ALLOW,DENY
from security import Principal

class IntentDenied(Exception): pass
class IntentUnavailable(Exception): pass

def check_binding(registry,channel,root,bug,connection):
    rows=connection.execute('''SELECT status_canonical(m.tenant_id,m.project_id,m.bug_id) AS id
      FROM message_bindings m WHERE (m.tenant_id,m.project_id,m.channel_id,m.buzz_event_id)=(%s,%s,%s,%s)''',
      (registry.tenant_id,registry.project_id,channel,root)).fetchall()
    canonical=connection.execute('SELECT status_canonical(%s,%s,%s::uuid) AS id',
      (registry.tenant_id,registry.project_id,bug)).fetchone()['id']
    if not canonical or not rows or any(row['id']!=canonical for row in rows):
        raise IntentDenied('message binding unavailable or ambiguous')

def authorize_intent(registry,principal,channel,root,bug,gitlab_project,membership,permission,headers,*,db=None):
    if (not isinstance(principal,Principal) or
        (principal.tenant_id,principal.project_id)!=(registry.tenant_id,registry.project_id) or
        not isinstance(principal.actor,str) or not principal.actor.strip() or
        not all(isinstance(v,str) and v.strip() and len(v)<=200 for v in (channel,root,gitlab_project))):
        raise IntentDenied('invalid scope')
    try:
        member=membership.member_with_proof(principal.actor,channel,headers)
        allowed=permission.can_create_issue(principal.actor,gitlab_project)
    except Exception as exc:
        raise IntentUnavailable('authorization unavailable') from exc
    if member==DENY or allowed==DENY: raise IntentDenied('access denied')
    if member!=ALLOW or allowed!=ALLOW: raise IntentUnavailable('authorization unavailable')
    if db is not None:check_binding(registry,channel,root,bug,db)
    else:
        with registry.connect() as connection:check_binding(registry,channel,root,bug,connection)
