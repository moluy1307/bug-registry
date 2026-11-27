"""Channel-bound message lookup shared by HTTP boundaries."""
import psycopg
from membership import ALLOW, DENY
from registry import Registry, resolve_channel
from security import Deny, Principal

UNAVAILABLE=('verifier_unavailable','verifier_invalid','replay_unavailable',
             'resource_unavailable','membership_unavailable','rate_limited')

def lookup(dsn,verifier,membership,handler,channel,event,member_check=None):
    if verifier is None or membership is None:return 503,{'error':'membership_unavailable'}
    try:principal=verifier.verify(handler)
    except Exception:return 503,{'error':'verifier_unavailable'}
    if isinstance(principal,Deny):return (503 if principal.reason in UNAVAILABLE else 401),{'error':principal.reason}
    if not isinstance(principal,Principal):return 503,{'error':'verifier_invalid'}
    try:
        scope=resolve_channel(dsn,channel)
        if scope is None or scope!=(principal.tenant_id,principal.project_id):return 404,{'error':'not_found'}
        verdict=(member_check or (lambda method,*args:method(*args)))(membership.member,principal.actor,channel)
        if verdict==DENY:return 404,{'error':'not_found'}
        if verdict!=ALLOW:return 503,{'error':'membership_unavailable'}
        bugs=Registry(dsn,*scope).message_bugs(channel,event)
        return 200,{'bindings':[{'tenant_id':scope[0],'project_id':scope[1],'bug_id':b} for b in bugs]}
    except psycopg.Error:return 503,{'error':'database_unavailable'}
