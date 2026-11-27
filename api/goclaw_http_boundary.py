"""Shared GoClaw signed callback and MCP observation boundaries."""
import os
import psycopg
from registry import Registry
from security import authenticate_webhook

def goclaw_callback(dsn,headers,body):
    if os.environ.get('REGISTRY_GOCLAW_CALLBACK_ENABLED')!='enabled':return (404,{'error':'not_found'})
    secret=os.environ.get('REGISTRY_GOCLAW_CALLBACK_SECRET','')
    tenant=os.environ.get('REGISTRY_GOCLAW_CALLBACK_TENANT','')
    project=os.environ.get('REGISTRY_GOCLAW_CALLBACK_PROJECT','')
    agent=os.environ.get('REGISTRY_GOCLAW_CALLBACK_AGENT','')
    other=[v for k,v in os.environ.items() if v and (k.startswith('REGISTRY_WEBHOOK_') or k.startswith('REGISTRY_INGEST_') or k in ('REGISTRY_ISSUE_LINK_SECRET','REGISTRY_ISSUE_DISPATCH_CLAIM_SECRET','REGISTRY_MCP_OBSERVATION_SECRET')) and not k.endswith(('_TENANT','_PROJECT','_ENVIRONMENT'))]
    if not all((secret,tenant,project,agent)) or secret in other:return (503,{'error':'integration_unavailable'})
    try:
        if headers.get('Authorization'):return (401,{'error':'unauthenticated'})
        from infrastructure.goclaw.callback import accept
        code,result=accept(dsn,tenant,project,agent,secret.encode('utf-8'),headers,body(),
                           capture_draft=os.environ.get('REGISTRY_GOCLAW_CAPTURE_DRAFT')=='enabled')
        return (code,result)
    except (ValueError,UnicodeError):return (400,{'error':'invalid_request'})
    except psycopg.Error:return (503,{'error':'database_unavailable'})
def mcp_observation(dsn,headers,body):
    from api.mcp_observation_inbox import receive,ObservationConflict
    if os.environ.get('REGISTRY_MCP_OBSERVATION_ENABLED')!='enabled':return (404,{'error':'not_found'})
    names=('SECRET','TENANT','PROJECT','SOURCE_TENANT','WEBHOOK','AGENT','SERVER','GITLAB_PROJECT')
    values=[os.environ.get('REGISTRY_MCP_OBSERVATION_'+name,'') for name in names]
    secret,tenant,project,source,webhook,agent,server,gitlab=values
    if not all(values):return (503,{'error':'integration_unavailable'})
    other=[v for k,v in os.environ.items() if v and (k.startswith('REGISTRY_WEBHOOK_') or k.startswith('REGISTRY_INGEST_') or k in ('REGISTRY_ISSUE_LINK_SECRET','REGISTRY_ISSUE_DISPATCH_CLAIM_SECRET')) and not k.endswith(('_TENANT','_PROJECT','_ENVIRONMENT'))]
    if secret in other:return (503,{'error':'integration_unavailable'})
    try:
        body=body();stamps=headers.get_all('X-Timestamp') or [];signatures=headers.get_all('X-Signature') or []
        if headers.get('Authorization') or len(stamps)!=1 or len(signatures)!=1 or not authenticate_webhook(secret,stamps[0],body,signatures[0]):return (401,{'error':'unauthenticated'})
        result=receive(Registry(dsn,tenant,project),body,source,webhook,agent,server,gitlab)
        return (200,{'result':result})
    except PermissionError:return (403,{'error':'forbidden'})
    except ObservationConflict:return (409,{'error':'delivery_conflict'})
    except (ValueError,TypeError,KeyError,UnicodeError):return (400,{'error':'invalid_request'})
    except psycopg.Error:return (503,{'error':'database_unavailable'})
