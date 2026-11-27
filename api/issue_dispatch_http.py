"""Shared issue dispatch request boundary."""
import json,os,re
import psycopg
from registry import Registry
from security import authenticate_webhook

def issue_dispatch_claim(dsn, headers, body):
    if os.environ.get('REGISTRY_ISSUE_DISPATCH_CLAIM_ENABLED')!='enabled':return (404,{'error':'not_found'})
    secret=os.environ.get('REGISTRY_ISSUE_DISPATCH_CLAIM_SECRET','')
    tenant=os.environ.get('REGISTRY_ISSUE_DISPATCH_CLAIM_TENANT','')
    project=os.environ.get('REGISTRY_ISSUE_DISPATCH_CLAIM_PROJECT','')
    gitlab=os.environ.get('REGISTRY_ISSUE_DISPATCH_CLAIM_GITLAB_PROJECT','')
    if not all((secret,tenant,project,gitlab)) or not re.fullmatch(r'[1-9][0-9]*',gitlab):return (503,{'error':'integration_unavailable'})
    other=[v for k,v in os.environ.items() if v and (k.startswith('REGISTRY_WEBHOOK_') or k.startswith('REGISTRY_INGEST_') or k=='REGISTRY_ISSUE_LINK_SECRET') and not k.endswith(('_TENANT','_PROJECT','_ENVIRONMENT'))]
    if secret in other:return (503,{'error':'integration_unavailable'})
    try:
        if body is None:raise ValueError('invalid body')
        stamps=headers.get_all('X-Timestamp') or [];signatures=headers.get_all('X-Signature') or []
        if headers.get('Authorization') or len(stamps)!=1 or len(signatures)!=1 or not authenticate_webhook(secret,stamps[0],body,signatures[0]):return (401,{'error':'unauthenticated'})
        data=json.loads(body)
        if not isinstance(data,dict) or set(data)!={'project_id','issue_iid','delivery_id'} or data['project_id']!=gitlab:raise ValueError('invalid scope')
        from api.issue_dispatch_claim import claim
        mode=os.environ.get('REGISTRY_ISSUE_DISPATCH_READBACK','disabled')
        if mode not in ('enabled','disabled'):return (503,{'error':'integration_unavailable'})
        reader=None
        if mode=='enabled':
            if (os.environ.get('REGISTRY_GITLAB_READBACK')!='enabled' or
                os.environ.get('REGISTRY_GITLAB_NATIVE_PROJECT_ID')!=gitlab):
                return (503,{'error':'integration_unavailable'})
            from infrastructure.gitlab.readback import GitLabReadback
            try:reader=GitLabReadback(os.environ.get('REGISTRY_GITLAB_READBACK_ORIGIN',''),os.environ.get('REGISTRY_GITLAB_READBACK_TOKEN',''),gitlab)
            except (ValueError,TypeError):return (503,{'error':'integration_unavailable'})
        return (200,claim(Registry(dsn,tenant,project),gitlab,data['issue_iid'],data['delivery_id'],
                                    issue_reader=reader,require_readback=(mode=='enabled')))
    except (ValueError,TypeError,KeyError,UnicodeError):return (400,{'error':'invalid_request'})
    except psycopg.Error:return (503,{'error':'database_unavailable'})
def issue_dispatch_authorize(dsn, headers, body):
    if os.environ.get('REGISTRY_ISSUE_DISPATCH_CLAIM_ENABLED')!='enabled':return (404,{'error':'not_found'})
    secret=os.environ.get('REGISTRY_ISSUE_DISPATCH_CLAIM_SECRET','')
    tenant=os.environ.get('REGISTRY_ISSUE_DISPATCH_CLAIM_TENANT','')
    project=os.environ.get('REGISTRY_ISSUE_DISPATCH_CLAIM_PROJECT','')
    gitlab=os.environ.get('REGISTRY_ISSUE_DISPATCH_CLAIM_GITLAB_PROJECT','')
    other=[v for k,v in os.environ.items() if v and (k.startswith('REGISTRY_WEBHOOK_') or k.startswith('REGISTRY_INGEST_') or k=='REGISTRY_ISSUE_LINK_SECRET') and not k.endswith(('_TENANT','_PROJECT','_ENVIRONMENT'))]
    if (not all((secret,tenant,project,gitlab)) or secret in other or not re.fullmatch(r'[1-9][0-9]*',gitlab) or
        os.environ.get('REGISTRY_ISSUE_DISPATCH_READBACK')!='enabled' or os.environ.get('REGISTRY_GITLAB_READBACK')!='enabled' or
        os.environ.get('REGISTRY_GITLAB_NATIVE_PROJECT_ID')!=gitlab):return (503,{'error':'integration_unavailable'})
    try:
        if body is None:raise ValueError('invalid body')
        stamps=headers.get_all('X-Timestamp') or []; signatures=headers.get_all('X-Signature') or []
        if headers.get('Authorization') or len(stamps)!=1 or len(signatures)!=1 or not authenticate_webhook(secret,stamps[0],body,signatures[0]):return (401,{'error':'unauthenticated'})
        data=json.loads(body)
        if not isinstance(data,dict) or set(data)!={'claim_id','delivery_id'}:raise ValueError('invalid request')
        from infrastructure.gitlab.readback import GitLabReadback
        from api.issue_dispatch_claim import authorize_start
        reader=GitLabReadback(os.environ.get('REGISTRY_GITLAB_READBACK_ORIGIN',''),os.environ.get('REGISTRY_GITLAB_READBACK_TOKEN',''),gitlab)
        return (200,authorize_start(Registry(dsn,tenant,project),data['claim_id'],data['delivery_id'],reader))
    except (ValueError,TypeError,KeyError,UnicodeError):return (400,{'error':'invalid_request'})
    except psycopg.Error:return (503,{'error':'database_unavailable'})
