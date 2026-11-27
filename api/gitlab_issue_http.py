"""Shared authenticated GitLab issue link boundary."""
import os,re,json,hashlib
from registry import Registry
from security import Principal,authenticate_webhook
from server import _uuid

def gitlab_issue_link(dsn,headers,body):
    from api.gitlab_issue_link import link_issue, MessageUnavailable, MessageAmbiguous
    if os.environ.get('REGISTRY_ISSUE_LINK_ENABLED') != 'enabled': return (404,{'error':'not_found'})
    secret=os.environ.get('REGISTRY_ISSUE_LINK_SECRET','')
    tenant=os.environ.get('REGISTRY_ISSUE_LINK_TENANT','')
    project=os.environ.get('REGISTRY_ISSUE_LINK_PROJECT','')
    gitlab_project=os.environ.get('REGISTRY_ISSUE_LINK_GITLAB_PROJECT','')
    actor=os.environ.get('REGISTRY_ISSUE_LINK_ACTOR','')
    other_secrets=[v for k,v in os.environ.items() if v and (k.startswith('REGISTRY_WEBHOOK_') or k.startswith('REGISTRY_INGEST_')) and not k.endswith(('_TENANT','_PROJECT','_ENVIRONMENT'))]
    if not all((secret,tenant,project,gitlab_project,actor)) or secret in other_secrets or not re.fullmatch(r'[0-9]+',gitlab_project):
        return (503,{'error':'integration_unavailable'})
    try:
        body=body()
        timestamps=headers.get_all('X-Timestamp') or []
        signatures=headers.get_all('X-Signature') or []
        if headers.get('Authorization') or len(timestamps)!=1 or len(signatures)!=1 or not authenticate_webhook(secret,timestamps[0],body,signatures[0]):
            return (401,{'error':'unauthenticated'})
        data=json.loads(body)
        if not isinstance(data,dict) or set(data) not in ({'bug_id','issue_iid','evidence'},{'channel_id','buzz_event_id','issue_iid','evidence'}) or not isinstance(data['issue_iid'],str) or not re.fullmatch(r'[1-9][0-9]*',data['issue_iid']):
            raise ValueError('invalid body')
        message=None
        if 'bug_id' in data: bug=_uuid(data['bug_id'])
        else:
            if not all(isinstance(data[k],str) and 1<=len(data[k])<=200 for k in ('channel_id','buzz_event_id')): raise ValueError('invalid message')
            bug=None; message=(data['channel_id'],data['buzz_event_id'])
        from infrastructure.gitlab.readback import GitLabReadback
        client=GitLabReadback(os.environ.get('REGISTRY_GITLAB_READBACK_ORIGIN',''),os.environ.get('REGISTRY_GITLAB_READBACK_TOKEN',''),gitlab_project)
        digest=hashlib.sha256(body).hexdigest()
        outcome=link_issue(Registry(dsn,tenant,project),bug,gitlab_project,data['issue_iid'],Principal(tenant,project,actor),data['evidence'],client,message=message,request_digest=digest)
        return (200,{'result':outcome})
    except MessageUnavailable: return (404,{'error':'not_found'})
    except MessageAmbiguous: return (409,{'error':'ambiguous_message'})
    except (ValueError,TypeError,KeyError,UnicodeError): return (400,{'error':'invalid_request'})
    except Exception: return (503,{'error':'integration_unavailable'})
