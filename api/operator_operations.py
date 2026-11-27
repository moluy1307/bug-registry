"""Shared human-authorized operator integration boundaries."""
import os,re,json,psycopg
from security import authorize,Deny
from membership import ALLOW,DENY
from registry import Registry,resolve_channel
from server import UNAVAILABLE,_uuid

class OperatorOperations:
    def __init__(self,dsn,verifier,membership,issue_permission,issue_client,claim_permission,member_check,headers,body,command,path):
        self.dsn=dsn;self.verifier=verifier;self.membership=membership;self.issue_permission=issue_permission;self.issue_client=issue_client;self.claim_permission=claim_permission;self.member_check=member_check;self.headers=headers;self._body=body;self.command=command;self.path=path
    def body(self):return self._body()
    def reply(self,status,value):return status,value
    def db_unavailable(self):return 503,{'error':'database_unavailable'}
    def operator_claim_release(self,tenant,project,channel,bug,claim_id):
        dsn,verifier,membership,claim_permission,member_check=self.dsn,self.verifier,self.membership,self.claim_permission,self.member_check
        from api.issue_dispatch_claim import release_failed
        if os.environ.get('REGISTRY_OPERATOR_CLAIM_RELEASE')!='enabled':return self.reply(404,{'error':'not_found'})
        principal=authorize(verifier,self,tenant,project)
        if isinstance(principal,Deny):
            if principal.reason=='forbidden':return self.reply(404,{'error':'not_found'})
            return self.reply(503 if principal.reason in UNAVAILABLE else 401,{'error':principal.reason})
        if membership is None or claim_permission is None:return self.reply(503,{'error':'authority_unavailable'})
        try:
            data=json.loads(self.body());bug=_uuid(bug);claim_id=_uuid(claim_id)
            if not isinstance(data,dict) or set(data)!={'reason'}:raise ValueError('invalid request')
            if resolve_channel(dsn,channel)!=(tenant,project):return self.reply(404,{'error':'not_found'})
            member=member_check(membership.member_with_proof,principal.actor,channel,self.headers)
            allowed=claim_permission.can_release_claim(principal.actor,tenant,project)
            if member==DENY or allowed==DENY:return self.reply(404,{'error':'not_found'})
            if member!=ALLOW or allowed!=ALLOW:return self.reply(503,{'error':'authority_unavailable'})
            release_failed(Registry(dsn,tenant,project),claim_id,principal,data['reason'],expected_bug=bug,channel=channel)
            return self.reply(200,{'result':'released'})
        except (ValueError,TypeError,KeyError,UnicodeError):return self.reply(409,{'error':'release_not_allowed'})
        except psycopg.Error:return self.db_unavailable()
        except Exception:return self.reply(503,{'error':'authority_unavailable'})
    def operator_observation_confirm(self,tenant,project,channel,bug):
        dsn,verifier,membership,issue_permission,issue_client,member_check=self.dsn,self.verifier,self.membership,self.issue_permission,self.issue_client,self.member_check
        from api.goclaw_issue_observation import confirm_received_observation
        from api.goclaw_intent_authorization import IntentDenied,IntentUnavailable
        from api.gitlab_issue_link import MessageUnavailable,MessageAmbiguous
        if os.environ.get('REGISTRY_OPERATOR_ISSUE_LINK')!='enabled':return self.reply(404,{'error':'not_found'})
        principal=authorize(verifier,self,tenant,project)
        if isinstance(principal,Deny):
            if principal.reason=='forbidden':return self.reply(404,{'error':'not_found'})
            return self.reply(503 if principal.reason in UNAVAILABLE else 401,{'error':principal.reason})
        if membership is None or issue_permission is None or issue_client is None:return self.reply(503,{'error':'authority_unavailable'})
        source=os.environ.get('REGISTRY_MCP_OBSERVATION_SOURCE_TENANT','');webhook=os.environ.get('REGISTRY_MCP_OBSERVATION_WEBHOOK','');server=os.environ.get('REGISTRY_MCP_OBSERVATION_SERVER','')
        configured_scope=(os.environ.get('REGISTRY_MCP_OBSERVATION_TENANT',''),os.environ.get('REGISTRY_MCP_OBSERVATION_PROJECT',''))
        if not all((source,webhook,server)) or configured_scope!=(tenant,project):return self.reply(503,{'error':'integration_unavailable'})
        try:
            data=json.loads(self.body());bug=_uuid(bug)
            if not isinstance(data,dict) or set(data)!={'call_id','tool_call_id','reason'}:raise ValueError('invalid request')
            if resolve_channel(dsn,channel)!=(tenant,project):return self.reply(404,{'error':'not_found'})
            result=confirm_received_observation(Registry(dsn,tenant,project),data['call_id'],data['tool_call_id'],
                expected_tenant=source,expected_webhook=webhook,expected_server=server,principal=principal,
                membership=membership,permission=issue_permission,headers=self.headers,gitlab_client=issue_client,
                reason=data['reason'],expected_channel=channel,expected_bug=bug)
            return self.reply(200,{'result':result})
        except (IntentDenied,MessageUnavailable):return self.reply(404,{'error':'not_found'})
        except MessageAmbiguous:return self.reply(409,{'error':'ambiguous_message'})
        except IntentUnavailable:return self.reply(503,{'error':'authority_unavailable'})
        except (ValueError,TypeError,KeyError,UnicodeError):return self.reply(400,{'error':'invalid_request'})
        except psycopg.Error:return self.db_unavailable()
        except Exception:return self.reply(503,{'error':'integration_unavailable'})
    def operator_issue_link(self,tenant,project,channel,bug):
        dsn,verifier,membership,issue_permission,issue_client,member_check=self.dsn,self.verifier,self.membership,self.issue_permission,self.issue_client,self.member_check
        from api.authorized_issue_link import confirm_issue_link
        from api.goclaw_intent_authorization import IntentDenied,IntentUnavailable
        from api.gitlab_issue_link import MessageUnavailable,MessageAmbiguous
        if os.environ.get('REGISTRY_OPERATOR_ISSUE_LINK')!='enabled':return self.reply(404,{'error':'not_found'})
        principal=authorize(verifier,self,tenant,project)
        if isinstance(principal,Deny):
            if principal.reason=='forbidden':return self.reply(404,{'error':'not_found'})
            return self.reply(503 if principal.reason in UNAVAILABLE else 401,{'error':principal.reason})
        if membership is None or issue_permission is None or issue_client is None:return self.reply(503,{'error':'authority_unavailable'})
        try:
            data=json.loads(self.body()); bug=_uuid(bug)
            if (not isinstance(data,dict) or set(data)!={'buzz_event_id','issue_iid','reason'} or
                not isinstance(data['buzz_event_id'],str) or not 1<=len(data['buzz_event_id'])<=200 or
                not isinstance(data['issue_iid'],str) or not re.fullmatch(r'[1-9][0-9]*',data['issue_iid'])):raise ValueError('invalid request')
            if resolve_channel(dsn,channel)!=(tenant,project):return self.reply(404,{'error':'not_found'})
            result=confirm_issue_link(Registry(dsn,tenant,project),principal,channel,data['buzz_event_id'],bug,
                issue_client.project,data['issue_iid'],membership,issue_permission,self.headers,issue_client,data['reason'])
            return self.reply(200,{'result':result})
        except (IntentDenied,MessageUnavailable):return self.reply(404,{'error':'not_found'})
        except MessageAmbiguous:return self.reply(409,{'error':'ambiguous_message'})
        except IntentUnavailable:return self.reply(503,{'error':'authority_unavailable'})
        except (ValueError,TypeError,KeyError,UnicodeError):return self.reply(400,{'error':'invalid_request'})
        except psycopg.Error:return self.db_unavailable()
        except Exception:return self.reply(503,{'error':'integration_unavailable'})
