import os,time,unittest,uuid
from registry import Registry
from security import Principal
from membership import ALLOW,DENY,UNAVAILABLE

DSN=os.environ.get('REGISTRY_DATABASE_URL')

@unittest.skipUnless(DSN,'local PostgreSQL required')
class IntentAuthorizationTest(unittest.TestCase):
    def test_authorized_intent_persists_only_for_permitted_bound_message(self):
        import hashlib,psycopg,pathlib
        from psycopg.conninfo import make_conninfo
        from api.goclaw_authorized_intent import create_authorized_intent
        from api.goclaw_intent_authorization import IntentDenied
        schema='auth_intent_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        self.addCleanup(lambda: self._drop_schema(schema))
        scoped=make_conninfo(DSN,options='-c search_path='+schema+',public')
        with psycopg.connect(scoped) as db:
            for migration in ('046_goclaw_durable_intents.up.sql','051_goclaw_intent_scope.up.sql','054_mcp_observation_inbox.up.sql'):
                db.execute(pathlib.Path('migrations',migration).read_text())
        project=uuid.uuid4().hex;reg=Registry(scoped,'authorized-lab',project)
        bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
        channel='channel-'+project;root='d'*64;reg.bind_channel(channel);reg.bind_message('alert',channel,root,bug,time.time())
        principal=Principal(reg.tenant_id,project,'operator')
        class Membership:
            verdict=ALLOW
            def member_with_proof(self,*args):return self.verdict
        class Permission:
            def can_create_issue(self,*args):return ALLOW
        member=Membership();key=str(uuid.uuid4());agent=str(uuid.uuid4());body=b'{"input":"test"}'
        def create():return create_authorized_intent(reg,principal,channel,root,bug,'42',member,Permission(),{},agent,key,body)
        self.assertEqual(create()['request_sha256'],hashlib.sha256(body).hexdigest())
        self.assertEqual(create()['status'],'pending')
        from api.goclaw_durable_intent import bind_call
        from api.goclaw_issue_observation import confirm_observation
        call=str(uuid.uuid4());bind_call(scoped,reg.tenant_id,project,key,call)
        tenant,webhook,server=(str(uuid.uuid4()) for _ in range(3))
        observation={'tenant_id':tenant,'webhook_id':webhook,'call_id':call,'agent_id':agent,'server_id':server,'tool_call_id':'call-1','project_id':42,'issue_iid':7}
        class GitLab:
            project='42'
            def issue(self,p,i):return {'iid':7,'project_id':42,'state':'opened','updated_at':'2026-01-01T00:00:00Z'}
        def confirm(value):return confirm_observation(reg,value,expected_tenant=tenant,expected_webhook=webhook,expected_server=server,principal=principal,membership=member,permission=Permission(),headers={},gitlab_client=GitLab(),reason='reviewed')
        with self.assertRaises(ValueError):confirm({**observation,'server_id':str(uuid.uuid4())})
        with self.assertRaises(ValueError):confirm({**observation,'agent_id':str(uuid.uuid4())})
        self.assertEqual(confirm(observation),'linked')
        import json
        from api.mcp_observation_inbox import receive
        from api.goclaw_issue_observation import confirm_received_observation
        opts=dict(expected_tenant=tenant,expected_webhook=webhook,expected_server=server,
            principal=principal,membership=member,permission=Permission(),headers={},gitlab_client=GitLab(),reason='reviewed')
        with self.assertRaises(ValueError):confirm_received_observation(reg,call,'call-1',**opts)
        self.assertEqual(receive(reg,json.dumps(observation).encode(),tenant,webhook,agent,server,'42'),'received')
        self.assertEqual(confirm_received_observation(reg,call,'call-1',**opts),'exists')
        from unittest.mock import patch
        from server import make_server
        from tests.support import serve,http
        class Verifier:
            def verify(self,request):return principal
        env={'REGISTRY_OPERATOR_ISSUE_LINK':'enabled','REGISTRY_MCP_OBSERVATION_TENANT':reg.tenant_id,
             'REGISTRY_MCP_OBSERVATION_PROJECT':project,'REGISTRY_MCP_OBSERVATION_SOURCE_TENANT':tenant,
             'REGISTRY_MCP_OBSERVATION_WEBHOOK':webhook,'REGISTRY_MCP_OBSERVATION_SERVER':server}
        with patch.dict(os.environ,env):
            base,stop=serve(make_server(scoped,verifier=Verifier(),membership=member,issue_permission=Permission(),issue_client=GitLab()))
            try:
                url=base+'/v1/tenants/'+reg.tenant_id+'/projects/'+project+'/channels/'+channel+'/bugs/'+str(bug)+'/observations/confirm'
                request=json.dumps({'call_id':call,'tool_call_id':'call-1','reason':'reviewed'}).encode()
                self.assertEqual(http(url,request,{},'POST')[0],200)
                wrong=json.dumps({'call_id':str(uuid.uuid4()),'tool_call_id':'call-1','reason':'reviewed'}).encode()
                self.assertEqual(http(url,wrong,{},'POST')[0],400)
            finally:stop()
        member.verdict=DENY
        with self.assertRaises(IntentDenied):confirm_received_observation(reg,call,'call-1',**opts)
        member.verdict=ALLOW
        with reg.connect() as db:
            row=db.execute('select actor,channel_id,buzz_event_id,gitlab_project_id from goclaw_intent_scopes where idempotency_key=%s',(key,)).fetchone()
        self.assertEqual((row['actor'],row['channel_id'],row['buzz_event_id'],row['gitlab_project_id']),(principal.actor,channel,root,'42'))
        from api.goclaw_durable_intent import IntentConflict
        with self.assertRaises(IntentConflict):
            create_authorized_intent(reg,Principal(reg.tenant_id,project,'another-user'),channel,root,bug,'42',member,Permission(),{},agent,key,body)
        member.verdict=DENY
        with self.assertRaises(IntentDenied):create()
        with reg.connect() as db:self.assertEqual(db.execute('select count(*) as n from goclaw_durable_intents').fetchone()['n'],1)
        member.verdict=ALLOW
        other=reg.occurrence('graylog_alert',uuid.uuid4().hex,'other',time.time())['bug_id']
        class RacingPermission:
            def can_create_issue(self,*args):
                reg.bind_message('racing-alert',channel,root,other,time.time())
                return ALLOW
        with self.assertRaises(IntentDenied):
            create_authorized_intent(reg,principal,channel,root,bug,'42',member,RacingPermission(),{},agent,str(uuid.uuid4()),body)
        with reg.connect() as db:self.assertEqual(db.execute('select count(*) as n from goclaw_durable_intents').fetchone()['n'],1)

    @staticmethod
    def _drop_schema(schema):
        import psycopg
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))

    def test_requires_scoped_identity_membership_project_permission_and_binding(self):
        from api.goclaw_intent_authorization import authorize_intent, IntentDenied, IntentUnavailable
        project=uuid.uuid4().hex;reg=Registry(DSN,'auth-lab',project)
        bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
        channel='channel-'+project;root='c'*64;reg.bind_channel(channel)
        reg.bind_message('alert',channel,root,bug,time.time())
        principal=Principal(reg.tenant_id,project,'user-1')
        class Membership:
            verdict=ALLOW
            def member_with_proof(self,actor,ch,headers):return self.verdict
        class ProjectPermission:
            verdict=ALLOW
            def can_create_issue(self,actor,gp):return self.verdict
        membership=Membership();permission=ProjectPermission()
        def check(actor=principal,ch=channel,message=root,target=bug):
            return authorize_intent(reg,actor,ch,message,target,'42',membership,permission,{})
        self.assertIsNone(check())
        for bad in (Principal('other',project,'user-1'),Principal(reg.tenant_id,'other','user-1')):
            with self.assertRaises(IntentDenied):check(actor=bad)
        with self.assertRaises(IntentDenied):check(message='other')
        membership.verdict=DENY
        with self.assertRaises(IntentDenied):check()
        membership.verdict=UNAVAILABLE
        with self.assertRaises(IntentUnavailable):check()
        membership.verdict=ALLOW;permission.verdict=DENY
        with self.assertRaises(IntentDenied):check()
        permission.verdict=UNAVAILABLE
        with self.assertRaises(IntentUnavailable):check()
        permission.verdict=True
        with self.assertRaises(IntentUnavailable):check()
        class BrokenMembership:
            def member_with_proof(self,*args): raise TimeoutError('relay unavailable')
        with self.assertRaises(IntentUnavailable):
            authorize_intent(reg,principal,channel,root,bug,'42',BrokenMembership(),permission,{})
        permission.verdict=ALLOW
        other=reg.occurrence('graylog_alert',uuid.uuid4().hex,'other',time.time())['bug_id']
        reg.bind_message('alert-2',channel,root,other,time.time())
        with self.assertRaises(IntentDenied):check()
