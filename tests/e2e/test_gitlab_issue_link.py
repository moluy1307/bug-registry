import os,time,unittest,uuid
from concurrent.futures import ThreadPoolExecutor
from registry import Registry
from security import Principal
from api.gitlab_issue_link import link_issue

DSN=os.environ.get('REGISTRY_DATABASE_URL')

@unittest.skipUnless(DSN,'local PostgreSQL required')
class IssueLinkTest(unittest.TestCase):
    def test_operator_confirmation_requires_permission_and_exact_message_bug(self):
        from api.authorized_issue_link import confirm_issue_link
        from api.goclaw_intent_authorization import IntentDenied
        from membership import ALLOW,DENY
        project=uuid.uuid4().hex;reg=Registry(DSN,'operator-link',project)
        bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
        other=reg.occurrence('graylog_alert',uuid.uuid4().hex,'other',time.time())['bug_id']
        channel='channel-'+project;root='a'*64;reg.bind_channel(channel);reg.bind_message('alert',channel,root,bug,time.time())
        class Member:
            verdict=ALLOW
            def member_with_proof(self,*args):return self.verdict
        class Permission:
            def can_create_issue(self,*args):return ALLOW
        class Client:
            project='42'
            def issue(self,p,i):return {'iid':7,'project_id':42,'state':'opened','updated_at':'2026-01-01T00:00:00Z'}
        member=Member();actor=Principal(reg.tenant_id,project,'operator')
        def link(target):return confirm_issue_link(reg,actor,channel,root,target,'42','7',member,Permission(),{},Client(),'operator confirmed')
        member.verdict=DENY
        with self.assertRaises(IntentDenied):link(bug)
        member.verdict=ALLOW
        with self.assertRaises(IntentDenied):link(other)
        self.assertEqual(link(bug),'linked')
        with reg.connect() as db:self.assertEqual(db.execute('select count(*) as n from gitlab_issue_link_audit where tenant_id=%s and project_id=%s',(reg.tenant_id,project)).fetchone()['n'],1)

    def test_operator_http_requires_identity_membership_and_permission(self):
        import json
        from unittest.mock import patch
        from server import make_server
        from tests.support import serve,http
        from membership import ALLOW,DENY
        project=uuid.uuid4().hex;reg=Registry(DSN,'operator-http',project)
        bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
        channel='channel-'+project;root='a'*64;reg.bind_channel(channel);reg.bind_message('alert',channel,root,bug,time.time())
        class Verifier:
            def verify(self,request):return Principal(reg.tenant_id,project,'operator')
        class Member:
            verdict=[ALLOW]
            def member_with_proof(self,*args):return self.verdict[0]
        class Permission:
            verdict=ALLOW
            def can_create_issue(self,*args):return self.verdict
        class Client:
            project='42'
            def issue(self,p,i):return {'iid':7,'project_id':42,'state':'opened','updated_at':'2026-01-01T00:00:00Z'}
        member=Member();permission=Permission();body=json.dumps({'buzz_event_id':root,'issue_iid':'7','reason':'reviewed'}).encode()
        with patch.dict(os.environ,{'REGISTRY_OPERATOR_ISSUE_LINK':'enabled'}):
            base,stop=serve(make_server(DSN,verifier=Verifier(),port=0,membership=member,issue_permission=permission,issue_client=Client()))
            try:
                url=base+'/v1/tenants/'+reg.tenant_id+'/projects/'+project+'/channels/'+channel+'/bugs/'+str(bug)+'/issue-links'
                member.verdict[0]=DENY;self.assertEqual(http(url,body,{},'POST')[0],404)
                member.verdict[0]=ALLOW;permission.verdict=DENY;self.assertEqual(http(url,body,{},'POST')[0],404)
                permission.verdict=ALLOW;self.assertEqual(http(url,body,{},'POST')[0],200)
            finally:stop()

    def test_existing_unaudited_link_can_be_confirmed_with_trusted_evidence(self):
        project=uuid.uuid4().hex;reg=Registry(DSN,'existing-link',project)
        bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
        with reg.connect() as db:
            db.execute("INSERT INTO gitlab_issue_links VALUES (%s,%s,'42','7',%s,'opened',1)",(reg.tenant_id,project,bug))
        class Client:
            project='42'
            def issue(self,p,i):return {'iid':7,'project_id':42,'state':'opened','updated_at':'2026-01-01T00:00:00Z'}
        actor=Principal(reg.tenant_id,project,'trusted-operator')
        self.assertEqual(link_issue(reg,bug,'42','7',actor,'independently verified',Client()),'exists')
        self.assertEqual(link_issue(reg,bug,'42','7',actor,'independently verified',Client()),'exists')
        with reg.connect() as db:
            count=db.execute('SELECT count(*) AS n FROM gitlab_issue_link_audit WHERE tenant_id=%s AND project_id=%s',(reg.tenant_id,project)).fetchone()['n']
        self.assertEqual(count,1)

    def test_independent_confirmation_can_repair_ambiguous_message_evidence(self):
        project=uuid.uuid4().hex;reg=Registry(DSN,'repair-link',project)
        first=reg.occurrence('graylog_alert',uuid.uuid4().hex,'one',time.time())['bug_id']
        second=reg.occurrence('graylog_alert',uuid.uuid4().hex,'two',time.time())['bug_id']
        channel='channel-'+project;root='d'*64;reg.bind_channel(channel)
        reg.bind_message('alert-1',channel,root,first,time.time())
        class Client:
            project='42'
            def issue(self,p,i):return {'iid':7,'project_id':42,'state':'opened','updated_at':'2026-01-01T00:00:00Z'}
        actor=Principal(reg.tenant_id,project,'trusted-operator')
        link_issue(reg,None,'42','7',actor,'message association',Client(),message=(channel,root))
        reg.bind_message('alert-2',channel,root,second,time.time())
        with reg.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) AS n FROM trusted_gitlab_issue_links WHERE tenant_id=%s AND project_id=%s',(reg.tenant_id,project)).fetchone()['n'],0)
        link_issue(reg,first,'42','7',actor,'independent human verification',Client())
        with reg.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) AS n FROM trusted_gitlab_issue_links WHERE tenant_id=%s AND project_id=%s',(reg.tenant_id,project)).fetchone()['n'],1)
            self.assertEqual(db.execute('SELECT count(*) AS n FROM gitlab_issue_link_audit WHERE tenant_id=%s AND project_id=%s',(reg.tenant_id,project)).fetchone()['n'],2)

    def test_link_becomes_untrusted_when_message_later_becomes_ambiguous(self):
        from status_message.snapshot import read_snapshot
        from status_message.render import render
        project=uuid.uuid4().hex;reg=Registry(DSN,'link-later-ambiguous',project)
        first=reg.occurrence('graylog_alert',uuid.uuid4().hex,'one',time.time())['bug_id']
        second=reg.occurrence('graylog_alert',uuid.uuid4().hex,'two',time.time())['bug_id']
        channel='channel-'+project;root='b'*64;reg.bind_channel(channel)
        reg.bind_message('alert-1',channel,root,first,time.time())
        class Client:
            project='42'
            def issue(self,p,i):return {'iid':7,'project_id':42,'state':'opened','updated_at':'2026-01-01T00:00:00Z'}
        link_issue(reg,None,'42','7',Principal(reg.tenant_id,project,'operator'),'trusted',Client(),message=(channel,root))
        reg.link_merge_request(first,'42','9','test','historical association')
        with reg.connect() as db:
            self.assertEqual(db.execute('select count(*) as n from trusted_gitlab_issue_links where tenant_id=%s and project_id=%s',(reg.tenant_id,project)).fetchone()['n'],1)
        reg.bind_message('alert-2',channel,root,second,time.time())
        snapshot=read_snapshot(reg,first,channel_id=channel)
        self.assertTrue(snapshot['mr_link_review_required'])
        self.assertIn('Cần kiểm tra liên kết MR',render(snapshot))
        with reg.connect() as db:
            occurrence=db.execute('select id from occurrences where tenant_id=%s and project_id=%s and bug_id=%s limit 1',(reg.tenant_id,project,first)).fetchone()['id']
        self.assertEqual(reg.should_run_ai(occurrence),(False,'MR association requires review'))
        with reg.connect() as db:
            self.assertEqual(db.execute('select count(*) as n from trusted_gitlab_issue_links where tenant_id=%s and project_id=%s',(reg.tenant_id,project)).fetchone()['n'],0)
            self.assertEqual(db.execute('select count(*) as n from gitlab_issue_links where tenant_id=%s and project_id=%s',(reg.tenant_id,project)).fetchone()['n'],1)
            self.assertEqual(db.execute('select count(*) as n from gitlab_issue_link_audit where tenant_id=%s and project_id=%s',(reg.tenant_id,project)).fetchone()['n'],1)

        import adapter_archon
        class MustNotStart:
            def start(self,*args): raise AssertionError('unreviewed MR must not dispatch')
        with self.assertRaises(adapter_archon.DispatchNeedsReview):
            adapter_archon.dispatch(reg,first,MustNotStart(),key='review-must-block')
        with reg.connect() as db:
            self.assertIsNone(db.execute("select 1 from archon_runs where tenant_id=%s and project_id=%s and dispatch_key='review-must-block'",(reg.tenant_id,project)).fetchone())

    def test_message_binding_waits_for_same_message_transaction_lock(self):
        import threading
        project=uuid.uuid4().hex;reg=Registry(DSN,'binding-lock',project)
        bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
        channel='channel-'+project;root='c'*64;reg.bind_channel(channel)
        started=threading.Event()
        def bind():
            started.set()
            return reg.bind_message('alert',channel,root,bug,time.time())
        with reg.connect() as db, ThreadPoolExecutor(max_workers=1) as pool:
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended(json_build_array(%s::text,%s::text,%s::text,%s::text,%s::text)::text,0))",
                       ('message-binding',reg.tenant_id,project,channel,root))
            future=pool.submit(bind)
            self.assertTrue(started.wait(2))
            time.sleep(2)
            blocked=not future.done()
            db.commit()
            self.assertTrue(future.result(timeout=5))
            self.assertTrue(blocked,'message binding must serialize with issue linking')

    def test_issue_link_observes_binding_committed_while_waiting(self):
        import threading
        from registry import lock_message_binding
        project=uuid.uuid4().hex;reg=Registry(DSN,'link-wait',project)
        first=reg.occurrence('graylog_alert',uuid.uuid4().hex,'one',time.time())['bug_id']
        second=reg.occurrence('graylog_alert',uuid.uuid4().hex,'two',time.time())['bug_id']
        channel='channel-'+project;root='d'*64;reg.bind_channel(channel)
        reg.bind_message('alert-1',channel,root,first,time.time())
        class Client:
            project='42'
            def issue(self,p,i):return {'iid':7,'project_id':42,'state':'opened','updated_at':'2026-01-01T00:00:00Z'}
        started=threading.Event()
        def link():
            started.set()
            return link_issue(reg,None,'42','7',Principal(reg.tenant_id,project,'operator'),'verified',Client(),message=(channel,root))
        from api.gitlab_issue_link import MessageAmbiguous
        with reg.connect() as db, ThreadPoolExecutor(max_workers=1) as pool:
            lock_message_binding(db,reg.tenant_id,project,channel,root)
            db.execute('''INSERT INTO message_bindings (tenant_id,project_id,channel_id,buzz_event_id,bug_id,alert_event_id,event_time,received_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)''',(reg.tenant_id,project,channel,root,second,'alert-2',time.time(),time.time()))
            future=pool.submit(link);self.assertTrue(started.wait(2));time.sleep(.5)
            db.commit()
            with self.assertRaises(MessageAmbiguous):future.result(timeout=5)

    def test_dispatch_waits_for_binding_change_then_requires_review(self):
        import threading
        import adapter_archon
        from registry import lock_issue_evidence_scope
        project=uuid.uuid4().hex;reg=Registry(DSN,'dispatch-review-race',project)
        first=reg.occurrence('graylog_alert',uuid.uuid4().hex,'one',time.time())['bug_id']
        second=reg.occurrence('graylog_alert',uuid.uuid4().hex,'two',time.time())['bug_id']
        channel='channel-'+project;root='e'*64;reg.bind_channel(channel)
        reg.bind_message('alert-1',channel,root,first,time.time())
        class Client:
            project='42'
            def issue(self,p,i):return {'iid':7,'project_id':42,'state':'opened','updated_at':'2026-01-01T00:00:00Z'}
        link_issue(reg,None,'42','7',Principal(reg.tenant_id,project,'operator'),'trusted',Client(),message=(channel,root))
        reg.link_merge_request(first,'42','9','test','historical association')
        started=threading.Event()
        class MustNotStart:
            def start(self,*args):raise AssertionError('dispatch must be blocked')
        def dispatch():
            started.set();return adapter_archon.dispatch(reg,first,MustNotStart(),key='race-review')
        with reg.connect() as db, ThreadPoolExecutor(max_workers=1) as pool:
            lock_issue_evidence_scope(db,reg.tenant_id,project)
            db.execute('''INSERT INTO message_bindings (tenant_id,project_id,channel_id,buzz_event_id,bug_id,alert_event_id,event_time,received_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)''',(reg.tenant_id,project,channel,root,second,'alert-2',time.time(),time.time()))
            future=pool.submit(dispatch);self.assertTrue(started.wait(2));time.sleep(.5)
            self.assertFalse(future.done())
            db.commit()
            with self.assertRaises(adapter_archon.DispatchNeedsReview):future.result(timeout=5)

    def test_service_resolves_message_binding_and_rejects_ambiguity(self):
        import json,hashlib,hmac
        from unittest.mock import patch
        from server import make_server
        from tests.support import serve,http
        project=uuid.uuid4().hex;reg=Registry(DSN,'link-message',project)
        first=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig-1',time.time())['bug_id']
        second=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig-2',time.time())['bug_id']
        channel='channel-'+project; root='e'*64;reg.bind_channel(channel)
        reg.bind_message('alert-1',channel,root,first,time.time())
        class Client:
            project='42'
            def __init__(self,*args):pass
            def issue(self,p,i):return {'iid':7,'project_id':42,'state':'opened','updated_at':'2026-01-01T00:00:00Z'}
        env={'REGISTRY_ISSUE_LINK_ENABLED':'enabled','REGISTRY_ISSUE_LINK_SECRET':'dedicated-link-secret',
             'REGISTRY_ISSUE_LINK_TENANT':reg.tenant_id,'REGISTRY_ISSUE_LINK_PROJECT':project,
             'REGISTRY_ISSUE_LINK_GITLAB_PROJECT':'42','REGISTRY_ISSUE_LINK_ACTOR':'trusted-service',
             'REGISTRY_GITLAB_READBACK_ORIGIN':'https://gitlab.example','REGISTRY_GITLAB_READBACK_TOKEN':'fixture'}
        def send(url,payload):
            body=json.dumps(payload).encode();stamp=str(int(time.time()))
            sig=hmac.new(env['REGISTRY_ISSUE_LINK_SECRET'].encode(),stamp.encode()+b'.'+body,hashlib.sha256).hexdigest()
            return http(url,body,{'X-Timestamp':stamp,'X-Signature':sig},'POST')
        with patch.dict(os.environ,env),patch('infrastructure.gitlab.readback.GitLabReadback',Client):
            base,stop=serve(make_server(DSN,port=0));self.addCleanup(stop)
            url=base+'/v1/integrations/gitlab-issue-link'
            payload={'channel_id':channel,'buzz_event_id':root,'issue_iid':'7','evidence':'trusted intake binding'}
            self.assertEqual(send(url,{**payload,'channel_id':'other'})[0],404)
            self.assertEqual(send(url,payload)[0],200)
            reg.bind_message('alert-2',channel,root,second,time.time())
            self.assertEqual(send(url,{**payload,'evidence':'new explicit request'})[0],409)
            with reg.connect() as db:
                rows=db.execute('select bug_id from gitlab_issue_links where tenant_id=%s and project_id=%s',(reg.tenant_id,project)).fetchall()
                audit=db.execute('select channel_id,buzz_event_id from gitlab_issue_link_audit where tenant_id=%s and project_id=%s',(reg.tenant_id,project)).fetchone()
            self.assertEqual([str(r['bug_id']) for r in rows],[str(first)])
            self.assertEqual((audit['channel_id'],audit['buzz_event_id']),(channel,root))

    def test_signed_request_replay_does_not_link_after_binding_changes(self):
        import json,hashlib,hmac
        from unittest.mock import patch
        from server import make_server
        from tests.support import serve,http
        project=uuid.uuid4().hex;reg=Registry(DSN,'link-replay',project)
        first=reg.occurrence('graylog_alert',uuid.uuid4().hex,'one',time.time())['bug_id']
        second=reg.occurrence('graylog_alert',uuid.uuid4().hex,'two',time.time())['bug_id']
        channel='channel-'+project;root='a'*64;reg.bind_channel(channel);reg.bind_message('alert',channel,root,first,time.time())
        class Client:
            project='42'
            def __init__(self,*args):pass
            def issue(self,p,i):return {'iid':7,'project_id':42,'state':'opened','updated_at':'2026-01-01T00:00:00Z'}
        env={'REGISTRY_ISSUE_LINK_ENABLED':'enabled','REGISTRY_ISSUE_LINK_SECRET':'replay-secret',
             'REGISTRY_ISSUE_LINK_TENANT':reg.tenant_id,'REGISTRY_ISSUE_LINK_PROJECT':project,
             'REGISTRY_ISSUE_LINK_GITLAB_PROJECT':'42','REGISTRY_ISSUE_LINK_ACTOR':'trusted',
             'REGISTRY_GITLAB_READBACK_ORIGIN':'https://gitlab.example','REGISTRY_GITLAB_READBACK_TOKEN':'fixture'}
        body=json.dumps({'channel_id':channel,'buzz_event_id':root,'issue_iid':'7','evidence':'trusted'}).encode()
        stamp=str(int(time.time()));sig=hmac.new(env['REGISTRY_ISSUE_LINK_SECRET'].encode(),stamp.encode()+b'.'+body,hashlib.sha256).hexdigest()
        with patch.dict(os.environ,env),patch('infrastructure.gitlab.readback.GitLabReadback',Client):
            base,stop=serve(make_server(DSN,port=0));self.addCleanup(stop);url=base+'/v1/integrations/gitlab-issue-link'
            headers={'X-Timestamp':stamp,'X-Signature':sig}
            self.assertEqual(http(url,body,headers,'POST')[0],200)
            with reg.connect() as db:db.execute('update message_bindings set bug_id=%s where tenant_id=%s and project_id=%s and channel_id=%s and buzz_event_id=%s',(second,reg.tenant_id,project,channel,root))
            restamp=str(int(stamp)+1);resig=hmac.new(env['REGISTRY_ISSUE_LINK_SECRET'].encode(),restamp.encode()+b'.'+body,hashlib.sha256).hexdigest()
            self.assertEqual(http(url,body,{'X-Timestamp':restamp,'X-Signature':resig},'POST')[0],200)
            with reg.connect() as db:rows=db.execute('select bug_id from gitlab_issue_links where tenant_id=%s and project_id=%s',(reg.tenant_id,project)).fetchall()
            self.assertEqual([str(r['bug_id']) for r in rows],[str(first)])

    def test_concurrent_message_link_requests_retry_serialization(self):
        project=uuid.uuid4().hex;reg=Registry(DSN,'link-message-race',project)
        bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
        channel='channel-'+project;root='f'*64;reg.bind_channel(channel);reg.bind_message('alert',channel,root,bug,time.time())
        class Client:
            project='42'
            def issue(self,p,i):return {'iid':7,'project_id':42,'state':'opened','updated_at':'2026-01-01T00:00:00Z'}
        actor=Principal(reg.tenant_id,project,'operator')
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(lambda _:link_issue(reg,None,'42','7',actor,'verified',Client(),message=(channel,root)),range(2)))
        self.assertEqual(sorted(outcomes),['exists','linked'])
    def test_service_endpoint_requires_scoped_dedicated_signature(self):
        import json,hashlib,hmac
        from unittest.mock import patch
        from server import make_server
        from tests.support import serve,http
        project=uuid.uuid4().hex;reg=Registry(DSN,'link-api',project)
        bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
        class Client:
            project='42'
            def __init__(self,*args):pass
            def issue(self,p,i):return {'iid':7,'project_id':42,'state':'closed','updated_at':'2026-01-01T00:00:00Z'}
        env={'REGISTRY_ISSUE_LINK_ENABLED':'enabled','REGISTRY_ISSUE_LINK_SECRET':'dedicated-link-secret',
             'REGISTRY_ISSUE_LINK_TENANT':'link-api','REGISTRY_ISSUE_LINK_PROJECT':project,
             'REGISTRY_ISSUE_LINK_GITLAB_PROJECT':'42','REGISTRY_ISSUE_LINK_ACTOR':'lab-service',
             'REGISTRY_GITLAB_READBACK_ORIGIN':'https://gitlab.example','REGISTRY_GITLAB_READBACK_TOKEN':'fixture'}
        body=json.dumps({'bug_id':str(bug),'issue_iid':'7','evidence':'trusted intake'}).encode()
        stamp=str(int(time.time()));signature=hmac.new(env['REGISTRY_ISSUE_LINK_SECRET'].encode(),stamp.encode()+b'.'+body,hashlib.sha256).hexdigest()
        with patch.dict(os.environ,env),patch('infrastructure.gitlab.readback.GitLabReadback',Client):
            base,stop=serve(make_server(DSN,port=0));self.addCleanup(stop)
            url=base+'/v1/integrations/gitlab-issue-link';headers={'X-Timestamp':stamp,'X-Signature':signature}
            self.assertEqual(http(url,body,{'X-Timestamp':stamp,'X-Signature':'bad'},'POST')[0],401)
            changed=json.dumps({'bug_id':str(bug),'issue_iid':'8','evidence':'trusted intake'}).encode()
            self.assertEqual(http(url,changed,headers,'POST')[0],401)
            self.assertEqual(http(url,body,{**headers,'Authorization':'Nostr untrusted'},'POST')[0],401)
            with patch.dict(os.environ,{'REGISTRY_WEBHOOK_GITLAB':'dedicated-link-secret'}):
                self.assertEqual(http(url,body,headers,'POST')[0],503)
            self.assertEqual(http(url,body,headers,'POST')[0],200)
            self.assertEqual(http(url,body,headers,'POST')[0],200)
            with reg.connect() as db:self.assertEqual(db.execute('select count(*) as n from gitlab_issue_link_audit where tenant_id=%s and project_id=%s',(reg.tenant_id,project)).fetchone()['n'],1)
    def test_concurrent_retries_create_one_link_and_one_audit(self):
        project=uuid.uuid4().hex;reg=Registry(DSN,'link-race',project)
        bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
        class Client:
            project='42'
            def issue(self,p,i): return {'iid':7,'project_id':42,'state':'opened','updated_at':'2026-01-01T00:00:00Z'}
        actor=Principal('link-race',project,'operator')
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(lambda _:link_issue(reg,bug,'42','7',actor,'verified',Client()),range(2)))
        self.assertEqual(sorted(outcomes),['exists','linked'])
        with reg.connect() as db:
            self.assertEqual(db.execute('select count(*) as n from gitlab_issue_link_audit where tenant_id=%s and project_id=%s',(reg.tenant_id,project)).fetchone()['n'],1)
    def test_scoped_atomic_idempotent_link_and_verified_issue(self):
        project=uuid.uuid4().hex; reg=Registry(DSN,'link-lab',project)
        bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
        class Client:
            project='42'
            def issue(self,p,i): return {'iid':7,'project_id':42,'state':'closed','updated_at':'2026-01-01T00:00:00Z'}
        actor=Principal('link-lab',project,'trusted-operator')
        with self.assertRaises(ValueError): link_issue(reg,bug,'42','7',Principal('other',project,'x'),'verified',Client())
        self.assertEqual(link_issue(reg,bug,'42','7',actor,'verified relationship',Client()),'linked')
        self.assertEqual(link_issue(reg,bug,'42','7',actor,'verified relationship',Client()),'exists')
        with reg.connect() as db:
            row=db.execute('select state from gitlab_issue_links where tenant_id=%s and project_id=%s',(reg.tenant_id,project)).fetchone()
            count=db.execute('select count(*) as n from gitlab_issue_link_audit where tenant_id=%s and project_id=%s',(reg.tenant_id,project)).fetchone()['n']
        self.assertEqual(row['state'],'closed');self.assertEqual(count,1)
        with self.assertRaises(ValueError): link_issue(reg,bug,'43','7',actor,'verified',Client())
