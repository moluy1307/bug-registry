import unittest, uuid
from domain.lifecycle import apply
from registry import Registry
from security import Principal
from tests.integration.test_registry import DSN
from tests.integration import test_server as server_tests
from tests.unit.test_security import Verifier

from deploy_link import StubCompare

class TieTests(unittest.TestCase):
    def test_agreed_cross_source_tie_is_confirmed_for_each_axis(self):
        for axis, state in [('investigation','new'),('reproduction','not_tried'),('execution','queued'),('code_change','open'),('deployment','unknown'),('verification','unverified')]:
            with self.subTest(axis=axis):
                axes={}; apply(axes,axis,state,'first',100,1,{})
                self.assertTrue(apply(axes,axis,state,'second',100,1,{}))
                self.assertFalse(axes[axis]['details'].get('needs_reconcile',False))

class IntegrityTests(unittest.TestCase):
    def test_superseded_target_rejected(self):
        r=Registry(DSN,'t',uuid.uuid4().hex); a=r.occurrence('s','a','sig'); b=r.occurrence('s','b','sig'); c=r.occurrence('s','c','sig')
        p=Principal('t',r.project_id,'actor'); r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same'},p)
        with self.assertRaises(ValueError): r.decide(c['occurrence_id'],b['bug_id'],'confirm',{'reason':'same'},p)
    def test_deployed_fix_suppresses_unless_reverted_or_rolled_back(self):
        import time
        now=time.time()
        # Both occurrences happen before the deploy, so the deploy suppresses AI instead of
        # turning the confirmed duplicate into a regression.
        r=Registry(DSN,'t',uuid.uuid4().hex,StubCompare({'c':['base']}),'stub'); a=r.occurrence('s','a','sig',now-1000); b=r.occurrence('s','b','sig',now-900,environment='prod')
        r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same'},Principal('t',r.project_id,'actor'))
        r.axis(a['bug_id'],'code_change','merged','gitlab',now-800,1,{'commit':'c','gitlab_project_id':'g'})
        r.record_deployment('g','prod','d1','v1','c','deployed',now-700,'success')
        self.assertFalse(r.should_run_ai(b['occurrence_id'])[0])
        r.record_deployment('g','prod','d2','v0','base','deployed',now-600,'success')
        self.assertEqual(r.deployments(a['bug_id'])[0]['state'],'rolled_back')
        self.assertTrue(r.should_run_ai(b['occurrence_id'])[0])
        r.record_deployment('g','prod','d3','v1','c','deployed',now-500,'success')
        self.assertFalse(r.should_run_ai(b['occurrence_id'])[0])
        r.axis(a['bug_id'],'code_change','reverted','gitlab',now-400,2,{'gitlab_project_id':'g'})
        self.assertEqual(r.deployments(a['bug_id']),[])
        self.assertTrue(r.should_run_ai(b['occurrence_id'])[0])

class BoundaryTests(server_tests.ServerTestHelpers, unittest.TestCase):
    def test_machine_axis_forgery_denied(self):
        project=uuid.uuid4().hex; base=self.start(Verifier(Principal('a',project,'actor'))); prefix=base+'/v1/tenants/a/projects/'+project
        bug=Registry(DSN,'a',project).occurrence('s','k','sig')['bug_id']
        from tests.support import http
        import json
        for body in ({'axis':'deployment','state':'deployed','details':{'version':'v','commit':'c'}},
                     {'axis':'code_change','state':'merged','details':{}},
                     {'axis':'investigation','state':'new','details':{},'source':'gitlab'},
                     {'axis':'investigation','state':'new','details':{},'observed_at':1,'sequence':1}):
            with self.subTest(body=body):
                status,_=http(prefix+'/bugs/'+bug+'/axes',json.dumps(body).encode(),{'Idempotency-Key':uuid.uuid4().hex})
                self.assertEqual(status,400)
        self.assertEqual(Registry(DSN,'a',project).axes(bug),[])
    def test_client_cannot_create_an_occurrence(self):
        project=uuid.uuid4().hex; base=self.start(Verifier(Principal('a',project,'actor')))
        status,_=self.call(base+'/v1/tenants/a/projects/'+project+'/occurrences',{'source':'s','key':'k','signature':'sig','environment':'prod'})
        self.assertEqual(status,401)
    def test_bad_uuid_is_400(self):
        base=self.start(Verifier(Principal('a','p','actor')))
        self.assertEqual(self.call(base+'/v1/tenants/a/projects/p/bugs/not-a-uuid')[0],400)

class MetricsTests(unittest.TestCase):
    def test_queue_gauges_and_exhaustion_count(self):
        from outbox import Outbox
        import psycopg
        project=uuid.uuid4().hex; o=Outbox(DSN,'t',project)
        with psycopg.connect(DSN) as db:
            db.execute("INSERT INTO outbox (tenant_id,project_id,delivery_key,url,payload,attempts) VALUES (%s,%s,%s,%s,%s,2)",('t',project,project,'http://127.0.0.1:9/','{}'))
        self.assertEqual(o.gauges()['registry_outbox_pending'],1)
        self.assertIsNone(o.claim('worker',30,2))
        self.assertEqual(o.claim_dead_lettered,1)
        self.assertEqual(o.gauges()['registry_outbox_dead_letter_backlog'],1)

    def test_worker_metrics_endpoint_types_and_names(self):
        import os
        from urllib.request import urlopen
        import psycopg
        from tests.support import WINDOW, start_worker, stop_worker
        project=uuid.uuid4().hex
        with psycopg.connect(DSN) as db:
            db.execute("INSERT INTO inbox (tenant_id,project_id,source,delivery_id,body_hash,body,result,attempts,parked_at) VALUES ('t',%s,'s','parked','h','x','{}',3,now())",(project,))
            db.execute("INSERT INTO inbox (tenant_id,project_id,source,delivery_id,body_hash,body,result,attempts) VALUES ('t',%s,'s','retrying','h','x','{}',1)",(project,))
            db.execute("INSERT INTO inbox (tenant_id,project_id,source,delivery_id,body_hash,body,result,attempts,processed_at) VALUES ('t',%s,'s','done','h','x','{}',2,now())",(project,))
        # A compare outage leaves one bug deploy unchecked; a working check leaves none for the other.
        down=Registry(DSN,'t',project,StubCompare({},available=False),'stub')
        for bug_key,store in (('outage',down),('working',Registry(DSN,'t',project,StubCompare({'c':['base']}),'stub'))):
            bug=store.occurrence('s',bug_key,bug_key)['bug_id']
            store.axis(bug,'code_change','merged','gitlab',1,1,{'commit':'c','gitlab_project_id':bug_key})
            store.record_deployment(bug_key,'prod','d1','v1','c','deployed',2,'success')
        env=dict(os.environ,REGISTRY_DATABASE_URL=DSN,REGISTRY_TENANT_ID='t',REGISTRY_PROJECT_ID=project)
        worker,port=start_worker(env)
        try:
            with urlopen('http://127.0.0.1:%d/metrics' % port,timeout=WINDOW) as response: text=response.read().decode()
            types=dict(line.split()[2:4] for line in text.splitlines() if line.startswith('# TYPE '))
            values=dict(line.split() for line in text.splitlines() if line and not line.startswith('#'))
            for name in ('delivered','retried','dead_lettered','lease_lost','db_error'):
                self.assertEqual(types['registry_outbox_%s_total' % name],'counter')
            for name in ('registry_outbox_pending','registry_outbox_oldest_pending_age_seconds','registry_outbox_dead_letter_backlog','registry_inbox_unprocessed_attempts','registry_inbox_parked','registry_deployment_containment_unchecked','registry_deployment_recheck_deferred','registry_deployment_oldest_unchecked_age_seconds'):
                self.assertEqual(types[name],'gauge')
            self.assertEqual(set(types),set(values))
            self.assertEqual((values['registry_inbox_parked'],values['registry_inbox_unprocessed_attempts']),('1','4'))
            self.assertEqual((values['registry_deployment_containment_unchecked'],values['registry_deployment_recheck_deferred']),('1','0'))
            self.assertGreaterEqual(float(values['registry_deployment_oldest_unchecked_age_seconds']),0)
            self.assertFalse([n for n in types if n.startswith('registry_outbox_inbox')])
        finally:
            stop_worker(worker)

class EventTimeTests(unittest.TestCase):
    def test_skewed_occurrence_marks_reconciliation_in_both_directions(self):
        import time
        for delta in (-30,30):
            r=Registry(DSN,'t',uuid.uuid4().hex); now=time.time(); a=r.occurrence('s','a','sig',now-1000)
            r.axis(a['bug_id'],'verification','verified_fixed','human',now,1,{})
            b=r.occurrence('s','b','sig',now+delta)
            r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same'},Principal('t',r.project_id,'actor'))
            import psycopg
            with psycopg.connect(DSN) as db:
                outcome, details=db.execute("SELECT outcome,details FROM axis_events WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND source='occurrence' AND outcome='ambiguous'",('t',r.project_id,a['bug_id'])).fetchone()
            self.assertEqual(outcome,'ambiguous'); self.assertTrue(details['needs_reconcile']); self.assertAlmostEqual(details['delta_s'],delta,places=3)
            self.assertEqual(r.axes(a['bug_id'])[0]['state'],'verified_fixed')

class HttpSecurityTests(server_tests.ServerTestHelpers, unittest.TestCase):
    def test_other_tenant_identifiers_cannot_be_written(self):
        other=Registry(DSN,'other',uuid.uuid4().hex); a=other.occurrence('s','a','sig'); b=other.occurrence('s','b','sig')
        project=uuid.uuid4().hex; base=self.start(Verifier(Principal('a',project,'actor'))); prefix=base+'/v1/tenants/a/projects/'+project
        self.assertEqual(self.call(prefix+'/bugs/'+a['bug_id']+'/axes',{'axis':'investigation','state':'new','details':{}})[0],404)
        self.assertEqual(self.call(prefix+'/decisions',{'occurrence_id':b['occurrence_id'],'bug_id':a['bug_id'],'decision':'confirm','evidence':{'reason':'same'}})[0],404)
    def test_webhook_http_auth_and_replay(self):
        import hashlib,hmac,json,os,time
        from urllib.request import Request,urlopen
        from urllib.error import HTTPError
        source='wh'+uuid.uuid4().hex; prefix='REGISTRY_WEBHOOK_'+source.upper(); os.environ[prefix]='fake-test-key'; os.environ[prefix+'_TENANT']='t'; os.environ[prefix+'_PROJECT']='p'
        base=self.start(None); delivery=uuid.uuid4().hex
        def send(body,stamp,bad=False):
            signature=hmac.new(b'fake-test-key',stamp.encode()+b'.'+body,hashlib.sha256).hexdigest()
            req=Request(base+'/v1/webhooks/'+source,data=body,headers={'X-Delivery-Id':delivery,'X-Timestamp':stamp,'X-Signature':'bad' if bad else signature})
            try:
                with urlopen(req,timeout=5) as resp: return resp.status,json.load(resp)
            except HTTPError as exc: return exc.code,json.load(exc)
        now=str(int(time.time())); self.assertEqual(send(b'{}',now,True)[0],403); self.assertEqual(send(b'{}','1')[0],403)
        first=send(b'{}',now); self.assertEqual(first[0],200); self.assertEqual(send(b'{}',now),first); self.assertEqual(send(b'{"changed":true}',now)[0],409)
