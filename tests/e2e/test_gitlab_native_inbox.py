import json
import os
import time
import unittest
import uuid
import threading
from pathlib import Path
from unittest.mock import patch
import psycopg
import inbox
import migrate
from api.gitlab_native_inbox import replay_pending as replay_native, backlog as native_backlog, redact_processed, requeue_parked
from api.ingest_processor import processor
from server import make_server
from tests.support import http, serve

DSN=os.environ.get('REGISTRY_DATABASE_URL') or os.environ.get('BRC_E2E_DATABASE_URL')

@unittest.skipUnless(DSN,'local PostgreSQL required')
class NativeInbox(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global DSN
        cls.base=DSN
        cls.dbname='brc_native_'+uuid.uuid4().hex[:12]
        with psycopg.connect(cls.base,autocommit=True) as db: db.execute('CREATE DATABASE '+cls.dbname)
        DSN=cls.base.rsplit('/',1)[0]+'/'+cls.dbname
        migrate.run(DSN,'up')

    @classmethod
    def tearDownClass(cls):
        global DSN
        with psycopg.connect(cls.base,autocommit=True) as db:
            db.execute('SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=%s AND pid<>pg_backend_pid()',(cls.dbname,))
            db.execute('DROP DATABASE '+cls.dbname)
        DSN=cls.base

    def setUp(self):
        self.tenant='native-'+uuid.uuid4().hex
        self.project='lab'
        self.env=patch.dict(os.environ,{
            'REGISTRY_GITLAB_NATIVE_ENABLED':'enabled','REGISTRY_WEBHOOK_GITLAB_NATIVE':'native-token',
            'REGISTRY_WEBHOOK_GITLAB_NATIVE_TENANT':self.tenant,'REGISTRY_WEBHOOK_GITLAB_NATIVE_PROJECT':self.project,
            'REGISTRY_GITLAB_NATIVE_PROJECT_ID':'42','REGISTRY_WEBHOOK_GITLAB':'normalized-secret',
            'REGISTRY_WEBHOOK_GITLAB_TENANT':self.tenant,'REGISTRY_WEBHOOK_GITLAB_PROJECT':self.project})
        self.env.start(); self.addCleanup(self.env.stop)
        self.base,self.stop=serve(make_server(DSN,port=0)); self.addCleanup(self.stop)
        self.delivery=str(uuid.uuid4())
        self.headers={'X-Gitlab-Token':'native-token','X-Gitlab-Event-UUID':self.delivery,'X-Gitlab-Event':'Merge Request Hook'}
        self.event={'object_kind':'merge_request','project':{'id':42},'object_attributes':{
            'iid':7,'action':'open','state':'opened','created_at':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())}}

    def post(self,event=None,headers=None):
        return http(self.base+'/v1/webhooks/gitlab-native',json.dumps(event or self.event).encode(),headers or self.headers,'POST')

    def test_auth_scope_and_duplicate(self):
        self.assertEqual(self.post(headers={**self.headers,'X-Gitlab-Token':'bad'})[0],403)
        self.assertEqual(self.post(event={**self.event,'project':{'id':43}})[0],403)
        self.assertEqual(self.post()[0],200)
        self.assertEqual(self.post()[0],200)
        changed={**self.event,'object_attributes':{**self.event['object_attributes'],'iid':8}}
        self.assertEqual(self.post(changed)[0],409)
        with psycopg.connect(DSN) as db:
            rows=db.execute("select processed_at from gitlab_native_inbox where tenant_id=%s",(self.tenant,)).fetchall()
        self.assertEqual(rows,[(None,)])
        self.assertEqual(native_backlog(DSN,self.tenant,self.project),{'pending':1,'parked':0})
        self.assertEqual(native_backlog(DSN,'other',self.project),{'pending':0,'parked':0})
        with patch.dict(os.environ,{'REGISTRY_WEBHOOK_GITLAB':'native-token'}):
            self.assertEqual(self.post(headers={**self.headers,'X-Gitlab-Event-UUID':str(uuid.uuid4())})[0],403)

    def test_issue_hook_updates_only_existing_trusted_links(self):
        from registry import Registry
        registry=Registry(DSN,self.tenant,self.project)
        bug=registry.occurrence('graylog_alert',uuid.uuid4().hex,'fixture',time.time())['bug_id']
        other=registry.occurrence('graylog_alert',uuid.uuid4().hex,'other',time.time())['bug_id']
        with psycopg.connect(DSN) as db:
            db.execute("insert into gitlab_issue_links values (%s,%s,'42','12',%s,'opened',1)",(self.tenant,self.project,bug))
        event={'object_kind':'issue','project':{'id':42},'object_attributes':{'iid':12,'state':'closed',
            'updated_at':time.strftime('%Y-%m-%d %H:%M:%S UTC',time.gmtime()),'description':'bug-registry:'+str(other)}}
        headers={**self.headers,'X-Gitlab-Event':'Issue Hook'}
        self.assertEqual(self.post(event,headers)[0],200)
        self.assertEqual(replay_native(DSN,self.tenant,self.project,processor(DSN)),1)
        self.assertEqual(replay_native(DSN,self.tenant,self.project,processor(DSN)),0)
        with psycopg.connect(DSN) as db:
            rows=db.execute("select bug_id,state from gitlab_issue_links where tenant_id=%s and project_id=%s and issue_iid='12'",(self.tenant,self.project)).fetchall()
        self.assertEqual([(str(b),s) for b,s in rows],[(str(bug),'closed')])
        stale={**event,'object_attributes':{**event['object_attributes'],'state':'opened','updated_at':'2020-01-01 00:00:00 UTC'}}
        self.assertEqual(self.post(stale,{**headers,'X-Gitlab-Event-UUID':str(uuid.uuid4())})[0],200)
        self.assertEqual(replay_native(DSN,self.tenant,self.project,processor(DSN)),1)
        with psycopg.connect(DSN) as db:
            state=db.execute("select state from gitlab_issue_links where tenant_id=%s and issue_iid='12'",(self.tenant,)).fetchone()[0]
        self.assertEqual(state,'closed')
        self.assertEqual(self.post(event,{**headers,'X-Gitlab-Event-UUID':str(uuid.uuid4()),'X-Gitlab-Event':'Merge Request Hook'})[0],400)

    def test_redacts_only_processed_payload_and_keeps_delivery_identity(self):
        self.assertEqual(self.post()[0],200)
        self.assertEqual(replay_native(DSN,self.tenant,self.project,lambda *a:{'result':'processed'}),1)
        pending_headers={**self.headers,'X-Gitlab-Event-UUID':str(uuid.uuid4())}
        self.assertEqual(self.post(headers=pending_headers)[0],200)
        parked_headers={**self.headers,'X-Gitlab-Event-UUID':str(uuid.uuid4())}
        self.assertEqual(self.post(headers=parked_headers)[0],200)
        with psycopg.connect(DSN) as db:
            db.execute("update gitlab_native_inbox set processed_at=now()-interval '3 days' where tenant_id=%s and processed_at is not null",(self.tenant,))
            db.execute("update gitlab_native_inbox set parked_at=now()-interval '3 days' where tenant_id=%s and delivery_id=%s",(self.tenant,parked_headers['X-Gitlab-Event-UUID']))
        self.assertEqual(redact_processed(DSN,self.tenant,self.project,2),1)
        with psycopg.connect(DSN) as db:
            row=db.execute('select body,body_redacted_at from gitlab_native_inbox where tenant_id=%s and delivery_id=%s',(self.tenant,self.delivery)).fetchone()
            pending=db.execute('select body_redacted_at,octet_length(body) from gitlab_native_inbox where tenant_id=%s and delivery_id=%s',(self.tenant,pending_headers['X-Gitlab-Event-UUID'])).fetchone()
            parked=db.execute('select body_redacted_at,octet_length(body) from gitlab_native_inbox where tenant_id=%s and delivery_id=%s',(self.tenant,parked_headers['X-Gitlab-Event-UUID'])).fetchone()
        self.assertEqual(bytes(row[0]),b''); self.assertIsNotNone(row[1])
        self.assertIsNone(pending[0]); self.assertGreater(pending[1],0)
        self.assertIsNone(parked[0]); self.assertGreater(parked[1],0)
        self.assertEqual(self.post()[0],200)
        self.assertEqual(redact_processed(DSN,self.tenant,self.project,2),0)

    def test_parked_receipt_requeue_is_scoped_audited_and_excludes_legacy(self):
        self.assertEqual(self.post()[0],200)
        with psycopg.connect(DSN) as db:
            db.execute("update gitlab_native_inbox set parked_at=now(),attempts=5 where tenant_id=%s",(self.tenant,))
        self.assertFalse(requeue_parked(DSN,'other',self.project,self.delivery,'operator','reviewed'))
        with self.assertRaises(ValueError): requeue_parked(DSN,self.tenant,self.project,self.delivery,'','reason')
        self.assertTrue(requeue_parked(DSN,self.tenant,self.project,self.delivery,'operator','source recovered'))
        self.assertFalse(requeue_parked(DSN,self.tenant,self.project,self.delivery,'operator','again'))
        with psycopg.connect(DSN) as db:
            row=db.execute('select attempts,parked_at from gitlab_native_inbox where tenant_id=%s',(self.tenant,)).fetchone()
            audit=db.execute('select actor,reason from gitlab_native_requeue_audit where tenant_id=%s',(self.tenant,)).fetchall()
        self.assertEqual(row,(0,None)); self.assertEqual(audit,[('operator','source recovered')])

    def test_requeue_audit_failure_rolls_back_reset(self):
        self.assertEqual(self.post()[0],200)
        with psycopg.connect(DSN) as db:
            db.execute('update gitlab_native_inbox set parked_at=now(),attempts=5 where tenant_id=%s',(self.tenant,))
            db.execute('alter table gitlab_native_requeue_audit rename to gitlab_native_requeue_audit_test_hold')
        try:
            with self.assertRaises(psycopg.Error): requeue_parked(DSN,self.tenant,self.project,self.delivery,'operator','recovered')
            with psycopg.connect(DSN) as db:
                row=db.execute('select attempts,parked_at is not null from gitlab_native_inbox where tenant_id=%s',(self.tenant,)).fetchone()
            self.assertEqual(row,(5,True))
        finally:
            with psycopg.connect(DSN) as db: db.execute('alter table gitlab_native_requeue_audit_test_hold rename to gitlab_native_requeue_audit')

    def test_pending_recovers_after_crash_and_duplicate_normalized(self):
        self.assertEqual(self.post()[0],200)
        apply=processor(DSN)
        def crash(db,scope,source,body):
            apply(db,scope,source,body)
            raise RuntimeError('crash before raw ack')
        self.assertEqual(replay_native(DSN,self.tenant,self.project,crash),0)
        self.assertEqual(replay_native(DSN,self.tenant,self.project,apply),1)
        self.assertEqual(inbox.replay_pending(DSN,self.tenant,self.project,apply),1)
        with psycopg.connect(DSN) as db:
            count=db.execute("select count(*) from merge_request_events where tenant_id=%s and project_id=%s and gitlab_project_id='42' and mr_id='7'",(self.tenant,self.project)).fetchone()[0]
        self.assertEqual(count,1)

    def test_merged_missing_evidence_remains_pending(self):
        self.event['object_attributes'].update(action='merge',state='merged',merged_at=None,merge_commit_sha='a'*40)
        self.assertEqual(self.post()[0],200)
        self.assertEqual(replay_native(DSN,self.tenant,self.project,processor(DSN)),0)
        with psycopg.connect(DSN) as db:
            row=db.execute("select processed_at from gitlab_native_inbox where tenant_id=%s",(self.tenant,)).fetchone()
        self.assertEqual(row,(None,))

    def test_old_worker_cannot_touch_native_and_concurrent_claims(self):
        self.assertEqual(self.post()[0],200)
        self.assertEqual(inbox.replay_pending(DSN,self.tenant,self.project,processor(DSN)),0)
        entered=threading.Event(); release=threading.Event(); effects=[]
        def work(*args):
            entered.set(); release.wait(5); effects.append(1); return {'result':'processed'}
        thread=threading.Thread(target=lambda:replay_native(DSN,self.tenant,self.project,work))
        thread.start(); self.assertTrue(entered.wait(5))
        self.assertEqual(replay_native(DSN,self.tenant,self.project,work),0)
        release.set(); thread.join(5); self.assertEqual(effects,[1])

    def test_repeated_failure_parks_without_losing_body(self):
        self.assertEqual(self.post()[0],200)
        def fail(*args): raise RuntimeError('crash')
        for _ in range(2): self.assertEqual(replay_native(DSN,self.tenant,self.project,fail,max_attempts=2),0)
        with psycopg.connect(DSN) as db:
            row=db.execute('select attempts,parked_at,body from gitlab_native_inbox where tenant_id=%s',(self.tenant,)).fetchone()
        self.assertEqual(row[0],2); self.assertIsNotNone(row[1]); self.assertEqual(json.loads(bytes(row[2])),self.event)

    def test_migration_parks_legacy_and_refuses_lossy_rollback(self):
        folder=Path(__file__).resolve().parents[2]/'migrations'
        up=(folder/'035_gitlab_native_inbox.up.sql').read_text()
        down=(folder/'035_gitlab_native_inbox.down.sql').read_text()
        with psycopg.connect(DSN) as db:
            db.execute('CREATE TEMP TABLE inbox (tenant_id text, project_id text, delivery_id text, body_hash text, body bytea, received_at double precision, source text)')
            db.execute("INSERT INTO inbox VALUES ('t','p','legacy','hash',%s,0,'gitlab_native')",(b'legacy',))
            db.execute('SET LOCAL search_path=pg_temp')
            db.execute(up)
            row=db.execute('SELECT migrated_legacy,parked_at IS NOT NULL,body FROM gitlab_native_inbox').fetchone()
            self.assertEqual((row[0],row[1],bytes(row[2])),(True,True,b'legacy'))
            db.execute("INSERT INTO gitlab_native_inbox (tenant_id,project_id,delivery_id,body_hash,body) VALUES ('t','p','new','hash',%s)",(b'new',))
            with self.assertRaises(psycopg.Error):
                with db.transaction(): db.execute(down)
            self.assertEqual(db.execute('SELECT count(*) FROM gitlab_native_inbox').fetchone()[0],2)
            db.execute("DELETE FROM gitlab_native_inbox WHERE delivery_id='new'")
            db.execute(down)
            self.assertEqual(db.execute('SELECT count(*) FROM inbox').fetchone()[0],1)

    def test_merged_missing_time_is_read_back_and_applied_once(self):
        self.event['object_attributes'].update(action='merge',state='merged',merged_at=None,merge_commit_sha='a'*40)
        self.assertEqual(self.post()[0],200)
        class API:
            def __init__(self,*args): pass
            def merge_request(self,project,mr): return {'iid':7,'project_id':42,'merged_at':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'merge_commit_sha':'a'*40}
            def merge_request_commits(self,project,mr): return []
        with patch.dict(os.environ,{'REGISTRY_GITLAB_READBACK':'enabled','REGISTRY_GITLAB_READBACK_ORIGIN':'https://gitlab.example','REGISTRY_GITLAB_READBACK_TOKEN':'fixture'}), patch('infrastructure.gitlab.readback.GitLabReadback',API):
            replay_native(DSN,self.tenant,self.project,processor(DSN))
            inbox.replay_pending(DSN,self.tenant,self.project,processor(DSN))
        with psycopg.connect(DSN) as db:
            n=db.execute("select count(*) from merge_request_events where tenant_id=%s and project_id=%s and gitlab_project_id='42' and mr_id='7' and state='merged'",(self.tenant,self.project)).fetchone()[0]
        self.assertEqual(n,1)
