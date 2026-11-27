"""OCR reconciler persistence and expiry on disposable PostgreSQL."""
import os
import time
import unittest
import uuid
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from registry import Registry
from status_message.snapshot import read_snapshot
from api.ocr_sync import OCRSync

DSN = os.environ.get('REGISTRY_DATABASE_URL')

@unittest.skipUnless(DSN,'isolated PostgreSQL required')
class OCRSyncTest(unittest.TestCase):
    def setUp(self):
        self.store=Registry(DSN,'ocr-lab',uuid.uuid4().hex)
        self.bug=self.store.occurrence('graylog','event','sig')['bug_id']
        self.store.merge_request_event('17','7','opened',time.time())
        self.store.link_merge_request(self.bug,'17','7','fixture','test')
        self.now=time.time()
        class Client:
            project_id=17; author_id=42; fresh_for=30
            def reconcile(inner,mr):
                return {'state':'completed','head_sha':'a'*40,'status_id':88,'source':'gitlab_commit_status'}
        self.client=Client()

    def test_persist_and_expire_evidence(self):
        sync=OCRSync(self.store,self.client,clock=lambda:self.now)
        self.assertEqual(sync.run_once(),1)
        result=read_snapshot(self.store,self.bug)['ocr']
        self.assertEqual((result['state'],result['head_sha'],result['source']),('completed','a'*40,'gitlab_commit_status'))
        self.assertEqual(read_snapshot(self.store,self.bug)['updated_at'],result['observed_at'])
        with self.store.connect() as db:
            db.execute('UPDATE ocr_review_status SET fresh_until=%s WHERE tenant_id=%s AND project_id=%s',
                       (time.time()-1,self.store.tenant_id,self.store.project_id))
        result=read_snapshot(self.store,self.bug)['ocr']
        self.assertEqual(result['state'],'unknown')
        self.assertIsNotNone(result['stale_since'])

    def test_future_observation_does_not_assert_completed(self):
        OCRSync(self.store,self.client,clock=lambda:self.now+600).run_once()
        result=read_snapshot(self.store,self.bug)['ocr']
        self.assertEqual(result['state'],'unknown')
        self.assertIsNotNone(result['stale_since'])

    def test_failed_check_invalidates_previous_status(self):
        sync=OCRSync(self.store,self.client,clock=lambda:self.now)
        sync.run_once()
        self.client.reconcile=lambda mr:{'state':'unknown'}
        self.now+=1
        sync.run_once()
        result=read_snapshot(self.store,self.bug)['ocr']
        self.assertEqual(result['state'],'unknown')
        self.assertIsNotNone(result['stale_since'])

    def test_unexpected_client_error_invalidates_previous_status(self):
        sync=OCRSync(self.store,self.client,clock=lambda:self.now)
        sync.run_once()
        def fail(mr): raise OSError('fixture outage')
        self.client.reconcile=fail
        self.now+=1
        sync.run_once()
        self.assertEqual(read_snapshot(self.store,self.bug)['ocr']['state'],'unknown')

    def test_scope_is_pinned_to_configured_gitlab_project(self):
        self.client.project_id=18
        self.assertEqual(OCRSync(self.store,self.client,clock=lambda:self.now).run_once(),0)
        self.assertIsNone(read_snapshot(self.store,self.bug)['ocr'])

    def test_job_invokes_opt_in_sync_and_updates_metrics(self):
        from api.jobs import Jobs
        sync=OCRSync(self.store,self.client,clock=lambda:self.now)
        jobs=Jobs(DSN,self.store.tenant_id,self.store.project_id,env={},ocr=sync)
        self.assertEqual(jobs.run_once()['ocr_reconcile'],'ok')
        self.assertEqual(read_snapshot(self.store,self.bug)['ocr']['state'],'completed')
        self.assertIn('registry_job_runs_total{job="ocr_reconcile",outcome="ok"} 1',jobs.metrics())

    def test_job_configuration_is_disabled_by_default_and_fails_closed(self):
        from api.jobs import ocr_from_env
        self.assertIsNone(ocr_from_env({}))
        with self.assertRaises(ValueError):
            ocr_from_env({'REGISTRY_OCR_RECONCILE':'enabled'})
        with self.assertRaises(ValueError) as failure:
            ocr_from_env({'REGISTRY_OCR_RECONCILE':'enabled','REGISTRY_OCR_GITLAB_PROJECT_ID':'secret-accidentally-set',
                          'REGISTRY_OCR_GITLAB_AUTHOR_ID':'42'})
        self.assertNotIn('secret-accidentally-set', str(failure.exception))

    def test_malformed_completed_evidence_is_not_persisted_as_success(self):
        self.client.reconcile=lambda mr:{'state':'completed','head_sha':'bad','status_id':None}
        OCRSync(self.store,self.client,clock=lambda:self.now).run_once()
        self.assertEqual(read_snapshot(self.store,self.bug)['ocr']['state'],'unknown')

    def test_real_http_stub_to_postgres_to_snapshot(self):
        from api.ocr_reconciler import OCRReconciler
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.headers.get('PRIVATE-TOKEN') != 'fixture': self.send_error(401); return
                if '/merge_requests/7' in self.path:
                    data={'sha':'a'*40}
                elif '/statuses?' in self.path:
                    data=[{'id':88,'name':'ocr-review','sha':'a'*40,'status':'success','author':{'id':42}}]
                else: self.send_error(404); return
                raw=json.dumps(data).encode(); self.send_response(200); self.send_header('X-Next-Page','')
                self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
            def log_message(self,*args): pass
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close); self.addCleanup(server.shutdown)
        client=OCRReconciler('http://127.0.0.1:%s' % server.server_port,'fixture',17,42,enabled=True)
        OCRSync(self.store,client).run_once()
        result=read_snapshot(self.store,self.bug)['ocr']
        self.assertEqual((result['state'],result['head_sha'],result['mr_id']),('completed','a'*40,'7'))
        server.shutdown()
        OCRSync(self.store,client).run_once()
        self.assertEqual(read_snapshot(self.store,self.bug)['ocr']['state'],'unknown')

    def test_bounded_batches_do_not_starve_later_mrs(self):
        for iid in ('8','9','10','11','12'):
            self.store.merge_request_event('17',iid,'opened',time.time())
            self.store.link_merge_request(self.bug,'17',iid,'fixture','test')
        calls=[]
        def record(mr):
            calls.append(mr)
            return {'state':'completed','head_sha':'a'*40,'status_id':88,'source':'gitlab_commit_status'}
        self.client.reconcile=record
        sync=OCRSync(self.store,self.client,clock=lambda:self.now,max_mrs=5)
        sync.run_once(); sync.run_once()
        self.assertEqual(set(calls),{7,8,9,10,11,12})
