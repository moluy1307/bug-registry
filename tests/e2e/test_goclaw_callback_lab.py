"""GoClaw callback contract; receiver records evidence and never verifies solution."""
import importlib.util
import unittest
if importlib.util.find_spec('api.goclaw_callback_lab') is None:
    raise unittest.SkipTest('optional local lab module unavailable')
import hashlib
import hmac
import json
import os
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from registry import Registry
from api.goclaw_callback_lab import make_callback_server

DSN=os.environ.get('REGISTRY_DATABASE_URL')

@unittest.skipUnless(DSN,'isolated PostgreSQL required')
class CallbackTest(unittest.TestCase):
    def setUp(self):
        self.project=uuid.uuid4().hex
        self.store=Registry(DSN,'lab',self.project)
        self.bug=self.store.occurrence('graylog','fixture','sig')['bug_id']
        self.agent=str(uuid.uuid4()); self.call=str(uuid.uuid4()); self.delivery=str(uuid.uuid4())
        self.intents={self.call:{'bug_id':self.bug,'agent_id':self.agent,'solution_sha256':'a'*64,'revision':1}}
        self.server=make_callback_server(DSN,'lab',self.project,'lab-verifier',self.agent,b'fixture-secret',port=0,intents=self.intents)
        threading.Thread(target=self.server.serve_forever,daemon=True).start()
        self.addCleanup(self.server.server_close); self.addCleanup(self.server.shutdown)
        self.url='http://127.0.0.1:%s/callback' % self.server.server_port

    def body(self,**changes):
        data={'call_id':self.call,'delivery_id':self.delivery,'agent_id':self.agent,'status':'done',
              'output':'untrusted arbitrary AI answer', 'metadata':{'bug_id':self.bug,'solution_sha256':'a'*64,'revision':1}, 'error':''}
        data.update(changes)
        return json.dumps(data,separators=(',',':')).encode()

    def post(self, body, *, key=b'fixture-secret', delivery=None):
        stamp=str(int(time.time())); sig=hmac.new(key,stamp.encode()+b'.'+body,hashlib.sha256).hexdigest()
        req=urllib.request.Request(self.url,data=body,method='POST',headers={'Content-Type':'application/json',
            'X-Webhook-Delivery-Id':delivery or self.delivery,'X-Webhook-Signature':'t='+stamp+',v1='+sig})
        try:
            with urllib.request.urlopen(req,timeout=4) as response: return response.status,json.load(response)
        except urllib.error.HTTPError as error: return error.code,json.load(error)

    def test_authenticated_receipt_idempotent_never_verifies(self):
        body=self.body(); self.assertEqual(self.post(body)[0],200); self.assertEqual(self.post(body)[1]['result'],'duplicate')
        with self.store.connect() as db:
            row=db.execute('SELECT actor,status FROM goclaw_callback_receipts WHERE tenant_id=%s AND project_id=%s',('lab',self.project)).fetchone()
            self.assertEqual((row['actor'],row['status']),('lab-verifier','done'))
            self.assertEqual(db.execute('SELECT count(*) AS n FROM solution_gate_current WHERE tenant_id=%s AND project_id=%s',('lab',self.project)).fetchone()['n'],0)
        self.assertEqual(self.post(self.body(output='changed'))[0],409)

    def test_forged_scope_agent_and_delivery_are_denied(self):
        self.assertEqual(self.post(self.body(),key=b'wrong')[0],401)
        self.assertEqual(self.post(self.body(agent_id=str(uuid.uuid4())))[0],403)
        self.assertEqual(self.post(self.body(),delivery=str(uuid.uuid4()))[0],400)
        other=Registry(DSN,'other',uuid.uuid4().hex).occurrence('graylog','fixture','sig')['bug_id']
        self.assertEqual(self.post(self.body(metadata={'bug_id':other,'solution_sha256':'a'*64,'revision':1}))[0],403)

    def test_signed_callback_must_match_preexisting_server_intent(self):
        other=self.store.occurrence('graylog','other-fixture','other-sig')['bug_id']
        self.assertEqual(self.post(self.body(call_id=str(uuid.uuid4())))[0],403)
        self.assertEqual(self.post(self.body(metadata={'bug_id':other,'solution_sha256':'a'*64,'revision':1}))[0],403)
        self.assertEqual(self.post(self.body(metadata={'bug_id':self.bug,'solution_sha256':'b'*64,'revision':1}))[0],403)
        self.assertEqual(self.post(self.body(metadata={'bug_id':self.bug,'solution_sha256':'a'*64,'revision':2}))[0],403)
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) AS n FROM goclaw_callback_receipts WHERE tenant_id=%s AND project_id=%s',('lab',self.project)).fetchone()['n'],0)
            self.assertEqual(db.execute('SELECT count(*) AS n FROM gitlab_issue_links WHERE tenant_id=%s AND project_id=%s',('lab',self.project)).fetchone()['n'],0)

    def test_same_call_cannot_be_replayed_with_a_new_delivery(self):
        self.assertEqual(self.post(self.body())[0],200)
        delivery=str(uuid.uuid4())
        self.assertEqual(self.post(self.body(delivery_id=delivery),delivery=delivery)[0],409)
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) AS n FROM goclaw_callback_receipts WHERE tenant_id=%s AND project_id=%s',('lab',self.project)).fetchone()['n'],1)

    def test_concurrent_distinct_deliveries_for_call_have_one_winner(self):
        deliveries=[str(uuid.uuid4()) for _ in range(4)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            codes=list(pool.map(lambda delivery:self.post(self.body(delivery_id=delivery),delivery=delivery)[0],deliveries))
        self.assertEqual(sorted(codes),[200,409,409,409])
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) AS n FROM goclaw_callback_receipts WHERE tenant_id=%s AND project_id=%s',('lab',self.project)).fetchone()['n'],1)

    def test_failure_is_recorded_without_raw_output(self):
        self.assertEqual(self.post(self.body(status='failed',error='sensitive fixture',output='secret fixture'))[0],200)
        with self.store.connect() as db:
            row=db.execute('SELECT status,evidence::text FROM goclaw_callback_receipts WHERE tenant_id=%s AND project_id=%s',('lab',self.project)).fetchone()
        self.assertEqual(row['status'],'failed'); self.assertNotIn('secret',row['evidence'])

    def test_concurrent_retries_and_signed_malformed_output(self):
        body=self.body()
        with ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda _:self.post(body),range(8)))
        self.assertTrue(all(code==200 for code,_ in results))
        self.assertEqual(sum(result['result']=='recorded' for _,result in results),1)
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) AS n FROM goclaw_callback_receipts WHERE tenant_id=%s AND project_id=%s',('lab',self.project)).fetchone()['n'],1)
