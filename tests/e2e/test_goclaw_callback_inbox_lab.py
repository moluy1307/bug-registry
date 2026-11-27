"""Local PostgreSQL + HTTP: early callbacks stay untrusted until intent binding."""
import importlib.util
import unittest
if importlib.util.find_spec('api.goclaw_callback_inbox_lab') is None:
    raise unittest.SkipTest('optional local lab module unavailable')
import hashlib,hmac,json,os,pathlib,threading,time,unittest,urllib.request,urllib.error,uuid
from concurrent.futures import ThreadPoolExecutor
import psycopg
from unittest.mock import patch
from psycopg.conninfo import make_conninfo
from registry import Registry
from api.goclaw_durable_intent import create_intent,bind_call
from api.goclaw_callback_inbox_lab import make_server,reconcile

DSN=os.environ.get('REGISTRY_DATABASE_URL')

@unittest.skipUnless(DSN,'local PostgreSQL required')
class InboxTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema='inbox_test_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:
            db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(cls.schema)))
        cls.dsn=make_conninfo(DSN,options='-c search_path='+cls.schema+',public')
        with psycopg.connect(cls.dsn) as db:
            db.execute(pathlib.Path('migrations/033_solution_gate.up.sql').read_text().split('ALTER TABLE archon_runs')[0])
            for migration in ('046_goclaw_durable_intents.up.sql','047_goclaw_callback_inbox_lab.up.sql','057_goclaw_solution_draft_lab.up.sql'):
                db.execute(pathlib.Path('migrations',migration).read_text())

    @classmethod
    def tearDownClass(cls):
        with psycopg.connect(DSN,autocommit=True) as db:
            db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(cls.schema)))

    def setUp(self):
        self.project=uuid.uuid4().hex;self.agent=str(uuid.uuid4());self.key=str(uuid.uuid4());self.call=str(uuid.uuid4());self.delivery=str(uuid.uuid4())
        self.bug=str(Registry(DSN,'lab-inbox',self.project).occurrence('graylog_alert',uuid.uuid4().hex,'sig',100)['bug_id'])
        create_intent(self.dsn,tenant='lab-inbox',project=self.project,bug=self.bug,agent=self.agent,key=self.key,request_hash='a'*64)
        self.server=make_server(self.dsn,'lab-inbox',self.project,self.agent,b'lab-secret')
        threading.Thread(target=self.server.serve_forever,daemon=True).start()
        self.addCleanup(self.server.server_close);self.addCleanup(self.server.shutdown)
        self.url='http://127.0.0.1:%s/callback'%self.server.server_port

    def post(self,*,delivery=None,bug=None,key=b'lab-secret',output='secret fixture'):
        delivery=delivery or self.delivery
        body=json.dumps({'delivery_id':delivery,'call_id':self.call,'agent_id':self.agent,'status':'done',
            'metadata':{'bug_id':bug or self.bug},'output':output},separators=(',',':')).encode()
        stamp=str(int(time.time()));sig=hmac.new(key,stamp.encode()+b'.'+body,hashlib.sha256).hexdigest()
        request=urllib.request.Request(self.url,data=body,method='POST',headers={'X-Webhook-Delivery-Id':delivery,'X-Webhook-Signature':'t='+stamp+',v1='+sig})
        try:
            with urllib.request.urlopen(request,timeout=8) as res:return res.status,json.load(res)
        except urllib.error.HTTPError as err:return err.code,json.load(err)

    def test_early_callback_persists_then_binds_without_trusting_output(self):
        self.assertEqual(self.post()[1]['result'],'pending')
        self.assertEqual(self.post()[1]['result'],'duplicate')
        self.assertEqual(reconcile(self.dsn,'lab-inbox',self.project),0)
        bind_call(self.dsn,'lab-inbox',self.project,self.key,self.call)
        self.assertEqual(reconcile(self.dsn,'lab-inbox',self.project),1)
        self.assertEqual(reconcile(self.dsn,'lab-inbox',self.project),0)
        with psycopg.connect(self.dsn) as db:
            row=db.execute('select state,evidence::text from goclaw_callback_inbox_lab where project_id=%s',(self.project,)).fetchone()
            self.assertEqual(row[0],'matched');self.assertNotIn('secret fixture',row[1])

    def test_wrong_signature_and_delivery_conflicts(self):
        self.assertEqual(self.post(key=b'bad')[0],401)
        self.assertEqual(self.post(bug=42)[0],400)
        self.assertEqual(self.post()[0],200)
        self.assertEqual(self.post(output='changed')[0],409)
        self.assertEqual(self.post(delivery=str(uuid.uuid4()))[0],409)

    def test_callback_after_binding_and_reconciliation_survive_receiver_restart(self):
        bind_call(self.dsn,'lab-inbox',self.project,self.key,self.call)
        self.assertEqual(self.post()[1]['result'],'pending')
        self.server.shutdown();self.server.server_close()
        self.assertEqual(reconcile(self.dsn,'lab-inbox',self.project),1)
        self.assertEqual(reconcile(self.dsn,'other',self.project),0)

    def test_wrong_bug_is_quarantined_after_binding(self):
        self.assertEqual(self.post(bug=str(uuid.uuid4()))[0],200)
        bind_call(self.dsn,'lab-inbox',self.project,self.key,self.call)
        self.assertEqual(reconcile(self.dsn,'lab-inbox',self.project),1)
        with psycopg.connect(self.dsn) as db:self.assertEqual(db.execute('select state from goclaw_callback_inbox_lab where project_id=%s',(self.project,)).fetchone()[0],'rejected')

    def test_concurrent_retries_have_one_winner(self):
        with ThreadPoolExecutor(max_workers=4) as pool:results=list(pool.map(lambda _:self.post(),range(4)))
        self.assertTrue(all(code==200 for code,_ in results))
        self.assertEqual(sum(data['result']=='pending' for _,data in results),1)

    def test_structured_draft_requires_matching_callback_and_is_not_verified(self):
        from api.goclaw_proposal import propose_matched
        solution='Lab proposal: guard the undefined value.'
        with patch.dict(os.environ,{'REGISTRY_GOC_LAB_CAPTURE_DRAFT':'enabled'}):
            self.assertEqual(self.post(output=json.dumps({'solution':solution}))[0],200)
        registry=Registry(self.dsn,'lab-inbox',self.project)
        with self.assertRaises(ValueError):propose_matched(registry,self.delivery)
        bind_call(self.dsn,'lab-inbox',self.project,self.key,self.call)
        self.assertEqual(reconcile(self.dsn,'lab-inbox',self.project),1)
        self.assertEqual(propose_matched(registry,self.delivery),'proposed')
        self.assertEqual(propose_matched(registry,self.delivery),'proposed')
        with registry.connect() as db:
            row=db.execute('SELECT state,solution_sha256 FROM solution_gate_current WHERE tenant_id=%s AND project_id=%s AND bug_id=%s',('lab-inbox',self.project,self.bug)).fetchone()
            self.assertEqual(row['state'],'proposed');self.assertEqual(row['solution_sha256'],hashlib.sha256(solution.encode()).hexdigest())
