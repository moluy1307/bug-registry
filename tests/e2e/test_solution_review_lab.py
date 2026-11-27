import base64, hashlib, json, os, pathlib, threading, unittest, urllib.error, urllib.request, uuid
import psycopg
from psycopg.conninfo import make_conninfo
from registry import Registry
from standalone_gui_lab import make_server

DSN=os.environ.get('REGISTRY_DATABASE_URL')

@unittest.skipUnless(DSN,'isolated PostgreSQL lab required')
class SolutionReviewTest(unittest.TestCase):
    def setUp(self):
        self.schema='review_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db: db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(self.schema)))
        self.dsn=make_conninfo(DSN,options='-c search_path='+self.schema+',public')
        with psycopg.connect(self.dsn) as db:
            db.execute(pathlib.Path('migrations/033_solution_gate.up.sql').read_text().split('ALTER TABLE archon_runs')[0])
            for name in ('047_goclaw_callback_inbox_lab','057_goclaw_solution_draft_lab','060_solution_review_lab'):
                db.execute(pathlib.Path('migrations/'+name+'.up.sql').read_text())
        self.project=uuid.uuid4().hex; self.reg=Registry(self.dsn,'reviewlab',self.project)
        self.bug=self.reg.occurrence('graylog',uuid.uuid4().hex,'sig')['bug_id']
        self.delivery=str(uuid.uuid4()); self.solution='Guard the timer result before calling catch.'; self.digest=hashlib.sha256(self.solution.encode()).hexdigest()
        with self.reg.connect() as db:
            db.execute('''INSERT INTO goclaw_callback_inbox_lab(tenant_id,project_id,delivery_id,call_id,agent_id,claimed_bug_id,body_sha256,callback_status,evidence,state)
              VALUES(%s,%s,%s,%s,%s,%s,%s,'done','{}','matched')''',('reviewlab',self.project,self.delivery,str(uuid.uuid4()),str(uuid.uuid4()),self.bug,'a'*64))
            db.execute("INSERT INTO goclaw_solution_draft_lab(tenant_id,project_id,delivery_id,solution,solution_sha256,state,revision) VALUES(%s,%s,%s,%s,%s,'proposed',1)",('reviewlab',self.project,self.delivery,self.solution,self.digest))
            db.execute("INSERT INTO solution_gate_current VALUES(%s,%s,%s,1,%s,'proposed',1)",('reviewlab',self.project,self.bug,self.digest))
        self.server=make_server(self.dsn,'reviewlab',self.project,'viewer','viewer-password-16-bytes',0,operator=('reviewer','operator-password-16-bytes'))
        threading.Thread(target=self.server.serve_forever,daemon=True).start();self.url='http://127.0.0.1:'+str(self.server.server_port)

    def tearDown(self):
        self.server.shutdown();self.server.server_close()
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(self.schema)))

    def request(self,path,login='reviewer:operator-password-16-bytes',body=None,origin=True):
        h={'Authorization':'Basic '+base64.b64encode(login.encode()).decode()}
        if body is not None:
            h['Content-Type']='application/json'
            if origin:h['Origin']=self.url
        req=urllib.request.Request(self.url+path,headers=h,data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req,timeout=5) as response:return response.status,json.load(response)
        except urllib.error.HTTPError as error:return error.code,json.load(error)

    def test_review_exact_proposal_with_operator_audit(self):
        path='/standalone/api/bugs/'+str(self.bug)
        code,snapshot=self.request(path+'/snapshot'); self.assertEqual(code,200)
        self.assertEqual(snapshot['solution_proposal']['solution'],self.solution)
        body={'revision':1,'solution_sha256':self.digest,'decision':'verified','reason':'Reviewed in lab'}
        self.assertEqual(self.request(path+'/solution-review',login='viewer:viewer-password-16-bytes',body=body)[0],403)
        self.assertEqual(self.request(path+'/solution-review',body=body,origin=False)[0],403)
        self.assertEqual(self.request(path+'/solution-review',body={**body,'revision':2})[0],409)
        self.assertEqual(self.request(path+'/solution-review',body=body)[0],200)
        self.assertEqual(self.request(path+'/solution-review',body=body)[0],409)
        with self.reg.connect() as db:
            row=db.execute('SELECT action,actor,evidence FROM solution_gate_events WHERE tenant_id=%s AND project_id=%s',('reviewlab',self.project)).fetchone()
            self.assertEqual((row['action'],row['actor']),('verified','reviewer'))
            self.assertEqual(row['evidence']['summary'],'Reviewed in lab')

    def test_rejection_cannot_later_be_verified(self):
        path='/standalone/api/bugs/'+str(self.bug)+'/solution-review'
        body={'revision':1,'solution_sha256':self.digest,'decision':'rejected','reason':'Needs reproduction'}
        self.assertEqual(self.request(path,body=body)[0],200)
        self.assertEqual(self.request(path,body={**body,'decision':'verified'})[0],409)

    def test_conflicting_draft_does_not_starve_another_bug(self):
        from api.goclaw_proposal import process_pending
        other=self.reg.occurrence('graylog',uuid.uuid4().hex,'other-sig')['bug_id']
        def pending(bug, solution):
            delivery=str(uuid.uuid4()); digest=hashlib.sha256(solution.encode()).hexdigest()
            with self.reg.connect() as db:
                db.execute('''INSERT INTO goclaw_callback_inbox_lab(tenant_id,project_id,delivery_id,call_id,agent_id,claimed_bug_id,body_sha256,callback_status,evidence,state)
                  VALUES(%s,%s,%s,%s,%s,%s,%s,'done','{}','matched')''',('reviewlab',self.project,delivery,str(uuid.uuid4()),str(uuid.uuid4()),bug,'b'*64))
                db.execute('''INSERT INTO goclaw_solution_draft_lab(tenant_id,project_id,delivery_id,solution,solution_sha256)
                  VALUES(%s,%s,%s,%s,%s)''',('reviewlab',self.project,delivery,solution,digest))
            return delivery
        conflict=pending(self.bug,'A different proposal awaiting review')
        eligible=pending(other,'Investigate a different bug')
        self.assertEqual(process_pending(self.reg,limit=1),1)
        with self.reg.connect() as db:
            states=db.execute('''SELECT delivery_id,state FROM goclaw_solution_draft_lab
              WHERE tenant_id=%s AND project_id=%s AND delivery_id IN (%s,%s)''',
              ('reviewlab',self.project,conflict,eligible)).fetchall()
        states={str(row['delivery_id']):row['state'] for row in states}
        self.assertEqual(states,{conflict:'pending',eligible:'proposed'})

    def test_superseded_draft_does_not_starve_canonical_bug(self):
        from api.goclaw_proposal import process_pending
        old=self.reg.occurrence('graylog',uuid.uuid4().hex,'old-sig')['bug_id']
        active=self.reg.occurrence('graylog',uuid.uuid4().hex,'active-sig')['bug_id']
        def pending(bug, solution):
            delivery=str(uuid.uuid4()); digest=hashlib.sha256(solution.encode()).hexdigest()
            with self.reg.connect() as db:
                db.execute('''INSERT INTO goclaw_callback_inbox_lab(tenant_id,project_id,delivery_id,call_id,agent_id,claimed_bug_id,body_sha256,callback_status,evidence,state)
                  VALUES(%s,%s,%s,%s,%s,%s,%s,'done','{}','matched')''',('reviewlab',self.project,delivery,str(uuid.uuid4()),str(uuid.uuid4()),bug,'b'*64))
                db.execute('''INSERT INTO goclaw_solution_draft_lab(tenant_id,project_id,delivery_id,solution,solution_sha256)
                  VALUES(%s,%s,%s,%s,%s)''',('reviewlab',self.project,delivery,solution,digest))
            return delivery
        obsolete=pending(old,'An old proposal')
        eligible=pending(active,'A valid proposal')
        with self.reg.connect() as db:
            db.execute('UPDATE bugs SET superseded_by=%s WHERE tenant_id=%s AND project_id=%s AND id=%s',
                       (self.bug,'reviewlab',self.project,old))
        self.assertEqual(process_pending(self.reg,limit=1),1)
        with self.reg.connect() as db:
            rows=db.execute('''SELECT delivery_id,state FROM goclaw_solution_draft_lab
              WHERE tenant_id=%s AND project_id=%s AND delivery_id IN (%s,%s)''',
              ('reviewlab',self.project,obsolete,eligible)).fetchall()
        self.assertEqual({str(row['delivery_id']):row['state'] for row in rows},
                         {obsolete:'pending',eligible:'proposed'})

    def test_rejected_proposal_allows_only_changed_next_revision(self):
        from api.goclaw_proposal import propose_matched
        path='/standalone/api/bugs/'+str(self.bug)+'/solution-review'
        body={'revision':1,'solution_sha256':self.digest,'decision':'rejected','reason':'Needs reproduction'}
        self.assertEqual(self.request(path,body=body)[0],200)
        def draft(content):
            delivery=str(uuid.uuid4()); digest=hashlib.sha256(content.encode()).hexdigest()
            with self.reg.connect() as db:
                db.execute('''INSERT INTO goclaw_callback_inbox_lab(tenant_id,project_id,delivery_id,call_id,agent_id,claimed_bug_id,body_sha256,callback_status,evidence,state)
                  VALUES(%s,%s,%s,%s,%s,%s,%s,'done','{}','matched')''',('reviewlab',self.project,delivery,str(uuid.uuid4()),str(uuid.uuid4()),self.bug,'b'*64))
                db.execute('''INSERT INTO goclaw_solution_draft_lab(tenant_id,project_id,delivery_id,solution,solution_sha256)
                  VALUES(%s,%s,%s,%s,%s)''',('reviewlab',self.project,delivery,content,digest))
            return delivery
        with self.assertRaises(ValueError):propose_matched(self.reg,draft(self.solution))
        self.assertEqual(propose_matched(self.reg,draft('Reproduce the error, then guard the timer result.')),'proposed')
        from api.solution_review import read_proposal
        updated=read_proposal(self.reg,self.bug)
        self.assertEqual((updated['revision'],updated['state']),(2,'proposed'))
        self.assertEqual(self.request(path,body={**body,'decision':'verified'})[0],409)

    def test_production_shaped_store_is_selected_and_reviewed(self):
        from unittest.mock import patch
        with psycopg.connect(self.dsn) as db:
            for name in ('061_goclaw_callback_inbox','063_goclaw_solution_draft'):
                db.execute(pathlib.Path('migrations/'+name+'.up.sql').read_text())
            db.execute('INSERT INTO goclaw_callback_inbox SELECT * FROM goclaw_callback_inbox_lab')
            db.execute('INSERT INTO goclaw_solution_draft SELECT * FROM goclaw_solution_draft_lab')
        path='/standalone/api/bugs/'+str(self.bug)
        with patch.dict(os.environ,{'REGISTRY_GOCLAW_REVIEW_STORE':'production'}):
            code,snapshot=self.request(path+'/snapshot');self.assertEqual(code,200)
            self.assertEqual(snapshot['solution_proposal']['solution'],self.solution)
            body={'revision':1,'solution_sha256':self.digest,'decision':'rejected','reason':'Needs more evidence'}
            self.assertEqual(self.request(path+'/solution-review',body=body)[0],200)
            with self.reg.connect() as db:
                production=db.execute('SELECT state FROM goclaw_solution_draft WHERE delivery_id=%s',(self.delivery,)).fetchone()
                lab=db.execute('SELECT state FROM goclaw_solution_draft_lab WHERE delivery_id=%s',(self.delivery,)).fetchone()
            self.assertEqual((production['state'],lab['state']),('rejected','proposed'))

if __name__=='__main__':unittest.main()
