import hashlib,hmac,json,os,pathlib,time,unittest,uuid
from email.message import Message
import psycopg
from psycopg.conninfo import make_conninfo
from infrastructure.goclaw.callback import accept,reconcile
from api.goclaw_durable_intent import create_intent,bind_call
from registry import Registry

DSN=os.environ.get('REGISTRY_DATABASE_URL')
@unittest.skipUnless(DSN,'lab database required')
class CallbackTest(unittest.TestCase):
    def test_auth_replay_and_binding(self):
        schema='callback_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:
                db.execute(pathlib.Path('migrations/033_solution_gate.up.sql').read_text().split('ALTER TABLE archon_runs')[0])
                for name in ('046_goclaw_durable_intents','049_issue_dispatch_claim','050_issue_claim_run',
                             '055_dispatch_start_authorization','058_solution_handoff_lab','060_solution_review_lab',
                             '061_goclaw_callback_inbox','063_goclaw_solution_draft','064_archon_gateway_delivery'):
                    db.execute(pathlib.Path('migrations',name+'.up.sql').read_text())
            reg=Registry(dsn,'lab',uuid.uuid4().hex);bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'safe')['bug_id']
            agent,key,call,delivery=(str(uuid.uuid4()) for _ in range(4));secret=b'x'*32
            create_intent(dsn,tenant=reg.tenant_id,project=reg.project_id,bug=bug,agent=agent,key=key,request_hash='a'*64)
            solution='sensitive fixture';body=json.dumps({'delivery_id':delivery,'call_id':call,'agent_id':agent,'status':'done','metadata':{'bug_id':bug},'output':json.dumps({'solution':solution})}).encode()
            stamp=str(int(time.time()));sig=hmac.new(secret,stamp.encode()+b'.'+body,hashlib.sha256).hexdigest()
            headers=Message();headers['X-Webhook-Signature']='t='+stamp+',v1='+sig;headers['X-Webhook-Delivery-Id']=delivery
            self.assertEqual(accept(dsn,reg.tenant_id,reg.project_id,agent,b'y'*32,headers,body)[0],401)
            self.assertEqual(accept(dsn,reg.tenant_id,reg.project_id,agent,secret,headers,body,capture_draft=True)[1]['result'],'pending')
            self.assertEqual(accept(dsn,reg.tenant_id,reg.project_id,agent,secret,headers,body,capture_draft=True)[1]['result'],'duplicate')
            self.assertEqual(reconcile(dsn,reg.tenant_id,reg.project_id),0)
            bind_call(dsn,reg.tenant_id,reg.project_id,key,call)
            self.assertEqual(reconcile(dsn,reg.tenant_id,reg.project_id),1)
            self.assertEqual(reconcile(dsn,reg.tenant_id,reg.project_id),0)
            with psycopg.connect(dsn) as db:
                state,evidence=db.execute('SELECT state,evidence::text FROM goclaw_callback_inbox').fetchone()
                events=db.execute("SELECT state,outcome FROM axis_events WHERE tenant_id=%s AND project_id=%s AND source='goclaw'",(reg.tenant_id,reg.project_id)).fetchall()
            self.assertEqual(state,'matched');self.assertNotIn('sensitive fixture',evidence)
            self.assertEqual(events,[('root_cause_unknown','unverified')])
            from api.goclaw_proposal import propose_matched
            self.assertEqual(propose_matched(reg,delivery,production=True),'proposed')
            from api.solution_review import read_proposal
            from unittest.mock import patch
            with patch.dict(os.environ,{'REGISTRY_GOCLAW_REVIEW_STORE':'production'}):
                proposal=read_proposal(reg,bug)
            self.assertEqual((proposal['state'],proposal['solution']),('proposed',solution))
            # Complete the same production-store path through a reviewed
            # proposal, an audited issue association and one-shot handoff.
            from api.solution_review import review
            from api.issue_dispatch_claim import claim,authorize_start
            from api.archon_gateway import consume
            from security import Principal
            class Reader:
                def issue(self,*args):return {'project_id':42,'iid':7,'state':'opened'}
            with reg.connect() as db:
                db.execute("INSERT INTO gitlab_issue_links VALUES (%s,%s,'42','7',%s,'opened',%s)",(reg.tenant_id,reg.project_id,bug,time.time()))
                db.execute("INSERT INTO gitlab_issue_link_audit (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,actor,evidence) VALUES (%s,%s,'42','7',%s,'reviewer','fixture')",(reg.tenant_id,reg.project_id,bug))
            flags={'REGISTRY_GOCLAW_REVIEW_STORE':'production','REGISTRY_SOLUTION_GATE':'required',
                   'REGISTRY_SOLUTION_HANDOFF':'enabled','REGISTRY_SOLUTION_GATEWAY':'enabled'}
            with patch.dict(os.environ,flags):
                run=str(uuid.uuid4());reader=Reader()
                self.assertEqual(claim(reg,'42','7',run,issue_reader=reader,require_readback=True)['reason'],'verified_solution_unavailable')
                self.assertEqual(review(reg,bug,proposal['revision'],proposal['solution_sha256'],'verified',
                                        'Reviewed evidence',Principal(reg.tenant_id,reg.project_id,'reviewer')),'verified')
                claim_id=claim(reg,'42','7',run,issue_reader=reader,require_readback=True)['claim_id']
                self.assertEqual(authorize_start(reg,claim_id,run,reader)['action'],'start')
                with reg.connect() as db:
                    db.execute("UPDATE gitlab_issue_links SET state='closed' WHERE tenant_id=%s AND project_id=%s AND bug_id=%s",(reg.tenant_id,reg.project_id,bug))
                self.assertIsNone(consume(reg,claim_id,run))
                with reg.connect() as db:
                    db.execute("UPDATE gitlab_issue_links SET state='opened' WHERE tenant_id=%s AND project_id=%s AND bug_id=%s",(reg.tenant_id,reg.project_id,bug))
                other=reg.occurrence('graylog_alert',uuid.uuid4().hex,'other')['bug_id']
                with reg.connect() as db:
                    db.execute('UPDATE bugs SET superseded_by=%s WHERE tenant_id=%s AND project_id=%s AND id=%s',
                               (other,reg.tenant_id,reg.project_id,bug))
                self.assertIsNone(consume(reg,claim_id,run))
                with reg.connect() as db:
                    db.execute('UPDATE bugs SET superseded_by=NULL WHERE tenant_id=%s AND project_id=%s AND id=%s',
                               (reg.tenant_id,reg.project_id,bug))
                self.assertEqual(consume(reg,claim_id,run),solution)
                self.assertIsNone(consume(reg,claim_id,run))
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))
