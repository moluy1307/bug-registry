import importlib.util
import unittest
if importlib.util.find_spec('api.archon_gateway_lab') is None:
    raise unittest.SkipTest('optional local lab module unavailable')
import hashlib,os,pathlib,time,unittest,uuid
from unittest.mock import patch
import psycopg
from psycopg.conninfo import make_conninfo
from registry import Registry
from api.issue_dispatch_claim import claim,authorize_start

DSN=os.environ.get('REGISTRY_DATABASE_URL')

@unittest.skipUnless(DSN,'lab database required')
@patch.dict(os.environ, {'REGISTRY_GOCLAW_REVIEW_STORE':'lab', 'REGISTRY_MIGRATION_PROFILE':'all'})
class HandoffTest(unittest.TestCase):
    def test_verified_exact_solution_and_one_shot(self):
        schema='handoff_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:
                db.execute(pathlib.Path('migrations/033_solution_gate.up.sql').read_text().split('ALTER TABLE archon_runs')[0])
                for name in ('047_goclaw_callback_inbox_lab','049_issue_dispatch_claim','050_issue_claim_run','055_dispatch_start_authorization','057_goclaw_solution_draft_lab','058_solution_handoff_lab','059_archon_gateway_lab'):
                    db.execute(pathlib.Path('migrations',name+'.up.sql').read_text())
            reg=Registry(dsn,'handoff-lab',uuid.uuid4().hex);scope=(reg.tenant_id,reg.project_id)
            bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'fixture',time.time())['bug_id']
            delivery,call,agent=(uuid.uuid4() for _ in range(3));solution='reviewed lab solution';digest=hashlib.sha256(solution.encode()).hexdigest()
            with reg.connect() as db:
                db.execute("INSERT INTO gitlab_issue_links VALUES (%s,%s,'42','7',%s,'opened',%s)",(*scope,bug,time.time()))
                db.execute("INSERT INTO gitlab_issue_link_audit (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,actor,evidence) VALUES (%s,%s,'42','7',%s,'lab','fixture')",(*scope,bug))
                db.execute("INSERT INTO goclaw_callback_inbox_lab (tenant_id,project_id,delivery_id,call_id,agent_id,claimed_bug_id,body_sha256,callback_status,evidence,state) VALUES (%s,%s,%s,%s,%s,%s,%s,'done','{}','matched')",(*scope,delivery,call,agent,bug,'a'*64))
                db.execute("INSERT INTO goclaw_solution_draft_lab (tenant_id,project_id,delivery_id,solution,solution_sha256,state,revision) VALUES (%s,%s,%s,%s,%s,'proposed',1)",(*scope,delivery,solution,digest))
                db.execute("INSERT INTO solution_gate_current VALUES (%s,%s,%s,1,%s,'proposed',%s)",(*scope,bug,digest,time.time()))
            class Reader:
                def issue(self,*args):return {'project_id':42,'iid':7,'state':'opened'}
            reader=Reader(); run=str(uuid.uuid4())
            with patch.dict(os.environ,{'REGISTRY_SOLUTION_GATE':'required','REGISTRY_SOLUTION_HANDOFF_LAB':'enabled'}):
                self.assertEqual(claim(reg,'42','7',run,issue_reader=reader,require_readback=True)['reason'],'verified_solution_unavailable')
                with reg.connect() as db:db.execute("UPDATE solution_gate_current SET state='verified' WHERE tenant_id=%s AND project_id=%s AND bug_id=%s",(*scope,bug))
                ident=claim(reg,'42','7',run,issue_reader=reader,require_readback=True)['claim_id']
                with reg.connect() as db:db.execute("UPDATE solution_gate_current SET state='proposed' WHERE tenant_id=%s AND project_id=%s AND bug_id=%s",(*scope,bug))
                self.assertEqual(authorize_start(reg,ident,run,reader)['reason'],'verified_solution_changed')
                with reg.connect() as db:
                    db.execute("UPDATE solution_gate_current SET state='verified' WHERE tenant_id=%s AND project_id=%s AND bug_id=%s",(*scope,bug))
                    db.execute("UPDATE goclaw_solution_draft_lab SET solution='tampered' WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s",(*scope,delivery))
                self.assertEqual(authorize_start(reg,ident,run,reader)['reason'],'verified_solution_changed')
                with reg.connect() as db:db.execute('UPDATE goclaw_solution_draft_lab SET solution=%s WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s',(solution,*scope,delivery))
                with patch.dict(os.environ,{'REGISTRY_SOLUTION_GATEWAY_LAB':'enabled'}):
                    result=authorize_start(reg,ident,run,reader)
                self.assertNotIn('solution',result)
                from api.archon_gateway_lab import consume
                with reg.connect() as db:db.execute("UPDATE solution_gate_current SET state='proposed' WHERE tenant_id=%s AND project_id=%s AND bug_id=%s",(*scope,bug))
                self.assertIsNone(consume(reg,ident,run))
                with reg.connect() as db:db.execute("UPDATE solution_gate_current SET state='verified' WHERE tenant_id=%s AND project_id=%s AND bug_id=%s",(*scope,bug))
                self.assertEqual(consume(reg,ident,run),solution)
                self.assertIsNone(consume(reg,ident,run))
                self.assertEqual(result['action'],'start')
                self.assertEqual(authorize_start(reg,ident,run,reader)['action'],'hold')
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))
