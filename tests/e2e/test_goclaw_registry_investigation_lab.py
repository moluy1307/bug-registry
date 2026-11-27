import os,pathlib,time,unittest,uuid
from concurrent.futures import ThreadPoolExecutor
import psycopg
from psycopg.conninfo import make_conninfo
from api.goclaw_investigation import investigate_once
from api.goclaw_recovery import SubmissionUncertain
from registry import Registry

DSN=os.environ.get('REGISTRY_DATABASE_URL')

@unittest.skipUnless(DSN,'lab PostgreSQL required')
class InvestigationTest(unittest.TestCase):
    def test_graylog_url_and_stack_are_bounded_and_sanitized(self):
        import json
        from api.display_evidence import safe_stack_locations,graylog_link
        from api.goclaw_investigation import build_request
        locations=safe_stack_locations(['/home/customer/secrets/handler.go','C:\\private\\timer.js','bad.js?token=secret','/a/handler.go'])
        self.assertEqual(locations,['handler.go','timer.js'])
        link=graylog_link('https://graylog.example','graylog_1','event-7')
        data=json.loads(build_request(str(uuid.uuid4()),'https://callback.example/callback',title='safe error',
                           graylog_index='graylog_1',graylog_id='event-7',graylog_url=link,stack_locations=locations))
        self.assertIn(link,data['input']);self.assertIn('handler.go',data['input'])
        self.assertNotIn('/home/customer',data['input']);self.assertNotIn('token=secret',data['input'])
    def test_concurrent_and_uncertain_submissions_fail_closed(self):
        schema='investigate_lab_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:
                for m in ('046_goclaw_durable_intents','048_goclaw_submit_claim_lab','056_goclaw_investigation_queue_lab'):db.execute(pathlib.Path('migrations',m+'.up.sql').read_text())
            reg=Registry(dsn,'lab',uuid.uuid4().hex); agent=str(uuid.uuid4())
            bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'fixture',time.time())['bug_id']
            class Client:
                calls=0
                def start(self,key,body):
                    self.calls+=1;time.sleep(.1);return {'status':'queued','call_id':str(uuid.uuid4())}
            client=Client()
            def submit(_):
                try:return investigate_once(reg,bug,agent,str(uuid.uuid4()),'https://lab.invalid/callback',client=client,evidence={'title':'sanitized lab error'})
                except SubmissionUncertain:return 'held'
            with ThreadPoolExecutor(max_workers=2) as pool:out=list(pool.map(submit,range(2)))
            self.assertEqual(out.count('held'),1);self.assertEqual(client.calls,1)
            bug2=reg.occurrence('graylog_alert',uuid.uuid4().hex,'other',time.time())['bug_id'];key=str(uuid.uuid4())
            class Failed:
                def start(self,*args):raise TimeoutError()
            for _ in range(2):
                with self.assertRaises(SubmissionUncertain):investigate_once(reg,bug2,agent,key,'https://lab.invalid/callback',client=Failed(),evidence={'title':'sanitized lab error'})
            from api.goclaw_investigation_worker import run_one
            occurrence=reg.occurrence('graylog_alert',uuid.uuid4().hex,'third',time.time());bug3=occurrence['bug_id']
            with reg.connect() as db:
                db.execute('INSERT INTO goclaw_investigation_queue_lab (tenant_id,project_id,bug_id,request_id) VALUES (%s,%s,%s,%s)',(reg.tenant_id,reg.project_id,bug3,uuid.uuid4()))
                db.execute('INSERT INTO alert_display_evidence (tenant_id,project_id,occurrence_id,title,observed_at) VALUES (%s,%s,%s,%s,%s)',(reg.tenant_id,reg.project_id,occurrence['occurrence_id'],'safe fixture',time.time()))
            self.assertEqual(run_one(reg,agent,'https://lab.invalid/callback',Failed()),'uncertain')
            self.assertIsNone(run_one(reg,agent,'https://lab.invalid/callback',Failed()))
            # A possible duplicate is evidence for review, not permission to
            # silently drop the new bug's read-only investigation.
            fourth=reg.occurrence('graylog_alert',uuid.uuid4().hex,'fourth',time.time())
            with reg.connect() as db:
                db.execute('INSERT INTO goclaw_investigation_queue_lab (tenant_id,project_id,bug_id,request_id) VALUES (%s,%s,%s,%s)',(reg.tenant_id,reg.project_id,fourth['bug_id'],uuid.uuid4()))
                db.execute('INSERT INTO alert_display_evidence (tenant_id,project_id,occurrence_id,title,observed_at) VALUES (%s,%s,%s,%s,%s)',(reg.tenant_id,reg.project_id,fourth['occurrence_id'],'possible duplicate',time.time()))
                db.execute('INSERT INTO candidates (tenant_id,project_id,occurrence_id,bug_id,score,reason) VALUES (%s,%s,%s,%s,%s,%s)',(reg.tenant_id,reg.project_id,fourth['occurrence_id'],bug,0.8,'unconfirmed'))
            self.assertEqual(run_one(reg,agent,'https://lab.invalid/callback',client),'submitted')
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))
