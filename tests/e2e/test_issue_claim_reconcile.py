import os,pathlib,time,unittest,uuid
from unittest.mock import patch
import psycopg
from psycopg.conninfo import make_conninfo
from registry import Registry

DSN=os.environ.get('REGISTRY_DATABASE_URL')
@unittest.skipUnless(DSN,'local PostgreSQL required')
@patch.dict(os.environ, {'REGISTRY_GOCLAW_REVIEW_STORE':'lab', 'REGISTRY_MIGRATION_PROFILE':'all'})
class ClaimReconcileTest(unittest.TestCase):
    @unittest.skipUnless(os.environ.get('BRC_ARCHON_LAB_RUN_ID'),'isolated real Archon lab run required')
    def test_reconcile_existing_real_archon_lab_run(self):
        import json,urllib.request
        from api.issue_dispatch_claim import claim,reconcile
        run=os.environ['BRC_ARCHON_LAB_RUN_ID'];uuid.UUID(run)
        schema='claim_real_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:
                for name in ('049_issue_dispatch_claim.up.sql','050_issue_claim_run.up.sql','053_issue_claim_release_audit.up.sql'):db.execute(pathlib.Path('migrations',name).read_text())
            reg=Registry(dsn,'claim-real',uuid.uuid4().hex);bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
            with reg.connect() as db:
                db.execute("insert into gitlab_issue_links values (%s,%s,'42','7',%s,'opened',%s)",(reg.tenant_id,reg.project_id,bug,time.time()))
                db.execute("insert into gitlab_issue_link_audit (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,actor,evidence) values (%s,%s,'42','7',%s,'lab','verified fixture')",(reg.tenant_id,reg.project_id,bug))
            result=claim(reg,'42','7',run);self.assertEqual(result['action'],'start')
            class LabReader:
                def find(self,ident):
                    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    with opener.open('http://127.0.0.1:56993/api/workflows/runs/'+ident,timeout=3) as response:data=json.load(response)['run']
                    return {'run_id':data['id'],'status':{'pending':'queued','running':'running','completed':'done','failed':'failed'}[data['status']]}
            self.assertEqual(reconcile(reg,result['claim_id'],LabReader()),'done')
            self.assertEqual(claim(reg,'42','7',str(uuid.uuid4()))['action'],'hold')
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))

    def test_unknown_and_matching_run_evidence_never_start_again(self):
        from api.issue_dispatch_claim import claim,reconcile
        schema='claim_reconcile_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:
                for name in ('049_issue_dispatch_claim.up.sql','050_issue_claim_run.up.sql'):db.execute(pathlib.Path('migrations',name).read_text())
            reg=Registry(dsn,'claim-reconcile',uuid.uuid4().hex);bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
            with reg.connect() as db:
                db.execute("insert into gitlab_issue_links values (%s,%s,'42','7',%s,'opened',%s)",(reg.tenant_id,reg.project_id,bug,time.time()))
                db.execute("insert into gitlab_issue_link_audit (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,actor,evidence) values (%s,%s,'42','7',%s,'operator','verified')",(reg.tenant_id,reg.project_id,bug))
            run=str(uuid.uuid4());result=claim(reg,'42','7',run)
            self.assertEqual(result['action'],'start')
            with reg.connect() as db:
                row=db.execute('select state,run_id from archon_runs where tenant_id=%s and project_id=%s and bug_id=%s',(reg.tenant_id,reg.project_id,bug)).fetchone()
                self.assertEqual((row['state'],row['run_id']),('start_unknown',run))
            class Client:
                result=None
                def find(self,ident):return self.result
            client=Client();self.assertEqual(reconcile(reg,result['claim_id'],client),'unknown')
            client.result={'run_id':str(uuid.uuid4()),'status':'running'}
            self.assertEqual(reconcile(reg,result['claim_id'],client),'unknown')
            client.result={'run_id':run,'status':'running'}
            self.assertEqual(reconcile(reg,result['claim_id'],client),'running')
            self.assertEqual(claim(reg,'42','7',str(uuid.uuid4()))['action'],'hold')
            client.result={'run_id':run,'status':'done'}
            self.assertEqual(reconcile(reg,result['claim_id'],client),'done')
            with reg.connect() as db:self.assertEqual(db.execute('select state from archon_runs where tenant_id=%s and project_id=%s and bug_id=%s',(reg.tenant_id,reg.project_id,bug)).fetchone()['state'],'done')
            self.assertEqual(claim(reg,'42','7',str(uuid.uuid4()))['action'],'hold')
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))

    def test_worker_syncs_observed_runs_without_releasing_claim(self):
        from api.issue_dispatch_claim import claim,sync_observed_runs
        from adapter_archon import _record
        schema='claim_sync_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:
                for name in ('049_issue_dispatch_claim.up.sql','050_issue_claim_run.up.sql'):db.execute(pathlib.Path('migrations',name).read_text())
            reg=Registry(dsn,'claim-sync',uuid.uuid4().hex);bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
            with reg.connect() as db:
                db.execute("insert into gitlab_issue_links values (%s,%s,'42','7',%s,'opened',%s)",(reg.tenant_id,reg.project_id,bug,time.time()))
                db.execute("insert into gitlab_issue_link_audit (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,actor,evidence) values (%s,%s,'42','7',%s,'lab','fixture')",(reg.tenant_id,reg.project_id,bug))
            run=str(uuid.uuid4());result=claim(reg,'42','7',run)
            with reg.connect() as db:_record(reg,db,'issue-claim:'+result['claim_id'],bug,'done',time.time()+1,0,run_id=run,reconciled=True)
            self.assertEqual(sync_observed_runs(reg),1)
            with reg.connect() as db:self.assertEqual(db.execute('select run_state from issue_dispatch_claims where claim_id=%s',(result['claim_id'],)).fetchone()['run_state'],'done')
            self.assertEqual(claim(reg,'42','7',str(uuid.uuid4()))['action'],'hold')
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))

    def test_failed_claim_requires_scoped_operator_and_matching_observation(self):
        from api.issue_dispatch_claim import claim,reconcile,release_failed
        from security import Principal
        schema='claim_release_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:
                for name in ('049_issue_dispatch_claim.up.sql','050_issue_claim_run.up.sql','052_issue_claim_run_unique.up.sql','053_issue_claim_release_audit.up.sql'):db.execute(pathlib.Path('migrations',name).read_text())
            reg=Registry(dsn,'claim-release',uuid.uuid4().hex);bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
            with reg.connect() as db:
                db.execute("insert into gitlab_issue_links values (%s,%s,'42','7',%s,'opened',%s)",(reg.tenant_id,reg.project_id,bug,time.time()))
                db.execute("insert into gitlab_issue_link_audit (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,actor,evidence) values (%s,%s,'42','7',%s,'lab','fixture')",(reg.tenant_id,reg.project_id,bug))
            run=str(uuid.uuid4());result=claim(reg,'42','7',run);actor=Principal(reg.tenant_id,reg.project_id,'operator')
            channel='channel-'+reg.project_id;reg.bind_channel(channel);reg.bind_message('alert',channel,'root',bug,time.time())
            with self.assertRaises(ValueError):release_failed(reg,result['claim_id'],actor,'reviewed')
            with self.assertRaises(ValueError):release_failed(reg,result['claim_id'],Principal('other',reg.project_id,'operator'),'reviewed')
            class Client:
                def find(self,ident):return {'run_id':ident,'status':'failed'}
            self.assertEqual(reconcile(reg,result['claim_id'],Client()),'failed')
            with reg.connect() as db:db.execute('update archon_runs set reconciled_at=%s where tenant_id=%s and project_id=%s and bug_id=%s',(time.time()-301,reg.tenant_id,reg.project_id,bug))
            with self.assertRaises(ValueError):release_failed(reg,result['claim_id'],actor,'stale result')
            self.assertEqual(reconcile(reg,result['claim_id'],Client()),'failed')
            import json
            from unittest.mock import patch
            from membership import ALLOW,DENY
            from server import make_server
            from tests.support import serve,http
            class Verifier:
                def verify(self,request):return actor
            class Member:
                def member_with_proof(self,*args):return ALLOW
            class Authority:
                verdict=DENY
                def can_release_claim(self,*args):return self.verdict
            authority=Authority()
            with patch.dict(os.environ,{'REGISTRY_OPERATOR_CLAIM_RELEASE':'enabled'}):
                base,stop=serve(make_server(dsn,verifier=Verifier(),membership=Member(),claim_permission=authority))
                try:
                    url=base+'/v1/tenants/'+reg.tenant_id+'/projects/'+reg.project_id+'/channels/'+channel+'/bugs/'+str(bug)+'/claims/'+result['claim_id']+'/release'
                    body=json.dumps({'reason':'run failed; retry approved'}).encode()
                    self.assertEqual(http(url,body,{},'POST')[0],404)
                    authority.verdict=ALLOW;self.assertEqual(http(url,body,{},'POST')[0],200)
                finally:stop()
            with reg.connect() as db:
                self.assertEqual(db.execute('select count(*) as n from issue_claim_release_audit').fetchone()['n'],1)
            self.assertEqual(claim(reg,'42','7',str(uuid.uuid4()))['action'],'start')
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))
