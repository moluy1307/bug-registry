import os,time,unittest,uuid
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from registry import Registry

DSN=os.environ.get('REGISTRY_DATABASE_URL')

class SolutionHandoffGuardTest(unittest.TestCase):
    def test_required_or_invalid_policy_cannot_start_or_consume_claim(self):
        from unittest.mock import patch
        from api.issue_dispatch_claim import claim, authorize_start
        # These calls must stop before opening a database or invoking GitLab.
        for policy in ('required', 'misconfigured'):
            with self.subTest(policy=policy), patch.dict(os.environ, {'REGISTRY_SOLUTION_GATE': policy}):
                expected = {'action': 'unknown', 'reason': 'solution_handoff_unavailable'}
                self.assertEqual(claim(None, '42', '7', str(uuid.uuid4())), expected)
                self.assertEqual(authorize_start(None, str(uuid.uuid4()), str(uuid.uuid4()), None), expected)

@unittest.skipUnless(DSN,'lab PostgreSQL required')
@patch.dict(os.environ, {'REGISTRY_GOCLAW_REVIEW_STORE':'lab', 'REGISTRY_MIGRATION_PROFILE':'all'})
class DispatchClaimTest(unittest.TestCase):
    def test_one_shot_authorization_fresh_readback(self):
        import pathlib,psycopg
        from psycopg.conninfo import make_conninfo
        from api.issue_dispatch_claim import claim,authorize_start
        schema='claim_auth_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:
                for migration in ('049_issue_dispatch_claim','050_issue_claim_run','055_dispatch_start_authorization'):
                    db.execute(pathlib.Path('migrations/'+migration+'.up.sql').read_text())
            reg=Registry(dsn,'claim-auth',uuid.uuid4().hex)
            bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
            with reg.connect() as db:
                db.execute("insert into gitlab_issue_links values (%s,%s,'42','7',%s,'opened',%s)",(reg.tenant_id,reg.project_id,bug,time.time()))
                db.execute("insert into gitlab_issue_link_audit (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,actor,evidence) values (%s,%s,'42','7',%s,'test','verified')",(reg.tenant_id,reg.project_id,bug))
            delivery=str(uuid.uuid4()); ident=claim(reg,'42','7',delivery)['claim_id']
            class Reader:
                state='closed'
                def issue(self,*args):
                    if self.state=='unavailable':raise TimeoutError()
                    return {'project_id':42,'iid':7,'state':self.state}
            reader=Reader()
            self.assertEqual(authorize_start(reg,ident,delivery,reader)['action'],'hold')
            reader.state='unavailable'
            self.assertEqual(authorize_start(reg,ident,delivery,reader)['action'],'unknown')
            reader.state='opened'
            with ThreadPoolExecutor(max_workers=2) as pool:
                actions=list(pool.map(lambda _:authorize_start(reg,ident,delivery,reader)['action'],range(2)))
            self.assertCountEqual(actions,['start','hold'])
            self.assertEqual(authorize_start(reg,ident,delivery,reader)['action'],'hold')
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))
    def test_required_readback_fails_closed_before_claim(self):
        import pathlib,psycopg
        from psycopg.conninfo import make_conninfo
        from api.issue_dispatch_claim import claim
        schema='claim_fresh_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:db.execute(pathlib.Path('migrations/049_issue_dispatch_claim.up.sql').read_text())
            reg=Registry(dsn,'claim-fresh',uuid.uuid4().hex)
            bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
            with reg.connect() as db:
                db.execute("insert into gitlab_issue_links values (%s,%s,'42','7',%s,'opened',%s)",(reg.tenant_id,reg.project_id,bug,time.time()))
                db.execute("insert into gitlab_issue_link_audit (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,actor,evidence) values (%s,%s,'42','7',%s,'test','verified')",(reg.tenant_id,reg.project_id,bug))
            class Reader:
                result={'project_id':42,'iid':7,'state':'closed'}
                def issue(self,*args):return self.result
            reader=Reader()
            self.assertEqual(claim(reg,'42','7',str(uuid.uuid4()),issue_reader=None,require_readback=True)['action'],'unknown')
            self.assertEqual(claim(reg,'42','7',str(uuid.uuid4()),issue_reader=reader,require_readback=True)['reason'],'issue_not_open')
            reader.result={'project_id':42,'iid':8,'state':'opened'}
            self.assertEqual(claim(reg,'42','7',str(uuid.uuid4()),issue_reader=reader,require_readback=True)['action'],'unknown')
            reader.result={'project_id':42,'iid':7,'state':'opened'}
            self.assertEqual(claim(reg,'42','7',str(uuid.uuid4()),issue_reader=reader,require_readback=True)['action'],'start')
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))
    def test_mr_updates_wait_for_issue_evidence_lock(self):
        import threading
        from registry import lock_issue_evidence_scope
        reg=Registry(DSN,'claim-mr-lock',uuid.uuid4().hex)
        started=threading.Event()
        def write():
            started.set()
            return reg.merge_request_event('42','7','opened',time.time())
        with reg.connect() as db, ThreadPoolExecutor(max_workers=1) as pool:
            lock_issue_evidence_scope(db,reg.tenant_id,reg.project_id)
            pending=pool.submit(write);self.assertTrue(started.wait(2));time.sleep(1.5)
            blocked=not pending.done();db.commit();pending.result(timeout=10)
            self.assertTrue(blocked,'MR event bypassed issue evidence lock')
    def test_closed_issue_must_not_start(self):
        import pathlib,psycopg
        from psycopg.conninfo import make_conninfo
        from api.issue_dispatch_claim import claim
        schema='claim_closed_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:db.execute(pathlib.Path('migrations/049_issue_dispatch_claim.up.sql').read_text())
            reg=Registry(dsn,'claim-closed',uuid.uuid4().hex)
            bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
            with reg.connect() as db:
                db.execute("insert into gitlab_issue_links values (%s,%s,'42','7',%s,'closed',%s)",(reg.tenant_id,reg.project_id,bug,time.time()))
                db.execute("insert into gitlab_issue_link_audit (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,actor,evidence) values (%s,%s,'42','7',%s,'test','verified')",(reg.tenant_id,reg.project_id,bug))
            self.assertNotEqual(claim(reg,'42','7',str(uuid.uuid4()))['action'],'start')
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))
    def test_gitlab_adapter_waits_for_issue_evidence_lock(self):
        import threading
        import adapter_gitlab
        from registry import lock_issue_evidence_scope
        reg=Registry(DSN,'claim-lock',uuid.uuid4().hex)
        bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
        event={'bug_refs':[str(bug)],'gitlab_project_id':'42','issue_iid':'7','state':'opened','event_time':time.time()}
        started=threading.Event()
        def write():
            started.set()
            return adapter_gitlab._apply_issue(reg,event)
        with reg.connect() as db, ThreadPoolExecutor(max_workers=1) as pool:
            lock_issue_evidence_scope(db,reg.tenant_id,reg.project_id)
            pending=pool.submit(write);self.assertTrue(started.wait(2));time.sleep(1.5)
            blocked=not pending.done();db.commit()
            self.assertEqual(pending.result(timeout=5),'applied')
            self.assertTrue(blocked,'adapter bypassed the issue evidence lock')
    def test_claim_refuses_issue_with_conflicting_unaudited_link(self):
        import pathlib,psycopg
        from psycopg.conninfo import make_conninfo
        from api.issue_dispatch_claim import claim
        schema='claim_ambiguous_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:db.execute(pathlib.Path('migrations/049_issue_dispatch_claim.up.sql').read_text())
            reg=Registry(dsn,'claim-ambiguous',uuid.uuid4().hex)
            bugs=[reg.occurrence('graylog_alert',uuid.uuid4().hex,str(i),time.time())['bug_id'] for i in range(2)]
            with reg.connect() as db:
                for bug in bugs:db.execute("insert into gitlab_issue_links values (%s,%s,'42','7',%s,'opened',%s)",(reg.tenant_id,reg.project_id,bug,time.time()))
                db.execute("insert into gitlab_issue_link_audit (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,actor,evidence) values (%s,%s,'42','7',%s,'test','verified')",(reg.tenant_id,reg.project_id,bugs[0]))
            result=claim(reg,'42','7',str(uuid.uuid4()))
            self.assertEqual(result['action'],'unknown')
            with reg.connect() as db:self.assertEqual(db.execute('select count(*) as n from issue_dispatch_claims').fetchone()['n'],0)
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))
    def test_run_id_cannot_be_reused_for_another_bug(self):
        import pathlib,psycopg
        from psycopg.conninfo import make_conninfo
        from api.issue_dispatch_claim import claim
        schema='claim_run_unique_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:
                for name in ('049_issue_dispatch_claim.up.sql','050_issue_claim_run.up.sql','052_issue_claim_run_unique.up.sql'):db.execute(pathlib.Path('migrations',name).read_text())
            reg=Registry(dsn,'claim-unique',uuid.uuid4().hex)
            bugs=[reg.occurrence('graylog_alert',uuid.uuid4().hex,str(i),time.time())['bug_id'] for i in range(2)]
            with reg.connect() as db:
                for i,bug in enumerate(bugs,1):
                    db.execute("insert into gitlab_issue_links values (%s,%s,'42',%s,%s,'opened',%s)",(reg.tenant_id,reg.project_id,str(i),bug,time.time()))
                    db.execute("insert into gitlab_issue_link_audit (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,actor,evidence) values (%s,%s,'42',%s,%s,'test','verified')",(reg.tenant_id,reg.project_id,str(i),bug))
            run=str(uuid.uuid4())
            with ThreadPoolExecutor(max_workers=2) as pool:
                decisions=list(pool.map(lambda iid:claim(reg,'42',iid,run)['action'],('1','2')))
            self.assertEqual(sorted(decisions),['start','unknown'])
            with reg.connect() as db:
                self.assertEqual(db.execute('select count(*) as n from issue_dispatch_claims').fetchone()['n'],1)
                self.assertEqual(db.execute('select count(*) as n from archon_runs where tenant_id=%s and project_id=%s and dispatch_key like %s',(reg.tenant_id,reg.project_id,'issue-claim:%')).fetchone()['n'],1)
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))

    def test_one_claim_per_bug_and_unknown_for_unlinked_issue(self):
        import pathlib,psycopg
        from psycopg.conninfo import make_conninfo
        from api.issue_dispatch_claim import claim
        schema='claim_test_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:db.execute(pathlib.Path('migrations/049_issue_dispatch_claim.up.sql').read_text())
            reg=Registry(dsn,'claim-test',uuid.uuid4().hex)
            bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
            with reg.connect() as db:db.execute("insert into gitlab_issue_links values (%s,%s,'42','7',%s,'opened',%s)",(reg.tenant_id,reg.project_id,bug,time.time()))
            self.assertEqual(claim(reg,'42','7',str(uuid.uuid4()))['action'],'unknown')
            with reg.connect() as db:db.execute("insert into gitlab_issue_link_audit (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,actor,evidence) values (%s,%s,'42','7',%s,'operator','verified')",(reg.tenant_id,reg.project_id,bug))
            reg.merge_request_event('42','9','opened',time.time())
            reg.link_merge_request(bug,'42','9','operator','verified lab')
            self.assertEqual(claim(reg,'42','7',str(uuid.uuid4()))['reason'],'merge_request_open')
            reg.unlink_merge_request(bug,'42','9','operator','test cleanup')
            self.assertEqual(claim(reg,'42','8',str(uuid.uuid4()))['action'],'unknown')
            deliveries=[str(uuid.uuid4()) for _ in range(4)]
            with ThreadPoolExecutor(max_workers=4) as pool:
                results=list(pool.map(lambda i:claim(reg,'42','7',i),deliveries))
            self.assertEqual([x['action'] for x in results].count('start'),1)
            self.assertEqual([x['action'] for x in results].count('hold'),3)
            self.assertEqual(claim(reg,'42','7',deliveries[0])['action'],'hold')
            with reg.connect() as db:self.assertEqual(db.execute('select count(*) as n from issue_dispatch_claims').fetchone()['n'],1)
            import json,hashlib,hmac
            from unittest.mock import patch
            from server import make_server
            from tests.support import serve,http
            env={'REGISTRY_ISSUE_DISPATCH_CLAIM_ENABLED':'enabled','REGISTRY_ISSUE_DISPATCH_CLAIM_SECRET':'claim-only-secret',
                 'REGISTRY_ISSUE_DISPATCH_CLAIM_TENANT':reg.tenant_id,'REGISTRY_ISSUE_DISPATCH_CLAIM_PROJECT':reg.project_id,
                 'REGISTRY_ISSUE_DISPATCH_CLAIM_GITLAB_PROJECT':'42'}
            body=json.dumps({'project_id':'42','issue_iid':'7','delivery_id':str(uuid.uuid4())}).encode();stamp=str(int(time.time()))
            sig=hmac.new(env['REGISTRY_ISSUE_DISPATCH_CLAIM_SECRET'].encode(),stamp.encode()+b'.'+body,hashlib.sha256).hexdigest()
            with patch.dict(os.environ,env):
                base,stop=serve(make_server(dsn,port=0))
                try:
                    url=base+'/v1/integrations/issue-dispatch-claim'
                    self.assertEqual(http(url,body,{'X-Timestamp':stamp,'X-Signature':'bad'},'POST')[0],401)
                    status,data=http(url,body,{'X-Timestamp':stamp,'X-Signature':sig},'POST')
                    self.assertEqual(status,200);self.assertEqual(data['action'],'hold')
                    with patch.dict(os.environ,{'REGISTRY_ISSUE_DISPATCH_READBACK':'enabled','REGISTRY_GITLAB_READBACK':'disabled'}):
                        self.assertEqual(http(url,body,{'X-Timestamp':stamp,'X-Signature':sig},'POST')[0],503)
                finally:stop()
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))
