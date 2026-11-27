import os
import time
import unittest
import uuid
from unittest.mock import patch
from registry import Registry
from api.gitlab_issue_reconcile import IssueReconciler

DSN=os.environ.get('REGISTRY_DATABASE_URL')

@unittest.skipUnless(DSN,'local PostgreSQL required')
class IssueReconcileTest(unittest.TestCase):
    def test_cursor_survives_restart_and_concurrent_worker_does_not_claim(self):
        from threading import Event,Thread
        reg=Registry(DSN,'issue-cursor',uuid.uuid4().hex)
        bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
        with reg.connect() as db:
            for iid in ('1','2','3'): db.execute("insert into gitlab_issue_links values (%s,%s,'42',%s,%s,'opened',1)",(reg.tenant_id,reg.project_id,iid,bug))
        entered,release=Event(),Event()
        class Client:
            project='42'
            def issue(self,p,i):
                entered.set(); release.wait(5)
                return {'iid':int(i),'project_id':42,'state':'closed','updated_at':'2026-01-01T00:00:00Z'}
        client=Client(); first=IssueReconciler(reg,client,limit=1); output=[]
        thread=Thread(target=lambda:output.append(first.run_once()));thread.start()
        self.assertTrue(entered.wait(5))
        self.assertEqual(IssueReconciler(reg,client,limit=1).run_once()['checked'],0)
        release.set();thread.join(5);self.assertFalse(thread.is_alive())
        restarted=IssueReconciler(reg,client,limit=1);self.assertEqual(restarted.run_once()['checked'],1)
        with reg.connect() as db:
            states=db.execute('select issue_iid,state from gitlab_issue_links where tenant_id=%s and project_id=%s order by issue_iid',(reg.tenant_id,reg.project_id)).fetchall()
        self.assertEqual([(r['issue_iid'],r['state']) for r in states],[('1','closed'),('2','closed'),('3','opened')])

    def test_readback_updates_only_scoped_existing_link_and_no_regression(self):
        scope=uuid.uuid4().hex
        reg=Registry(DSN,'issue-lab',scope)
        bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
        other=Registry(DSN,'issue-other',scope)
        other_bug=other.occurrence('graylog_alert',uuid.uuid4().hex,'sig',time.time())['bug_id']
        for store,ident in ((reg,bug),(other,other_bug)):
            with store.connect() as db: db.execute("insert into gitlab_issue_links values (%s,%s,'42','7',%s,'opened',1)",(store.tenant_id,store.project_id,ident))
        class Client:
            project='42'
            def issue(self,p,i): return {'iid':7,'project_id':42,'state':'closed','updated_at':'2026-01-01T00:00:00Z'}
        worker=IssueReconciler(reg,Client())
        self.assertEqual(worker.run_once()['updated'],1)
        with reg.connect() as db: self.assertEqual(db.execute('select state from gitlab_issue_links where tenant_id=%s',(reg.tenant_id,)).fetchone()['state'],'closed')
        with other.connect() as db: self.assertEqual(db.execute('select state from gitlab_issue_links where tenant_id=%s',(other.tenant_id,)).fetchone()['state'],'opened')
        self.assertEqual(worker.run_once()['updated'],0)
        with patch.object(worker.client,'issue',side_effect=TimeoutError): self.assertEqual(worker.run_once()['unanswered'],1)
