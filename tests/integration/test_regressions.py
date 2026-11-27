import time, unittest, uuid
from registry import Registry
from security import Principal
from tests.integration.test_registry import DSN
from deploy_link import StubCompare

class RegressionTests(unittest.TestCase):
    def setUp(self):
        self.r=Registry(DSN,'t',uuid.uuid4().hex); self.now=time.time(); self.p=Principal('t',self.r.project_id,'actor')
    def test_unrelated_deployment_does_not_suppress(self):
        a=self.r.occurrence('s','a','sig',self.now-1000); b=self.r.occurrence('s','b','sig',self.now-900)
        self.r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same'},self.p)
        self.r.axis(a['bug_id'],'code_change','closed_unmerged','git',self.now-800,1,{'commit':'fix','gitlab_project_id':'g'})
        self.r.record_deployment('g','prod','d1','v','other','deployed',self.now-700,'success')
        self.assertEqual(self.r.deployments(a['bug_id']),[])
        self.assertTrue(self.r.should_run_ai(b['occurrence_id'])[0])
    def test_arrival_surfaces_candidate_without_merging(self):
        a=self.r.occurrence('graylog','a','sig',self.now-1000)
        self.r.axis(a['bug_id'],'verification','verified_fixed','human',self.now-500,1,{})
        b=self.r.occurrence('s','b','sig',self.now-100)
        self.assertTrue(b['candidates'][0]['candidate_regression'])
        self.assertEqual(self.r.get(a['bug_id'])['occurrences'],1)
    def test_ambiguous_and_later_verification_are_not_overwritten(self):
        for delta in (-30,30):
            r=Registry(DSN,'t',uuid.uuid4().hex); p=Principal('t',r.project_id,'actor')
            a=r.occurrence('s','a','sig',self.now-1000); r.axis(a['bug_id'],'verification','verified_fixed','human',self.now-500,1,{})
            b=r.occurrence('s','b','sig',self.now-500+delta)
            r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same'},p)
            self.assertEqual(r.axes(a['bug_id'])[0]['state'],'verified_fixed')
        r=Registry(DSN,'t',uuid.uuid4().hex); p=Principal('t',r.project_id,'actor')
        a=r.occurrence('s','a','sig',self.now-2000); r.axis(a['bug_id'],'verification','verified_fixed','human',self.now-1000,1,{})
        b=r.occurrence('s','b','sig',self.now-600); r.axis(a['bug_id'],'verification','verified_fixed','human',self.now-500,2,{})
        r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same'},p)
        self.assertEqual(r.axes(a['bug_id'])[0]['state'],'verified_fixed')
    def test_reject_superseded_candidate(self):
        a=self.r.occurrence('s','a','sig'); b=self.r.occurrence('s','b','sig'); c=self.r.occurrence('s','c','sig')
        self.r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same'},self.p)
        self.r.decide(c['occurrence_id'],b['bug_id'],'reject',{'reason':'different'},self.p)

    def test_unconfirmed_and_closed_unmerged_do_not_suppress(self):
        a=self.r.occurrence('s','a','sig'); b=self.r.occurrence('s','b','sig')
        self.r.axis(a['bug_id'],'code_change','open','git',1,1,{})
        self.assertTrue(self.r.should_run_ai(b['occurrence_id'])[0])
        self.r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same'},self.p)
        self.r.axis(a['bug_id'],'code_change','closed_unmerged','git',2,2,{})
        self.assertTrue(self.r.should_run_ai(b['occurrence_id'])[0])

    def test_deployment_only_suppresses_for_occurrence_environment(self):
        a=self.r.occurrence('s','a','sig',self.now-1000,environment='prod')
        b=self.r.occurrence('s','b','sig',self.now-900,environment='prod')
        self.r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same'},self.p)
        r=Registry(DSN,'t',self.r.project_id,StubCompare({'fix':['base']}),'stub')
        r.axis(a['bug_id'],'code_change','merged','git',self.now-800,1,{'commit':'fix','gitlab_project_id':'g'})
        r.record_deployment('g','staging','d1','v','fix','deployed',self.now-700,'success')
        self.assertTrue(r.should_run_ai(b['occurrence_id'])[0])
        r.record_deployment('g','prod','d2','v','fix','deployed',self.now-700,'success')
        self.assertFalse(r.should_run_ai(b['occurrence_id'])[0])
        r.record_deployment('g','prod','d3','v0','base','deployed',self.now-600,'success')
        self.assertTrue(r.should_run_ai(b['occurrence_id'])[0])
