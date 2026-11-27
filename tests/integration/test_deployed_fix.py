import time, threading, unittest, uuid
import psycopg
from psycopg.types.json import Jsonb
import containment
from registry import Registry
from security import Principal
from deploy_link import StubCompare
from tests.integration.test_registry import DSN
from tests.support import WINDOW

# release-2 descends from fix, which descends from base. hotfix branches from base and lacks fix.
HISTORY={'release-2':['fix'],'fix':['base'],'hotfix':['base']}
FIX={'commit':'fix','gitlab_project_id':'g'}

class DeployedFixTests(unittest.TestCase):
    def test_new_occurrence_after_deploy_containing_fix_is_regression(self):
        r=Registry(DSN,'t',uuid.uuid4().hex,StubCompare({'release':['fix']}),'stub')
        a=r.occurrence('s','a','sig',time.time()-2000)
        r.axis(a['bug_id'],'code_change','merged','gitlab',time.time()-1900,1,FIX)
        r.record_deployment('g','test','d1','v1','release','deployed',time.time()-1800,'success')
        b=r.occurrence('s','b','sig',environment='test')
        r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same cause'},Principal('t',r.project_id,'actor'))
        self.assertIn(('verification','suspected_regression'),[(x['axis'],x['state']) for x in r.axes(a['bug_id'])])

class AncestryCase(unittest.TestCase):
    """One confirmed duplicate (self.dup) of self.bug in prod; the fix is commit 'fix' in project 'g'."""
    def setUp(self):
        self.compare=StubCompare(HISTORY)
        self.r=Registry(DSN,'t',uuid.uuid4().hex,self.compare,'stub'); self.t=time.time(); self.p=Principal('t',self.r.project_id,'actor')
        a=self.r.occurrence('s','a','sig',self.t-2000,'prod'); b=self.r.occurrence('s','b','sig',self.t-1900,'prod')
        self.r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same'},self.p)
        self.bug,self.dup=a['bug_id'],b['occurrence_id']
    def merge(self, registry=None, bug=None):
        (registry or self.r).axis(bug or self.bug,'code_change','merged','gitlab',self.t-1800,1,FIX)
    def row(self, gitlab_project_id='g', environment='prod', bug=None):
        return next(x for x in self.r.deployments(bug or self.bug) if (x['gitlab_project_id'],x['environment'])==(gitlab_project_id,environment))
    def outcome(self):
        later=self.r.occurrence('s','c'+uuid.uuid4().hex,'sig',self.t-1000,'prod')
        return self.row()['state'],self.r.should_run_ai(self.dup),any(c['candidate_regression'] for c in later['candidates'])
    def gauges(self):
        from outbox import Outbox
        return Outbox(DSN,'t',self.r.project_id).gauges()

class DeploymentAncestryTests(AncestryCase):
    def test_equal_commit_without_a_compare_client_does_not_count(self):
        r=Registry(DSN,'t',self.r.project_id)
        self.merge(r); r.record_deployment('g','prod','d1','v1','fix','deployed',self.t-1700,'success')
        self.assertEqual((self.row()['state'],self.row()['reason']),('unknown','current_undetermined'))
        self.assertEqual(self.r.should_run_ai(self.dup),(True,'no confirmed duplicate with active fix'))
    def test_descendant_deploy_containing_fix_counts(self):
        self.merge(); self.r.record_deployment('g','prod','d1','v1','release-2','deployed',self.t-1700,'success')
        self.assertEqual(self.compare.calls,[('fix','release-2')])
        self.assertEqual(self.outcome(),('deployed',(False,'confirmed duplicate with active fix'),True))
        view=self.r.get(self.bug)['deployments']
        self.assertEqual([(x['gitlab_project_id'],x['environment'],x['state'],x['commit']) for x in view],[('g','prod','deployed','release-2')])
        evidence=view[0]['evidence']
        self.assertEqual((evidence['contained_merge_commit'],evidence['check_method'],evidence['containment'],evidence['stale']),('fix','stub','effective',False))
        self.assertIsNotNone(evidence['received_at']); self.assertIsNotNone(evidence['evaluated_at'])
    def test_deploy_that_arrives_before_its_merge_matches_event_order(self):
        in_order=self.outcome_for(merge_first=True)
        self.setUp()
        late_merge=self.outcome_for(merge_first=False)
        self.assertEqual(late_merge,in_order)
        self.assertEqual(in_order,('deployed',(False,'confirmed duplicate with active fix'),True))
    def outcome_for(self, merge_first):
        if merge_first: self.merge()
        self.r.record_deployment('g','prod','d1','v1','release-2','deployed',self.t-1700,'success')
        if not merge_first:
            self.assertEqual(self.r.deployments(self.bug),[])
            self.merge()
        return self.outcome()
    def test_occurrence_recorded_before_late_deploy_evidence_becomes_candidate(self):
        self.merge()
        later=self.r.occurrence('s','early','sig',self.t-1000,'prod')
        self.assertFalse(any(c['candidate_regression'] for c in later['candidates']))
        self.r.record_deployment('g','prod','d1','v1','release-2','deployed',self.t-1700,'success')
        flagged=[x['details']['occurrence_id'] for x in self.r.get(self.bug)['regression_candidates']]
        self.assertIn(later['occurrence_id'],flagged)
        self.r.recheck_deployments(bug_id=self.bug)
        self.assertEqual([x['details']['occurrence_id'] for x in self.r.get(self.bug)['regression_candidates']],flagged)
    def test_unknown_row_becomes_deployed_after_compare_recovers(self):
        self.merge(); self.compare.available=False
        self.r.record_deployment('g','prod','d1','v1','release-2','deployed',self.t-1700,'success')
        self.assertEqual((self.row()['state'],self.row()['containment'],self.row()['reason']),('unknown','undetermined','current_undetermined'))
        self.assertTrue(self.r.should_run_ai(self.dup)[0])
        self.compare.available=True
        self.assertEqual(self.r.recheck_deployments(only_unchecked=True),1)
        self.assertEqual(self.outcome(),('deployed',(False,'confirmed duplicate with active fix'),True))
        self.assertEqual(self.r.recheck_deployments(only_unchecked=True),0)
    def test_never_contained_is_not_deployed_and_lost_fix_is_rolled_back(self):
        self.merge(); self.r.record_deployment('g','prod','d1','v1','hotfix','deployed',self.t-1700,'success')
        self.assertEqual((self.row()['state'],self.row()['containment']),('not_deployed','not_effective'))
        self.assertTrue(self.r.should_run_ai(self.dup)[0])
        self.r.record_deployment('g','prod','d2','v2','release-2','deployed',self.t-1600,'success')
        self.assertFalse(self.r.should_run_ai(self.dup)[0])
        self.r.record_deployment('g','prod','d3','v3','hotfix','deployed',self.t-1500,'success')
        self.assertEqual(self.row()['state'],'rolled_back')
        self.assertTrue(self.r.should_run_ai(self.dup)[0])
        # An occurrence after the rollback is not a regression of a fix that no longer runs there.
        later=self.r.occurrence('s','after-rollback','sig',self.t-1000,'prod')
        self.assertFalse(any(c['candidate_regression'] for c in later['candidates']))
    def test_older_out_of_order_deploy_does_not_change_current(self):
        self.merge()
        self.r.record_deployment('g','prod','d2','v2','release-2','deployed',self.t-1600,'success')
        self.r.record_deployment('g','prod','d1','v1','hotfix','deployed',self.t-1700,'success')
        self.assertEqual((self.row()['state'],self.row()['deployment_id']),('deployed','d2'))
    def test_two_gitlab_projects_in_one_environment_keep_separate_rows(self):
        self.merge()
        self.r.record_deployment('g','prod','d1','v1','release-2','deployed',self.t-1700,'success')
        self.r.record_deployment('other','prod','d1','v9','unrelated','deployed',self.t-1600,'success')
        self.assertEqual([(x['gitlab_project_id'],x['state']) for x in self.r.deployments(self.bug)],[('g','deployed')])
        self.r.axis(self.bug,'code_change','merged','gitlab',self.t-1500,2,{'commit':'fix','gitlab_project_id':'other'})
        rows=self.r.deployments(self.bug)
        # The fix moved to the other project: its deploy came before the new merge time and lacks it.
        self.assertEqual([(x['gitlab_project_id'],x['state']) for x in rows],[('other','not_deployed')])
    def test_deployment_event_validation(self):
        self.r.record_deployment('g','prod','d1','v1','release-2','deployed',self.t-1700,'success')
        self.assertFalse(self.r.record_deployment('g','prod','d1','v1','release-2','deployed',self.t-1700,'success'))
        cases=[
            ('g','prod','d1','v1','hotfix','deployed',self.t-1700,'success'),   # same identity, other content
            ('g','prod','d1','v1','release-2','deployed',self.t-1690,'success'),  # same identity, rewritten time
            ('','prod','d2','v','c','deployed',self.t,'success'),
            ('g','','d2','v','c','deployed',self.t,'success'),
            ('g','prod','d2','v','c','merged',self.t,'success'),
            ('g','prod','d2','v','c','rolled_back',self.t,'success'),  # rolled_back is derived, never an event state
            ('g','prod','d2','v','c','deployed',self.t,'running'),
            ('g','prod','d2','v','c','unknown',self.t,'success'),
            ('g','prod','d2','v','c','unknown',self.t,''),
        ]
        for args in cases:
            with self.subTest(args=args), self.assertRaises(ValueError): self.r.record_deployment(*args)
        with self.assertRaisesRegex(ValueError,'deployment changed'): self.r.record_deployment(*cases[1])
        with self.assertRaisesRegex(ValueError,'event_time_in_future'): self.r.record_deployment('g','prod','d9','v','c','deployed',self.t+3600,'success')
        with self.assertRaises(ValueError): self.r.axis(self.bug,'deployment','deployed','deploy',self.t,1,{'version':'v','commit':'c'},'prod')

class DeploymentStatusTests(AncestryCase):
    """GitLab sends one hook per status change; only success changes what runs."""
    def test_running_then_success_on_one_deployment_ends_deployed(self):
        self.merge()
        self.r.record_deployment('g','prod','101','v1','release-2','unknown',self.t-1700,'running')
        self.assertEqual(self.r.deployments(self.bug),[])
        self.assertTrue(self.r.should_run_ai(self.dup)[0])
        self.assertTrue(self.r.record_deployment('g','prod','101','v1','release-2','deployed',self.t-1690,'success'))
        self.assertEqual((self.row()['state'],self.row()['deployment_id']),('deployed','101'))
        self.assertEqual(self.outcome(),('deployed',(False,'confirmed duplicate with active fix'),True))
        with self.r.connect() as db:
            stored=db.execute('SELECT state,native_status FROM deployments WHERE tenant_id=%s AND project_id=%s ORDER BY event_time',('t',self.r.project_id)).fetchall()
        self.assertEqual([(x['state'],x['native_status']) for x in stored],[('unknown','running'),('deployed','success')])
    def test_running_then_failed_changes_no_current_deployment(self):
        self.merge()
        self.r.record_deployment('g','prod','101','v1','release-2','deployed',self.t-1700,'success')
        before=self.row()
        self.r.record_deployment('g','prod','102','v2','hotfix','unknown',self.t-1600,'running')
        self.r.record_deployment('g','prod','102','v2','hotfix','unknown',self.t-1590,'failed')
        after=self.row()
        self.assertEqual((after['state'],after['deployment_id'],after['contained_windows']),('deployed','101',before['contained_windows']))
    def test_failed_attempt_after_contained_deploy_keeps_suppression_and_regression(self):
        self.merge()
        self.r.record_deployment('g','prod','101','v1','release-2','deployed',self.t-1700,'success')
        self.r.record_deployment('g','prod','102','v2','hotfix','unknown',self.t-1600,'canceled')
        self.assertEqual(self.row()['containment'],'effective')
        self.assertEqual(self.outcome(),('deployed',(False,'confirmed duplicate with active fix'),True))
    def test_numeric_deployment_ids_break_a_tie_in_numeric_order(self):
        self.merge()
        self.r.record_deployment('g','prod','10','v10','release-2','deployed',self.t-1700,'success')
        self.r.record_deployment('g','prod','9','v9','hotfix','deployed',self.t-1700,'success')
        self.assertEqual((self.row()['deployment_id'],self.row()['state']),('10','deployed'))

class PendingRecheckTests(AncestryCase):
    def test_two_bugs_with_one_fix_share_the_answer_of_one_compare_call(self):
        other=self.r.occurrence('s','other','other-sig',self.t-2000,'prod')['bug_id']
        self.merge(); self.merge(bug=other)
        self.r.record_deployment('g','prod','1','v1','release-2','deployed',self.t-1700,'success')
        self.r.record_deployment('g','prod','2','v2','hotfix','deployed',self.t-1600,'success')
        self.assertEqual([self.row(bug=b)['state'] for b in (self.bug,other)],['rolled_back','rolled_back'])
        # One compare per distinct (fix, deployed commit), whatever the number of bugs.
        self.assertEqual(sorted(self.compare.calls),[('fix','hotfix'),('fix','release-2')])
    def test_pending_job_keeps_the_derived_row_and_marks_it(self):
        self.compare.parents['release-3']=['release-2']
        self.merge()
        self.r.record_deployment('g','prod','1','v1','release-2','deployed',self.t-1700,'success')
        before=self.row()
        self.assertEqual((before['state'],before['recheck_pending'],before['unchecked_since']),('deployed',False,None))
        queued=Registry(DSN,'t',self.r.project_id,self.compare,'stub',inline_containment=False)
        queued.record_deployment('g','prod','2','v2','release-3','deployed',self.t-1600,'success')
        kept=self.row()
        same=('state','containment','deployment_id','contained_windows','evaluated_at')
        self.assertEqual({k:kept[k] for k in same},{k:before[k] for k in same})
        self.assertTrue(kept['recheck_pending']); self.assertIsNotNone(kept['unchecked_since'])
        evidence=next(x for x in self.r.get(self.bug)['deployments'] if x['environment']=='prod')['evidence']
        self.assertEqual((evidence['stale'],evidence['recheck_pending']),(True,True))
        gauges=self.gauges()
        self.assertEqual((gauges['registry_deployment_containment_unchecked'],gauges['registry_deployment_recheck_deferred'],gauges['containment_backlog']),(0,1,0))
        # The last known answer still holds: AI stays suppressed and a new occurrence is a regression.
        self.assertEqual(self.outcome(),('deployed',(False,'confirmed duplicate with active fix'),True))
        self.assertEqual(self.r.recheck_deployments(only_unchecked=True),1)
        settled=self.row()
        self.assertEqual((settled['state'],settled['deployment_id'],settled['recheck_pending'],settled['unchecked_since']),('deployed','2',False,None))
        gauges=self.gauges()
        self.assertEqual((gauges['registry_deployment_recheck_deferred'],gauges['registry_deployment_oldest_unchecked_age_seconds'],gauges['containment_backlog']),(0,0,0))
        self.assertEqual(self.r.recheck_deployments(only_unchecked=True),0)
    def test_unchecked_age_grows_across_scheduled_runs_while_compare_is_down(self):
        self.merge(); self.compare.available=False
        self.r.record_deployment('g','prod','1','v1','release-2','deployed',self.t-1700,'success')
        since=self.row()['unchecked_since']; self.assertIsNotNone(since)
        ages=[]
        for _ in range(2):
            time.sleep(1.2)
            self.assertEqual(self.r.recheck_deployments(only_unchecked=True),1)
            row=self.row()
            self.assertEqual((row['reason'],row['unchecked_since']),('current_undetermined',since))
            self.assertGreater(row['checked_at'],since)
            ages.append(self.gauges()['registry_deployment_oldest_unchecked_age_seconds'])
        self.assertGreaterEqual(ages[0],1.2); self.assertGreaterEqual(ages[1],ages[0]+1.2)
        self.compare.available=True
        self.assertEqual(self.r.recheck_deployments(only_unchecked=True),1)
        self.assertEqual((self.row()['state'],self.row()['unchecked_since']),('deployed',None))
        self.assertEqual(self.gauges()['registry_deployment_oldest_unchecked_age_seconds'],0)
    def test_a_deploy_during_the_compare_fences_the_write_and_the_next_job_settles_it(self):
        test=self; held=[]
        queued=Registry(DSN,'t',self.r.project_id,None,'',inline_containment=False)
        class Probe(StubCompare):
            def __call__(self, ancestor, descendant):
                with psycopg.connect(DSN,autocommit=True) as probe:
                    try: probe.execute('SELECT 1 FROM bugs WHERE id=%s FOR UPDATE NOWAIT',(test.bug,))
                    except psycopg.errors.LockNotAvailable: held.append((ancestor,descendant))
                if not self.calls:
                    # A newer deploy is stored while the job compares outside any transaction.
                    queued.record_deployment('g','prod','2','v2','hotfix','deployed',test.t-1600,'success')
                return super().__call__(ancestor, descendant)
        self.r=Registry(DSN,'t',self.r.project_id,Probe(HISTORY),'stub')
        self.merge()
        fenced=containment.counter('containment_jobs_total',outcome='fenced')
        self.r.record_deployment('g','prod','1','v1','release-2','deployed',self.t-1700,'success')
        self.assertEqual(held,[])
        self.assertEqual((self.row()['deployment_id'],self.row()['state'],self.row()['recheck_pending']),('2','rolled_back',False))
        self.assertGreater(containment.counter('containment_jobs_total',outcome='fenced'),fenced)

class OccurrenceRecheckRaceTests(AncestryCase):
    def test_occurrence_waits_for_a_job_that_holds_the_bug(self):
        self.merge()
        out={}
        with psycopg.connect(DSN) as held:
            held.execute('SELECT 1 FROM bugs WHERE id=%s FOR UPDATE',(self.bug,))
            worker=threading.Thread(target=lambda: out.update(self.r.occurrence('s','race','sig',self.t-1000,'prod')))
            worker.start(); worker.join(1)
            self.assertTrue(worker.is_alive(),'occurrence read deploy state without waiting for the job')
            # What a job writes under that lock: a deploy where the fix runs, before the occurrence.
            held.execute('''INSERT INTO bug_deployments (tenant_id,project_id,bug_id,gitlab_project_id,environment,state,containment,fix_commit,deployment_id,version,commit,event_time,check_method,reason,contained_merge_commit,contained_windows,checked_at,evaluated_at)
                VALUES ('t',%s,%s,'g','prod','deployed','effective','fix','1','v1','release-2',%s,'stub',NULL,'fix',%s,%s,%s)''',(self.r.project_id,self.bug,self.t-1700,Jsonb([[self.t-1700,None]]),time.time(),time.time()))
        worker.join(WINDOW)
        self.assertFalse(worker.is_alive())
        self.assertTrue(any(c['candidate_regression'] for c in out['candidates']))
