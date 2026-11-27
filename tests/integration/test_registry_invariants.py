import time, unittest, uuid
import psycopg
from registry import Registry
from security import Principal
from tests.integration.test_registry import DSN
from domain.lifecycle import apply, STATES, TRANSITIONS
from deploy_link import StubCompare

FIX={'commit':'c','gitlab_project_id':'g'}

class RegistryInvariantTests(unittest.TestCase):
    def setUp(self):
        self.r=Registry(DSN,'t',uuid.uuid4().hex,StubCompare({'c':['base']}),'stub'); self.t=time.time(); self.p=Principal('t',self.r.project_id,'a')
    def test_unconfirmed_axes_do_not_suppress(self):
        a=self.r.occurrence('s','a','x',self.t-2000, 'prod'); b=self.r.occurrence('s','b','x',self.t-1900, 'prod')
        self.r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same'},self.p)
        for i,s in enumerate(('open','closed_unmerged','awaiting_merge')): self.r.axis(a['bug_id'],'code_change',s,'git',self.t-1800+i,i,{})
        self.assertTrue(self.r.should_run_ai(b['occurrence_id'])[0])
        self.r.record_deployment('g','prod','d1','v1','c','deployed',self.t-1600,'success')
        # The earlier source keeps the tie, so the merge is flagged and must not link the deploy.
        self.r.axis(a['bug_id'],'code_change','merged','b',self.t-1700,4,FIX)
        self.r.axis(a['bug_id'],'code_change','reverted','a',self.t-1700,4,FIX)
        change=[x for x in self.r.axes(a['bug_id']) if x['axis']=='code_change'][0]
        self.assertEqual((change['state'],change['details'].get('needs_reconcile')),('merged',True))
        self.assertEqual(self.r.deployments(a['bug_id']),[])
        self.assertTrue(self.r.should_run_ai(b['occurrence_id'])[0])
        self.r.axis(a['bug_id'],'code_change','merged','b',self.t-1650,5,FIX)
        self.assertEqual(self.r.should_run_ai(b['occurrence_id']),(False,'confirmed duplicate with active fix'))
    def test_deploy_tie_is_decided_by_deployment_id_not_arrival(self):
        results=[]
        for order in (('a','b'),('b','a')):
            r=Registry(DSN,'t',uuid.uuid4().hex,StubCompare({'c':['base']}),'stub')
            bug=r.occurrence('s','a','x',self.t-2000,'prod')['bug_id']
            r.axis(bug,'code_change','merged','git',self.t-1700,1,FIX)
            commits={'a':'base','b':'c'}
            for deployment in order: r.record_deployment('g','prod',deployment,'v-'+deployment,commits[deployment],'deployed',self.t-1600,'success')
            row=r.deployments(bug)[0]; results.append((row['deployment_id'],row['state']))
        self.assertEqual(results,[('b','deployed')]*2)
    def test_verification_conflict_runs_ai_despite_active_fix(self):
        a=self.r.occurrence('s','a','x',self.t-2000,'prod'); b=self.r.occurrence('s','b','x',self.t-1900,'prod')
        self.r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same'},self.p)
        self.r.axis(a['bug_id'],'code_change','open','git',self.t-1800,1,{})
        self.assertFalse(self.r.should_run_ai(b['occurrence_id'])[0])
        self.r.axis(a['bug_id'],'verification','verified_fixed','a',self.t-1700,1,{})
        self.r.axis(a['bug_id'],'verification','suspected_regression','b',self.t-1700,1,{})
        ver=[x for x in self.r.axes(a['bug_id']) if x['axis']=='verification'][0]
        self.assertEqual((ver['state'],ver['details'].get('needs_reconcile')),('suspected_regression',True))
        self.assertEqual(self.r.should_run_ai(b['occurrence_id']),(True,'verification conflict'))
    def test_verification_conflict_when_earlier_source_keeps_tie(self):
        a=self.r.occurrence('s','a','x',self.t-2000,'prod'); b=self.r.occurrence('s','b','x',self.t-1900,'prod')
        self.r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same'},self.p)
        self.r.axis(a['bug_id'],'code_change','open','git',self.t-1800,1,{})
        self.r.axis(a['bug_id'],'verification','suspected_regression','b',self.t-1700,1,{})
        self.r.axis(a['bug_id'],'verification','verified_fixed','a',self.t-1700,1,{})
        self.assertEqual(self.r.should_run_ai(b['occurrence_id']),(True,'verification conflict'))
    def test_concurrent_first_occurrences_of_one_signature_are_linked(self):
        import threading
        for run in range(10):
            with self.subTest(run=run):
                r=Registry(DSN,'t',uuid.uuid4().hex); barrier=threading.Barrier(2); out={}
                def record(key):
                    barrier.wait(); out[key]=r.occurrence('s',key,'burst',self.t)
                threads=[threading.Thread(target=record,args=(k,)) for k in ('one','two')]
                for t in threads: t.start()
                for t in threads: t.join(10)
                self.assertEqual(len(out),2)
                self.assertNotEqual(out['one']['bug_id'],out['two']['bug_id'])
                linked=[(k,c['bug_id']) for k in out for c in out[k]['candidates']]
                other={'one':'two','two':'one'}
                self.assertEqual(len(linked),1)
                key,target=linked[0]; self.assertEqual(target,out[other[key]]['bug_id'])
    def test_other_environment_does_not_trigger_regression(self):
        a=self.r.occurrence('s','a','x',self.t-2000,'prod')
        self.r.axis(a['bug_id'],'code_change','merged','g',self.t-1800,1,FIX)
        self.r.record_deployment('g','staging','d1','v1','c','deployed',self.t-1700,'success')
        self.assertEqual(self.r.deployments(a['bug_id'])[0]['state'],'deployed')
        b=self.r.occurrence('s','b','x',self.t-1000,'prod')
        self.assertFalse(b['candidates'][0]['candidate_regression'])
        self.r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same'},self.p)
        self.assertNotIn('suspected_regression',[x['state'] for x in self.r.axes(a['bug_id'])])
    def test_candidate_is_durable(self):
        a=self.r.occurrence('s','a','x',self.t-2000)
        self.r.axis(a['bug_id'],'verification','verified_fixed','h',self.t-1000,1,{})
        self.r.occurrence('s','b','x',self.t-500)
        self.assertTrue(self.r.get(a['bug_id'])['regression_candidates'])
    def test_transition_matrix(self):
        details={'version':'v','commit':'c','reason':'r','kind':'error'}
        for axis,states in STATES.items():
            for old in states:
                for new in states:
                    with self.subTest(axis=axis,old=old,new=new):
                        axes={}; apply(axes,axis,old,'s',1,1,details); apply(axes,axis,new,'s',2,2,details)
                        self.assertEqual(axes[axis]['details'].get('needs_reconcile',False),new != old and new not in TRANSITIONS[axis].get(old,set()))
        for axis,state in [('execution','failed'),('deployment','deployed')]:
            with self.assertRaises(ValueError): apply({},axis,state,'s',1,1,{})
    def test_same_state_tie_is_not_conflict(self):
        a=self.r.occurrence('s','a','x'); self.r.axis(a['bug_id'],'code_change','open','z',1,1,{})
        self.r.axis(a['bug_id'],'code_change','open','a',1,1,{})
        self.assertFalse(self.r.axes(a['bug_id'])[0]['details'].get('needs_reconcile',False))
        with self.r.connect() as db:
            self.assertEqual(db.execute("SELECT outcome FROM axis_events WHERE tenant_id=%s AND project_id=%s ORDER BY id DESC LIMIT 1",('t',self.r.project_id)).fetchone()['outcome'],'tie_kept')
