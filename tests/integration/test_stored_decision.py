import unittest, uuid
from registry import Registry
from security import Principal
from tests.integration.test_registry import DSN

class StoredDecisionTests(unittest.TestCase):
    def test_confirmed_duplicate_with_queued_execution_is_not_dispatched(self):
        r=Registry(DSN,'t',uuid.uuid4().hex)
        a=r.occurrence('s','a','sig'); b=r.occurrence('s','b','sig')
        r.axis(a['bug_id'],'execution','queued','archon',1,1,{})
        r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same cause'},Principal('t',r.project_id,'actor'))
        self.assertFalse(r.should_run_ai(b['occurrence_id'])[0])
    def test_occurrence_after_verified_fix_marks_regression(self):
        r=Registry(DSN,'t',uuid.uuid4().hex)
        a=r.occurrence('s','a','sig')
        r.axis(a['bug_id'],'verification','verified_fixed','human',1,1,{})
        b=r.occurrence('s','b','sig')
        r.decide(b['occurrence_id'],a['bug_id'],'confirm',{'reason':'same cause'},Principal('t',r.project_id,'actor'))
        self.assertEqual(next(x['state'] for x in r.axes(a['bug_id']) if x['axis']=='verification'),'suspected_regression')
        self.assertTrue(r.should_run_ai(b['occurrence_id'])[0])
