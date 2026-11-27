import os
import unittest
import uuid
from registry import Registry
from security import Principal

DSN = os.environ.get('REGISTRY_DATABASE_URL', 'postgresql://registry:local-fixture-only@127.0.0.1:56200/registry')
class RegistryTests(unittest.TestCase):
    def test_occurrence_idempotency_candidates_and_evidence(self):
        store = Registry(DSN,'t',uuid.uuid4().hex)
        first = store.occurrence('graylog','one','symptom')
        self.assertEqual(first,store.occurrence('graylog','one','symptom'))
        second = store.occurrence('graylog','two','symptom')
        self.assertNotEqual(first['bug_id'],second['bug_id'])
        self.assertEqual(second['candidates'][0]['bug_id'],first['bug_id'])
        with self.assertRaises(ValueError): store.decide(second['occurrence_id'],first['bug_id'],'confirm',{},Principal('t',store.project_id,'actor'))
        store.decide(second['occurrence_id'],first['bug_id'],'confirm',{'reason':'same cause'},Principal('t',store.project_id,'actor'))
        self.assertEqual(store.get(first['bug_id'])['occurrences'],2)
        self.assertIsNone(Registry(DSN,'other',store.project_id).get(first['bug_id']))
    def test_axis_persistence_and_out_of_order(self):
        store = Registry(DSN,'t',uuid.uuid4().hex)
        bug = store.occurrence('s','k','sig')['bug_id']
        self.assertTrue(store.axis(bug,'execution','running','archon',2,2,{}))
        self.assertFalse(store.axis(bug,'execution','queued','archon',1,1,{}))
        self.assertEqual(store.axes(bug)[0]['state'],'running')
        self.assertTrue(store.axis(bug,'execution','none','archon',3,3,{}))
        self.assertTrue(store.axes(bug)[0]['details']['needs_reconcile'])
