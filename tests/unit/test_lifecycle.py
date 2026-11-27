import unittest
from domain.lifecycle import apply, should_run_ai

class LifecycleTests(unittest.TestCase):
    def test_out_of_order_for_each_axis(self):
        for axis, later, earlier in [('investigation','investigating','new'),('reproduction','reproduced','not_tried'),('execution','running','queued'),('code_change','merged','open'),('deployment','deployed','unknown'),('verification','verified_fixed','unverified')]:
            with self.subTest(axis=axis):
                state = {}
                apply(state, axis, later, 'source', 2, 2, {'version':'v1','commit':'abc'})
                apply(state, axis, earlier, 'source', 1, 1, {})
                self.assertEqual(state[axis]['state'], later)

    def test_failed_requires_reason(self):
        with self.assertRaises(ValueError): apply({}, 'reproduction', 'failed', 's', 1, 1, {})

    def test_merged_does_not_deploy(self):
        state = {}
        apply(state,'code_change','merged','s',1,1,{})
        self.assertNotIn('deployment', state)

    def test_ai_decision(self):
        self.assertTrue(should_run_ai(False, 'open', 'none', False, False)[0])
        self.assertFalse(should_run_ai(True, 'open', 'none', False, False)[0])
        self.assertTrue(should_run_ai(True, 'closed_unmerged', 'none', False, False)[0])
        self.assertTrue(should_run_ai(True, 'open', 'none', False, True)[0])

    def test_transition_matrix_and_cross_source_ties(self):
        cases=[('investigation','new','investigating','root_cause_confirmed'),('reproduction','not_tried','reproduced','not_tried'),('execution','none','queued','done'),('code_change','none','open','merged'),('deployment','deployed','rolled_back','rolled_back'),('verification','unverified','verified_fixed','unverified')]
        details={'version':'v','commit':'c'}
        for axis,initial,allowed,skipped in cases:
            with self.subTest(axis=axis):
                axes={}; apply(axes,axis,initial,'a',100,1,details)
                apply(axes,axis,allowed,'a',101,2,details)
                self.assertFalse(axes[axis]['details'].get('needs_reconcile',False))
                self.assertFalse(apply(axes,axis,initial,'a',99,0,details))
                if skipped != initial and skipped != allowed:
                    axes={}; apply(axes,axis,initial,'a',100,1,details); apply(axes,axis,skipped,'a',101,2,details)
                    self.assertTrue(axes[axis]['details']['needs_reconcile'])
        for axis,initial,allowed,_ in cases:
            left={}; right={}
            apply(left,axis,initial,'a',100,1,details); apply(left,axis,allowed,'b',100,1,details)
            apply(right,axis,allowed,'b',100,1,details); apply(right,axis,initial,'a',100,1,details)
            self.assertEqual(left[axis]['state'],right[axis]['state'])
            self.assertEqual(left[axis]['details'].get('needs_reconcile',False), initial != allowed)
            self.assertEqual(right[axis]['details'].get('needs_reconcile',False), initial != allowed)
