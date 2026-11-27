import unittest, time
from domain.lifecycle import apply
from security import Deny

class EventValidationTests(unittest.TestCase):
    def test_missing_transition_is_recorded_for_reconciliation(self):
        axes = {}
        apply(axes, 'code_change', 'none', 'gitlab', 1, 1, {})
        self.assertTrue(apply(axes, 'code_change', 'merged', 'gitlab', 2, 2, {}))
        self.assertEqual(axes['code_change']['state'], 'merged')

    def test_future_event_rejected(self):
        with self.assertRaises(ValueError):
            apply({}, 'execution', 'running', 'archon', time.time()+10000, 1, {})

    def test_deny_carries_skew(self):
        self.assertEqual(Deny('clock_skew', 3).delta_s, 3)
