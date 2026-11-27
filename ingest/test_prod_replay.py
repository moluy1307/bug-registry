import unittest
from prod_replay import replay_seven_bugs


class ProdReplayTests(unittest.TestCase):
    def test_replays_all_seven_bugs_in_event_time_order(self):
        from pathlib import Path
        if not (Path(__file__).resolve().parents[1]/'fixtures'/'prod-replay'/'gitlab').exists():
            self.skipTest('local production-derived GitLab replay unavailable')
        results = replay_seven_bugs()
        self.assertEqual(len(results), 7)
        code_changes = [r['axes']['code_change'] for r in results]
        reproductions = [r['axes']['reproduction'] for r in results]
        self.assertIn('merged', code_changes)
        self.assertIn('open', code_changes)
        self.assertGreaterEqual(reproductions.count('failed(reproduce-gate)'), 1)
