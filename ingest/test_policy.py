import unittest
from policy import AiRunCapTracker, IngestSettings, decide_occurrence


class PolicySettingsTests(unittest.TestCase):
    def test_defaults_are_off(self):
        cfg = IngestSettings()
        self.assertFalse(cfg.auto_attach_exact_signature)
        self.assertIsNone(cfg.ai_run_cap_per_signature_per_day)

    def test_auto_attach_disabled_always_returns_candidate(self):
        res = decide_occurrence('sig-1', 'bug-42', IngestSettings(auto_attach_exact_signature=False))
        self.assertEqual(res['action'], 'candidate')
        self.assertEqual(res['bug_id'], 'bug-42')
        self.assertEqual(res['reason'], 'auto_attach_disabled')

    def test_auto_attach_enabled_attaches_when_existing_bug_present(self):
        cfg = IngestSettings(auto_attach_exact_signature=True)
        res = decide_occurrence('sig-1', 'bug-42', cfg)
        self.assertEqual(res['action'], 'attach')
        self.assertEqual(res['bug_id'], 'bug-42')
        res_new = decide_occurrence('sig-2', None, cfg)
        self.assertEqual(res_new['action'], 'new_bug')
        self.assertIsNone(res_new['bug_id'])

    def test_ai_run_cap_disabled_allows_unlimited(self):
        tracker = AiRunCapTracker()
        cfg = IngestSettings(ai_run_cap_per_signature_per_day=None)
        for _ in range(5):
            allowed, reason = tracker.allow_ai_run('sig-1', '2026-11-22', cfg)
            self.assertTrue(allowed)
            self.assertEqual(reason, 'ai_cap_disabled')

    def test_ai_run_cap_enabled_enforces_per_signature_per_day(self):
        tracker = AiRunCapTracker()
        cfg = IngestSettings(ai_run_cap_per_signature_per_day=2)
        self.assertEqual(tracker.allow_ai_run('sig-1', '2026-11-22', cfg), (True, 'within_cap'))
        self.assertEqual(tracker.allow_ai_run('sig-1', '2026-11-22', cfg), (True, 'within_cap'))
        self.assertEqual(tracker.allow_ai_run('sig-1', '2026-11-22', cfg), (False, 'ai_cap_reached'))
        self.assertEqual(tracker.allow_ai_run('sig-1', '2026-11-23', cfg), (True, 'within_cap'))
        self.assertEqual(tracker.allow_ai_run('sig-2', '2026-11-22', cfg), (True, 'within_cap'))
