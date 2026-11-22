import unittest
from policies import IngestPolicy

class FakeStore:
    def __init__(self): self.counts = {}; self.attached = []
    def attach_exact(self, tenant, project, signature, occurrence):
        self.attached.append((tenant, project, signature, occurrence)); return 'existing-bug'
    def reserve_ai_run(self, tenant, project, signature, day, limit):
        key=(tenant,project,signature,day); count=self.counts.get(key,0)
        if count >= limit: return False
        self.counts[key]=count+1; return True

class PolicyTests(unittest.TestCase):
    def test_default_preserves_existing_candidate_and_ai_behavior(self):
        store=FakeStore(); p=IngestPolicy(store)
        self.assertIsNone(p.attach_exact('t','p','sig','o'))
        self.assertTrue(p.reserve_ai_run('t','p','sig','2026-11-22'))
        self.assertEqual(store.attached, []); self.assertEqual(store.counts,{})
    def test_enabled_attachment_and_daily_cap_are_scoped(self):
        store=FakeStore(); p=IngestPolicy(store, auto_attach_exact_signature=True, ai_run_cap_per_signature_per_day=1)
        self.assertEqual(p.attach_exact('t','p','sig','o'), 'existing-bug')
        self.assertTrue(p.reserve_ai_run('t','p','sig','2026-11-22'))
        self.assertFalse(p.reserve_ai_run('t','p','sig','2026-11-22'))
        self.assertTrue(p.reserve_ai_run('t','p','sig','2026-11-23'))
        self.assertTrue(p.reserve_ai_run('t','other','sig','2026-11-22'))
    def test_invalid_cap_rejected(self):
        with self.assertRaises(ValueError): IngestPolicy(FakeStore(), ai_run_cap_per_signature_per_day=0)
