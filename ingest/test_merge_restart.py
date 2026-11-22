import copy
import unittest
from gitlab import MergeIndex, Normalizer, Held
from test_sources import mr_hook, SHA_FIX, SHA_REVERT

class SnapshotMergeStore:
    def __init__(self): self.state = None
    def load(self): return copy.deepcopy(self.state)
    def save(self, state): self.state = copy.deepcopy(state)

class MergeRestartTests(unittest.TestCase):
    def test_unresolved_revert_survives_restart_and_redelivery(self):
        store = SnapshotMergeStore()
        revert = mr_hook(7, 'merged', merge_commit_sha=SHA_REVERT, merged_at='2026-11-21T09:00:00Z', commits=[{'message': 'This reverts commit '+SHA_FIX}])
        fix = mr_hook(5, 'merged', merge_commit_sha=SHA_FIX, merged_at='2026-11-20T09:00:00Z', commits=[])
        Normalizer(MergeIndex(store=store)).handle(revert)
        first = Normalizer(MergeIndex(store=store)).handle(fix)
        second = Normalizer(MergeIndex(store=store)).handle(fix)
        self.assertEqual([x for x in first['deliveries'] if x[1]['state']=='reverted'], [x for x in second['deliveries'] if x[1]['state']=='reverted'])
        self.assertEqual(sum(x[1]['state']=='reverted' for x in first['deliveries']), 1)

    def test_full_store_holds_instead_of_losing_evidence(self):
        store = SnapshotMergeStore()
        index = MergeIndex(max_pending=1, store=store)
        index.defer(('p','a','b'), {'mr_id':'1'})
        with self.assertRaises(Held): index.defer(('p','c','d'), {'mr_id':'2'})
        self.assertIn(('p','a','b'), MergeIndex(store=store).pending_reverts)
