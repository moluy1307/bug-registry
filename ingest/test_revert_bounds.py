import unittest
from gitlab import MergeIndex, Normalizer
from test_sources import mr_hook, SHA_FIX, SHA_REVERT

class RevertBoundsTests(unittest.TestCase):
    def test_ambiguous_prefix_reported(self):
        index = MergeIndex()
        index.merged('42', '1', 'abcdef0' + '1' * 33, '2026-11-20T09:00:00Z')
        index.merged('42', '2', 'abcdef0' + '2' * 33, '2026-11-20T09:00:00Z')
        result = Normalizer(index).handle(mr_hook(7, 'merged', merge_commit_sha=SHA_REVERT, merged_at='2026-11-21T09:00:00Z', commits=[{'message': 'This reverts commit abcdef0'}]))
        self.assertEqual(result['ambiguous_reverts'], ['abcdef0'])
        self.assertFalse(any(p['state'] == 'reverted' for _, p in result['deliveries']))
