import unittest
from migrate import migration_files
class MigrationTests(unittest.TestCase):
    def test_pairs_are_ordered_and_complete(self):
        pairs=migration_files()
        self.assertTrue(pairs)
        self.assertEqual(list(pairs),sorted(pairs))
        self.assertTrue(all(up.exists() and down.exists() for up,down in pairs.values()))

class TargetedRollbackTests(unittest.TestCase):
    def test_target_is_retained_and_unknown_target_rejected(self):
        from migrate import rollback_names
        names = ['001_first', '002_second', '003_third']
        self.assertEqual(rollback_names(names, set(names), '001_first'), ['003_third', '002_second'])
        self.assertEqual(rollback_names(names, set(names), None), list(reversed(names)))
        with self.assertRaises(ValueError):
            rollback_names(names, set(names), 'missing')
        with self.assertRaises(ValueError):
            rollback_names(names, {'001_first'}, '002_second')
