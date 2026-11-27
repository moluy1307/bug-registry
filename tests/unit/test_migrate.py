import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch
from migrate import migration_files
class MigrationTests(unittest.TestCase):
    def test_default_is_production_and_lab_requires_explicit_opt_in(self):
        from migrate import LAB_ONLY
        with tempfile.TemporaryDirectory() as tmp, patch('migrate.ROOT', Path(tmp)), patch.dict('os.environ',{},clear=True):
            for name in (*LAB_ONLY, '001_core'):
                for direction in ('up', 'down'):
                    (Path(tmp) / f'{name}.{direction}.sql').touch()
            self.assertEqual(set(migration_files()), {'001_core'})
            self.assertEqual(set(migration_files(profile='all')) & LAB_ONLY, LAB_ONLY)
    def test_production_profile_excludes_only_isolated_lab_tables(self):
        from migrate import LAB_ONLY
        with patch.dict('os.environ',{'REGISTRY_MIGRATION_PROFILE':'all'}):all_pairs=migration_files()
        with patch.dict('os.environ',{'REGISTRY_MIGRATION_PROFILE':'production'}):production=migration_files()
        self.assertEqual(set(all_pairs)-set(production),set(all_pairs) & LAB_ONLY)
        self.assertIn('058_solution_handoff_lab',production)
        self.assertIn('060_solution_review_lab',production)
        with patch.dict('os.environ',{'REGISTRY_MIGRATION_PROFILE':'invalid'}):
            with self.assertRaises(ValueError):migration_files()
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
