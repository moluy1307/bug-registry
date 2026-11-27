"""Release inventory must not silently omit root-level runtime modules."""
import unittest
from pathlib import Path

from deploy.check_checkout import ROOT, candidates, LAB_ONLY_MIGRATIONS, LAB_ONLY_MODULES


class CheckoutInventoryTest(unittest.TestCase):
    def test_root_python_modules_are_included(self):
        modules = {path.relative_to(ROOT).as_posix() for path in Path(ROOT).glob('*.py')
                   if not path.name.startswith('test_')}
        self.assertEqual(modules - candidates(), set())

    def test_default_image_fastapi_requirements_are_included(self):
        self.assertIn('deploy/requirements-fastapi.txt', candidates())

    def test_optional_runtime_packaging_is_included_when_present(self):
        for path in ('deploy/Dockerfile.fastapi', 'deploy/fastapi-runtime.compose.yaml',
                     'deploy/optional-integrations.example.yaml', 'deploy/n8n/archon_gateway_caller.cjs'):
            with self.subTest(path=path):
                if (ROOT / path).is_file():
                    self.assertIn(path, candidates())

    def test_production_exclusions_match_image_and_migration_runner(self):
        from migrate import LAB_ONLY
        self.assertEqual(LAB_ONLY_MIGRATIONS, LAB_ONLY)
        ignored = set((Path(ROOT) / 'deploy' / 'Dockerfile.dockerignore').read_text().splitlines())
        self.assertTrue(LAB_ONLY_MODULES <= ignored)
        self.assertFalse(LAB_ONLY_MODULES & candidates())
        self.assertTrue(any('058_solution_handoff_lab' in p for p in candidates()))
        self.assertTrue(any('060_solution_review_lab' in p for p in candidates()))


if __name__ == '__main__':
    unittest.main()
