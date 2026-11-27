import unittest

from api.jobs import goclaw_lab_from_env


class LabConfigurationTest(unittest.TestCase):
    def test_lab_mode_requires_explicit_lab_migration_profile(self):
        self.assertIsNone(goclaw_lab_from_env({}))
        for profile in (None, 'production', 'invalid'):
            env = {'REGISTRY_GOC_LAB_AUTO': 'enabled'}
            if profile is not None:
                env['REGISTRY_MIGRATION_PROFILE'] = profile
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, 'REGISTRY_MIGRATION_PROFILE=all'):
                goclaw_lab_from_env(env)
