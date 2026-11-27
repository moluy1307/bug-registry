import unittest

from status_message.settings import worker_settings


class SettingsTest(unittest.TestCase):
    def test_worker_requires_relay_and_key(self):
        for settings in ({}, {'REGISTRY_BUZZ_RELAY_URL': 'ws://localhost'}):
            with self.assertRaises(ValueError):
                worker_settings(settings)

    def test_default_and_invalid_interval(self):
        env = {'REGISTRY_BUZZ_RELAY_URL': 'ws://localhost', 'REGISTRY_BOT_SECRET_KEY': 'fixture'}
        self.assertEqual(worker_settings(env).edit_interval, 30)
        with self.assertRaises(ValueError):
            worker_settings(dict(env, REGISTRY_STATUS_EDIT_MIN_INTERVAL='-1'))
