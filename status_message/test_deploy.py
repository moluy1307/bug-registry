import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class DeployLayoutTest(unittest.TestCase):
    def test_status_worker_is_scoped_and_no_public_client_proxy(self):
        stack = (ROOT / 'deploy/stack.compose.yaml').read_text()
        self.assertIn('python", "-m", "status_message', stack)
        self.assertIn('status-example-tenant-example-project:', stack)
        self.assertIn('status-example-tenant-second-project:', stack)
        self.assertIn('REGISTRY_BOT_SECRET_KEY:', stack)
        self.assertNotIn('REGISTRY_PATH_PREFIX:', stack)
        self.assertNotIn('relay-proxy:', stack)
        self.assertFalse((ROOT / 'deploy/compose.yaml').exists())
        self.assertFalse((ROOT / 'deploy/Caddyfile').exists())
        self.assertFalse((ROOT / 'deploy/api-edge.Caddyfile').exists())
