"""The GUI image serves a static app and a same-origin API proxy."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class GuiPackagingTest(unittest.TestCase):
    def test_gui_image_builds_assets_and_uses_unprivileged_server(self):
        dockerfile = (ROOT / 'gui' / 'Dockerfile').read_text(encoding='utf8')
        self.assertIn('npm ci', dockerfile)
        self.assertIn('npm run build', dockerfile)
        self.assertIn('nginx-unprivileged', dockerfile)
        self.assertIn('/usr/share/nginx/html', dockerfile)

    def test_proxy_forwards_both_identity_proofs_and_does_not_cache(self):
        config = (ROOT / 'gui' / 'nginx.conf').read_text(encoding='utf8')
        self.assertIn('location /bug-registry/', config)
        self.assertIn('proxy_pass http://api:56203/', config)
        self.assertIn('X-Buzz-Membership-Proof', config)
        self.assertIn('Authorization', config)
        self.assertIn('no-store', config)

    def test_security_headers_apply_to_both_locations(self):
        config = (ROOT / 'gui' / 'nginx.conf').read_text(encoding='utf8')
        self.assertNotIn('add_header Cache-Control', config[config.index('location /bug-registry/'):])
        self.assertIn('add_header Cache-Control "no-store" always;', config[:config.index('location /bug-registry/')])

    def test_viewer_overlay_contains_private_gui_service(self):
        import yaml
        overlay = yaml.safe_load((ROOT / 'deploy' / 'gui-viewer.compose.yaml').read_text(encoding='utf8'))
        gui = overlay['services']['gui']
        self.assertIn('REGISTRY_GUI_IMAGE', gui['image'])
        self.assertNotIn('ports', gui)
        self.assertIn('ingest', gui['networks'])

    def test_frame_embedding_is_off_by_default_and_origin_is_allowlisted(self):
        config = (ROOT / 'gui' / 'nginx.conf').read_text(encoding='utf8')
        script = (ROOT / 'gui' / '10-frame-origin.envsh').read_text(encoding='utf8')
        self.assertIn('frame-ancestors ${REGISTRY_FRAME_ANCESTORS}', config)
        self.assertIn("REGISTRY_FRAME_ANCESTORS=\"'none'\"", script)
        self.assertIn('http://tauri.localhost', script)
        self.assertIn('exit 1', script)

if __name__ == '__main__':
    unittest.main()
