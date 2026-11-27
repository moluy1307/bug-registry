import unittest
from urllib.parse import parse_qs, urlsplit

from api.alert_annotation import bug_gui_link


class GuiLinkTest(unittest.TestCase):
    def test_link_contains_scope_and_bug_without_credentials(self):
        link = bug_gui_link('https://bugs.example', 'tenant', 'project', 'channel', '123')
        self.assertEqual(parse_qs(urlsplit(link).query), {
            'tenant': ['tenant'], 'project': ['project'], 'channel': ['channel'], 'bug': ['123']})

    def test_rejects_untrusted_or_malformed_origin(self):
        for origin in ('http://bugs.example', 'https://user:pass@bugs.example',
                       'https://bugs.example/path', 'https://bugs.example/?token=secret',
                       'javascript:alert(1)', 'https://bugs.example\n.evil'):
            with self.subTest(origin=origin):
                self.assertIsNone(bug_gui_link(origin, 't', 'p', 'c', 'b'))
        self.assertTrue(bug_gui_link('http://127.0.0.1:1234', 't', 'p', 'c', 'b'))
