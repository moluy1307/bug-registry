import unittest
from sanitize import sanitize_gitlab, assert_safe

class GitlabSanitizerTests(unittest.TestCase):
    def test_commit_parent_and_sensitive_values(self):
        raw = {'id': 'a'*40, 'parent_ids': ['b'*40], 'message': 'private glpat-example', 'author_email': 'x@example.invalid'}
        clean = sanitize_gitlab(raw, b'key')
        self.assertEqual(len(clean['id']), 40)
        self.assertEqual(len(clean['parent_ids'][0]), 40)
        self.assertEqual(clean['parent_ids'][0], sanitize_gitlab({'sha': 'b'*40}, b'key')['sha'])
        self.assertNotIn('message', clean)
        assert_safe(clean)

    def test_note_classification_retains_only_safe_kind(self):
        raw = {'id': 4, 'body': 'run failed at node reproduce-gate user x@example.invalid', 'created_at': '2026-11-20T10:00:00Z'}
        clean = sanitize_gitlab(raw, b'key')
        self.assertEqual(clean['note_kind'], 'run_failed')
        self.assertEqual(clean['node'], 'reproduce-gate')
        assert_safe(clean)

    def test_ready_note_keeps_hashed_mr_reference(self):
        raw = {'id': 4, 'body': 'MR sẵn sàng để duyệt: !12; contact x@example.invalid'}
        clean = sanitize_gitlab(raw, b'key')
        self.assertEqual(clean['note_kind'], 'mr_ready')
        self.assertEqual(clean['mr_iids'], [sanitize_gitlab({'iid': 12}, b'key')['iid']])
        assert_safe(clean)
