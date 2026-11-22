import unittest

from adapter_gitlab import normalize


class RevertNormalizationTests(unittest.TestCase):
    def test_merge_request_reference_and_fetched_commit(self):
        hook = {'object_kind': 'merge_request', 'project': {'id': 1},
                'object_attributes': {'iid': 2, 'state': 'merged',
                    'updated_at': '2026-11-22T10:00:00Z', 'merge_commit_sha': 'b' * 40,
                    'description': 'This reverts merge request !42'}}
        event = normalize('Merge Request Hook', hook, delivery_id='delivery-1')[0]
        self.assertEqual(event.get('reverts_mr_id'), '42')
        self.assertEqual(event['delivery'], 'delivery-1')
        hook['object_attributes']['description'] = ''
        event = normalize('Merge Request Hook', hook, commits=[{'message': 'This reverts commit abcdef0'}])[0]
        self.assertEqual(event.get('reverts_commit'), 'abcdef0')

    def test_last_commit_message_is_revert_evidence(self):
        hook = {'object_kind': 'merge_request', 'project': {'id': 1},
                'object_attributes': {'iid': 2, 'state': 'merged',
                    'updated_at': '2026-11-22T10:00:00Z', 'merge_commit_sha': 'b' * 40,
                    'last_commit': {'message': 'This reverts commit ' + 'a' * 40}}}
        event = normalize('Merge Request Hook', hook)[0]
        self.assertEqual(event.get('reverts_commit'), 'a' * 40)

    def test_non_hex_commit_word_is_ignored(self):
        hook = {'object_kind': 'merge_request', 'project': {'id': 1},
                'object_attributes': {'iid': 3, 'state': 'merged',
                    'updated_at': '2026-11-22T10:00:00Z', 'merge_commit_sha': 'c' * 40,
                    'description': 'This reverts commit message'}}
        event = normalize('Merge Request Hook', hook)[0]
        self.assertIsNone(event.get('reverts_commit'))
