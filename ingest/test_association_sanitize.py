import unittest
from sanitize import sanitize_gitlab

class AssociationSanitizerTests(unittest.TestCase):
    def test_issue_closing_reference_and_context_stay_distinct(self):
        data = sanitize_gitlab({'description':'Closes #12 and context !3, private x@example.invalid'}, b'k')
        self.assertEqual(data['closes_issue_iids'], [sanitize_gitlab({'iid':12}, b'k')['iid']])
        self.assertEqual(data['mr_iids'], [sanitize_gitlab({'iid':3}, b'k')['iid']])
        self.assertNotIn('description', data)
    def test_commit_array_keeps_parent_graph(self):
        data = sanitize_gitlab({'commits':[{'id':'a'*40, 'parent_ids':['b'*40]}]}, b'k')
        self.assertEqual(data['commits'][0]['parent_ids'][0], sanitize_gitlab({'sha':'b'*40},b'k')['sha'])
