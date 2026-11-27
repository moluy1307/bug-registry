import unittest

from adapter_gitlab import closed_issues


class GitLabClosingIssueContract(unittest.TestCase):
    def test_workflow_accepts_colon_before_local_issue_reference(self):
        # The exported n8n Classify hook accepts both "Fixes #12" and "Fixes: #12".
        self.assertEqual(closed_issues('Fixes: #12\nCloses #7', 'Resolves: #12'), ['12', '7'])

    def test_plain_or_cross_project_mentions_are_not_closing_references(self):
        self.assertEqual(closed_issues('See #12 or fixes group/project#13'), [])


if __name__ == '__main__':
    unittest.main()
