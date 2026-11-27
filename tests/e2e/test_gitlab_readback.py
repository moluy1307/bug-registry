import unittest
from unittest.mock import patch
from infrastructure.gitlab.readback import GitLabReadback


class GitLabReadbackTest(unittest.TestCase):
    def test_issue_readback_requires_matching_project_and_issue(self):
        client=GitLabReadback('https://gitlab.example','token','1')
        with patch.object(client,'_get',return_value=({'iid':7,'project_id':1,'state':'closed','updated_at':'2026-01-01T00:00:00Z'},'')):
            self.assertEqual(client.issue('1','7')['state'],'closed')
        with patch.object(client,'_get',return_value=({'iid':8,'project_id':1,'state':'closed'},'')):
            with self.assertRaises(ValueError): client.issue('1','7')
    def test_requires_https_token_and_pinned_project(self):
        for args in [('http://gitlab.example','token','1'),('https://gitlab.example','','1'),('https://gitlab.example','token','bad')]:
            with self.assertRaises(ValueError): GitLabReadback(*args)

    def test_pagination_and_project_are_checked(self):
        client=GitLabReadback('https://gitlab.example','token','1')
        with patch.object(client,'_get',side_effect=[([{'id':'one'}],'2'),([{'id':'two'}],'')]):
            self.assertEqual(len(client.merge_request_commits('1','7')),2)
        with self.assertRaises(ValueError): client.merge_request('2','7')
        with patch.object(client,'_get',return_value=([],'9')):
            with self.assertRaises(ValueError): client.merge_request_commits('1','7')

    def test_total_readback_wait_is_bounded(self):
        import time
        client=GitLabReadback('https://gitlab.example','token','1',timeout=.05)
        with patch.object(client.opener,'open',side_effect=lambda *args,**kwargs:time.sleep(.3)):
            started=time.monotonic()
            with self.assertRaises(TimeoutError): client.merge_request('1','7')
            self.assertLess(time.monotonic()-started,.2)
