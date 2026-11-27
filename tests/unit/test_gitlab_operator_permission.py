import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from membership import ALLOW, DENY, UNAVAILABLE
from infrastructure.gitlab.operator_permission import GitLabOperatorPermission, from_env

class OperatorGitLabTest(unittest.TestCase):
    def test_current_token_owner_and_project_are_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            token=Path(directory)/'token'; token.write_text('fixture-token')
            actor='a'*64
            permission=GitLabOperatorPermission('https://gitlab.example','7',{actor:{'user_id':9,'token_file':str(token)}})
            with patch.object(permission,'_get',side_effect=[{'id':9},{'id':7,'issues_access_level':'enabled','permissions':{'project_access':{'access_level':30}}}]):
                self.assertEqual(permission.can_create_issue(actor,'7'),ALLOW)
            with patch.object(permission,'_get',return_value={'id':10}):self.assertEqual(permission.can_create_issue(actor,'7'),DENY)
            self.assertEqual(permission.can_create_issue(actor,'8'),DENY)
            token.unlink()
            self.assertEqual(permission.can_create_issue(actor,'7'),UNAVAILABLE)

    def test_disabled_or_missing_configuration_fails_closed(self):
        self.assertEqual(from_env({}), (None,None))
        with self.assertRaises(ValueError):from_env({'REGISTRY_OPERATOR_ISSUE_LINK':'enabled'})
