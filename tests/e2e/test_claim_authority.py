import unittest
from membership import ALLOW,DENY
from identity.claim_authority import from_env

class ClaimAuthorityTest(unittest.TestCase):
    def test_explicit_scoped_operators_and_fail_closed_config(self):
        actor='a'*64
        self.assertIsNone(from_env({}))
        with self.assertRaises(ValueError):from_env({'REGISTRY_OPERATOR_CLAIM_RELEASE':'enabled'})
        authority=from_env({'REGISTRY_OPERATOR_CLAIM_RELEASE':'enabled','REGISTRY_TENANT_ID':'t','REGISTRY_PROJECT_ID':'p','REGISTRY_CLAIM_RELEASE_ACTORS':actor})
        self.assertEqual(authority.can_release_claim(actor,'t','p'),ALLOW)
        self.assertEqual(authority.can_release_claim(actor,'t','other'),DENY)
        self.assertEqual(authority.can_release_claim('b'*64,'t','p'),DENY)
