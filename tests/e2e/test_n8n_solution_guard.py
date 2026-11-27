"""The n8n issue-only contract cannot establish a verified solution handoff."""
import os
import unittest
from unittest.mock import patch

from api.issue_dispatch_claim import claim, authorize_start


class N8nSolutionGuardTest(unittest.TestCase):
    def test_production_store_requires_verified_handoff_and_gateway(self):
        expected={'action':'unknown','reason':'solution_handoff_unavailable'}
        for gate, handoff, gateway in [('disabled','disabled','disabled'),
                                       ('required','enabled','disabled'),
                                       ('required','disabled','enabled')]:
            env={'REGISTRY_GOCLAW_REVIEW_STORE':'production','REGISTRY_SOLUTION_GATE':gate,
                 'REGISTRY_SOLUTION_HANDOFF':handoff,'REGISTRY_SOLUTION_GATEWAY':gateway,
                 'REGISTRY_SOLUTION_HANDOFF_LAB':'enabled'}
            with self.subTest(gate=gate,handoff=handoff,gateway=gateway), patch.dict(os.environ,env):
                self.assertEqual(claim(None,'1','2','not-used'),expected)
                self.assertEqual(authorize_start(None,'not-used','not-used',None),expected)

    def test_required_or_invalid_policy_blocks_claim_and_existing_authorization(self):
        # None dependencies ensure that neither database nor issue/Archon is
        # consulted, even if an older claim exists after policy changes.
        for policy in ('required', 'typo', ''):
            with self.subTest(policy=policy), patch.dict(os.environ, {'REGISTRY_SOLUTION_GATE': policy}):
                expected={'action':'unknown','reason':'solution_handoff_unavailable'}
                self.assertEqual(claim(None,'1','2','not-used'),expected)
                self.assertEqual(authorize_start(None,'not-used','not-used',None),expected)

    def test_disabled_policy_preserves_existing_input_validation(self):
        with patch.dict(os.environ, {'REGISTRY_SOLUTION_GATE':'disabled', 'REGISTRY_GOCLAW_REVIEW_STORE':'lab', 'REGISTRY_MIGRATION_PROFILE':'all'}):
            with self.assertRaises(ValueError): claim(None,'invalid','2','not-used')
            with self.assertRaises(ValueError): authorize_start(None,'invalid','invalid',None)

    def test_missing_or_invalid_store_and_nonisolated_lab_fail_closed(self):
        expected={'action':'unknown','reason':'solution_handoff_unavailable'}
        for store,profile in ((None,None),('',None),('typo',None),('lab','production')):
            with self.subTest(store=store,profile=profile), patch.dict(os.environ, {}, clear=True):
                if store is not None: os.environ['REGISTRY_GOCLAW_REVIEW_STORE']=store
                if profile is not None: os.environ['REGISTRY_MIGRATION_PROFILE']=profile
                self.assertEqual(claim(None,'1','2','unused'),expected)
                self.assertEqual(authorize_start(None,'unused','unused',None),expected)
