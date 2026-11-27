import unittest, uuid
from concurrent.futures import ThreadPoolExecutor
from registry import Registry
from security import Principal
from tests.integration.test_registry import DSN

class ConfirmationTests(unittest.TestCase):
    def test_simultaneous_confirmations_only_one_succeeds(self):
        r=Registry(DSN,'t',uuid.uuid4().hex)
        a=r.occurrence('s','a','sig'); b=r.occurrence('s','b','sig'); c=r.occurrence('s','c','sig')
        principal=Principal('t',r.project_id,'reviewer')
        def confirm(target):
            try:
                r.decide(c['occurrence_id'], target, 'confirm', {'reason':'same cause'}, principal)
                return True
            except ValueError: return False
        with ThreadPoolExecutor(2) as pool:
            outcomes=list(pool.map(confirm,[a['bug_id'],b['bug_id']]))
        self.assertEqual(sum(outcomes),1)
