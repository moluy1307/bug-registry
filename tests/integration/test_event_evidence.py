import unittest, uuid
from registry import Registry
from tests.integration.test_registry import DSN

class EventEvidenceTests(unittest.TestCase):
    def test_stale_and_future_events_remain_evidence(self):
        import time
        import psycopg
        r=Registry(DSN,'t',uuid.uuid4().hex)
        bug=r.occurrence('s','k','sig')['bug_id']
        r.axis(bug,'execution','running','archon',2,2,{})
        r.axis(bug,'execution','queued','archon',1,1,{})
        r.axis(bug,'execution','done','archon',time.time()+10000,3,{})
        with psycopg.connect(DSN) as db:
            outcomes=db.execute('SELECT outcome FROM axis_events WHERE tenant_id=%s AND project_id=%s ORDER BY id',('t',r.project_id)).fetchall()
        self.assertEqual([x[0] for x in outcomes],['applied','stale','future'])
