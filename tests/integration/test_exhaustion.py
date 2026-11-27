import unittest, uuid, psycopg
from outbox import Outbox
from tests.integration.test_registry import DSN
class ExhaustionTests(unittest.TestCase):
    def test_expired_final_attempt_is_dead_lettered_before_claim(self):
        project=uuid.uuid4().hex
        with psycopg.connect(DSN) as db:
            db.execute("INSERT INTO outbox (tenant_id,project_id,delivery_key,url,payload,attempts) VALUES (%s,%s,%s,%s,%s,3)",('t',project,project,'http://127.0.0.1:56201/','{}'))
        store=Outbox(DSN,'t',project)
        self.assertIsNone(store.claim('worker',1,max_attempts=3))
        with psycopg.connect(DSN) as db:
            self.assertEqual(db.execute('SELECT attempts FROM dead_letters WHERE delivery_key=%s',(project,)).fetchone()[0],3)
