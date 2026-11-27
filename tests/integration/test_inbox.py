import hashlib
import hmac
import os
import unittest
import uuid
from inbox import receive

DSN = os.environ.get('REGISTRY_DATABASE_URL', 'postgresql://registry:local-fixture-only@127.0.0.1:56200/registry')
class InboxTests(unittest.TestCase):
    def test_replay_returns_first_result_and_rejects_changed_body(self):
        os.environ['REGISTRY_WEBHOOK_TEST'] = 'fake-key'
        os.environ['REGISTRY_WEBHOOK_TEST_TENANT'] = 't'
        os.environ['REGISTRY_WEBHOOK_TEST_PROJECT'] = 'p'
        delivery = uuid.uuid4().hex
        body = b'{}'
        def signature(payload): return hmac.new(b'fake-key',b'1000.'+payload,hashlib.sha256).hexdigest()
        first = receive(DSN, 'test', delivery, '1000', body, signature(body), lambda db, scope: {'id':'first'}, now=1000)
        replay = receive(DSN, 'test', delivery, '1000', body, signature(body), lambda db, scope: {'id':'second'}, now=1000)
        self.assertEqual(first, replay)
        self.assertEqual(first, {'id':'first'})
        with self.assertRaises(ValueError): receive(DSN,'test',delivery,'1000',b'changed',signature(b'changed'),lambda db, scope: {},now=1000)


    def test_pending_replay_is_transactional_and_scoped(self):
        import psycopg
        from inbox import replay_pending
        project=uuid.uuid4().hex; delivery=uuid.uuid4().hex
        with psycopg.connect(DSN) as db:
            db.execute("INSERT INTO inbox (tenant_id,project_id,source,delivery_id,body_hash,body,result) VALUES (%s,%s,'test',%s,'hash',%s,%s)",('t',project,delivery,b'{}','{}'))
        def fail(db,scope,source,body):
            db.execute("INSERT INTO bugs (tenant_id,project_id,id,signature) VALUES (%s,%s,%s,'sig')",(*scope,uuid.uuid4()))
            raise ValueError('failure')
        self.assertEqual(replay_pending(DSN,'t',project,fail),0)
        with psycopg.connect(DSN) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM bugs WHERE tenant_id=%s AND project_id=%s',('t',project)).fetchone()[0],0)
        self.assertEqual(replay_pending(DSN,'t',project,lambda db,scope,source,body: {'processed':True}),1)
        self.assertEqual(replay_pending(DSN,'t',project,lambda *args: {}),0)

    def test_poison_is_parked_and_good_continues(self):
        import psycopg
        from inbox import replay_pending
        project=uuid.uuid4().hex
        with psycopg.connect(DSN) as db:
            for delivery in ('a-poison','b-good'):
                db.execute("INSERT INTO inbox (tenant_id,project_id,source,delivery_id,body_hash,body,result) VALUES (%s,%s,'s',%s,'h',%s,'{}')",('t',project,delivery,delivery.encode()))
        def process(db,scope,source,body):
            if body == b'a-poison': raise ValueError('poison')
            return {'ok':True}
        for _ in range(3): replay_pending(DSN,'t',project,process,max_attempts=3)
        with psycopg.connect(DSN) as db:
            rows=db.execute("SELECT delivery_id,attempts,last_error,parked_at IS NOT NULL,processed_at IS NOT NULL FROM inbox WHERE tenant_id=%s AND project_id=%s ORDER BY delivery_id",('t',project)).fetchall()
        self.assertEqual(rows[0][1:],(3,'ValueError',True,False))
        self.assertTrue(rows[1][4])

    def test_delivery_that_kills_the_process_is_parked(self):
        import subprocess, sys
        import psycopg
        from inbox import replay_pending
        project=uuid.uuid4().hex
        with psycopg.connect(DSN) as db:
            for delivery in ('a-good','b-crash'):
                db.execute("INSERT INTO inbox (tenant_id,project_id,source,delivery_id,body_hash,body,result) VALUES (%s,%s,'s',%s,'h',%s,'{}')",('t',project,delivery,delivery.encode()))
        code=("import os,sys,inbox\n"
              "def process(db,scope,source,body):\n"
              "    if body == b'b-crash': os._exit(3)\n"
              "    return {'ok':True}\n"
              "inbox.replay_pending(sys.argv[1],'t',sys.argv[2],process,max_attempts=2)\n")
        def state():
            with psycopg.connect(DSN) as db:
                return db.execute("SELECT delivery_id,attempts,last_error,parked_at IS NOT NULL,processed_at IS NOT NULL FROM inbox WHERE tenant_id=%s AND project_id=%s ORDER BY delivery_id",('t',project)).fetchall()
        for _ in range(2):
            self.assertEqual(subprocess.run([sys.executable,'-c',code,DSN,project],timeout=30).returncode,3)
        rows=state()
        self.assertEqual(rows[0][1:],(1,None,False,True))
        self.assertEqual(rows[1][1:],(2,'interrupted',False,False))
        self.assertEqual(replay_pending(DSN,'t',project,lambda *args: {'ok':True},max_attempts=2),0)
        self.assertEqual(state()[1][1:],(2,'interrupted',True,False))
