"""Isolated PostgreSQL contract tests; does not contact GoClaw or an LLM."""
import os
import pathlib
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor

import psycopg
from psycopg.conninfo import make_conninfo
from registry import Registry
from api.goclaw_durable_intent import create_intent, bind_call, IntentConflict

DSN = os.environ.get('REGISTRY_DATABASE_URL')

@unittest.skipUnless(DSN, 'local PostgreSQL required')
class DurableIntentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = 'intent_test_' + uuid.uuid4().hex
        with psycopg.connect(DSN, autocommit=True) as db:
            db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(cls.schema)))
        cls.dsn = make_conninfo(DSN, options='-c search_path=' + cls.schema + ',public')
        with psycopg.connect(cls.dsn) as db:
            db.execute(pathlib.Path('migrations/046_goclaw_durable_intents.up.sql').read_text())

    @classmethod
    def tearDownClass(cls):
        with psycopg.connect(DSN, autocommit=True) as db:
            db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(cls.schema)))

    def setUp(self):
        self.project = uuid.uuid4().hex
        self.registry = Registry(DSN, 'intent-lab', self.project)
        self.bug = str(self.registry.occurrence('graylog_alert',uuid.uuid4().hex,'sig',100)['bug_id'])
        self.agent = str(uuid.uuid4())
        self.key = str(uuid.uuid4())
        self.kw = dict(tenant='intent-lab',project=self.project,bug=self.bug,agent=self.agent,
                       key=self.key,request_hash='a'*64)

    def test_idempotent_create_and_scoped_conflict(self):
        first=create_intent(self.dsn,**self.kw)
        self.assertEqual(first,create_intent(self.dsn,**self.kw))
        with self.assertRaises(IntentConflict): create_intent(self.dsn,**{**self.kw,'request_hash':'b'*64})
        self.assertEqual(first['status'],'pending')
        self.assertIsNone(first['call_id'])

    def test_concurrent_bind_same_call_and_reject_other_call(self):
        create_intent(self.dsn,**self.kw)
        call=str(uuid.uuid4())
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lambda _:bind_call(self.dsn,'intent-lab',self.project,self.key,call),range(2)))
        self.assertTrue(all(r['call_id']==call for r in results))
        with self.assertRaises(IntentConflict): bind_call(self.dsn,'intent-lab',self.project,self.key,str(uuid.uuid4()))

    def test_single_call_cannot_bind_two_intents_and_unknown_is_rejected(self):
        create_intent(self.dsn,**self.kw)
        other={**self.kw,'key':str(uuid.uuid4())}; create_intent(self.dsn,**other)
        call=str(uuid.uuid4()); bind_call(self.dsn,'intent-lab',self.project,self.key,call)
        with self.assertRaises(IntentConflict): bind_call(self.dsn,'intent-lab',self.project,other['key'],call)
        with self.assertRaises(LookupError): bind_call(self.dsn,'intent-lab',self.project,str(uuid.uuid4()),str(uuid.uuid4()))

    def test_create_race_different_payloads_produces_one_immutable_intent(self):
        def attempt(digest):
            try:
                return create_intent(self.dsn,**{**self.kw,'request_hash':digest})['request_sha256']
            except IntentConflict:
                return 'conflict'
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(attempt,('a'*64,'b'*64)))
        self.assertEqual(results.count('conflict'),1)
        winner=next(x for x in results if x!='conflict')
        self.assertEqual(create_intent(self.dsn,**{**self.kw,'request_hash':winner})['request_sha256'],winner)

    def test_unknown_bug_and_wrong_scope_are_not_accepted(self):
        with self.assertRaises(psycopg.errors.ForeignKeyViolation):
            create_intent(self.dsn,**{**self.kw,'project':uuid.uuid4().hex})
        create_intent(self.dsn,**self.kw)
        with self.assertRaises(LookupError):
            bind_call(self.dsn,'other',self.project,self.key,str(uuid.uuid4()))
