import importlib.util
import unittest
if importlib.util.find_spec('api.goclaw_sender_lab') is None:
    raise unittest.SkipTest('optional local lab module unavailable')
import os,unittest,uuid
from unittest.mock import patch

from membership import ALLOW,DENY
from security import Principal

DSN=os.environ.get('REGISTRY_DATABASE_URL')

@unittest.skipUnless(DSN,'local PostgreSQL required')
class SenderTest(unittest.TestCase):
    def test_mismatched_request_bug_never_reaches_authorization_or_sender(self):
        import json
        from api.goclaw_sender_lab import submit_once
        principal=Principal('lab','project','operator');bug=str(uuid.uuid4())
        body=json.dumps({'mode':'async','callback_url':'https://example.invalid/callback','input':'fixture','metadata':{'bug_id':str(uuid.uuid4())}}).encode()
        with patch('api.goclaw_sender_lab.create_authorized_intent') as create:
            with self.assertRaises(ValueError):
                submit_once(object(),principal,'channel','root',bug,'42',object(),object(),{},str(uuid.uuid4()),str(uuid.uuid4()),body,client=object())
            create.assert_not_called()
    def test_claim_persists_and_only_one_concurrent_worker_wins(self):
        import pathlib,psycopg
        from concurrent.futures import ThreadPoolExecutor
        from psycopg.conninfo import make_conninfo
        from registry import Registry
        from api.goclaw_durable_intent import create_intent
        from api.goclaw_sender_lab import claim_submission
        schema='sender_test_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:
                for m in ('046_goclaw_durable_intents.up.sql','048_goclaw_submit_claim_lab.up.sql'):db.execute(pathlib.Path('migrations',m).read_text())
            project=uuid.uuid4().hex;reg=Registry(DSN,'sender-lab',project)
            bug=str(reg.occurrence('graylog_alert',uuid.uuid4().hex,'sig',100)['bug_id']);key=str(uuid.uuid4())
            create_intent(dsn,tenant='sender-lab',project=project,bug=bug,agent=str(uuid.uuid4()),key=key,request_hash='a'*64)
            with ThreadPoolExecutor(max_workers=4) as pool:
                outcomes=list(pool.map(lambda _:claim_submission(dsn,'sender-lab',project,key),range(4)))
            self.assertEqual(outcomes.count(True),1)
            self.assertFalse(claim_submission(dsn,'sender-lab',project,key))
            from api.goclaw_sender_lab import reconcile_submission,SubmissionUncertain
            call=str(uuid.uuid4())
            class Resolver:
                def lookup(self,k):return {'key':k,'request_sha256':'a'*64,'call_id':call,'agent_id':agent}
            agent_id=None
            with psycopg.connect(dsn) as db:agent_id=str(db.execute('select agent_id from goclaw_durable_intents where idempotency_key=%s',(key,)).fetchone()[0])
            agent=agent_id
            class Wrong:
                def lookup(self,k):return {'key':k,'request_sha256':'b'*64,'call_id':call,'agent_id':agent}
            with self.assertRaises(SubmissionUncertain):reconcile_submission(dsn,'sender-lab',project,key,Wrong())
            self.assertEqual(reconcile_submission(dsn,'sender-lab',project,key,Resolver()),call)
            self.assertEqual(reconcile_submission(dsn,'sender-lab',project,key,Resolver()),call)
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))

    def test_permission_denial_and_uncertain_response_never_start_again(self):
        from api.goclaw_sender_lab import submit_once,SubmissionUncertain
        from api.goclaw_intent_authorization import IntentDenied
        class Registry:
            tenant_id='lab';project_id='project';dsn=DSN
        principal=Principal('lab','project','operator');agent=str(uuid.uuid4());key=str(uuid.uuid4());bug=str(uuid.uuid4())
        import json
        body=json.dumps({'mode':'async','metadata':{'bug_id':bug}}).encode()
        args=(Registry(),principal,'channel','root',bug,'42',object(),object(),{},agent,key,body)
        class Client:
            calls=0
            def start(self,*args):self.calls+=1;raise TimeoutError()
        client=Client()
        with patch('api.goclaw_sender_lab.create_authorized_intent',side_effect=IntentDenied):
            with self.assertRaises(IntentDenied):submit_once(*args,client=client)
            self.assertEqual(client.calls,0)
        with patch('api.goclaw_sender_lab.create_authorized_intent',return_value={'status':'pending','call_id':None}),patch('api.goclaw_sender_lab.claim_submission',side_effect=[True,False]):
            with self.assertRaises(SubmissionUncertain):submit_once(*args,client=client)
            with self.assertRaises(SubmissionUncertain):submit_once(*args,client=client)
            self.assertEqual(client.calls,1)
