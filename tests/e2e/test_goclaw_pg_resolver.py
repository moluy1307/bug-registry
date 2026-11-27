import os,pathlib,unittest,uuid
import psycopg
from psycopg.conninfo import make_conninfo
from infrastructure.goclaw.resolver import GoClawPGResolver
from api.goclaw_recovery import reconcile_submission,SubmissionUncertain
from api.goclaw_durable_intent import create_intent
from registry import Registry

DSN=os.environ.get('REGISTRY_DATABASE_URL')
@unittest.skipUnless(DSN,'lab PostgreSQL required')
class ResolverTest(unittest.TestCase):
    def test_scoped_resolver_recovers_only_matching_hash(self):
        schema='resolver_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:
                db.execute('''CREATE TABLE webhooks (id uuid,tenant_id uuid,agent_id uuid,kind text)''')
                db.execute('''CREATE TABLE webhook_calls (id uuid,tenant_id uuid,webhook_id uuid,agent_id uuid,idempotency_key text,mode text,request_payload jsonb)''')
                db.execute(pathlib.Path('migrations/046_goclaw_durable_intents.up.sql').read_text())
                db.execute(pathlib.Path('migrations/062_goclaw_submit_queue.up.sql').read_text())
            tenant,webhook,agent,call,key=(str(uuid.uuid4()) for _ in range(5));reg=Registry(dsn,'lab',uuid.uuid4().hex)
            bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'safe')['bug_id'];digest='a'*64
            create_intent(dsn,tenant=reg.tenant_id,project=reg.project_id,bug=bug,agent=agent,key=key,request_hash=digest)
            with psycopg.connect(dsn) as db:
                db.execute("INSERT INTO webhooks VALUES (%s,%s,%s,'llm')",(webhook,tenant,agent))
                db.execute("INSERT INTO webhook_calls VALUES (%s,%s,%s,%s,%s,'async',jsonb_build_object('body_hash',%s::text))",(call,tenant,webhook,agent,key,'b'*64))
                db.execute('INSERT INTO goclaw_submit_claim (tenant_id,project_id,idempotency_key) VALUES (%s,%s,%s)',(reg.tenant_id,reg.project_id,key))
                db.execute("INSERT INTO goclaw_investigation_queue (tenant_id,project_id,bug_id,request_id,state) VALUES (%s,%s,%s,%s,'uncertain')",(reg.tenant_id,reg.project_id,bug,key))
            resolver=GoClawPGResolver(dsn,tenant,webhook,agent)
            with self.assertRaises(SubmissionUncertain):reconcile_submission(dsn,reg.tenant_id,reg.project_id,key,resolver,production=True)
            with psycopg.connect(dsn) as db:db.execute("UPDATE webhook_calls SET request_payload=jsonb_build_object('body_hash',%s::text)",(digest,))
            self.assertEqual(reconcile_submission(dsn,reg.tenant_id,reg.project_id,key,resolver,production=True),call)
            with psycopg.connect(dsn) as db:self.assertEqual(db.execute('SELECT state FROM goclaw_investigation_queue').fetchone()[0],'submitted')
            self.assertIsNone(GoClawPGResolver(dsn,tenant,str(uuid.uuid4()),agent).lookup(key))
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))
