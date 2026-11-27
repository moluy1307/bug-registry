import hashlib,hmac,json,os,pathlib,time,unittest,uuid
from unittest.mock import patch
import psycopg
from psycopg.conninfo import make_conninfo
from server import make_server
from tests.support import serve,http

DSN=os.environ.get('REGISTRY_DATABASE_URL')
@unittest.skipUnless(DSN,'lab PostgreSQL required')
class ObservationInboxTest(unittest.TestCase):
    def test_authenticated_scope_idempotency_and_conflict(self):
        schema='mcp_inbox_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        try:
            dsn=make_conninfo(DSN,options='-c search_path='+schema+',public')
            with psycopg.connect(dsn) as db:db.execute(pathlib.Path('migrations/054_mcp_observation_inbox.up.sql').read_text())
            source,webhook,call,agent,server=[str(uuid.uuid4()) for _ in range(5)]
            env={'REGISTRY_MCP_OBSERVATION_ENABLED':'enabled','REGISTRY_MCP_OBSERVATION_SECRET':'dedicated-lab',
                 'REGISTRY_MCP_OBSERVATION_TENANT':'lab','REGISTRY_MCP_OBSERVATION_PROJECT':'project',
                 'REGISTRY_MCP_OBSERVATION_SOURCE_TENANT':source,'REGISTRY_MCP_OBSERVATION_WEBHOOK':webhook,
                 'REGISTRY_MCP_OBSERVATION_AGENT':agent,'REGISTRY_MCP_OBSERVATION_SERVER':server,'REGISTRY_MCP_OBSERVATION_GITLAB_PROJECT':'42'}
            data={'tenant_id':source,'webhook_id':webhook,'call_id':call,'agent_id':agent,'server_id':server,'tool_call_id':'tool-1','project_id':42,'issue_iid':7}
            def send(url,value,secret='dedicated-lab'):
                body=json.dumps(value,separators=(',',':')).encode();stamp=str(int(time.time()))
                sig=hmac.new(secret.encode(),stamp.encode()+b'.'+body,hashlib.sha256).hexdigest()
                return http(url,body,{'X-Timestamp':stamp,'X-Signature':sig},'POST')
            with patch.dict(os.environ,env):
                base,stop=serve(make_server(dsn))
                try:
                    url=base+'/v1/integrations/goclaw-mcp-observation'
                    self.assertEqual(send(url,data,'wrong')[0],401)
                    self.assertEqual(send(url,{**data,'project_id':43})[0],403)
                    self.assertEqual(send(url,data)[1]['result'],'received')
                    self.assertEqual(send(url,data)[1]['result'],'duplicate')
                    self.assertEqual(send(url,{**data,'issue_iid':8})[0],409)
                finally:stop()
            with psycopg.connect(dsn) as db:self.assertEqual(db.execute('select count(*) from mcp_observation_inbox').fetchone()[0],1)
        finally:
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))
