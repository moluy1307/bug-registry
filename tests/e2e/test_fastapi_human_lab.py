"""Opt-in disposable PostgreSQL parity for human observation idempotency."""
import json,os,threading,time,unittest,urllib.request,uuid
import psycopg
from psycopg.conninfo import make_conninfo
try:
    from fastapi.testclient import TestClient
    from api.fastapi_experimental import create_app
except ImportError:TestClient=None
from registry import Registry
from security import Principal
from server import make_server
from pathlib import Path

DSN=os.environ.get('BRC_FASTAPI_LAB_DSN')
@unittest.skipUnless(TestClient and DSN,'lab database and experimental dependencies required')
class HumanParity(unittest.TestCase):
    def test_observation_shared_transaction_and_replay(self):
        schema='human_parity_'+uuid.uuid4().hex
        with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(schema)))
        dsn=make_conninfo(DSN,options='-c search_path='+schema+',public');server=None
        try:
            with psycopg.connect(dsn) as db:
                for p in sorted(Path('migrations').glob('*.up.sql')):db.execute(p.read_text())
            registry=Registry(dsn,'lab','human');bug=registry.occurrence('graylog_alert','event','signature')['bug_id']
            registry.bind_channel('chan');registry.bind_message('event','chan','message',bug,time.time())
            class Verifier:
                def verify(self,h):return Principal('lab','human','reviewer')
            class Membership:
                def any_member(self,*a):return 'allow'
            server=make_server(dsn,verifier=Verifier(),membership=Membership());threading.Thread(target=server.serve_forever,daemon=True).start()
            path=f'/v1/tenants/lab/projects/human/bugs/{bug}/axes';body=json.dumps({'axis':'investigation','state':'investigating','details':{}}).encode();headers={'Idempotency-Key':'fixture','Content-Type':'application/json'}
            with TestClient(create_app(dsn=dsn,verifier=Verifier(),membership=Membership())) as client:
                req=urllib.request.Request('http://127.0.0.1:'+str(server.server_port)+path,data=body,headers=headers,method='POST')
                with urllib.request.urlopen(req) as response:self.assertEqual((response.status,json.load(response)['result']),(200,'applied'))
                response=client.post(path,content=body,headers=headers)
                self.assertEqual((response.status_code,response.json()['result']),(200,'duplicate'))
        finally:
            if server:server.shutdown();server.server_close()
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(schema)))
