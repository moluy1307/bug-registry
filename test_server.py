from testsupport import free_port
import json
import threading
import unittest
import uuid
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from security import Principal
from server import make_server
from test_security import Verifier
from test_registry import DSN

class TestMembership:
    metrics = staticmethod(lambda *args: None)
    def any_member(self, actor, channels): return 'allow'

class ServerTests(unittest.TestCase):
    def test_server_does_not_modify_shared_authority(self):
        authority = TestMembership()
        original = authority.metrics
        first = make_server(DSN, port=free_port(), membership=authority)
        second = make_server(DSN, port=free_port(), membership=authority)
        try:
            self.assertIs(authority.metrics, original)
        finally:
            first.server_close(); second.server_close()

    def ingest(self, base, tenant, project, data, secret='fake-ingest-key', name=None, **headers):
        """POST an occurrence as the HMAC-signed ingest source configured for (tenant, project)."""
        import os
        from testsupport import hmac_headers, http
        name=name or 'ing'+uuid.uuid4().hex[:8]
        prefix='REGISTRY_INGEST_'+name.upper()
        for key,value in ((prefix,'fake-ingest-key'),(prefix+'_TENANT',tenant),(prefix+'_PROJECT',project)):
            os.environ[key]=value; self.addCleanup(os.environ.pop,key,None)
        body=json.dumps(data).encode()
        return http(base+'/v1/tenants/%s/projects/%s/occurrences' % (tenant,project),body,dict(hmac_headers(secret,body),**{'X-Ingest-Source':name},**headers))
    def test_trusted_ingest_creates_occurrences_with_their_candidates(self):
        from registry import Registry
        project=uuid.uuid4().hex; store=Registry(DSN,'a',project)
        first=store.occurrence('s','first','sig')
        base=self.start(None)
        code,result=self.ingest(base,'a',project,{'source':'s','key':'next','signature':'sig','environment':'prod'})
        self.assertEqual(code,201)
        self.assertEqual([c['bug_id'] for c in result['candidates']],[first['bug_id']])
        again=self.ingest(base,'a',project,{'source':'s','key':'next','signature':'sig','environment':'prod'})
        self.assertEqual((again[0],again[1]['occurrence_id']),(201,result['occurrence_id']))
    def test_occurrences_refuse_client_principals_and_unsigned_requests(self):
        from registry import Registry
        project=uuid.uuid4().hex
        base=self.start(Verifier(Principal('a',project,'actor')))
        url=base+'/v1/tenants/a/projects/%s/occurrences' % project
        # A verified client principal is not an ingest service.
        self.assertEqual(self.call(url,{'source':'s','key':'k','signature':'sig'})[0],401)
        from testsupport import http
        body=json.dumps({'source':'s','key':'k','signature':'sig'}).encode()
        self.assertEqual(http(url,body,{'Authorization':'Nostr e30='})[0],403)
        self.assertEqual(self.ingest(base,'a',project,{'source':'s','key':'k','signature':'sig'},secret='wrong-key')[0],401)
        stale=self.ingest(base,'a',project,{'source':'s','key':'k','signature':'sig'},**{'X-Timestamp':'1'})
        self.assertEqual(stale[0],401)
        with Registry(DSN,'a',project).connect() as db:
            self.assertEqual(db.execute('SELECT count(*) AS n FROM occurrences WHERE tenant_id=%s AND project_id=%s',('a',project)).fetchone()['n'],0)
    def test_ingest_scope_must_equal_the_path_scope(self):
        import os
        from testsupport import hmac_headers, http
        project=uuid.uuid4().hex; base=self.start(None)
        name='ing'+uuid.uuid4().hex[:8]; prefix='REGISTRY_INGEST_'+name.upper()
        for key,value in ((prefix,'fake-ingest-key'),(prefix+'_TENANT','a'),(prefix+'_PROJECT',project)):
            os.environ[key]=value; self.addCleanup(os.environ.pop,key,None)
        body=json.dumps({'source':'s','key':'k','signature':'sig'}).encode()
        for tenant,proj in (('b',project),('a',uuid.uuid4().hex)):
            url=base+'/v1/tenants/%s/projects/%s/occurrences' % (tenant,proj)
            self.assertEqual(http(url,body,dict(hmac_headers('fake-ingest-key',body),**{'X-Ingest-Source':name}))[0],403)
    def start(self, verifier):
        # Choose a free port in this lane's range; the probe cannot reserve it until bind.
        server=make_server(DSN,verifier,port=free_port(),membership=TestMembership())
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close); self.addCleanup(server.shutdown)
        return 'http://127.0.0.1:%s' % server.server_port
    def call(self, url, data=None):
        try:
            with urlopen(Request(url,data=json.dumps(data).encode() if data is not None else None),timeout=5) as r: return r.status,json.load(r)
        except HTTPError as e: return e.code,json.load(e)
    def test_denies_cross_scope_read_and_write(self):
        base=self.start(Verifier(Principal('a','p','actor')))
        self.assertEqual(self.call(base+'/v1/tenants/b/projects/p/bugs/'+str(uuid.uuid4()))[0],404)
        self.assertEqual(self.call(base+'/v1/tenants/b/projects/p/bugs/'+str(uuid.uuid4())+'/axes',{'axis':'investigation','state':'new','details':{}})[0],404)
        self.assertEqual(self.call(base+'/v1/tenants/b/projects/p/decisions',{'occurrence_id':str(uuid.uuid4()),'bug_id':str(uuid.uuid4()),'decision':'reject','evidence':{'reason':'r'}})[0],404)
    def test_unavailable_verifier_is_503(self):
        base=self.start(None)
        self.assertEqual(self.call(base+'/v1/tenants/a/projects/p/bugs/'+str(uuid.uuid4()))[0],503)


    def test_axis_read_hides_unconfirmed_state(self):
        from registry import Registry
        project=uuid.uuid4().hex; store=Registry(DSN,'a',project)
        bug=store.occurrence('s','k','sig')['bug_id']
        store.axis(bug,'code_change','none','git',1,1,{})
        store.axis(bug,'code_change','merged','git',2,2,{})
        base=self.start(Verifier(Principal('a',project,'actor')))
        code,result=self.call(base+'/v1/tenants/a/projects/'+project+'/bugs/'+bug+'/axes')
        self.assertEqual(code,200); self.assertIsNone(result['axes'][0]['state']); self.assertFalse(result['axes'][0]['confirmed'])
