import json, unittest, uuid
from registry import Registry
from tests.integration.test_registry import DSN
from tests.integration import test_server as server_tests
from tests.unit.test_security import Verifier
from security import Principal
from tests.support import http
class WriteRouteTests(server_tests.ServerTestHelpers, unittest.TestCase):
    def test_axis_write_route_uses_scoped_bug(self):
        project=uuid.uuid4().hex
        base=self.start(Verifier(Principal('a',project,'actor')))
        prefix=base+'/v1/tenants/a/projects/'+project
        bug=Registry(DSN,'a',project).occurrence('s','k','sig')['bug_id']
        body=json.dumps({'axis':'investigation','state':'investigating','details':{}}).encode()
        status,result=http(prefix+'/bugs/'+bug+'/axes',body,{'Idempotency-Key':'k-1'})
        self.assertEqual((status,result),(200,{'result':'applied'}))
        axis=Registry(DSN,'a',project).axes(bug)[0]
        self.assertEqual((axis['state'],axis['source'],axis['details']['actor']),('investigating','human','actor'))
