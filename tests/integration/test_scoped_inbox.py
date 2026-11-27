import hashlib, hmac, os, unittest, uuid
from inbox import receive
from tests.integration.test_registry import DSN

class ScopedInboxTests(unittest.TestCase):
    def test_scope_is_derived_from_secret_binding(self):
        delivery=uuid.uuid4().hex
        for name, tenant in [('alpha','a'),('beta','b')]:
            os.environ['REGISTRY_WEBHOOK_'+name.upper()]='key-'+name
            os.environ['REGISTRY_WEBHOOK_'+name.upper()+'_TENANT']=tenant
            os.environ['REGISTRY_WEBHOOK_'+name.upper()+'_PROJECT']='p'
            sig=hmac.new(('key-'+name).encode(),b'1000.{}',hashlib.sha256).hexdigest()
            result=receive(DSN,name,delivery,'1000',b'{}',sig,lambda db, scope: {'scope':scope},now=1000)
            self.assertEqual(result['scope'],[tenant,'p'])
