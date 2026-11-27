import os
import unittest
from unittest.mock import patch
from deploy.n8n import archon_gateway_caller as caller


class GatewayCallerTest(unittest.TestCase):
    event = {'project_id':'1','issue_iid':'2','run_id':'12345678-1234-1234-1234-123456789abc'}
    env = {'REGISTRY_ORIGIN':'https://registry.example','ARCHON_GATEWAY_ORIGIN':'https://gateway.example',
           'REGISTRY_CA_FILE':'fixture','ARCHON_GATEWAY_CA_FILE':'fixture',
           'ARCHON_GATEWAY_CLIENT_CERT_FILE':'fixture','ARCHON_GATEWAY_CLIENT_KEY_FILE':'fixture'}

    def exercise(self, responses):
        class TLS:
            def load_cert_chain(self, *args): pass
        calls=[]
        def submit(opener,url,body,headers):
            calls.append((url,body)); value=responses[len(calls)-1]
            if isinstance(value,Exception): raise value
            return value
        with patch.dict(os.environ,self.env), patch.object(caller,'config_secret',return_value='fixture-secret'), \
             patch.object(caller.ssl,'create_default_context',return_value=TLS()), \
             patch.object(caller,'submit',side_effect=submit):
            return caller.run(self.event),calls

    def test_hold_never_reaches_gateway(self):
        result,calls=self.exercise([(200,{'action':'hold','reason':'merge_request_open'})])
        self.assertEqual(result['action'],'hold');self.assertEqual(len(calls),1)

    def test_gateway_timeout_never_retries(self):
        claim='22345678-1234-1234-1234-123456789abc'
        result,calls=self.exercise([(200,{'action':'start','claim_id':claim}),
                                    (200,{'action':'start'}),TimeoutError()])
        self.assertEqual(result['reason'],'gateway_start_uncertain');self.assertEqual(len(calls),3)

    def test_full_contract(self):
        claim='22345678-1234-1234-1234-123456789abc'
        result,calls=self.exercise([(200,{'action':'start','claim_id':claim}),(200,{'action':'start'}),
                                    (202,{'status':'submitted','run_id':self.event['run_id']})])
        self.assertEqual(result['action'],'submitted');self.assertEqual(len(calls),3)


if __name__ == '__main__': unittest.main()
