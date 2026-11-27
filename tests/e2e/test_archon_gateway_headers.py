import http.client, os, threading, unittest
from unittest.mock import patch
from api.archon_gateway_http import make_server

class Context:
    minimum_version=None
    verify_mode=None
    def load_cert_chain(self,*a): pass
    def load_verify_locations(self,*a,**k): pass
    def wrap_socket(self,socket,**kwargs): return socket

class GatewayHeaderTests(unittest.TestCase):
    def test_ambiguous_framing_rejected_before_consumption(self):
        with patch.dict(os.environ,{'REGISTRY_GOCLAW_REVIEW_STORE':'production'}), \
             patch('api.archon_gateway_http.ssl.create_default_context',side_effect=lambda *a,**k:Context()), \
             patch('api.archon_gateway_http.Registry'), \
             patch('api.archon_gateway_http.consume') as consume:
            server=make_server('dsn','tenant','project','x'*32,'archon','wf',
                'a8fc4119-f587-481c-a613-68acc1299be1',cert='c',key='k',client_ca='ca',archon_ca='ca',
                archon_client_cert='c',archon_client_key='k',archon_token='token')
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                c=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3)
                c.putrequest('POST','/v1/integrations/archon-start')
                c.putheader('Authorization','Bearer '+'x'*32)
                c.putheader('Content-Type','application/json')
                c.putheader('Content-Length','2')
                c.putheader('Content-Length','2')
                c.endheaders(b'{}')
                self.assertEqual(c.getresponse().status,400)
                consume.assert_not_called()
                c.close()
            finally:
                server.shutdown();server.server_close();thread.join()
