import importlib.util
import unittest
if importlib.util.find_spec('api.goclaw_sender_http_lab') is None:
    raise unittest.SkipTest('optional local lab module unavailable')
import ipaddress,json,ssl,tempfile,threading,time,unittest,uuid
from datetime import datetime,timedelta,timezone
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa

class SenderHTTPTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        now=datetime.now(timezone.utc);name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'127.0.0.1')])
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),False).sign(key,hashes.SHA256()))
        cls.tmp=tempfile.TemporaryDirectory();cls.cert=Path(cls.tmp.name)/'cert.pem';pk=Path(cls.tmp.name)/'key.pem'
        cls.cert.write_bytes(cert.public_bytes(serialization.Encoding.PEM));pk.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body=self.rfile.read(int(self.headers['Content-Length']))
                self.server.received=(self.path,self.headers.get('Authorization'),self.headers.get('Idempotency-Key'),body)
                if self.server.delay:time.sleep(self.server.delay)
                try:
                    raw=self.server.response;self.send_response(self.server.status);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
                except (OSError,ssl.SSLError):pass
            def log_message(self,*args):pass
        cls.server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cls.cert,pk);cls.server.socket=ctx.wrap_socket(cls.server.socket,server_side=True)
        threading.Thread(target=cls.server.serve_forever,daemon=True).start()
        cls.origin='https://127.0.0.1:'+str(cls.server.server_port)
    @classmethod
    def tearDownClass(cls):cls.server.shutdown();cls.server.server_close();cls.tmp.cleanup()
    def setUp(self):self.server.status=202;self.server.response=json.dumps({'status':'queued','call_id':str(uuid.uuid4())}).encode();self.server.delay=0
    def test_exact_body_key_and_response(self):
        from api.goclaw_sender_http_lab import GoClawLabHTTP
        client=GoClawLabHTTP(self.origin,'fixture-token',ca_file=str(self.cert));body=b'{"x": 1, "x":2}';key=str(uuid.uuid4())
        result=client.start(key,body)
        self.assertEqual(result,json.loads(self.server.response))
        self.assertEqual(self.server.received,('/v1/webhooks/llm','Bearer fixture-token',key,body))
    def test_invalid_scope_bad_response_and_timeout_fail(self):
        from api.goclaw_sender_http_lab import GoClawLabHTTP
        with self.assertRaises(ValueError):GoClawLabHTTP('https://example.com','x',ca_file=str(self.cert))
        with self.assertRaises(ValueError):GoClawLabHTTP('http://127.0.0.1','x',ca_file=str(self.cert))
        client=GoClawLabHTTP(self.origin,'fixture-token',ca_file=str(self.cert),timeout=.2)
        for code,body in [(500,b'{}'),(302,b'{}'),(200,b'{"status":"done"}'),(202,b'{'),(202,b'{"status":"queued","call_id":"bad"}'),(202,b'x'*65537)]:
            self.server.status=code;self.server.response=body
            with self.assertRaises(Exception):client.start(str(uuid.uuid4()),b'{}')
        self.server.status=202;self.server.response=b'{}';self.server.delay=.5
        with self.assertRaises(TimeoutError):client.start(str(uuid.uuid4()),b'{}')
