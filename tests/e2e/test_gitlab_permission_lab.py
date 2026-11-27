"""A synthetic HTTPS GitLab authority exercises the identity boundary."""
import importlib.util
import unittest
if importlib.util.find_spec('api.gitlab_permission_lab') is None:
    raise unittest.SkipTest('optional local lab module unavailable')
import ipaddress,json,os,ssl,tempfile,threading,time,unittest,uuid
from datetime import datetime,timedelta,timezone
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from membership import ALLOW,DENY,UNAVAILABLE

class PermissionLabTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        now=datetime.now(timezone.utc);name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')])
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
              .not_valid_after(now+timedelta(hours=1)).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'),x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),False)
              .sign(key,hashes.SHA256()))
        cls.tmp=tempfile.TemporaryDirectory();cls.ca=Path(cls.tmp.name)/'ca.pem';pem=Path(cls.tmp.name)/'key.pem'
        cls.ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        pem.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.headers.get('PRIVATE-TOKEN')!='fixture-user-token':self.send_error(401);return
                data=({'id':self.server.user} if self.path=='/api/v4/user' else
                      {'id':self.server.project,'issues_access_level':self.server.issues,
                       'permissions':{'project_access':{'access_level':self.server.access}}})
                raw=json.dumps(data).encode();self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
            def log_message(self,*args):pass
        cls.server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        cls.server.user=42;cls.server.project=10;cls.server.access=30;cls.server.issues='enabled'
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cls.ca,pem);cls.server.socket=ctx.wrap_socket(cls.server.socket,server_side=True)
        threading.Thread(target=cls.server.serve_forever,daemon=True).start()
        cls.origin='https://127.0.0.1:'+str(cls.server.server_port)
    @classmethod
    def tearDownClass(cls):cls.server.shutdown();cls.server.server_close();cls.tmp.cleanup()
    def setUp(self):self.server.user=42;self.server.project=10;self.server.access=30;self.server.issues='enabled'
    def client(self,**kwargs):
        from api.gitlab_permission_lab import GitLabLabPermission
        return GitLabLabPermission(self.origin,{'buzz-key':42},lambda actor:'fixture-user-token',ca_file=str(self.ca),timeout=3,**kwargs)
    def test_current_identity_project_permission_and_revocation(self):
        client=self.client()
        self.assertEqual(client.can_create_issue('buzz-key','10'),ALLOW)
        self.server.access=10;self.assertEqual(client.can_create_issue('buzz-key','10'),DENY)
        self.server.access=30;self.server.issues='disabled';self.assertEqual(client.can_create_issue('buzz-key','10'),DENY)
        self.server.issues='enabled';self.server.user=43;self.assertEqual(client.can_create_issue('buzz-key','10'),DENY)
        self.server.user=42;self.server.project=11;self.assertEqual(client.can_create_issue('buzz-key','10'),UNAVAILABLE)
        self.assertEqual(client.can_create_issue('other','10'),DENY)
    def test_invalid_or_untrusted_authority_fails_closed(self):
        from api.gitlab_permission_lab import GitLabLabPermission
        with self.assertRaises(ValueError):GitLabLabPermission('https://gitlab.example',{},lambda _:None,ca_file=str(self.ca))
        client=GitLabLabPermission(self.origin,{'buzz-key':42},lambda _: 'bad-token',ca_file=str(self.ca))
        self.assertEqual(client.can_create_issue('buzz-key','10'),UNAVAILABLE)
        self.assertEqual(self.client().can_create_issue('buzz-key','../../bad'),DENY)
        self.assertEqual(self.client().can_create_issue([], '10'),DENY)
