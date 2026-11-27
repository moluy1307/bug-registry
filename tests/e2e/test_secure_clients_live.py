"""Opt-in HTTPS gateway integration against isolated GitLab and Archon labs."""
import datetime
import http.client
import ipaddress
import os
import ssl
import tempfile
import threading
import unittest
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

@unittest.skipUnless(os.environ.get('BRC_SECURE_CLIENTS_LIVE')=='1','isolated TLS lab required')
class SecureClientsLiveTest(unittest.TestCase):
    def test_real_gitlab_and_archon_through_authenticated_tls(self):
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from api.archon_reconciler import ArchonReader, ScopedRunStore
        from infrastructure.gitlab.readback import GitLabReadback
        from api.gitlab_issue_reconcile import IssueReconciler
        from api.gitlab_issue_link import link_issue
        from security import Principal
        from registry import Registry
        from adapter_archon import _record, reconcile, DispatchUnanswered
        from api.jobs import Jobs
        from server import make_server
        from tests.support import serve,http as test_http
        import hashlib,hmac,json
        import time
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        now=datetime.datetime.now(datetime.timezone.utc)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')])
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1))
              .not_valid_after(now+datetime.timedelta(hours=1))
              .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),False)
              .sign(key,hashes.SHA256()))
        class Gateway(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.server.upstream==56993 and self.headers.get('Authorization')!='Bearer lab-gateway-token':
                    self.send_error(401); return
                headers={'PRIVATE-TOKEN':self.headers.get('PRIVATE-TOKEN','')} if self.server.upstream==55993 else {}
                conn=http.client.HTTPConnection('127.0.0.1',self.server.upstream,timeout=5)
                conn.request('GET',self.path,headers=headers); response=conn.getresponse(); body=response.read()
                self.send_response(response.status)
                if response.getheader('X-Next-Page') is not None: self.send_header('X-Next-Page',response.getheader('X-Next-Page'))
                self.end_headers(); self.wfile.write(body); conn.close()
            def log_message(self,*args): pass
        with tempfile.TemporaryDirectory() as tmp:
            cf,kf=Path(tmp)/'cert.pem',Path(tmp)/'key.pem'
            cf.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            kf.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            servers=[]
            try:
                for port in (55993,56993):
                    server=ThreadingHTTPServer(('127.0.0.1',0),Gateway); server.upstream=port
                    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(cf,kf)
                    server.socket=context.wrap_socket(server.socket,server_side=True)
                    threading.Thread(target=server.serve_forever,daemon=True).start(); servers.append(server)
                opener=lambda:urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cf))))
                gitlab=GitLabReadback('https://127.0.0.1:'+str(servers[0].server_port),os.environ['BRC_GITLAB_LAB_TOKEN'],'1')
                gitlab.opener=opener(); mr=gitlab.merge_request('1','5')
                self.assertEqual(mr['state'],'merged'); self.assertTrue(mr.get('merged_at'))
                self.assertTrue(gitlab.merge_request_commits('1','5'))
                self.assertEqual(gitlab.issue('1','2')['state'],'closed')
                reg=Registry(os.environ['REGISTRY_DATABASE_URL'],'secure-lab-'+uuid.uuid4().hex,'project')
                bug=reg.occurrence('graylog_alert',uuid.uuid4().hex,'lab-proof',time.time())['bug_id']
                self.assertEqual(link_issue(reg,bug,'1','2',Principal(reg.tenant_id,reg.project_id,'lab-operator'),'synthetic lab association',gitlab),'linked')
                self.assertEqual(IssueReconciler(reg,gitlab).run_once()['checked'],1)
                with reg.connect() as db: self.assertEqual(db.execute('select state from gitlab_issue_links where tenant_id=%s',(reg.tenant_id,)).fetchone()['state'],'closed')
                second=reg.occurrence('graylog_alert',uuid.uuid4().hex,'second-lab-proof',time.time())['bug_id']
                channel='secure-lab-'+uuid.uuid4().hex; root=uuid.uuid4().hex
                reg.bind_channel(channel); reg.bind_message('lab-alert',channel,root,second,time.time())
                env={'REGISTRY_ISSUE_LINK_ENABLED':'enabled','REGISTRY_ISSUE_LINK_SECRET':'lab-link-only-secret',
                     'REGISTRY_ISSUE_LINK_TENANT':reg.tenant_id,'REGISTRY_ISSUE_LINK_PROJECT':reg.project_id,
                     'REGISTRY_ISSUE_LINK_GITLAB_PROJECT':'1','REGISTRY_ISSUE_LINK_ACTOR':'lab-integration',
                     'REGISTRY_GITLAB_READBACK_ORIGIN':gitlab.origin,'REGISTRY_GITLAB_READBACK_TOKEN':'lab-fixture'}
                with patch.dict(os.environ,env),patch('infrastructure.gitlab.readback.GitLabReadback',return_value=gitlab):
                    base,stop=serve(make_server(os.environ['REGISTRY_DATABASE_URL'],port=0))
                    try:
                        payload=json.dumps({'channel_id':channel,'buzz_event_id':root,'issue_iid':'2','evidence':'synthetic lab proof'}).encode()
                        stamp=str(int(time.time()));sig=hmac.new(env['REGISTRY_ISSUE_LINK_SECRET'].encode(),stamp.encode()+b'.'+payload,hashlib.sha256).hexdigest()
                        status,response=test_http(base+'/v1/integrations/gitlab-issue-link',payload,{'X-Timestamp':stamp,'X-Signature':sig},'POST')
                        self.assertEqual((status,response['result']),(200,'linked'))
                    finally:stop()
                run=os.environ['BRC_ARCHON_LAB_RUN']; dispatch='manual-'+uuid.uuid4().hex
                with reg.connect() as db: _record(reg,db,dispatch,bug,'running',time.time(),1,run,evidence={'reason':'manual lab test association'})
                archon=ArchonReader('https://127.0.0.1:'+str(servers[1].server_port),'lab-gateway-token',ScopedRunStore(reg)); archon.opener=opener()
                wrong=ArchonReader('https://127.0.0.1:'+str(servers[1].server_port),'wrong-token',ScopedRunStore(reg)); wrong.opener=opener()
                with self.assertRaises(DispatchUnanswered): wrong.find(dispatch)
                jobs=Jobs('fixture',reg.tenant_id,reg.project_id,env={},archon=lambda:reconcile(reg,archon))
                with patch('retention.purge',return_value={}): outcome=jobs.run_once()
                self.assertEqual(outcome['archon_reconcile'],'ok')
                with reg.connect() as db: row=db.execute('SELECT state FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND dispatch_key=%s',(reg.tenant_id,reg.project_id,dispatch)).fetchone()
                self.assertEqual(row['state'],'done')
            finally:
                for server in servers: server.shutdown(); server.server_close()
