"""Opt-in bounded parity against lab PostgreSQL and real NIP-98 signatures.

Membership is a fixture: this does not test a live Buzz relay or deployment.
"""
import json
import os
import threading
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor

try:
    from fastapi.testclient import TestClient
    from api.fastapi_experimental import create_app
    from served_identity import ServedVerifier
    from server import make_server
    from tests.support import TestKey
except ImportError:
    TestClient=None

DSN=os.environ.get('BRC_FASTAPI_LAB_DSN')
CHANNEL=os.environ.get('BRC_FASTAPI_LAB_CHANNEL')
TENANT=os.environ.get('BRC_FASTAPI_LAB_TENANT','lab')
PROJECT=os.environ.get('BRC_FASTAPI_LAB_PROJECT','desktop-demo')
ORIGIN='https://registry.example.test'


@unittest.skipUnless(TestClient and DSN and CHANNEL,'isolated lab DSN, channel and FastAPI dependencies required')
class FastAPINip98Lab(unittest.TestCase):
    def test_signed_list_parity_and_bounded_concurrency(self):
        class Membership:
            def any_member(self,*args):return 'allow'
        verifier=ServedVerifier(DSN,ORIGIN,rate_limit=lambda _:True)
        server=make_server(DSN,verifier=verifier,membership=Membership(),port=0)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        path=f'/v1/tenants/{TENANT}/projects/{PROJECT}/channels/{CHANNEL}/bugs?limit=3'
        key=TestKey()
        def headers():return {'Authorization':key.authorization('GET',ORIGIN+'/bug-registry'+path)}
        def old():
            req=urllib.request.Request(f'http://127.0.0.1:{server.server_port}'+path,headers=headers())
            with urllib.request.urlopen(req,timeout=10) as response:return response.status,json.load(response)
        try:
            with TestClient(create_app(dsn=DSN,verifier=verifier,membership=Membership())) as client:
                baseline=old(); response=client.get(path,headers=headers())
                self.assertEqual((response.status_code,response.json()),baseline)
                self.assertEqual(client.get(path).status_code,401)
                with ThreadPoolExecutor(max_workers=4) as pool:
                    responses=list(pool.map(lambda _:client.get(path,headers=headers()),range(8)))
                self.assertTrue(all((r.status_code,r.json())==baseline for r in responses))
        finally:
            server.shutdown();server.server_close();thread.join(timeout=2)

    def test_operator_release_denied_with_real_signature(self):
        class Membership:
            def member_with_proof(self,*args):return 'deny'
        class Authority:
            def can_release_claim(self,*args):return 'deny'
        verifier=ServedVerifier(DSN,ORIGIN,rate_limit=lambda _:True)
        key=TestKey();bug='5dcf9bb3-de3a-49b1-b42b-193fdbcd08af';claim='12345678-1234-1234-1234-123456789abc'
        path=f'/v1/tenants/{TENANT}/projects/{PROJECT}/channels/{CHANNEL}/bugs/{bug}/claims/{claim}/release'
        body=json.dumps({'reason':'lab parity'}).encode()
        def headers():return {'Authorization':key.authorization('POST',ORIGIN+'/bug-registry'+path,body),'Content-Type':'application/json'}
        with patch.dict(os.environ,{'REGISTRY_OPERATOR_CLAIM_RELEASE':'enabled'}):
            server=make_server(DSN,verifier=verifier,membership=Membership(),claim_permission=Authority(),port=0)
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                req=urllib.request.Request(f'http://127.0.0.1:{server.server_port}'+path,data=body,headers=headers(),method='POST')
                with self.assertRaises(urllib.error.HTTPError) as old:urllib.request.urlopen(req,timeout=10)
                with TestClient(create_app(dsn=DSN,verifier=verifier,membership=Membership(),claim_permission=Authority())) as client:
                    new=client.post(path,content=body,headers=headers())
                    self.assertEqual((old.exception.code,new.status_code),(404,404))
            finally:server.shutdown();server.server_close();thread.join(timeout=2)
