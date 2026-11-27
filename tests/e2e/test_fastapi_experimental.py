import hashlib
import hmac
import json
import os
import time
import unittest
import threading
from unittest.mock import patch
import uuid

try:
    from fastapi.testclient import TestClient
    from api.fastapi_experimental import create_app
except ImportError:
    TestClient = None


@unittest.skipUnless(TestClient, 'install experimental FastAPI dependencies')
class ExperimentalFastAPITest(unittest.TestCase):
    def test_standalone_bootstrap_requires_server_scope_and_https(self):
        import tempfile
        from pathlib import Path
        from api.standalone_bootstrap import from_env
        with tempfile.TemporaryDirectory() as tmp:
            password = Path(tmp) / 'password'
            password.write_text('fixture-password-16-chars', encoding='utf-8')
            env = {'REGISTRY_FASTAPI_STANDALONE':'enabled', 'REGISTRY_TENANT_ID':'t',
                   'REGISTRY_PROJECT_ID':'p', 'REGISTRY_GUI_USER':'viewer',
                   'REGISTRY_GUI_PASSWORD_FILE':str(password), 'REGISTRY_GUI_PUBLIC_HOST':'registry.example'}
            with self.assertRaises(ValueError): from_env(env, 'dsn')
            env['REGISTRY_GUI_HTTPS_ENFORCED']='enabled'
            scope, auth, operator, tls = from_env(env, 'dsn')
            self.assertEqual(scope[:3], ('dsn', 't', 'p'))
            self.assertTrue(tls)
            self.assertIsNone(operator)
            self.assertEqual(auth.authenticate('127.0.0.1','registry.example','',443)[0],401)

    def test_standalone_assets_and_deep_link_require_authentication(self):
        import base64
        from api.standalone_auth import StandaloneAuth
        token='Basic '+base64.b64encode(b'viewer:fixture-password-16-chars').decode()
        auth=StandaloneAuth(token.encode(),public_host='testserver')
        with TestClient(create_app(standalone_scope=('dsn','t','p',{}),standalone_auth=auth)) as client:
            self.assertEqual(client.get('/standalone').status_code,401)
            result=client.get('/?bug=abc',headers={'authorization':token},follow_redirects=False)
            self.assertEqual(result.status_code,302)
            self.assertEqual(result.headers['location'],'/standalone?bug=abc')
            self.assertEqual(client.get('/standalone',headers={'authorization':token}).status_code,200)

    def test_standalone_rejects_ambiguous_authentication_headers(self):
        from api.standalone_auth import StandaloneAuth
        auth = StandaloneAuth(b'Basic viewer', public_host='testserver')
        with TestClient(create_app(standalone_scope=('dsn', 'tenant', 'project', {}), standalone_auth=auth)) as client:
            result = client.get('/standalone/api/overview', headers=[('authorization', 'Basic viewer'), ('authorization', 'Basic other')])
            self.assertEqual(result.status_code, 400)
            self.assertEqual(result.json(), {'error': 'invalid_request'})

    def test_encoded_registry_prefix_is_not_routed(self):
        # Routers decode percent escapes before matching. Legacy routes use
        # the raw path, including when the version prefix itself is encoded.
        with TestClient(create_app()) as client:
            for path in ('/%76%31/gui-auth-config', '/v1/%67ui-auth-config'):
                response = client.get(path)
                self.assertEqual(response.status_code, 404)
                self.assertEqual(response.json(), {'error': 'not_found'})

    def test_liveness_is_explicit_and_not_cached(self):
        with TestClient(create_app()) as client:
            result = client.get('/health/live')
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.json(), {'status': 'alive', 'mode': 'experimental'})
            self.assertEqual(result.headers['cache-control'], 'no-store')

    def test_metrics_are_native_without_database(self):
        with TestClient(create_app()) as client:
            result = client.get('/metrics')
            self.assertEqual(result.status_code, 200)
            self.assertIn('registry_membership_allow_total', result.text)
            self.assertEqual(client.get('/metrics?ignored=1').status_code, 404)

    def test_business_routes_and_docs_are_not_exposed(self):
        with TestClient(create_app()) as client:
            for path in ('/v1/gui-auth-config', '/docs', '/openapi.json'):
                self.assertEqual(client.get(path).status_code, 404)

    def test_annotation_uses_existing_raw_body_auth_and_service(self):
        body=json.dumps({'backlog':[{'message':'fixture'}]},separators=(',',':')).encode()
        stamp=str(int(time.time())); secret='fixture-secret'
        signature=hmac.new(secret.encode(),stamp.encode()+b'.'+body,hashlib.sha256).hexdigest()
        headers={'X-Ingest-Source':'demo','X-Timestamp':stamp,'X-Signature':signature}
        env={'REGISTRY_INGEST_DEMO':secret,'REGISTRY_INGEST_DEMO_TENANT':'lab',
             'REGISTRY_INGEST_DEMO_PROJECT':'demo','REGISTRY_INGEST_DEMO_ENVIRONMENT':'dev',
             'REGISTRY_DATABASE_URL':'fixture-dsn'}
        with patch.dict(os.environ,env), patch('api.fastapi_experimental.annotate',return_value=(200,{'line':'fixture'})) as service:
            with TestClient(create_app()) as client:
                path='/v1/tenants/lab/projects/demo/alerts/annotate'
                result=client.post(path,content=body,headers=headers)
                self.assertEqual((result.status_code,result.json()),(200,{'line':'fixture'}))
                self.assertEqual(service.call_args.kwargs['environment'],'dev')
                self.assertEqual(client.post(path,content=body+b' ',headers=headers).status_code,401)
                self.assertEqual(client.post(path+'?unexpected=1',content=body,headers=headers).status_code,404)
                self.assertEqual(client.post('/v1/tenants/lab/projects/other/alerts/annotate',content=body,headers=headers).status_code,403)
                self.assertEqual(client.post(path,content=body,headers=[*headers.items(),('X-Ingest-Source','demo')]).status_code,401)

    def test_webhook_preserves_raw_body_and_error_mapping(self):
        payload=b'{"arbitrary": "bytes"}'
        env={'REGISTRY_DATABASE_URL':'fixture-dsn'}
        headers={'X-Delivery-Id':'fixture-delivery','X-Timestamp':'123','X-Signature':'fixture'}
        with patch.dict(os.environ,env), patch('api.fastapi_experimental.inbox.accept',return_value=(202,{'result':'processed'})) as accept:
            with TestClient(create_app()) as client:
                result=client.post('/v1/webhooks/n8n',content=payload,headers=headers)
                self.assertEqual((result.status_code,result.json()),(202,{'result':'processed'}))
                self.assertEqual(accept.call_args.args[4],payload)
                self.assertIn('registry_inbox_processed_total 1',client.get('/metrics').text)
                accept.side_effect=PermissionError()
                self.assertEqual(client.post('/v1/webhooks/n8n',content=payload,headers=headers).status_code,403)
                self.assertEqual(client.post('/v1/webhooks/n8n',content=payload).status_code,400)

    def test_webhook_honors_injected_database(self):
        headers={'X-Delivery-Id':'delivery','X-Timestamp':'123','X-Signature':'fixture'}
        with patch.dict(os.environ,{},clear=True), patch('api.fastapi_experimental.inbox.accept',return_value=(200,{'ok':True})) as accept:
            with TestClient(create_app(dsn='injected')) as client:
                self.assertEqual(client.post('/v1/webhooks/n8n',content=b'{}',headers=headers).status_code,200)
                self.assertEqual(accept.call_args.args[0],'injected')

    def test_snapshot_fail_closed_before_database(self):
        from security import Principal
        class Verifier:
            def verify(self,handler): return Principal('lab','demo','user')
        path='/v1/tenants/lab/projects/demo/channels/private/bugs/'+str(uuid.uuid4())+'/snapshot'
        with TestClient(create_app(dsn='fixture',verifier=Verifier())) as client:
            self.assertEqual(client.get(path).status_code,503)
        class Membership:
            def any_member(self,*args): return 'deny'
        with patch('api.fastapi_experimental.resolve_channel',return_value=('lab','demo')):
            with TestClient(create_app(dsn='fixture',verifier=Verifier(),membership=Membership())) as client:
                self.assertEqual(client.get(path).status_code,404)
                self.assertEqual(client.get(path+'?extra=1').status_code,404)

    def test_list_query_validation_and_authority(self):
        from security import Principal
        class Verifier:
            def verify(self,handler):
                self.path=handler.path
                return Principal('lab','demo','user')
        class Membership:
            def any_member(self,*args):return 'allow'
        verifier=Verifier();path='/v1/tenants/lab/projects/demo/channels/private/bugs'
        with patch('api.fastapi_experimental.resolve_channel',return_value=('lab','demo')), \
             patch('api.fastapi_experimental.list_channel',return_value={'bugs':[],'next_before':None}):
            with TestClient(create_app(dsn='fixture',verifier=verifier,membership=Membership())) as client:
                self.assertEqual(client.get(path+'?limit=20&before=30').status_code,200)
                self.assertTrue(verifier.path.endswith('?limit=20&before=30'))
                self.assertEqual(client.get(path+'?limit=1&limit=2').status_code,400)
                self.assertEqual(client.get(path+'?limit=101').status_code,400)

    def test_runtime_bootstrap_is_explicit_and_fail_closed(self):
        with patch.dict(os.environ,{'REGISTRY_DATABASE_URL':'fixture'},clear=True), \
             patch('api.fastapi_experimental.build_runtime_from_env',return_value=(None,None)) as build:
            with TestClient(create_app(bootstrap=True)) as client:
                self.assertEqual(client.get('/health/live').status_code,200)
                self.assertEqual(client.get('/v1/tenants/a/projects/b/channels/c/bugs').status_code,503)
            build.assert_called_once()

    def test_gui_auth_config_matches_viewer_membership(self):
        class Viewer:
            origin='https://relay.example'
            def member_with_proof(self,*args):return 'deny'
        with TestClient(create_app(membership=Viewer())) as client:
            response=client.get('/v1/gui-auth-config')
            self.assertEqual((response.status_code,response.json()),(200,{'relay_origin':'https://relay.example'}))
        with TestClient(create_app()) as client:
            self.assertEqual(client.get('/v1/gui-auth-config').status_code,404)

    def test_occurrence_ingest_requires_scoped_hmac(self):
        body=json.dumps({'source':'graylog','key':'event','signature':'sig'}).encode()
        stamp=str(int(time.time()));secret='fixture-secret'
        headers={'X-Ingest-Source':'demo','X-Timestamp':stamp,'X-Signature':hmac.new(secret.encode(),stamp.encode()+b'.'+body,hashlib.sha256).hexdigest()}
        env={'REGISTRY_INGEST_DEMO':secret,'REGISTRY_INGEST_DEMO_TENANT':'lab','REGISTRY_INGEST_DEMO_PROJECT':'demo'}
        with patch.dict(os.environ,env), patch('api.fastapi_experimental.Registry') as registry:
            registry.return_value.occurrence.return_value={'bug_id':'fixture'}
            with TestClient(create_app(dsn='fixture')) as client:
                path='/v1/tenants/lab/projects/demo/occurrences'
                response=client.post(path,content=body,headers=headers)
                self.assertEqual((response.status_code,response.json()),(201,{'bug_id':'fixture'}))
                self.assertEqual(client.post(path,content=body+b' ',headers=headers).status_code,401)
                self.assertEqual(client.post('/v1/tenants/lab/projects/other/occurrences',content=body,headers=headers).status_code,403)

    def test_gitlab_native_requires_single_headers_and_preserves_body(self):
        headers={'X-Gitlab-Token':'fixture','X-Gitlab-Event-UUID':'delivery','X-Gitlab-Event':'Issue Hook'}
        with patch('api.gitlab_native_inbox.receive',return_value={'result':'accepted'}) as receive:
            with TestClient(create_app(dsn='fixture')) as client:
                response=client.post('/v1/webhooks/gitlab-native',content=b'{"x":1}',headers=headers)
                self.assertEqual((response.status_code,response.json()),(200,{'result':'accepted'}))
                self.assertEqual(receive.call_args.args[-1],b'{"x":1}')
                self.assertEqual(client.post('/v1/webhooks/gitlab-native',content=b'{}',headers=[*headers.items(),('X-Gitlab-Token','other')]).status_code,403)
                self.assertEqual(client.post('/v1/webhooks/gitlab_native',content=b'{}',headers=headers).status_code,404)

    def test_unknown_routes_and_methods_fail_closed_without_legacy_bridge(self):
        with TestClient(create_app(dsn='fixture')) as client:
            self.assertEqual(client.post('/v1/integrations/example', content=b'{}').status_code, 404)
            self.assertEqual(client.post('/v1/gui-auth-config', content=b'{}').status_code, 404)
            self.assertEqual(client.get('/v1/gui-auth-config/').status_code, 404)
            self.assertEqual(client.get('/v1/%67ui-auth-config').status_code, 404)
            self.assertFalse(hasattr(client.app.state, 'legacy_bridge'))

    def test_message_lookup_fails_closed_without_authority(self):
        with TestClient(create_app(dsn='fixture')) as client:
            result=client.get('/v1/messages/channel/event')
            self.assertEqual((result.status_code,result.json()),(503,{'error':'membership_unavailable'}))
