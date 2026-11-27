import json
import os
import time
import unittest
import uuid
from datetime import datetime, timezone, timedelta
from unittest.mock import patch

from api.ingest_processor import processor
from registry import Registry
from server import make_server
from status_message.snapshot import read_snapshot
from tests.support import hmac_headers, http, serve

DSN = os.environ.get('REGISTRY_DATABASE_URL') or os.environ.get('BRC_E2E_DATABASE_URL')


@unittest.skipUnless(DSN, 'local registry database required')
class GitLabPipelineInboxTest(unittest.TestCase):
    def test_signed_mr_event_persists_source_url_and_shows_it_in_thread(self):
        from status_message.render import render
        tenant, project = 'mr-url-test', uuid.uuid4().hex
        registry = Registry(DSN, tenant, project)
        bug = registry.occurrence('graylog', 'fixture', 'sig', observed_at=time.time()-30)['bug_id']
        registry.link_merge_request(bug, 'gitlab-project', '7', 'fixture', 'confirmed test link')
        url = 'https://gitlab.invalid/group/project/-/merge_requests/7'
        event = {'tenant_id':tenant, 'project_id':project, 'source':'gitlab', 'payload':{
            'kind':'merge_request', 'gitlab_project_id':'gitlab-project', 'mr_id':'7',
            'state':'opened', 'event_time':datetime.now(timezone.utc).isoformat(), 'url':url}}
        body = json.dumps(event).encode()
        env = {'REGISTRY_WEBHOOK_GITLAB':'fixture-secret', 'REGISTRY_WEBHOOK_GITLAB_TENANT':tenant,
               'REGISTRY_WEBHOOK_GITLAB_PROJECT':project}
        with patch.dict(os.environ, env):
            base, stop = serve(make_server(DSN, port=0, ingest_processor=processor(DSN)))
            self.addCleanup(stop)
            headers = hmac_headers('fixture-secret', body, **{'X-Delivery-Id':'mr-url-delivery'})
            self.assertEqual(http(base+'/v1/webhooks/gitlab',body,headers,'POST')[0], 200)
            self.assertEqual(http(base+'/v1/webhooks/gitlab',body,headers,'POST')[0], 200)
        snapshot = read_snapshot(registry, bug)
        self.assertEqual(snapshot['merge_requests'][0]['url'], url)
        self.assertIn(url, render(snapshot))

    def test_signed_pipeline_updates_ci_without_implying_merge(self):
        tenant, project = 'pipeline-test', uuid.uuid4().hex
        registry = Registry(DSN, tenant, project)
        bug = registry.occurrence('graylog', 'fixture', 'sig', observed_at=time.time()-30)['bug_id']
        registry.merge_request_event('gitlab-project', '7', 'opened', time.time()-20)
        registry.link_merge_request(bug, 'gitlab-project', '7', 'fixture', 'test link')
        now = datetime.now(timezone.utc)
        def event(event_id, when, state, native):
            return {'tenant_id':tenant, 'project_id':project, 'source':'gitlab', 'payload':{
                'kind':'pipeline', 'gitlab_project_id':'gitlab-project', 'pipeline_id':'42', 'mr_id':'7',
                'state':state, 'native_status':native, 'event_time':when.isoformat(),
                'url':'https://gitlab.invalid/pipeline/42'}}
        env = {'REGISTRY_WEBHOOK_GITLAB':'fixture-secret', 'REGISTRY_WEBHOOK_GITLAB_TENANT':tenant,
               'REGISTRY_WEBHOOK_GITLAB_PROJECT':project}
        with patch.dict(os.environ, env):
            base, stop = serve(make_server(DSN, port=0, ingest_processor=processor(DSN)))
            self.addCleanup(stop)
            def post(payload, delivery):
                body=json.dumps(payload).encode()
                return http(base+'/v1/webhooks/gitlab',body,hmac_headers('fixture-secret',body,**{'X-Delivery-Id':delivery}),'POST')
            self.assertEqual(post(event('one',now,'passed','success'),'pipeline-1')[0],200)
            self.assertEqual(post(event('old',now-timedelta(seconds=2),'running','running'),'pipeline-old')[0],200)
            newer=event('new',now+timedelta(seconds=1),'failed','failed')
            newer['payload'].pop('url')
            self.assertEqual(post(newer,'pipeline-new')[0],200)
            self.assertEqual(post(event('bad',now+timedelta(seconds=2),'passed','failed'),'pipeline-bad')[0],202)
        snapshot=read_snapshot(registry,bug)
        self.assertEqual(snapshot['ci']['state'],'failed')
        self.assertEqual(snapshot['ci']['url'],'https://gitlab.invalid/pipeline/42')
        self.assertEqual((snapshot['ci']['gitlab_project_id'],snapshot['ci']['mr_id']),('gitlab-project','7'))
        self.assertEqual(snapshot['merge_requests'][0]['state'],'opened')
