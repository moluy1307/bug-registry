import os
import unittest
import uuid
from unittest.mock import patch
from api.alert_annotation import annotate
from api.display_evidence import alert_title, graylog_link
from registry import Registry
from status_message.snapshot import read_snapshot

DSN = os.environ.get('REGISTRY_DATABASE_URL')

class DisplayEvidenceTests(unittest.TestCase):
    def test_excerpt_strips_credentials_paths_and_untrusted_lines(self):
        from api.display_evidence import safe_error_excerpt
        result=safe_error_excerpt("TypeError: password=supersecret\n at Job.job (/app/timer/index.js:37:13)\n  arbitrary private payload=leak\n at /app/module/schedule.js:55:2")
        self.assertNotIn('supersecret',result)
        self.assertNotIn('/app/',result)
        self.assertNotIn('private payload',result)
        self.assertIn('at Job.job (index.js:37:13)',result)
        self.assertIn('at schedule.js:55:2',result)

    def test_redaction_and_trusted_url(self):
        self.assertNotIn('supersecret', alert_title('error password=supersecret'))
        self.assertIsNone(graylog_link('https://user:pass@example.com', 'index', 'id'))
        self.assertEqual(graylog_link('https://graylog.example', 'index', 'id'), 'https://graylog.example/messages/index/id')

    @unittest.skipUnless(DSN, 'isolated PostgreSQL required')
    def test_display_is_visible_only_in_bound_channel(self):
        registry = Registry(DSN, 'lab', uuid.uuid4().hex)
        channel, other = uuid.uuid4().hex, uuid.uuid4().hex
        registry.bind_channel(channel); registry.bind_channel(other)
        payload = {'backlog': [{'index': 'graylog_7', 'message': {'gl2_message_id': 'source-1',
                    'id': 'document-1', 'message': 'TypeError: fixture failure',
                    'timestamp': '2026-11-25T00:00:00Z'}}]}
        with patch.dict(os.environ, {'REGISTRY_STORE_ALERT_TITLES': 'enabled'}):
            status, result = annotate(registry, payload)
        self.assertEqual(status, 200)
        registry.bind_message('source-1', channel, 'buzz', result['bug_id'], 1)
        snapshot = read_snapshot(registry, result['bug_id'], channel_id=channel)
        self.assertEqual(snapshot['title'], 'TypeError: fixture failure')
        self.assertIsNone(read_snapshot(registry, result['bug_id'], channel_id=other)['title'])

    @unittest.skipUnless(DSN, 'isolated PostgreSQL required')
    def test_title_storage_is_disabled_by_default(self):
        registry = Registry(DSN, 'lab', uuid.uuid4().hex)
        payload = {'backlog': [{'message': {'gl2_message_id':'id', 'message':'private-data',
                    'timestamp':'2026-11-25T00:00:00Z'}}]}
        with patch.dict(os.environ, {'REGISTRY_STORE_ALERT_TITLES': ''}):
            status, result = annotate(registry, payload)
        self.assertEqual(status, 200)
        with registry.connect() as db:
            row = db.execute('SELECT count(*) AS n FROM alert_display_evidence WHERE tenant_id=%s AND project_id=%s',
                             (registry.tenant_id,registry.project_id)).fetchone()
        self.assertEqual(row['n'], 0)

    @unittest.skipUnless(DSN, 'isolated PostgreSQL required')
    def test_source_link_without_storing_message(self):
        registry = Registry(DSN, 'lab', uuid.uuid4().hex)
        channel = uuid.uuid4().hex
        registry.bind_channel(channel)
        payload = {'backlog': [{'index':'graylog_7','message':{'id':'document-7','gl2_message_id':'alert-7',
                    'message':'private message','timestamp':'2026-11-25T00:00:00Z'}}]}
        with patch.dict(os.environ, {'REGISTRY_STORE_ALERT_TITLES':'', 'REGISTRY_GRAYLOG_PUBLIC_ORIGIN':'https://graylog.example'}):
            status, result = annotate(registry, payload)
            registry.bind_message('alert-7',channel,'buzz-7',result['bug_id'],1)
            snapshot = read_snapshot(registry,result['bug_id'],channel_id=channel)
        self.assertEqual(status, 200)
        self.assertIsNone(snapshot['title'])
        self.assertEqual(snapshot['graylog_url'], 'https://graylog.example/messages/graylog_7/document-7')
