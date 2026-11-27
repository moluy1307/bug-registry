import hashlib
import hmac
import importlib.util
import json
import os
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

import psycopg

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT, ROOT / 'api', ROOT / 'ingest'):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import inbox  # noqa: E402
import migrate  # noqa: E402
from api.alert_annotation import annotate  # noqa: E402
from api.ingest_processor import NotWired, processor  # noqa: E402
from registry import Registry  # noqa: E402


def _dsn():
    return os.environ.get('BRC_E2E_DATABASE_URL') or os.environ.get('REGISTRY_DATABASE_URL')


@unittest.skipUnless(_dsn(), 'BRC_E2E_DATABASE_URL or REGISTRY_DATABASE_URL required')
class BindingConsumerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = _dsn()
        migrate.run(cls.dsn, 'up')

    def _scope(self, suffix):
        return f't-bind-{suffix}', f'p-bind-{suffix}'

    def test_binds_every_bug_and_enqueues_in_same_tx_with_rollback(self):
        tenant, project = self._scope(int(time.time() * 1000))
        reg = Registry(self.dsn, tenant, project, inline_containment=False)
        with reg.connect() as db:
            db.execute('SELECT 1')
        ch = f'ch-{tenant}'
        reg.bind_channel(ch)
        now = time.time()
        alert_id = f'alert-{tenant}'
        r1 = reg.occurrence('graylog_alert', alert_id, f'sig1-{tenant}', observed_at=now)
        proc = processor(self.dsn)
        body = json.dumps({
            'tenant_id': tenant,
            'project_id': project,
            'source': 'n8n',
            'payload': {
                'kind': 'message_binding',
                'alert_event_id': alert_id,
                'channel_id': ch,
                'buzz_event_id': f'buzz-{tenant}',
                'event_time': now,
            },
        }).encode('utf-8')
        res = proc(None, (tenant, project), 'n8n', body)
        self.assertEqual(res['result'], 'applied')
        self.assertEqual(res['bound'], 1)
        self.assertEqual(reg.message_bugs(ch, f'buzz-{tenant}'), [r1['bug_id']])
        with psycopg.connect(self.dsn) as db:
            outbox_count = db.execute(
                'SELECT count(*) FROM status_outbox WHERE tenant_id=%s AND project_id=%s AND bug_id=%s',
                (tenant, project, r1['bug_id']),
            ).fetchone()[0]
        self.assertGreaterEqual(outbox_count, 1)

        # Replay is a no-op
        res2 = proc(None, (tenant, project), 'n8n', body)
        self.assertEqual(res2, {'result': 'applied', 'bound': 0})
        with psycopg.connect(self.dsn) as db:
            outbox_count2 = db.execute(
                'SELECT count(*) FROM status_outbox WHERE tenant_id=%s AND project_id=%s AND bug_id=%s',
                (tenant, project, r1['bug_id']),
            ).fetchone()[0]
        self.assertEqual(outbox_count2, outbox_count)

        # Rollback: the status row is written by the binding's own transaction. Inside it the
        # new row is visible; when that transaction rolls back, neither row remains.
        buzz_rb = f'buzz-rb-{tenant}'
        with psycopg.connect(self.dsn) as db:
            before_outbox = db.execute(
                'SELECT revision FROM status_outbox WHERE tenant_id=%s AND project_id=%s AND bug_id=%s',
                (tenant, project, r1['bug_id']),
            ).fetchone()[0]
        r_rb = reg.occurrence('graylog_alert', f'alert-rb-{tenant}', f'sig-rb-{tenant}', observed_at=now)
        revision_sql = 'SELECT revision FROM status_outbox WHERE tenant_id=%s AND project_id=%s AND bug_id=%s'
        with psycopg.connect(self.dsn) as db:
            rb_before = db.execute(revision_sql, (tenant, project, r_rb['bug_id'])).fetchone()[0]
        with self.assertRaises(ValueError):
            with psycopg.connect(self.dsn) as db:
                with db.transaction():
                    db.execute(
                        'INSERT INTO message_bindings (tenant_id,project_id,channel_id,buzz_event_id,bug_id,alert_event_id,event_time,received_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)',
                        (tenant, project, ch, buzz_rb, r_rb['bug_id'], f'alert-rb-{tenant}', now, now),
                    )
                    inside = db.execute(revision_sql, (tenant, project, r_rb['bug_id'])).fetchone()[0]
                    self.assertEqual(inside, rb_before + 1)
                    raise ValueError('simulated rollback')
        with psycopg.connect(self.dsn) as db:
            self.assertEqual(db.execute(revision_sql, (tenant, project, r_rb['bug_id'])).fetchone()[0], rb_before)
        with psycopg.connect(self.dsn) as db:
            mb_count = db.execute(
                'SELECT count(*) FROM message_bindings WHERE tenant_id=%s AND project_id=%s AND buzz_event_id=%s',
                (tenant, project, buzz_rb),
            ).fetchone()[0]
            after_outbox = db.execute(
                'SELECT revision FROM status_outbox WHERE tenant_id=%s AND project_id=%s AND bug_id=%s',
                (tenant, project, r1['bug_id']),
            ).fetchone()[0]
        self.assertEqual(mb_count, 0)
        self.assertEqual(after_outbox, before_outbox)

    def test_merged_bug_binds_canonical_bug(self):
        tenant, project = self._scope(f'merge-{int(time.time() * 1000)}')
        reg = Registry(self.dsn, tenant, project, inline_containment=False)
        with reg.connect() as db:
            db.execute('SELECT 1')
        ch = f'ch-{tenant}'
        reg.bind_channel(ch)
        now = time.time()
        canon = reg.occurrence('graylog', f'g1-{tenant}', f'sig-canon-{tenant}', observed_at=now)
        dup = reg.occurrence('graylog_alert', f'alert-m-{tenant}', f'sig-dup-{tenant}', observed_at=now)
        with psycopg.connect(self.dsn) as db:
            db.execute(
                'UPDATE bugs SET superseded_by=%s WHERE tenant_id=%s AND project_id=%s AND id=%s',
                (canon['bug_id'], tenant, project, dup['bug_id']),
            )
        proc = processor(self.dsn)
        body = json.dumps({
            'tenant_id': tenant,
            'project_id': project,
            'source': 'n8n',
            'payload': {
                'kind': 'message_binding',
                'alert_event_id': f'alert-m-{tenant}',
                'channel_id': ch,
                'buzz_event_id': f'buzz-m-{tenant}',
                'event_time': now,
            },
        }).encode('utf-8')
        res = proc(None, (tenant, project), 'n8n', body)
        self.assertEqual(res['bound'], 1)
        self.assertEqual(reg.message_bugs(ch, f'buzz-m-{tenant}'), [canon['bug_id']])

    def test_unknown_alert_and_other_scope_channel_fail_closed(self):
        tenant, project = self._scope(f'fc-{int(time.time() * 1000)}')
        other_t, other_p = self._scope(f'other-{int(time.time() * 1000)}')
        reg = Registry(self.dsn, tenant, project, inline_containment=False)
        other_reg = Registry(self.dsn, other_t, other_p, inline_containment=False)
        ch = f'ch-{tenant}'
        other_ch = f'ch-{other_t}'
        reg.bind_channel(ch)
        other_reg.bind_channel(other_ch)
        now = time.time()
        proc = processor(self.dsn)

        # Unknown alert
        body_unknown = json.dumps({
            'tenant_id': tenant,
            'project_id': project,
            'source': 'n8n',
            'payload': {
                'kind': 'message_binding',
                'alert_event_id': 'no-such-alert',
                'channel_id': ch,
                'buzz_event_id': f'buzz-u-{tenant}',
                'event_time': now,
            },
        }).encode('utf-8')
        with self.assertRaises(NotWired):
            proc(None, (tenant, project), 'n8n', body_unknown)

        # Another scope's channel
        body_other = json.dumps({
            'tenant_id': tenant,
            'project_id': project,
            'source': 'n8n',
            'payload': {
                'kind': 'message_binding',
                'alert_event_id': 'any',
                'channel_id': other_ch,
                'buzz_event_id': f'buzz-o-{tenant}',
                'event_time': now,
            },
        }).encode('utf-8')
        with self.assertRaises(NotWired):
            proc(None, (tenant, project), 'n8n', body_other)

        # n8n alert is still NotWired
        body_alert = json.dumps({
            'tenant_id': tenant,
            'project_id': project,
            'source': 'n8n',
            'payload': {'kind': 'alert'},
        }).encode('utf-8')
        with self.assertRaises(NotWired):
            proc(None, (tenant, project), 'n8n', body_alert)

    def test_graylog_backlog_annotate_to_binding_consumer_resolves_all_groups(self):
        tenant, project = self._scope(f'gl-{int(time.time() * 1000)}')
        reg = Registry(self.dsn, tenant, project, inline_containment=False)
        with reg.connect() as db:
            db.execute('SELECT 1')
        ch = f'ch-{tenant}'
        reg.bind_channel(ch)
        now = time.time()
        ts0 = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now - 3))
        ts1 = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now - 2))
        ts2 = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now - 1))
        graylog_group1 = {
            'event': {'id': f'gl-ev-1-{tenant}', 'timestamp': ts1, 'message': 'panic: nil pointer'},
            'backlog': [
                {'message': {'id': f'raw-1-{tenant}', 'gl2_message_id': f'gl2-g1-first-{tenant}', 'timestamp': ts0, 'filebeat_container_name': 'api-1', 'message': 'panic: nil pointer'}},
                {'message': {'id': f'raw-2-{tenant}', 'gl2_message_id': f'gl2-g1-member2-{tenant}', 'timestamp': ts0, 'filebeat_container_name': 'api-1', 'message': 'goroutine 1 [running]:'}},
                {'message': {'id': f'raw-3-{tenant}', 'gl2_message_id': f'gl2-g1-member3-{tenant}', 'timestamp': ts1, 'filebeat_container_name': 'api-1', 'message': 'main.go:42 +0x1a'}},
            ],
        }
        graylog_group2 = {
            'event': {'id': f'gl-ev-2-{tenant}', 'timestamp': ts2, 'message': 'db query failed'},
            'backlog': [
                {'message': {'id': f'raw-4-{tenant}', 'gl2_message_id': f'gl2-g2-first-{tenant}', 'timestamp': ts2, 'filebeat_container_name': 'worker-1', 'message': 'db query failed'}},
            ],
        }
        status1, ann1 = annotate(reg, graylog_group1, environment='staging')
        self.assertEqual(status1, 200, ann1)
        self.assertIn('BUG-1', ann1['line'])
        status2, ann2 = annotate(reg, graylog_group2, environment='staging')
        self.assertEqual(status2, 200, ann2)
        self.assertIn('BUG-2', ann2['line'])

        graylog_payload = {
            'event': {'id': f'gl-ev-{tenant}', 'timestamp': ts2, 'message': 'panic: nil pointer'},
            'backlog': graylog_group1['backlog'] + graylog_group2['backlog'],
        }

        spec = importlib.util.spec_from_file_location('alert_annotate', ROOT / 'deploy/n8n/alert_annotate.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        runner = r'''
const code = JSON.parse(process.argv[1]);
const graylog = JSON.parse(process.argv[2]);
const env = JSON.parse(process.argv[3]);
const buzzEvId = process.argv[4];
const run = new (Object.getPrototypeOf(async function(){}).constructor)('require','$input','$env','$getWorkflowStaticData','$', code);
const reqs = [];
const dollar = (name) => ({all: () => name === 'Annotate Graylog alert' ? [{json: {graylog, text: 'annotated', registry_annotated: true}}] : []});
(async () => {
  await run.call(
    {helpers: {httpRequest: async x => { reqs.push(x); return {result: 'processed'}; }}},
    require,
    {all: () => [{json: {event_id: buzzEvId}}]},
    env,
    () => ({}),
    dollar
  );
  process.stdout.write(JSON.stringify(reqs));
})().catch(e => { console.error(e); process.exit(1); });
'''
        secret = f'wh-secret-{tenant}'
        env_js = {
            'REGISTRY_INGEST_URL': 'http://127.0.0.1:56801/v1/webhooks/n8n',
            'REGISTRY_WEBHOOK_SECRET': secret,
            'REGISTRY_WEBHOOK_SOURCE': 'n8n',
            'REGISTRY_TENANT_ID': tenant,
            'REGISTRY_PROJECT_ID': project,
            'BUZZ_CHANNEL_ID': ch,
        }
        buzz_ev_id = f'buzz-gl-{tenant}'
        done = subprocess.run(
            ['node', '-e', runner, json.dumps(module.BINDING_JS), json.dumps(graylog_payload), json.dumps(env_js), buzz_ev_id],
            check=True, capture_output=True, text=True,
        )
        reqs = json.loads(done.stdout)
        # Only group-first gl2_message_ids are emitted (non-first stack lines are NOT sent)
        self.assertEqual([json.loads(r['body'])['payload']['alert_event_id'] for r in reqs],
                         [f'gl2-g1-first-{tenant}', f'gl2-g2-first-{tenant}'])

        proc = processor(self.dsn)
        with mock.patch.dict(os.environ, {'REGISTRY_WEBHOOK_N8N': secret, 'REGISTRY_WEBHOOK_N8N_TENANT': tenant, 'REGISTRY_WEBHOOK_N8N_PROJECT': project}):
            for req in reqs:
                headers = req['headers']
                code, resp = inbox.accept(
                    self.dsn, 'n8n', headers['X-Delivery-Id'], headers['X-Timestamp'],
                    req['body'].encode('utf-8'), headers['X-Signature'], process=proc,
                )
                self.assertEqual((code, resp['result'], resp['processing']), (200, 'processed', 'done'), resp)

        bound_bugs = reg.message_bugs(ch, buzz_ev_id)
        self.assertEqual(len(bound_bugs), 2)
        with psycopg.connect(self.dsn) as db:
            outbox_count = db.execute(
                'SELECT count(*) FROM status_outbox WHERE tenant_id=%s AND project_id=%s AND bug_id = ANY(%s::uuid[])',
                (tenant, project, bound_bugs),
            ).fetchone()[0]
            parked_count = db.execute(
                'SELECT count(*) FROM inbox WHERE tenant_id=%s AND project_id=%s AND parked_at IS NOT NULL',
                (tenant, project),
            ).fetchone()[0]
        self.assertEqual(outbox_count, 2)
        self.assertEqual(parked_count, 0)

        # A non-first member of a group has no evidence of its own. Sent directly, it binds
        # nothing, enqueues nothing and parks after the allowed attempts (fail closed).
        member_body = json.dumps({
            'tenant_id': tenant, 'project_id': project, 'source': 'n8n',
            'payload': {'kind': 'message_binding', 'alert_event_id': f'gl2-g1-member2-{tenant}',
                        'channel_id': ch, 'buzz_event_id': f'buzz-member-{tenant}',
                        'event_time': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now))},
        }, separators=(',', ':')).encode('utf-8')
        stamp = str(int(time.time()))
        signature = hmac.new(secret.encode(), f'{stamp}.'.encode() + member_body, hashlib.sha256).hexdigest()
        with mock.patch.dict(os.environ, {'REGISTRY_WEBHOOK_N8N': secret, 'REGISTRY_WEBHOOK_N8N_TENANT': tenant, 'REGISTRY_WEBHOOK_N8N_PROJECT': project}):
            code, resp = inbox.accept(self.dsn, 'n8n', f'member-{tenant}', stamp, member_body, signature)
        self.assertEqual((code, resp['processing']), (200, 'pending'), resp)
        for _ in range(6):
            inbox.replay_pending(self.dsn, tenant, project, proc)
        self.assertEqual(reg.message_bugs(ch, f'buzz-member-{tenant}'), [])
        with psycopg.connect(self.dsn) as db:
            parked = db.execute(
                "SELECT parked_at IS NOT NULL, last_error FROM inbox WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s",
                (tenant, project, f'member-{tenant}'),
            ).fetchone()
            outbox_after = db.execute(
                'SELECT count(*) FROM status_outbox WHERE tenant_id=%s AND project_id=%s',
                (tenant, project),
            ).fetchone()[0]
        self.assertEqual(parked, (True, 'NotWired'))
        self.assertEqual(outbox_after, 2)


if __name__ == '__main__':
    unittest.main()
