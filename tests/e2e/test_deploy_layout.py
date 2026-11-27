"""The stack (deploy/stack.compose.yaml): one outbox, containment and jobs process per tenant/project,
private networks, secrets only from the stack environment, and the bind launcher.

Only `docker compose config` runs: it renders the file and starts nothing.
"""
import http.server
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

CORE = Path(__file__).resolve().parents[2]
LAYOUT = CORE / 'deploy/stack.compose.yaml'
ENV = {'REGISTRY_IMAGE': 'brc-e2e-layout-check:none', 'REGISTRY_DB_PASSWORD': 'layout-check-only',
       'REGISTRY_BUZZ_RELAY_URL': 'ws://127.0.0.1:56600', 'REGISTRY_BOT_SECRET_KEY': '00' * 31 + '02'}
REQUIRED = ('REGISTRY_IMAGE', 'REGISTRY_DB_PASSWORD', 'REGISTRY_BUZZ_RELAY_URL', 'REGISTRY_BOT_SECRET_KEY')
SECRETS = ('REGISTRY_DB_PASSWORD', 'REGISTRY_BOT_SECRET_KEY', 'REGISTRY_WEBHOOK_GITLAB', 'REGISTRY_WEBHOOK_N8N', 'REGISTRY_GRAYLOG_TOKEN', 'REGISTRY_GITLAB_TOKEN')


def render(env, profiles=('ops',)):
    base = {k: v for k, v in os.environ.items() if not k.startswith(('REGISTRY_', 'RETENTION_'))}
    args = ['docker', 'compose', '-p', 'brc-e2e-layout', '-f', str(LAYOUT)]
    for profile in profiles:
        args += ['--profile', profile]
    return subprocess.run(args + ['config', '--format', 'json'], env={**base, **env}, capture_output=True, text=True)


class LayoutTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        done = render(ENV)
        if done.returncode:
            raise AssertionError(done.stderr)
        cls.config = json.loads(done.stdout)
        cls.services = cls.config['services']
        cls.workers = {k: v for k, v in cls.services.items() if k.startswith('worker-')}

    def test_one_worker_per_scope(self):
        self.assertGreaterEqual(len(self.workers), 2)
        scopes = [(w['environment']['REGISTRY_TENANT_ID'], w['environment']['REGISTRY_PROJECT_ID']) for w in self.workers.values()]
        self.assertEqual(len(scopes), len(set(scopes)))
        for name, w in self.workers.items():
            tenant, project = w['environment']['REGISTRY_TENANT_ID'], w['environment']['REGISTRY_PROJECT_ID']
            self.assertTrue(tenant.strip() and project.strip(), name)
            self.assertEqual(name, 'worker-%s-%s' % (tenant, project))
            self.assertEqual(w['command'], ['python', 'deploy/bind.py', 'outbox.py'])
        ports = [w['environment']['REGISTRY_METRICS_PORT'] for w in self.workers.values()]
        self.assertEqual(len(ports), len(set(ports)))
        self.assertTrue(all(56400 <= int(p) <= 56499 for p in ports))

    def test_scope_refusal_is_not_restarted_in_a_loop(self):
        for name, w in self.workers.items():
            self.assertEqual(w['restart'], 'on-failure:3', name)

    def test_workers_stay_on_the_private_database_network(self):
        for name, w in self.workers.items():
            self.assertEqual(set(w['networks']), {'registry-db', 'monitoring'}, name)
            self.assertNotIn('ports', w, name)
            self.assertEqual(w['environment']['REGISTRY_BIND_HOST'], '0.0.0.0')
        self.assertNotIn('ports', self.services['api'])

    def test_database_is_private_and_persistent(self):
        db = self.services['db']
        self.assertNotIn('ports', db)
        self.assertEqual(set(db['networks']), {'registry-db'})
        self.assertTrue(self.config['networks']['registry-db']['internal'])
        self.assertTrue(self.config['networks']['monitoring']['internal'])
        self.assertEqual([v['source'] for v in db['volumes']], ['registry-pgdata'])
        self.assertIn('@sha256:', db['image'])

    def test_private_ingest_api_reaches_only_its_database_and_ingest_network(self):
        api = self.services['api']
        self.assertEqual(set(api['networks']), {'registry-db', 'ingest'})
        self.assertTrue(self.config['networks']['ingest']['internal'])
        self.assertNotIn('ports', api)
        self.assertEqual(api['command'], ['uvicorn', 'api.fastapi_runtime:app', '--host', '0.0.0.0', '--port', '56203', '--no-server-header', '--no-proxy-headers'])
        self.assertIn('connect_timeout=5', api['environment']['REGISTRY_DATABASE_URL'])

    def test_one_scoped_status_worker_per_scope_uses_relay_egress(self):
        status = {k: v for k, v in self.services.items() if k.startswith('status-')}
        scopes = lambda group: sorted((w['environment']['REGISTRY_TENANT_ID'], w['environment']['REGISTRY_PROJECT_ID']) for w in group.values())
        self.assertEqual(scopes(status), scopes(self.workers))
        for name, worker in status.items():
            self.assertEqual(worker['command'], ['python', '-m', 'status_message'], name)
            self.assertEqual(set(worker['networks']), {'registry-db', 'relay-egress'}, name)
            self.assertEqual(worker['restart'], 'on-failure:3', name)
            self.assertNotIn('ports', worker, name)
            self.assertEqual(worker['environment']['REGISTRY_BUZZ_RELAY_URL'], ENV['REGISTRY_BUZZ_RELAY_URL'], name)
            self.assertEqual(worker['environment']['REGISTRY_BOT_SECRET_KEY'], ENV['REGISTRY_BOT_SECRET_KEY'], name)

    def test_migrations_run_only_when_asked(self):
        self.assertEqual(self.services['migrate']['profiles'], ['ops'])
        self.assertEqual(self.services['migrate']['restart'], 'no')
        plain = json.loads(render(ENV, profiles=()).stdout)['services']
        self.assertNotIn('migrate', plain)
        for name, s in plain.items():
            self.assertNotIn('migrate.py', ' '.join(s.get('command') or []), name)

    def test_secrets_are_never_in_the_file(self):
        text = LAYOUT.read_text(encoding='utf8')
        for name in SECRETS:
            for line in text.splitlines():
                if line.strip().startswith(name + ':'):
                    self.assertIn('${', line, line)
        self.assertNotIn('local-fixture-only', text)

    def test_missing_settings_refuse_to_render(self):
        for name in REQUIRED:
            with self.subTest(missing=name):
                self.assertNotEqual(render({k: v for k, v in ENV.items() if k != name}).returncode, 0)

    def test_one_jobs_and_one_containment_process_per_worker_scope(self):
        scope = lambda s: (s['environment']['REGISTRY_TENANT_ID'], s['environment']['REGISTRY_PROJECT_ID'])
        ports = [w['environment']['REGISTRY_METRICS_PORT'] for w in self.workers.values()]
        for prefix, command, port_var in (('jobs-', ['python', 'api/jobs.py'], 'REGISTRY_JOBS_METRICS_PORT'),
                                          ('containment-', ['python', 'deploy/bind.py', 'containment.py'], 'REGISTRY_CONTAINMENT_METRICS_PORT')):
            group = {k: v for k, v in self.services.items() if k.startswith(prefix)}
            self.assertEqual(sorted(scope(s) for s in group.values()), sorted(scope(w) for w in self.workers.values()), prefix)
            ports += [s['environment'][port_var] for s in group.values()]
            for name, s in group.items():
                self.assertEqual(name, prefix + '%s-%s' % scope(s))
                self.assertEqual(s['command'], command)
                self.assertEqual(s['restart'], 'on-failure:3', name)
                self.assertEqual(set(s['networks']), {'registry-db', 'monitoring', 'graylog-egress'} if prefix == 'jobs-' else {'registry-db', 'monitoring'}, name)
                self.assertNotIn('ports', s, name)
                if prefix == 'jobs-':
                    self.assertEqual(s['environment']['REGISTRY_JOBS_METRICS_HOST'], '0.0.0.0')
                    self.assertIn(s['environment']['REGISTRY_INBOX_REPLAY'], ('enabled', 'disabled'))
                    self.assertEqual(s['environment']['REGISTRY_BUZZ_RECONCILE'], 'disabled')
                    self.assertFalse(s['environment'].get('REGISTRY_GRAYLOG_TOKEN'), name)
                else:
                    self.assertEqual(s['environment']['REGISTRY_BIND_HOST'], '0.0.0.0')
                # Retention periods are the user's decision: the layout sets none.
                self.assertFalse([k for k in s['environment'] if k.startswith('RETENTION_')], name)
        self.assertEqual(len(ports), len(set(ports)))
        self.assertTrue(all(56400 <= int(p) <= 56499 for p in ports))


class BindLauncherTest(unittest.TestCase):
    """deploy/bind.py moves a loopback listener to REGISTRY_BIND_HOST and leaves other addresses alone."""

    def setUp(self):
        sys.path.insert(0, str(CORE / 'deploy'))
        self.addCleanup(sys.path.remove, str(CORE / 'deploy'))
        import bind
        self.bind = bind
        original = http.server.ThreadingHTTPServer
        self.addCleanup(setattr, http.server, 'ThreadingHTTPServer', original)

    def test_loopback_moves_and_other_addresses_stay(self):
        bound = self.bind.install('0.0.0.0')
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), http.server.BaseHTTPRequestHandler)
        self.addCleanup(server.server_close)
        self.assertEqual(server.server_address[0], '0.0.0.0')
        self.assertIs(http.server.ThreadingHTTPServer, bound)
        self.bind.install('127.0.0.2')
        other = http.server.ThreadingHTTPServer(('127.0.0.1', 0), http.server.BaseHTTPRequestHandler)
        self.addCleanup(other.server_close)
        self.assertEqual(other.server_address[0], '127.0.0.2')
        untouched = http.server.ThreadingHTTPServer(('0.0.0.0', 0), http.server.BaseHTTPRequestHandler)
        self.addCleanup(untouched.server_close)
        self.assertEqual(untouched.server_address[0], '0.0.0.0')

    def test_unset_keeps_loopback_and_a_name_is_refused(self):
        self.assertEqual(self.bind.bind_host({}), '127.0.0.1')
        self.assertEqual(self.bind.bind_host({'REGISTRY_BIND_HOST': ' '}), '127.0.0.1')
        with self.assertRaises(ValueError):
            self.bind.bind_host({'REGISTRY_BIND_HOST': 'registry.local'})

    def test_the_launcher_runs_a_worker_that_refuses_without_scope(self):
        done = subprocess.run([sys.executable, str(CORE / 'deploy' / 'bind.py'), str(CORE / 'outbox.py')],
                              env={k: v for k, v in os.environ.items() if not k.startswith('REGISTRY_')} | {'REGISTRY_BIND_HOST': '0.0.0.0'},
                              capture_output=True, text=True, timeout=60)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('outbox worker not started', done.stderr)
        done = subprocess.run([sys.executable, str(CORE / 'deploy' / 'bind.py'), str(CORE / 'outbox.py')],
                              env=dict(os.environ, REGISTRY_BIND_HOST='not-an-ip'), capture_output=True, text=True, timeout=60)
        self.assertIn('REGISTRY_BIND_HOST must be an IP address', done.stderr)


class AlertRulesTest(unittest.TestCase):
    def test_rules_cover_the_runbook_alerts(self):
        import yaml
        doc = yaml.safe_load((LAYOUT.parent / 'alerts.yml').read_text(encoding='utf8'))
        rules = [r for g in doc['groups'] for r in g['rules']]
        self.assertEqual(len({r['alert'] for r in rules}), len(rules))
        exprs = ' '.join(r['expr'] for r in rules)
        for series in ('registry_deployment_oldest_unchecked_age_seconds', 'registry_outbox_dead_letter_backlog', 'registry_inbox_parked',
                       'containment_backlog', 'containment_dead_letter_backlog', 'containment_fanout_dead_letter_backlog',
                       'registry_job_runs_total', 'registry_job_last_success_timestamp_seconds', 'up{', 'absent('):
            self.assertIn(series, exprs)
        for r in rules:
            self.assertIn(r['labels']['severity'], ('info', 'warning', 'critical'), r['alert'])
            self.assertTrue(r['annotations']['summary'], r['alert'])
        age = next(r for r in rules if 'oldest_unchecked_age' in r['expr'])
        # Above one interval (RECHECK_INTERVAL_SECONDS default 300), per the runbook.
        self.assertIn('> 300', age['expr'])


class SourceAlertTest(unittest.TestCase):
    def test_membership_and_glitchtip_alerts_use_exported_counters(self):
        rules = (LAYOUT.parent / 'alerts.yml').read_text()
        for metric in ('registry_membership_unavailable_total', 'registry_membership_timeout_total', 'registry_membership_cap_hit_total', 'glitchtip_truncated_runs_total', 'glitchtip_rejected_events_total'):
            self.assertIn(metric, rules)


if __name__ == '__main__':
    unittest.main()
