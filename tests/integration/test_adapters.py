"""GitLab, Archon, GlitchTip and deployment-source adapters against the local registry."""
from tests.support import free_port
import json
import os
import threading
import time
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import adapter_archon
import adapter_gitlab
import adapter_glitchtip
import adapter_payloads as P
import deploy_source
from deploy_link import StubCompare
from registry import Registry
from security import Principal
from tests.integration.test_registry import DSN

GP = str(P.PROJECT['id'])
HISTORY = {'release-7': ['fixsha1'], 'fixsha1': ['base'], 'hotfix-3': ['base']}


def iso(seconds):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(seconds))


class Base(unittest.TestCase):
    def setUp(self):
        self.tenant, self.project = 't-' + uuid.uuid4().hex[:6], 'p-' + uuid.uuid4().hex
        self.compare = StubCompare(HISTORY)
        self.r = Registry(DSN, self.tenant, self.project, self.compare, 'stub')
        self.t = time.time() - 7200
        a = self.r.occurrence('graylog', uuid.uuid4().hex, 'sig', self.t, 'production')
        b = self.r.occurrence('graylog', uuid.uuid4().hex, 'sig', self.t + 60, 'production')
        self.r.decide(b['occurrence_id'], a['bug_id'], 'confirm', {'reason': 'same stack'}, Principal(self.tenant, self.project, 'reviewer'))
        self.bug, self.dup = a['bug_id'], b['occurrence_id']

    def hook(self, header, body):
        return adapter_gitlab.apply(self.r, adapter_gitlab.normalize(header, body))

    def code_change(self):
        return [x['state'] for x in self.r.axes(self.bug) if x['axis'] == 'code_change']

    def execution(self):
        return [(x['state'], x['details'].get('kind')) for x in self.r.axes(self.bug) if x['axis'] == 'execution']


class GitLabTests(Base):
    def test_revert_by_iid_before_original_and_delivery_identity(self):
        revert = P.mr_hook(81, 'merged', iso(self.t+300), 'This reverts merge request !80', 'b'*40, action='merge')
        events = adapter_gitlab.normalize('Merge Request Hook', revert, delivery_id='hook-81')
        adapter_gitlab.apply(self.r, events)
        original = P.mr_hook(80, 'merged', iso(self.t+100), 'bug-registry:%s' % self.bug, 'a'*40, action='merge')
        self.hook('Merge Request Hook', original)
        with self.r.connect() as db:
            claim = db.execute('SELECT resolved_mr_id,delivery FROM revert_claims WHERE tenant_id=%s AND project_id=%s AND revert_mr_id=%s', (self.tenant,self.project,'81')).fetchone()
        self.assertEqual((claim['resolved_mr_id'],claim['delivery']), ('80','hook-81'))
        self.assertEqual(self.code_change(), ['reverted'])

    def test_update_evidence_is_deduplicated_and_identified_in_view(self):
        self.hook('Merge Request Hook', P.mr_hook(82, 'opened', iso(self.t+100), 'bug-registry:%s' % self.bug))
        update = P.mr_hook(82, 'opened', iso(self.t+200), 'bug-registry:%s' % self.bug, action='update')
        self.hook('Merge Request Hook', update)
        self.hook('Merge Request Hook', update)
        events = self.r.get(self.bug)['merge_requests'][0]['events']
        self.assertEqual(len(events), 2)
        self.assertEqual([e['outcome'] for e in events], ['applied', 'evidence'])
    def test_revert_arrives_before_original(self):
        sha = 'abcdef0123456789abcdef0123456789abcdef01'
        revert = '1234567890abcdef1234567890abcdef12345678'
        self.compare.parents['revert-release'] = [revert]
        self.compare.parents[revert] = [sha]
        self.hook('Merge Request Hook', P.mr_hook(81, 'merged', iso(self.t+300), 'This reverts commit abcdef0', revert, action='merge'))
        self.hook('Merge Request Hook', P.mr_hook(80, 'merged', iso(self.t+100), 'bug-registry:%s' % self.bug, sha, action='merge'))
        self.compare.parents['fix-release'] = [sha]
        self.hook('Deployment Hook', P.deployment_hook(80, 'success', 'fix-release', iso(self.t+200)))
        self.hook('Deployment Hook', P.deployment_hook(81, 'success', 'revert-release', iso(self.t+400)))
        self.assertEqual(self.r.deployments(self.bug)[0]['state'], 'rolled_back')

    def test_update_links_new_reference_and_recovers_merge(self):
        self.hook('Merge Request Hook', P.mr_hook(82, 'opened', iso(self.t+100), 'no reference'))
        self.hook('Merge Request Hook', P.mr_hook(82, 'opened', iso(self.t+200), 'bug-registry:%s' % self.bug, action='update'))
        self.assertEqual(self.code_change(), ['open'])
        self.hook('Merge Request Hook', P.mr_hook(82, 'merged', iso(self.t+300), 'bug-registry:%s' % self.bug, 'fixsha1', merged_at=iso(self.t+300), action='update'))
        self.assertEqual(self.code_change(), ['merged'])

    def test_ambiguous_revert_prefix_is_not_guessed(self):
        for mr, sha in ((83, 'abcdef0111111111111111111111111111111111'), (84, 'abcdef0222222222222222222222222222222222')):
            self.hook('Merge Request Hook', P.mr_hook(mr, 'merged', iso(self.t+100), '', sha, action='merge'))
        self.hook('Merge Request Hook', P.mr_hook(85, 'merged', iso(self.t+300), 'This reverts commit abcdef0', '3333333333333333333333333333333333333333', action='merge'))
        with self.r.connect() as db:
            claim = db.execute('SELECT resolved_mr_id FROM revert_claims WHERE tenant_id=%s AND project_id=%s AND revert_mr_id=%s', (self.tenant,self.project,'85')).fetchone()
        self.assertIsNone(claim['resolved_mr_id'])

    def test_revert_matches_squash_commit(self):
        sha = 'a'*40
        original = P.mr_hook(86, 'merged', iso(self.t+100), '', 'b'*40, action='merge')
        original['object_attributes']['squash_commit_sha'] = sha
        self.hook('Merge Request Hook', original)
        self.hook('Merge Request Hook', P.mr_hook(87, 'merged', iso(self.t+300), 'This reverts commit aaaaaaa', 'c'*40, action='merge'))
        with self.r.connect() as db:
            claim = db.execute('SELECT resolved_mr_id FROM revert_claims WHERE tenant_id=%s AND project_id=%s AND revert_mr_id=%s', (self.tenant,self.project,'87')).fetchone()
        self.assertEqual(claim['resolved_mr_id'], '86')

    def test_issue_mr_pipeline_merge_and_deploy(self):
        self.hook('Issue Hook', P.issue_hook(12, 'Seen in bug-registry:%s' % self.bug, iso(self.t + 100)))
        self.assertEqual(self.hook('Merge Request Hook', P.mr_hook(5, 'opened', iso(self.t + 200), 'Closes #12')), ['applied'])
        self.assertEqual(self.code_change(), ['open'])
        self.assertEqual(self.r.should_run_ai(self.dup), (False, 'confirmed duplicate with active fix'))
        self.hook('Pipeline Hook', P.pipeline_hook(900, 'success', iso(self.t + 300), mr_iid=5))
        self.assertEqual(self.code_change(), ['awaiting_merge'])
        self.assertEqual(adapter_gitlab.ci_status(self.r, self.bug)['status'], 'passed')
        self.hook('Merge Request Hook', P.mr_hook(5, 'merged', iso(self.t + 400), 'Closes #12', 'fixsha1', merged_at=iso(self.t + 400)))
        self.assertEqual(self.code_change(), ['merged'])
        self.assertEqual(self.r.deployments(self.bug), [])  # merged never implies deployed
        self.hook('Deployment Hook', P.deployment_hook(31, 'running', 'release-7', iso(self.t + 500)))
        self.assertEqual(self.r.deployments(self.bug), [])
        self.hook('Deployment Hook', P.deployment_hook(31, 'success', 'release-7', iso(self.t + 520)))
        rows = self.r.deployments(self.bug)
        self.assertEqual([(x['gitlab_project_id'], x['environment'], x['state']) for x in rows], [(GP, 'production', 'deployed')])
        self.assertEqual(self.r.should_run_ai(self.dup), (False, 'confirmed duplicate with active fix'))
        self.hook('Deployment Hook', P.deployment_hook(32, 'success', 'hotfix-3', iso(self.t + 600)))
        self.assertEqual(self.r.deployments(self.bug)[0]['state'], 'rolled_back')
        self.assertEqual(self.r.should_run_ai(self.dup)[0], True)
        view = {m['mr_id']: m for m in self.r.get(self.bug)['merge_requests']}
        self.assertEqual([e['state'] for e in view['5']['events']], ['opened', 'merged'])

    def test_hooks_out_of_order_and_redelivered(self):
        body = P.mr_hook(6, 'merged', iso(self.t + 400), 'bug-registry:%s' % self.bug, 'fixsha1', merged_at=iso(self.t + 400))
        self.assertEqual(self.hook('Merge Request Hook', body), ['applied'])
        self.assertEqual(self.hook('Merge Request Hook', body), ['duplicate'])
        # The older opened hook arrives late: evidence only, the MR stays merged.
        self.assertEqual(self.hook('Merge Request Hook', P.mr_hook(6, 'opened', iso(self.t + 200), 'bug-registry:%s' % self.bug)), ['evidence'])
        self.assertEqual(self.code_change(), ['merged'])
        # A late older failed pipeline does not move the merged MR.
        self.hook('Pipeline Hook', P.pipeline_hook(901, 'failed', iso(self.t + 300), mr_iid=6))
        self.assertEqual(self.code_change(), ['merged'])

    def test_merge_without_merge_commit_is_not_counted(self):
        self.hook('Merge Request Hook', P.mr_hook(7, 'merged', iso(self.t + 400), 'bug-registry:%s' % self.bug))
        self.hook('Deployment Hook', P.deployment_hook(33, 'success', 'release-7', iso(self.t + 500)))
        self.assertEqual(self.r.deployments(self.bug), [])
        self.assertEqual(self.code_change(), [])

    def test_unknown_bug_reference_links_nothing(self):
        self.hook('Merge Request Hook', P.mr_hook(8, 'opened', iso(self.t + 200), 'bug-registry:%s' % uuid.uuid4()))
        self.assertEqual(self.r.get(self.bug)['merge_requests'], [])

    def test_reconciliation_repairs_a_lost_merge_hook(self):
        self.hook('Merge Request Hook', P.mr_hook(9, 'opened', iso(self.t + 200), 'bug-registry:%s' % self.bug))
        self.hook('Deployment Hook', P.deployment_hook(34, 'success', 'release-7', iso(self.t + 500)))
        self.assertEqual(self.r.deployments(self.bug), [])
        api = GitLabStub({(GP, '9'): P.mr_attributes(9, 'merged', iso(self.t + 400), 'bug-registry:%s' % self.bug, 'fixsha1', merged_at=iso(self.t + 400))})
        try:
            client = adapter_gitlab.GitLabMergeRequestApi(api.url, 'fixture-read-token')
            self.assertEqual(adapter_gitlab.reconcile(self.r, client), {'checked': 1, 'applied': 1, 'failed': 0})
            self.assertEqual(api.tokens, ['fixture-read-token'])
            self.assertEqual(self.r.deployments(self.bug)[0]['state'], 'deployed')
            self.assertEqual(adapter_gitlab.reconcile(self.r, client), {'checked': 0, 'applied': 0, 'failed': 0})
        finally:
            api.close()

    def test_reconciliation_that_cannot_reach_gitlab_changes_nothing(self):
        self.hook('Merge Request Hook', P.mr_hook(10, 'opened', iso(self.t + 200), 'bug-registry:%s' % self.bug))
        api = GitLabStub({})
        api.close()
        client = adapter_gitlab.GitLabMergeRequestApi(api.url, 'fixture-read-token', timeout=1)
        self.assertEqual(adapter_gitlab.reconcile(self.r, client), {'checked': 1, 'applied': 0, 'failed': 1})
        self.assertEqual(self.code_change(), ['open'])
        with self.assertRaises(ValueError):
            adapter_gitlab.GitLabMergeRequestApi('http://gitlab.example.test', 't')

    def test_updates_do_not_reset_merged_or_pipeline_state(self):
        desc = 'bug-registry:%s' % self.bug
        self.hook('Merge Request Hook', P.mr_hook(51, 'opened', iso(self.t+100), desc))
        self.hook('Pipeline Hook', P.pipeline_hook(951, 'success', iso(self.t+200), mr_iid=51))
        self.hook('Merge Request Hook', P.mr_hook(51, 'opened', iso(self.t+300), desc, action='update'))
        self.assertEqual(self.code_change(), ['awaiting_merge'])
        self.hook('Merge Request Hook', P.mr_hook(51, 'merged', iso(self.t+400), desc, 'fixsha1', action='merge'))
        self.hook('Merge Request Hook', P.mr_hook(51, 'merged', iso(self.t+500), desc, 'fixsha1', action='update'))
        self.assertEqual(self.code_change(), ['merged'])

    def test_merged_revert_changes_deployment_state(self):
        desc = 'bug-registry:%s' % self.bug
        self.compare.parents['release-7'] = ['f105ca1', 'fixsha1']
        self.compare.parents['f105ca1'] = ['base']
        self.hook('Merge Request Hook', P.mr_hook(52, 'merged', iso(self.t+100), desc, 'f105ca1', action='merge'))
        self.hook('Deployment Hook', P.deployment_hook(52, 'success', 'release-7', iso(self.t+200)))
        self.assertEqual(self.r.deployments(self.bug)[0]['state'], 'deployed')
        self.compare.parents['revert-release'] = ['revertsha']
        self.compare.parents['revertsha'] = ['f105ca1']
        hook = P.mr_hook(53, 'merged', iso(self.t+300), 'This reverts commit f105ca1', 'revertsha', action='merge')
        self.hook('Merge Request Hook', hook)
        self.hook('Deployment Hook', P.deployment_hook(53, 'success', 'revert-release', iso(self.t+400)))
        self.assertEqual(self.r.deployments(self.bug)[0]['state'], 'rolled_back')

    def test_time_formats(self):
        self.assertEqual(adapter_gitlab.stamp('2026-11-20 10:00:00 UTC'), adapter_gitlab.stamp('2026-11-20T10:00:00Z'))

    def test_receive_webhook_wires_delivery_id_and_tracks_unresolved_gauge(self):
        import hashlib, hmac, json, os
        old_env = {k: os.environ.get(k) for k in ('REGISTRY_WEBHOOK_GITLAB', 'REGISTRY_WEBHOOK_GITLAB_TENANT', 'REGISTRY_WEBHOOK_GITLAB_PROJECT')}
        try:
            os.environ['REGISTRY_WEBHOOK_GITLAB'] = 'secret'
            os.environ['REGISTRY_WEBHOOK_GITLAB_TENANT'] = self.tenant
            os.environ['REGISTRY_WEBHOOK_GITLAB_PROJECT'] = self.project
            hook = P.mr_hook(91, 'merged', iso(self.t+100), 'This reverts merge request !999', 'deadbeef', action='merge')
            body = json.dumps(hook).encode('utf-8')
            ts = str(int(self.t + 100))
            sig = hmac.new(b'secret', f'{ts}.'.encode() + body, hashlib.sha256).hexdigest()
            res = adapter_gitlab.receive_webhook(DSN, self.r, 'Merge Request Hook', 'inbox-deliv-91', ts, body, sig, now=self.t + 100)
            self.assertEqual(res['outcomes'], ['applied'])
            with self.r.connect() as db:
                claim = db.execute('SELECT delivery, unresolved_reason FROM revert_claims WHERE tenant_id=%s AND project_id=%s AND revert_mr_id=%s', (self.tenant, self.project, '91')).fetchone()
            self.assertEqual(claim['delivery'], 'inbox-deliv-91')
            self.assertEqual(claim['unresolved_reason'], 'target_not_found')
            self.assertEqual(adapter_gitlab.gauges(self.r)['registry_gitlab_unresolved_revert_claims'], 1)
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_resolve_reverts_pages_past_unresolvable_claims(self):
        orig = P.mr_hook(50, 'merged', iso(self.t), 'bug-registry:%s' % self.bug, 'f105ca1', action='merge')
        proj_id = str(orig['project']['id'])
        self.hook('Merge Request Hook', orig)
        with self.r.connect() as db:
            for i in range(5):
                db.execute(
                    '''INSERT INTO revert_claims (tenant_id,project_id,gitlab_project_id,revert_mr_id,reverted_prefix,revert_commit,event_time,delivery)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s)''',
                    (self.tenant, self.project, proj_id, f'unres-{i}', f'dead{i:03d}', f'rev{i:03d}', self.t + i, f'd-{i}'),
                )
            db.execute(
                '''INSERT INTO revert_claims (tenant_id,project_id,gitlab_project_id,revert_mr_id,reverted_prefix,revert_commit,event_time,delivery)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s)''',
                (self.tenant, self.project, proj_id, '51', 'f105ca1', 'rev51', self.t + 10, 'd-51'),
            )
        adapter_gitlab._resolve_reverts(self.r, proj_id, limit=2)
        self.assertEqual(self.code_change(), ['reverted'])
        self.assertEqual(adapter_gitlab.gauges(self.r)['registry_gitlab_unresolved_revert_claims'], 5)


class GitLabStub:
    """Loopback stand-in for GET /api/v4/projects/:id/merge_requests/:iid."""

    def __init__(self, mrs):
        stub = self
        self.tokens = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                parts = self.path.strip('/').split('/')
                stub.tokens.append(self.headers.get('PRIVATE-TOKEN'))
                body = mrs.get((parts[3], parts[5])) if len(parts) == 6 else None
                raw = json.dumps(body or {'message': '404 Not found'}).encode()
                self.send_response(200 if body else 404)
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *a):
                pass
        self.server = ThreadingHTTPServer(('127.0.0.1', free_port()), Handler)
        self.url = 'http://127.0.0.1:%d' % self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class ArchonClient:
    def __init__(self, answer=None, raise_on_start=None, runs=None, find_error=None):
        self.answer, self.raise_on_start, self.runs, self.find_error = answer, raise_on_start, dict(runs or {}), find_error
        self.keys = []

    def start(self, key, payload):
        self.keys.append(key)
        if self.raise_on_start:
            raise self.raise_on_start
        return self.answer

    def find(self, key):
        if self.find_error:
            raise self.find_error
        return self.runs.get(key)


class ArchonTests(Base):
    def test_reconcile_active_run_and_preserve_newer_webhook(self):
        _, key = adapter_archon.dispatch(self.r, self.bug, ArchonClient({'run_id':'run-active','status':'running'}))
        self.assertEqual(adapter_archon.reconcile(self.r, ArchonClient(runs={key:{'status':'done'}}))['unanswered'],1)
        self.assertEqual(self.execution(), [('running', None)])
        adapter_archon.reconcile(self.r, ArchonClient(runs={key:{'run_id':'run-active','status':'queued'}}))
        self.assertEqual(self.execution(), [('running', None)])
        self.assertEqual(adapter_archon.reconcile(self.r, ArchonClient(runs={key:{'run_id':'run-active','status':'done'}}))['settled'],1)
        self.assertEqual(self.execution(), [('done', None)])

        registry, bug = self.r, self.bug
        other = registry.occurrence('graylog', 'other-'+uuid.uuid4().hex, 'different')['bug_id']
        _, key2 = adapter_archon.dispatch(registry, other, ArchonClient({'run_id':'run-race','status':'running'}))
        class Race:
            def find(self, key):
                adapter_archon.apply_event(registry, {'event_id':'finished-'+uuid.uuid4().hex, 'event_time':time.time(),
                    'data':{'run_id':'run-race','dispatch_key':key,'status':'done','sequence':20}})
                return {'run_id':'run-race','status':'running'}
        adapter_archon.reconcile(registry, Race())
        with registry.connect() as db:
            row=db.execute('SELECT state FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND dispatch_key=%s',
                           (registry.tenant_id,registry.project_id,key2)).fetchone()
        self.assertEqual(row['state'],'done')

    def test_different_dispatch_keys_cannot_start_same_active_bug(self):
        first = ArchonClient({'run_id': 'run-one', 'status': 'queued'})
        adapter_archon.dispatch(self.r, self.bug, first, key='active-one')
        calls = []
        class AnotherClient:
            def start(self, key, payload):
                calls.append(key)
                return {'run_id': 'run-two', 'status': 'queued'}
        with self.assertRaises(adapter_archon.DispatchAlreadyActive):
            adapter_archon.dispatch(self.r, self.bug, AnotherClient(), key='active-two')
        self.assertEqual(calls, [])

    def test_concurrent_dispatch_same_key_starts_only_once(self):
        import concurrent.futures
        import threading
        entered, release = threading.Event(), threading.Event()
        calls = []
        class SlowClient:
            def start(self, key, payload):
                calls.append(key)
                entered.set()
                if not release.wait(5):
                    raise TimeoutError('test timeout')
                return {'run_id': 'one-run', 'status': 'queued'}
        key = 'race-fixture-' + uuid.uuid4().hex
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(adapter_archon.dispatch, self.r, self.bug, SlowClient(), key=key)
            self.assertTrue(entered.wait(5))
            second = pool.submit(adapter_archon.dispatch, self.r, self.bug, SlowClient(), key=key)
            self.assertEqual(second.result(timeout=5), ('start_unknown', key))
            other_key = pool.submit(adapter_archon.dispatch, self.r, self.bug, SlowClient(), key=key + '-other')
            with self.assertRaises(adapter_archon.DispatchAlreadyActive):
                other_key.result(timeout=5)
            release.set()
            self.assertEqual(first.result(timeout=5), ('queued', key))
        self.assertEqual(calls, [key])

    def test_dispatch_persists_key_before_network_and_never_restarts_same_key(self):
        key = 'crash-fixture-' + uuid.uuid4().hex
        registry, bug = self.r, self.bug

        class CrashingClient:
            def start(self, received_key, payload):
                with registry.connect() as db:
                    row = db.execute('SELECT state FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND dispatch_key=%s',
                                     (registry.tenant_id, registry.project_id, received_key)).fetchone()
                self_test.assertEqual(row['state'], 'start_unknown')
                raise SystemExit('simulated process crash after remote acceptance')

        self_test = self
        with self.assertRaises(SystemExit):
            adapter_archon.dispatch(registry, bug, CrashingClient(), key=key)
        calls = []
        class MustNotStart:
            def start(self, *args):
                calls.append(args)
                return {'run_id': 'unexpected', 'status': 'queued'}
        self.assertEqual(adapter_archon.dispatch(registry, bug, MustNotStart(), key=key), ('start_unknown', key))
        self.assertEqual(calls, [])

    def test_dispatch_events_and_out_of_order_delivery(self):
        state, key = adapter_archon.dispatch(self.r, self.bug, ArchonClient({'run_id': 'run-1', 'status': 'queued'}))
        self.assertEqual((state, self.execution()), ('queued', [('queued', None)]))
        now = time.time()
        ev = lambda status, at, seq, **kw: {'kind': 'archon_event', 'event_id': uuid.uuid4().hex, 'event_time': now + at / 1000,
                                            'data': dict({'run_id': 'run-1', 'dispatch_key': key, 'status': status, 'sequence': seq}, **kw)}
        # done arrives before running: running is stale and the axis stays done.
        self.assertEqual(adapter_archon.apply_event(self.r, ev('done', 7000, 2)), 'applied')
        self.assertEqual(adapter_archon.apply_event(self.r, ev('running', 7000, 1)), 'stale')
        self.assertEqual(self.execution(), [('done', None)])
        with self.assertRaises(ValueError):
            adapter_archon.apply_event(self.r, ev('failed', 7100, 3))  # a failure needs its kind
        with self.assertRaises(ValueError):
            adapter_archon.apply_event(self.r, dict(ev('done', 7100, 3), data={'dispatch_key': 'unknown', 'status': 'done'}))

    def test_dispatch_timeout_is_start_unknown_and_reconciliation_settles_it(self):
        state, key = adapter_archon.dispatch(self.r, self.bug, ArchonClient(raise_on_start=adapter_archon.DispatchUnanswered('timeout')))
        self.assertEqual((state, self.execution()), ('start_unknown', [('start_unknown', None)]))
        # A confirmed duplicate whose run may have started does not start another AI run.
        self.assertEqual(self.r.should_run_ai(self.dup), (False, 'confirmed duplicate with active fix'))
        self.assertEqual(adapter_archon.reconcile(self.r, ArchonClient(find_error=TimeoutError())), {'checked': 1, 'settled': 0, 'unanswered': 1})
        self.assertEqual(self.execution(), [('start_unknown', None)])
        self.assertEqual(adapter_archon.reconcile(self.r, ArchonClient(runs={key: {'run_id': 'run-9', 'status': 'running'}})), {'checked': 1, 'settled': 1, 'unanswered': 0})
        self.assertEqual(self.execution(), [('running', None)])

    def test_stale_event_is_recorded_as_evidence(self):
        _, key = adapter_archon.dispatch(self.r, self.bug, ArchonClient(raise_on_start=adapter_archon.DispatchUnanswered()))
        adapter_archon.reconcile(self.r, ArchonClient(runs={key: {'run_id': 'run', 'status': 'running'}}))
        event = {'event_id': 'late', 'event_time': time.time()-10, 'data': {'dispatch_key': key, 'status': 'queued'}}
        self.assertEqual(adapter_archon.apply_event(self.r, event), 'stale')
        with self.r.connect() as db:
            row = db.execute("SELECT outcome FROM axis_events WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND details->>'event_id'='late'", (self.tenant,self.project,self.bug)).fetchone()
        self.assertEqual(row['outcome'], 'stale')

    def test_a_run_archon_never_received_fails_after_the_grace_period(self):
        _, key = adapter_archon.dispatch(self.r, self.bug, ArchonClient({'status': 'weird'}))
        self.assertEqual(adapter_archon.reconcile(self.r, ArchonClient(), grace_seconds=3600)['settled'], 0)
        self.assertEqual(adapter_archon.reconcile(self.r, ArchonClient(), grace_seconds=0)['settled'], 1)
        self.assertEqual(self.execution(), [('failed', 'error')])
        self.assertEqual(self.r.should_run_ai(self.dup)[0], True)


class FakeGlitchTip:
    def __init__(self, issues):
        self._issues = issues

    def issues(self, organization, project=None, limit=100):
        return [i for i, _ in self._issues]

    def issue_events(self, issue_id, limit=100):
        return next(events for i, events in self._issues if i['id'] == issue_id)


class GlitchTipShapeTests(unittest.TestCase):
    def test_native_event_timestamp(self):
        self.assertEqual(adapter_glitchtip.event_time({'date_created': '2026-11-20T10:00:00Z'}), adapter_gitlab.stamp('2026-11-20T10:00:00Z'))


class GlitchTipMappingTests(Base):
    def test_changed_known_event_is_rejected_and_later_event_is_ingested(self):
        now = time.time() - 30
        first = {'id': '78', 'title': 'error', 'culprit': 'original'}
        changed = dict(first, culprit='updated')
        event = {'event_id': 'known', 'date_created': iso(now)}
        adapter_glitchtip.sync(self.r, FakeGlitchTip([(first, [event])]), 'org')
        result = adapter_glitchtip.sync(self.r, FakeGlitchTip([(changed, [event, {'event_id': 'later', 'date_created': iso(now + 1)}])]), 'org')
        self.assertEqual(result['new_occurrences'], 1)
        with self.r.connect() as db:
            row = db.execute("SELECT reason FROM glitchtip_rejections WHERE tenant_id=%s AND project_id=%s AND event_id='known'", (self.tenant, self.project)).fetchone()
        self.assertEqual(row['reason'], 'occurrence_changed')
    def test_missing_and_future_event_times_are_not_replaced(self):
        with self.assertRaises(ValueError): adapter_glitchtip.event_time({})
        self.assertGreater(adapter_glitchtip.event_time({'date_created': iso(time.time()+3600)}), time.time()+300)
        issue = {'id': '77', 'title': 'bad'}
        events = [{'event_id': 'good1', 'date_created': iso(self.t)}, {'event_id': 'f', 'date_created': iso(time.time()+3600)}, {'event_id': 'good2', 'date_created': iso(self.t+1)}]
        out = adapter_glitchtip.sync(self.r, FakeGlitchTip([(issue, events)]), 'org')
        self.assertEqual(out['new_occurrences'], 2)
        with self.r.connect() as db:
            rows = db.execute('SELECT event_id,reason FROM glitchtip_rejections WHERE tenant_id=%s AND project_id=%s', (self.tenant,self.project)).fetchall()
        self.assertEqual([(r['event_id'],r['reason']) for r in rows], [('f','future_occurrence')])

    def test_rejected_event_does_not_block_cursor(self):
        class Pages:
            def issue_page(self, org, project, limit, cursor):
                return ([{'id':'88','title':'bad'}], None)
            def event_page(self, issue, limit, cursor):
                return ([{'event_id':'one','date_created':iso(now-20)}, {'event_id':'bad','date_created':iso(now+3600)}, {'event_id':'two','date_created':iso(now-10)}], 'next')
        now = time.time()
        from containment import counter
        before = counter('glitchtip_rejected_events_total', reason='future_occurrence')
        result = adapter_glitchtip.sync(self.r, Pages(), 'org', max_pages=1)
        self.assertEqual(result['new_occurrences'], 2)
        self.assertEqual(counter('glitchtip_rejected_events_total', reason='future_occurrence'), before+1)
        with self.r.connect() as db:
            row = db.execute("SELECT cursor FROM glitchtip_cursors WHERE tenant_id=%s AND project_id=%s AND resource='issue:88'", (self.tenant,self.project)).fetchone()
        self.assertEqual(row['cursor'], 'next')

    def test_bounded_pages_resume_across_syncs(self):
        class Pages:
            def issue_page(self, org, project, limit, cursor):
                return ([{'id': '77', 'title': 'err'}], None)
            def event_page(self, issue, limit, cursor):
                page = int(cursor or 0)
                return ([{'event_id': 'paged-%d' % page, 'date_created': iso(time.time()-10)}], str(page+1) if page < 2 else None)
        first = adapter_glitchtip.sync(self.r, Pages(), 'org', max_pages=1)
        self.assertEqual(first['truncated'], 1)
        self.assertEqual(first['new_occurrences'], 1)
        self.assertEqual(adapter_glitchtip.sync(self.r, Pages(), 'org', max_pages=1)['new_occurrences'], 1)
        self.assertEqual(adapter_glitchtip.sync(self.r, Pages(), 'org', max_pages=1)['new_occurrences'], 1)
        with self.r.connect() as db:
            count = db.execute("SELECT count(*) AS n FROM occurrences WHERE tenant_id=%s AND project_id=%s AND source='glitchtip'", (self.tenant,self.project)).fetchone()['n']
        self.assertEqual(count, 3)

    def test_grouping_is_evidence_and_sync_is_idempotent(self):
        issue = {'id': '77', 'title': 'ValueError: reward 1234 invalid', 'culprit': 'reward/parser.py in parse', 'type': 'error'}
        titles = ['ValueError: reward 1 invalid', 'ValueError: bonus 2 invalid', 'ValueError: reward 3 invalid']
        events = [{'event_id': 'e%d' % i, 'title': titles[i], 'date_created': iso(self.t + i), 'tags': [{'key': 'environment', 'value': 'fixture-dev'}]} for i in range(3)]
        other = {'id': '78', 'title': 'KeyError: player', 'culprit': 'x', 'type': 'error'}
        client = FakeGlitchTip([(issue, events), (other, [{'event_id': 'o1', 'date_created': iso(self.t)}])])
        out = adapter_glitchtip.sync(self.r, client, 'org')
        # e1 is grouped with e0 only by GlitchTip; e2 matches e0 by signature and by grouping, and e1 by grouping.
        self.assertEqual(out, {'issues': 2, 'events': 4, 'new_occurrences': 4, 'candidates': 1 + 2})
        with self.r.connect() as db:
            rows = db.execute("SELECT o.occurrence_key,o.bug_id,c.reason,c.decision FROM occurrences o LEFT JOIN candidates c ON c.tenant_id=o.tenant_id AND c.project_id=o.project_id AND c.occurrence_id=o.id WHERE o.tenant_id=%s AND o.project_id=%s AND o.source='glitchtip' ORDER BY 1,3",
                              (self.tenant, self.project)).fetchall()
        self.assertEqual(len({r['bug_id'] for r in rows}), 4)  # nothing merged
        self.assertTrue(all(r['decision'] is None for r in rows))
        grouped = 'grouped by glitchtip; grouping is evidence, not confirmation'
        self.assertEqual(sorted((r['occurrence_key'], r['reason']) for r in rows if r['reason']),
                         [('e1', grouped), ('e2', 'exact normalized signature; root cause unconfirmed; ' + grouped), ('e2', grouped)])
        self.assertEqual(adapter_glitchtip.sync(self.r, client, 'org')['new_occurrences'], 0)
        self.assertEqual(adapter_glitchtip.signature(issue), adapter_glitchtip.signature(dict(issue, title='ValueError: reward 99 invalid')))


@unittest.skipUnless(os.environ.get('GLITCHTIP_URL') and os.environ.get('GLITCHTIP_TOKEN'), 'needs the local GlitchTip of compose profile glitchtip')
class GlitchTipLiveTests(Base):
    def test_events_sent_to_glitchtip_become_occurrences_and_candidates(self):
        client = adapter_glitchtip.GlitchTipClient(os.environ['GLITCHTIP_URL'], os.environ['GLITCHTIP_TOKEN'])
        org, project = os.environ.get('GLITCHTIP_ORG', 'org'), os.environ.get('GLITCHTIP_PROJECT', 'project')
        key = client.project_keys(org, project)[0]
        project_id = key['projectID']
        key = dict(key, public=key['public'].replace('-', ''))
        marker = uuid.uuid4().hex[:10]
        # GlitchTip 7.0.0 here groups by exception type and value as well as the stack (a probe
        # with different values on one stack gave separate issues), so the grouped events repeat
        # one message. Grouping that differs from the registry signature is covered offline above.
        for _ in range(3):
            client.store(project_id, key['public'], P.glitchtip_event('reward %s could not be parsed' % marker, frame='reward/%s.py' % marker))
        client.store(project_id, key['public'], P.glitchtip_event('player %s missing' % marker, error_type='KeyError', frame='player/%s.py' % marker))
        deadline = time.time() + 60
        while True:
            mine = [i for i in client.issues(org) if marker in (i.get('title') or '') + (i.get('culprit') or '')]
            counts = sorted(int(i.get('count') or 0) for i in mine)
            if counts == [1, 3] or time.time() > deadline:
                break
            time.sleep(1)
        self.assertEqual(counts, [1, 3], 'GlitchTip should group the three reward events into one issue')

        out = adapter_glitchtip.sync(self.r, client, org, limit=1, max_pages=100)
        self.assertGreaterEqual(out['issues'], 2)
        self.assertGreaterEqual(out['new_occurrences'], 4)
        event_ids = []
        for issue in mine:
            position = None
            while True:
                events, position = client.event_page(issue['id'], 1, position)
                event_ids.extend(str(event['event_id']) for event in events)
                if not position: break
        with self.r.connect() as db:
            bugs = db.execute("SELECT count(DISTINCT bug_id) AS n FROM occurrences WHERE tenant_id=%s AND project_id=%s AND source='glitchtip' AND occurrence_key=ANY(%s)", (self.tenant, self.project, event_ids)).fetchone()['n']
            grouped = db.execute("SELECT count(*) AS n FROM candidates c JOIN occurrences o ON o.tenant_id=c.tenant_id AND o.project_id=c.project_id AND o.id=c.occurrence_id WHERE c.tenant_id=%s AND c.project_id=%s AND o.occurrence_key=ANY(%s) AND c.reason LIKE '%%grouped by glitchtip%%' AND c.decision IS NULL", (self.tenant, self.project, event_ids)).fetchone()['n']
        self.assertEqual(bugs, 4)
        self.assertEqual(grouped, 1 + 2)
        self.assertEqual(adapter_glitchtip.sync(self.r, client, org, limit=1, max_pages=100)['new_occurrences'], 0)


class DeploymentSourceTests(Base):
    def test_fixture_source_and_no_source(self):
        self.r.merge_request_event(GP, '5', 'merged', self.t + 100, 'fixsha1')
        self.r.link_merge_request(self.bug, GP, '5', 'test', 'link')
        self.assertEqual(self.r.deployments(self.bug), [])  # no deployment source: no row, which reads as unknown
        source = deploy_source.FixtureDeploymentSource([
            {'gitlab_project_id': GP, 'environment': 'production', 'deployment_id': 2, 'version': 'v2', 'commit': 'hotfix-3', 'native_status': 'success', 'event_time': self.t + 300},
            {'gitlab_project_id': GP, 'environment': 'production', 'deployment_id': 1, 'version': 'v1', 'commit': 'release-7', 'native_status': 'success', 'event_time': self.t + 200},
            {'gitlab_project_id': GP, 'environment': 'production', 'deployment_id': 3, 'version': 'v3', 'commit': 'release-7', 'native_status': 'failed', 'event_time': self.t + 400},
        ])
        self.assertEqual(deploy_source.sync(self.r, source), (3, 0))
        self.assertEqual(deploy_source.sync(self.r, source), (0, 3))
        self.assertEqual(self.r.deployments(self.bug)[0]['state'], 'rolled_back')


if __name__ == '__main__':
    unittest.main()

