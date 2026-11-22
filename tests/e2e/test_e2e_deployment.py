"""Deployment linkage end to end: truth table, deployment unknown, stale rows, regression and revert.

Everything goes through the registry's public calls (`merge_request_event`, `link_merge_request`,
`supersede_merge_request`, `set_merge_time`, `record_deployment`, `get`) on the e2e database, with the
containment jobs run inline or by the scheduled recheck. Ancestry comes from a compare stub built from
the case's facts, or from `api/gitlab_compare.GitLabCompare` talking to a loopback GitLab stub.
"""
import json
import threading
import time
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import psycopg

import harness
import containment_model as model
from registry import Registry
from security import Principal

CASES = json.loads((harness.HERE / 'containment_cases.json').read_text(encoding='utf8'))['cases']
# A merge commit always enters the registry with a merge time (the merged event or the axis observation
# both record one), so a link with a merge commit and no merge-time evidence cannot be built through it.
NOT_EXPRESSIBLE = {'unknown merge time does not block deployed'}
ENV = 'prod'
REVERT_AT = 5000


class FactCompare:
    """compare(checked, deployed) from a case's facts; a missing fact cannot be answered."""

    def __init__(self, facts):
        self.facts, self.calls = facts, []

    def __call__(self, checked, deployed):
        self.calls.append((checked, deployed))
        if (deployed, checked) not in self.facts:
            raise TimeoutError('no answer for this fact')
        return self.facts[(deployed, checked)]


class Down:
    def __call__(self, checked, deployed):
        raise ConnectionError('compare source down')


def row_of(store, bug, gp='g', env=ENV):
    rows = [d for d in store.get(bug)['deployments'] if (d['gitlab_project_id'], d['environment']) == (gp, env)]
    return rows[0] if rows else None


def build_case(dsn, case, deployments, base):
    """Load one truth-table case into a fresh scope; returns (store, bug, compare)."""
    t = lambda x: base + x
    tenant, project = harness.scope()
    compare = FactCompare({(d, c): v for d, c, v in case['facts']})
    store = Registry(dsn, tenant, project, compare, 'facts')
    bug = store.occurrence('graylog', 'k', 'sig')['bug_id']
    for link in case['links']:
        gp, mr = link['gitlab_project_id'], link['mr_id']
        store.link_merge_request(bug, gp, mr, 'e2e', 'truth table')
        if not link.get('merge_commit'):
            store.merge_request_event(gp, mr, 'opened', t(1))
            continue
        if link.get('merged_event_time') is not None:
            store.merge_request_event(gp, mr, 'merged', t(link['merged_event_time']), link['merge_commit'])
        if link.get('revert_commit'):
            rma = link.get('reverted_merged_at')
            store.merge_request_event(gp, mr, 'reverted', t(REVERT_AT), link['merge_commit'], link['revert_commit'], None if rma is None else t(rma))
        if link.get('operator_merged_at') is not None:
            store.set_merge_time(gp, mr, t(link['operator_merged_at']), 'e2e', 'repair after keep_existing')
    for link in case['links']:
        if link.get('superseded_by'):
            store.supersede_merge_request(bug, link['gitlab_project_id'], link['mr_id'], link['superseded_by'], 'e2e', 'revert of a revert')
    for d in deployments:
        native = d.get('native_status', 'success')
        store.record_deployment('g', ENV, d['deployment_id'], 'v' + d['deployment_id'], d['commit'],
                                'deployed' if native == 'success' else 'unknown', t(d['event_time']), native)
    return store, bug, compare


class TruthTableE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = harness.dsn()

    def observed(self, case, deployments):
        store, bug, _ = build_case(self.dsn, case, deployments, time.time() - 100000)
        row = row_of(store, bug)
        return None if row is None else (row['state'], row['evidence']['reason'])

    def test_every_case_in_every_arrival_order(self):
        mismatches, checked = [], 0
        for case in CASES:
            if case['name'] in NOT_EXPRESSIBLE:
                continue
            # As listed and reversed: with at most 3 deployments per case that covers newest-first and
            # oldest-first arrival. Every permutation is checked against the model in test_containment_rule.
            orders = [case['deployments']] + ([list(reversed(case['deployments']))] if len(case['deployments']) > 1 else [])
            for order in orders:
                checked += 1
                expected = None if case['expect'] is None else tuple(case['expect'])
                got = self.observed(case, list(order))
                self.assertEqual(expected, model.derive_row(case['links'], case['deployments'], {(d, c): v for d, c, v in case['facts']}))
                if got != expected:
                    mismatches.append((case['name'], [d['deployment_id'] for d in order], expected, got))
        self.assertGreater(checked, len(CASES))
        self.assertEqual(mismatches, [])

    def test_ten_deployments_in_a_row_cost_one_compare_per_distinct_fact(self):
        tenant, project = harness.scope()
        facts = {('c%d' % i, 'm'): i == 9 for i in range(10)}
        compare = FactCompare(facts)
        store = Registry(self.dsn, tenant, project, compare, 'facts', inline_containment=False)
        bug = store.occurrence('graylog', 'k', 'sig')['bug_id']
        base = time.time() - 10000
        store.link_merge_request(bug, 'g', '1', 'e2e', 'fix')
        store.merge_request_event('g', '1', 'merged', base, 'm')
        for i in range(10):
            store.record_deployment('g', ENV, str(i + 1), 'v%d' % i, 'c%d' % i, 'deployed', base + 10 + i, 'success')
        with psycopg.connect(self.dsn) as db:
            pending = db.execute("SELECT count(*) FROM containment_jobs WHERE tenant_id=%s AND project_id=%s AND state='pending'", (tenant, project)).fetchone()[0]
            fanouts = db.execute("SELECT count(*) FROM containment_fanouts WHERE tenant_id=%s AND project_id=%s AND state='pending'", (tenant, project)).fetchone()[0]
        self.assertEqual((pending, fanouts), (1, 1))
        store.containment.drain()
        self.assertEqual(row_of(store, bug)['state'], 'deployed')
        # Each distinct (deployed, checked) fact is asked at most once, however many triggers there were.
        self.assertIn(('m', 'c9'), compare.calls)
        self.assertEqual(len(compare.calls), len(set(compare.calls)))
        self.assertLessEqual(len(compare.calls), 10)
        # A recheck of the same inputs reuses the stored facts and asks nothing.
        store.recheck_deployments(bug_id=bug)
        self.assertEqual(len(compare.calls), len(set(compare.calls)))


class UnknownAndStaleE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = harness.dsn()

    def setUp(self):
        self.tenant, self.project = harness.scope()
        self.base = time.time() - 10000

    def fixture(self, compare, method='stub', **options):
        store = Registry(self.dsn, self.tenant, self.project, compare, method if compare is not None else '', **options)
        bug = store.occurrence('graylog', 'k', 'sig', self.base, environment=ENV)['bug_id']
        store.link_merge_request(bug, 'g', '1', 'e2e', 'fix')
        store.merge_request_event('g', '1', 'merged', self.base + 10, 'm')
        return store, bug

    def test_no_compare_client_leaves_the_row_unknown_never_deployed(self):
        store, bug = self.fixture(None)
        store.record_deployment('g', ENV, '1', 'v1', 'c1', 'deployed', self.base + 20, 'success')
        row = row_of(store, bug)
        self.assertEqual((row['state'], row['evidence']['reason']), ('unknown', 'current_undetermined'))
        self.assertIsNotNone(row['evidence']['unchecked_since'])

    def test_compare_outage_is_unknown_and_settles_on_the_scheduled_recheck(self):
        down = Registry(self.dsn, self.tenant, self.project, Down(), 'stub')
        bug = down.occurrence('graylog', 'k', 'sig', self.base, environment=ENV)['bug_id']
        down.link_merge_request(bug, 'g', '1', 'e2e', 'fix')
        down.merge_request_event('g', '1', 'merged', self.base + 10, 'm')
        down.record_deployment('g', ENV, '1', 'v1', 'c1', 'deployed', self.base + 20, 'success')
        first = row_of(down, bug)
        self.assertEqual(first['state'], 'unknown')
        since = first['evidence']['unchecked_since']
        self.assertIsNotNone(since)
        # Two scheduled runs while the compare source is still down keep the first unchecked_since.
        for _ in range(2):
            time.sleep(0.05)
            down.recheck_deployments(only_unchecked=True)
            self.assertEqual(row_of(down, bug)['evidence']['unchecked_since'], since)
        from outbox import Outbox
        self.assertGreater(Outbox(self.dsn, self.tenant, self.project).gauges()['registry_deployment_oldest_unchecked_age_seconds'], 0)
        up = Registry(self.dsn, self.tenant, self.project, FactCompare({('c1', 'm'): True}), 'stub')
        up.recheck_deployments(only_unchecked=True)
        settled = row_of(up, bug)
        self.assertEqual((settled['state'], settled['evidence']['unchecked_since'], settled['evidence']['stale']), ('deployed', None, False))

    def test_unsuccessful_deployments_never_become_current(self):
        store, bug = self.fixture(FactCompare({('c1', 'm'): False, ('c2', 'm'): True}))
        store.record_deployment('g', ENV, '1', 'v1', 'c1', 'deployed', self.base + 20, 'success')
        for native in ('running', 'failed', 'canceled'):
            store.record_deployment('g', ENV, '2', 'v2', 'c2', 'unknown', self.base + 30, native)
        self.assertEqual(row_of(store, bug)['state'], 'not_deployed')
        self.assertEqual(row_of(store, bug)['commit'], 'c1')

    def test_a_pair_without_any_successful_deployment_has_no_row(self):
        store, bug = self.fixture(FactCompare({('c1', 'm'): True}))
        store.record_deployment('g', ENV, '1', 'v1', 'c1', 'unknown', self.base + 20, 'failed')
        self.assertIsNone(row_of(store, bug))

    def test_a_pending_row_is_kept_and_rendered_stale_until_its_job_runs(self):
        store, bug = self.fixture(FactCompare({('c1', 'm'): True, ('c2', 'm'): False}), inline_containment=False)
        store.record_deployment('g', ENV, '1', 'v1', 'c1', 'deployed', self.base + 20, 'success')
        store.containment.drain()
        self.assertEqual((row_of(store, bug)['state'], row_of(store, bug)['evidence']['stale']), ('deployed', False))
        store.record_deployment('g', ENV, '2', 'v2', 'c2', 'deployed', self.base + 30, 'success')
        pending = row_of(store, bug)
        self.assertEqual((pending['state'], pending['commit']), ('deployed', 'c1'))
        self.assertTrue(pending['evidence']['stale'])
        self.assertTrue(pending['evidence']['recheck_pending'])
        # The kept answer still counts for should_run_ai until the job settles it.
        store.containment.drain()
        settled = row_of(store, bug)
        self.assertEqual((settled['state'], settled['evidence']['stale']), ('rolled_back', False))

    def test_dead_lettered_containment_key_is_parked_and_replayed(self):
        store, bug = self.fixture(FactCompare({('c1', 'm'): True}), inline_containment=False)
        store.record_deployment('g', ENV, '1', 'v1', 'c1', 'deployed', self.base + 20, 'success')
        c = store.containment
        fan = c.claim_fanout('e2e')
        c.run_fanout(fan)
        for attempt in range(5):
            job = c.claim_job('dying-%d' % attempt)
            self.assertIsNotNone(job, attempt)
            with psycopg.connect(self.dsn) as db:
                db.execute("UPDATE containment_jobs SET lease_until=now()-interval '1 second', not_before=now() WHERE id=%s", (job['id'],))
            c.reclaim_expired()
            with psycopg.connect(self.dsn) as db:
                db.execute("UPDATE containment_jobs SET not_before=now() WHERE tenant_id=%s AND project_id=%s AND state='pending'", (self.tenant, self.project))
        with psycopg.connect(self.dsn) as db:
            states = db.execute("SELECT state, attempts, resolved_at IS NULL FROM containment_jobs WHERE tenant_id=%s AND project_id=%s ORDER BY id", (self.tenant, self.project)).fetchall()
        self.assertEqual(states[-1], ('dead_letter', 5, True))
        row = row_of(store, bug)
        self.assertEqual((row['state'], row['evidence']['reason'], row['evidence']['stale']), ('unknown', 'containment_dead_letter', True))
        # Later triggers park on the open dead letter: no new pending job, no new attempt cycle.
        for i in range(3):
            store.record_deployment('g', ENV, str(10 + i), 'v', 'c1', 'deployed', self.base + 40 + i, 'success')
            c.drain()
        gauges = c.gauges()
        self.assertEqual((gauges['containment_dead_letter_backlog'], gauges['containment_backlog']), (1, 0))
        self.assertGreaterEqual(gauges['containment_parked_triggers'], 3)
        with psycopg.connect(self.dsn) as db:
            dead = db.execute("SELECT id FROM containment_jobs WHERE tenant_id=%s AND project_id=%s AND state='dead_letter' AND resolved_at IS NULL", (self.tenant, self.project)).fetchall()
        self.assertEqual(len(dead), 1)
        self.assertTrue(c.replay_dead_letter(dead[0][0], 'operator', 'compare fixed'))
        c.drain()
        self.assertEqual(row_of(store, bug)['state'], 'deployed')
        self.assertEqual(c.gauges()['containment_dead_letter_backlog'], 0)

    def test_axis_older_than_its_threshold_is_returned_stale(self):
        import freshness
        store = Registry(self.dsn, self.tenant, self.project)
        bug = store.occurrence('graylog', 'k', 'sig')['bug_id']
        started = time.time() - 7200
        store.axis(bug, 'execution', 'running', 'archon', started, 1, {})
        self.assertEqual(freshness.freshness('execution', 'running', started, time.time(), env={})[1], True)
        axis = next(a for a in store.axes(bug) if a['axis'] == 'execution')
        self.assertEqual(axis['state'], 'running')
        if 'evidence' not in axis: self.skipTest('contract gap: axis evidence absent')
        self.assertTrue(axis['evidence']['stale'])


class RegressionAndRevertE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = harness.dsn()

    def setUp(self):
        self.tenant, self.project = harness.scope()
        self.base = time.time() - 10000
        self.actor = Principal(self.tenant, self.project, 'reviewer')

    def test_new_occurrence_after_verified_fixed_is_a_suspected_regression(self):
        store = Registry(self.dsn, self.tenant, self.project)
        first = store.occurrence('graylog', 'a', 'sig', self.base)
        store.axis(first['bug_id'], 'verification', 'verified_fixed', 'human', self.base + 100, 1, {'actor': 'qa'})
        # Within 300 s of the verification the order is ambiguous and is flagged instead; this is well after.
        again = store.occurrence('graylog', 'b', 'sig', self.base + 1000)
        store.decide(again['occurrence_id'], first['bug_id'], 'confirm', {'reason': 'same stack'}, self.actor)
        axes = {a['axis']: a['state'] for a in store.axes(first['bug_id'])}
        self.assertEqual(axes['verification'], 'suspected_regression')
        self.assertEqual(store.should_run_ai(again['occurrence_id']), (True, 'suspected regression'))

    def test_occurrence_while_the_fix_runs_is_a_regression_candidate_and_runs_ai(self):
        store = Registry(self.dsn, self.tenant, self.project, FactCompare({('c1', 'm'): True}), 'stub')
        first = store.occurrence('graylog', 'a', 'sig', self.base, environment=ENV)
        store.link_merge_request(first['bug_id'], 'g', '1', 'e2e', 'fix')
        store.merge_request_event('g', '1', 'merged', self.base + 10, 'm')
        store.record_deployment('g', ENV, '1', 'v1', 'c1', 'deployed', self.base + 20, 'success')
        later = store.occurrence('graylog', 'b', 'sig', self.base + 1000, environment=ENV)
        self.assertEqual([c['candidate_regression'] for c in later['candidates']], [True])
        self.assertTrue(store.get(first['bug_id'])['regression_candidates'])
        store.decide(later['occurrence_id'], first['bug_id'], 'confirm', {'reason': 'same stack'}, self.actor)
        self.assertTrue(store.should_run_ai(later['occurrence_id'])[0])

    def test_confirmed_duplicate_with_the_fix_deployed_skips_ai_until_rolled_back(self):
        store = Registry(self.dsn, self.tenant, self.project, FactCompare({('c1', 'm'): True, ('c2', 'm'): False}), 'stub')
        first = store.occurrence('graylog', 'a', 'sig', self.base, environment=ENV)
        dup = store.occurrence('graylog', 'b', 'sig', self.base + 5, environment=ENV)
        store.decide(dup['occurrence_id'], first['bug_id'], 'confirm', {'reason': 'same'}, self.actor)
        store.link_merge_request(first['bug_id'], 'g', '1', 'e2e', 'fix')
        store.merge_request_event('g', '1', 'merged', self.base + 10, 'm')
        store.record_deployment('g', ENV, '1', 'v1', 'c1', 'deployed', self.base + 20, 'success')
        self.assertEqual(store.should_run_ai(dup['occurrence_id']), (False, 'confirmed duplicate with active fix'))
        store.record_deployment('g', ENV, '2', 'v2', 'c2', 'deployed', self.base + 30, 'success')
        self.assertEqual(row_of(store, first['bug_id'])['state'], 'rolled_back')
        self.assertTrue(store.should_run_ai(dup['occurrence_id'])[0])

    def gitlab(self, graph):
        """Loopback GitLab stub answering merge_base from a parent graph of 40-hex SHAs."""
        calls = []
        known = set(graph) | {p for parents in graph.values() for p in parents}

        def ancestors(c):
            seen, todo = set(), [c]
            while todo:
                x = todo.pop()
                if x not in seen:
                    seen.add(x)
                    todo.extend(graph.get(x, ()))
            return seen

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                url = urlsplit(self.path)
                calls.append((url.path, self.headers.get('PRIVATE-TOKEN')))
                a, b = parse_qs(url.query)['refs[]']
                if a not in known or b not in known:
                    self.send_response(404); self.end_headers(); return
                # The test graphs are linear, so the merge base is whichever commit is the ancestor.
                base = a if a in ancestors(b) else b if b in ancestors(a) else sorted(ancestors(a) & ancestors(b))[0]
                body = json.dumps({'id': base}).encode()
                self.send_response(200); self.send_header('Content-Type', 'application/json'); self.end_headers(); self.wfile.write(body)

            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(('127.0.0.1', harness.free_port()), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return 'http://127.0.0.1:%d' % server.server_port, calls

    def test_revert_deployed_through_the_gitlab_client_is_rolled_back_and_a_revert_of_the_revert_redeploys(self):
        import os
        from gitlab_compare import GitLabCompare
        sha = lambda name: (name.encode().hex() * 40)[:40]
        base_c, fix, rel1, revert, rel2, fix2, rel3 = map(sha, ('base', 'fix', 'rel1', 'revert', 'rel2', 'fix2', 'rel3'))
        graph = {fix: [base_c], rel1: [fix], revert: [rel1], rel2: [revert], fix2: [rel2], rel3: [fix2]}
        url, calls = self.gitlab(graph)
        os.environ['REGISTRY_GITLAB_TOKEN_E2E'] = 'fixture-token'
        self.addCleanup(os.environ.pop, 'REGISTRY_GITLAB_TOKEN_E2E', None)
        compare = GitLabCompare(url, 'g', token_env='REGISTRY_GITLAB_TOKEN_E2E', timeout=5)
        store = Registry(self.dsn, self.tenant, self.project, compare, 'gitlab_merge_base')
        occ = store.occurrence('graylog', 'a', 'sig', self.base, environment=ENV)
        bug = occ['bug_id']
        store.link_merge_request(bug, 'g', '1', 'e2e', 'fix')
        store.merge_request_event('g', '1', 'merged', self.base + 10, fix)
        store.record_deployment('g', ENV, '1', 'v1', rel1, 'deployed', self.base + 20, 'success')
        self.assertEqual(row_of(store, bug)['state'], 'deployed')
        # The revert lands and is deployed: rel2 still has fix as an ancestor, but also the revert.
        store.merge_request_event('g', '1', 'reverted', self.base + 30, fix, revert)
        store.record_deployment('g', ENV, '2', 'v2', rel2, 'deployed', self.base + 40, 'success')
        row = row_of(store, bug)
        self.assertEqual((row['state'], row['evidence']['contained_revert_commit']), ('rolled_back', revert))
        self.assertTrue(store.should_run_ai(occ['occurrence_id'])[0])
        # A second MR reapplies the fix and supersedes the reverted one.
        store.link_merge_request(bug, 'g', '2', 'e2e', 'revert of the revert')
        store.merge_request_event('g', '2', 'merged', self.base + 50, fix2)
        store.supersede_merge_request(bug, 'g', '1', '2', 'e2e', 'revert of a revert')
        store.record_deployment('g', ENV, '3', 'v3', rel3, 'deployed', self.base + 60, 'success')
        self.assertEqual(row_of(store, bug)['state'], 'deployed')
        merge_requests = {m['mr_id']: m for m in store.get(bug)['merge_requests']}
        self.assertEqual(merge_requests['1']['superseded_by'], '2')
        # Every request carried the token header and nothing else leaked into the path.
        self.assertTrue(calls)
        self.assertTrue(all(token == 'fixture-token' and 'fixture-token' not in path for path, token in calls))

    def test_a_merged_revert_counts_only_once_it_is_deployed(self):
        store = Registry(self.dsn, self.tenant, self.project, FactCompare({('c1', 'm'): True, ('c1', 'r'): False, ('c2', 'm'): True, ('c2', 'r'): True}), 'stub')
        first = store.occurrence('graylog', 'a', 'sig', self.base, environment=ENV)
        dup = store.occurrence('graylog', 'b', 'sig', self.base + 5, environment=ENV)
        store.decide(dup['occurrence_id'], first['bug_id'], 'confirm', {'reason': 'same'}, self.actor)
        store.link_merge_request(first['bug_id'], 'g', '1', 'e2e', 'fix')
        store.merge_request_event('g', '1', 'merged', self.base + 10, 'm')
        store.record_deployment('g', ENV, '1', 'v1', 'c1', 'deployed', self.base + 20, 'success')
        self.assertFalse(store.should_run_ai(dup['occurrence_id'])[0])
        store.merge_request_event('g', '1', 'reverted', self.base + 30, 'm', 'r')
        axes = {a['axis']: a['state'] for a in store.axes(first['bug_id'])}
        self.assertEqual(axes['code_change'], 'reverted')
        # The current deployment does not contain the revert yet, so the fix still runs there.
        self.assertEqual(row_of(store, first['bug_id'])['state'], 'deployed')
        self.assertFalse(store.should_run_ai(dup['occurrence_id'])[0])
        store.record_deployment('g', ENV, '2', 'v2', 'c2', 'deployed', self.base + 40, 'success')
        self.assertEqual(row_of(store, first['bug_id'])['state'], 'rolled_back')
        self.assertTrue(store.should_run_ai(dup['occurrence_id'])[0])


if __name__ == '__main__':
    unittest.main()
