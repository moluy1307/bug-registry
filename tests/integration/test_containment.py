"""Deployment containment through the database: the rule, the triggers and the job queue."""
import importlib.util
import itertools
import json
import os
import time
import unittest
import uuid

import psycopg

import containment
from containment import Containment, MAX_ATTEMPTS
from deploy_link import CompareUnavailable, StubCompare
from registry import Registry
from tests.integration.test_registry import DSN

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
E2E = os.path.join(HERE, 'tests', 'e2e')
_spec = importlib.util.spec_from_file_location('containment_model', os.path.join(E2E, 'containment_model.py'))
model = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(model)
with open(os.path.join(E2E, 'containment_cases.json'), encoding='utf-8') as f:
    CASES = json.load(f)['cases']


class FactCompare:
    """compare(checked, deployed) answered from a fact table; a missing fact cannot be answered."""

    def __init__(self, facts):
        self.facts, self.calls = dict(facts), []

    def __call__(self, checked, deployed):
        self.calls.append((checked, deployed))
        if (deployed, checked) not in self.facts:
            raise CompareUnavailable('no fact')
        return self.facts[(deployed, checked)]


def scope():
    return 't-' + uuid.uuid4().hex[:8], 'p-' + uuid.uuid4().hex


def new_bug(r, name='sig'):
    return r.occurrence('s', uuid.uuid4().hex, name, time.time() - 5000)['bug_id']


def put_mr(r, gp, mr):
    """Store one MR as the truth table describes it, without going through MR events."""
    state = 'reverted' if mr.get('revert_commit') else ('merged' if mr.get('merge_commit') else 'opened')
    with r.connect() as db:
        db.execute('''INSERT INTO merge_requests (tenant_id,project_id,gitlab_project_id,mr_id,state,merge_commit,revert_commit,event_time) VALUES (%s,%s,%s,%s,%s,%s,%s,0)''',
                   (r.tenant_id, r.project_id, gp, mr['mr_id'], state, mr.get('merge_commit'), mr.get('revert_commit')))
        for source in ('merged_event_time', 'reverted_merged_at', 'operator_merged_at'):
            if mr.get(source) is not None:
                db.execute('INSERT INTO mr_merge_times VALUES (%s,%s,%s,%s,%s,%s,%s)', (r.tenant_id, r.project_id, gp, mr['mr_id'], source, mr[source], time.time()))


def run_case(case, deploy_order, link_first):
    tenant, project = scope()
    facts = {(d, c): v for d, c, v in case['facts']}
    r = Registry(DSN, tenant, project, FactCompare(facts), 'fact-table')
    bug = new_bug(r)

    def links():
        for mr in case['links']:
            put_mr(r, mr['gitlab_project_id'], mr)
            r.link_merge_request(bug, mr['gitlab_project_id'], mr['mr_id'], 'test', 'truth table')
        for mr in case['links']:
            if mr.get('superseded_by'):
                r.supersede_merge_request(bug, mr['gitlab_project_id'], mr['mr_id'], mr['superseded_by'], 'test', 'truth table')

    if link_first:
        links()
    for d in deploy_order:
        native = d.get('native_status', 'success')
        r.record_deployment('g', 'prod', d['deployment_id'], 'v' + d['deployment_id'], d['commit'],
                            'deployed' if native == 'success' else 'unknown', d['event_time'], native)
    if not link_first:
        links()
    rows = r.deployments(bug)
    return r, bug, (None if not rows else (rows[0]['state'], rows[0]['reason']))


class TruthTableTests(unittest.TestCase):
    def test_every_case_in_every_arrival_order_matches_the_model(self):
        for case in CASES:
            facts = {(d, c): v for d, c, v in case['facts']}
            expect = None if case['expect'] is None else tuple(case['expect'])
            self.assertEqual(model.derive_row(case['links'], case['deployments'], facts), expect, case['name'])
            for order in itertools.permutations(case['deployments']):
                for link_first in (True, False):
                    with self.subTest(case=case['name'], order=[d['deployment_id'] for d in order], link_first=link_first):
                        self.assertEqual(run_case(case, order, link_first)[2], expect)


class WindowCapTests(unittest.TestCase):
    def cap_case(self, n, effective_at=(), current_effective=False, anchor=0):
        tenant, project = scope()
        facts = {('c%d' % i, 'm'): (i in effective_at or (current_effective and i == n)) for i in range(1, n + 1)}
        r = Registry(DSN, tenant, project, FactCompare(facts), 'fact-table', inline_containment=False)
        bug = new_bug(r)
        put_mr(r, 'g', {'mr_id': '1', 'merge_commit': 'm', 'merged_event_time': anchor})
        r.link_merge_request(bug, 'g', '1', 'test', 'cap')
        for i in range(1, n + 1):
            r.record_deployment('g', 'prod', str(i), 'v%d' % i, 'c%d' % i, 'deployed', 1000 + i, 'success')
        r.containment.drain()
        row = r.deployments(bug)[0]
        return row['state'], row['reason']

    def test_cap_rules(self):
        hits = containment.counter('containment_window_cap_hits_total')
        self.assertEqual(self.cap_case(150, effective_at={120}), ('rolled_back', None))
        self.assertEqual(self.cap_case(150), ('unknown', 'window_cap_exceeded'))
        self.assertGreater(containment.counter('containment_window_cap_hits_total'), hits)
        self.assertEqual(self.cap_case(100), ('not_deployed', None))
        # Linked after the first 100 deployments: they are outside the window.
        self.assertEqual(self.cap_case(150, anchor=1100.5), ('not_deployed', None))
        self.assertEqual(self.cap_case(101, current_effective=True), ('deployed', None))


class Case(unittest.TestCase):
    """Real ancestry: release-2 contains fix; revert-1 contains fix and its revert; hotfix lacks fix."""
    HISTORY = {'release-2': ['fix'], 'fix': ['base'], 'hotfix': ['base'], 'revert-1': ['release-2'],
               'fix-2': ['revert-1'], 'revert-2': ['fix-2'], 'fix-3': ['revert-2']}

    def setUp(self):
        self.compare = StubCompare(self.HISTORY)
        self.tenant, self.project = scope()
        self.r = Registry(DSN, self.tenant, self.project, self.compare, 'stub')
        self.queued = Registry(DSN, self.tenant, self.project, self.compare, 'stub', inline_containment=False, backoff_max=0)
        self.c = self.queued.containment
        self.bug = new_bug(self.r)
        self.t = time.time() - 4000

    def row(self, env='prod', gp='g', bug=None):
        rows = [x for x in self.r.deployments(bug or self.bug) if (x['gitlab_project_id'], x['environment']) == (gp, env)]
        return (rows[0]['state'], rows[0]['reason']) if rows else None

    def rev(self, bug=None):
        with self.r.connect() as db:
            return db.execute('SELECT revision FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s', (self.tenant, self.project, bug or self.bug)).fetchone()['revision']

    def jobs(self, state=None):
        with self.r.connect() as db:
            sql = 'SELECT * FROM containment_jobs WHERE tenant_id=%s AND project_id=%s'
            args = [self.tenant, self.project]
            if state:
                sql += ' AND state=%s'
                args.append(state)
            return db.execute(sql + ' ORDER BY id', args).fetchall()

    def expire(self, table='containment_jobs'):
        with psycopg.connect(DSN) as db:
            db.execute(f"UPDATE {table} SET lease_until=now()-interval '1 second' WHERE tenant_id=%s AND project_id=%s AND state='running'", (self.tenant, self.project))

    def deploy(self, did, commit, at, env='prod', registry=None, native='success'):
        (registry or self.r).record_deployment('g', env, did, 'v' + did, commit, 'deployed' if native == 'success' else 'unknown', self.t + at, native)


class MergeRequestEventTests(Case):
    def test_reverted_without_merge_time_then_a_late_older_merged_ends_rolled_back(self):
        self.r.link_merge_request(self.bug, 'g', '7', 'test', 'link')
        self.deploy('1', 'release-2', 20)
        self.deploy('2', 'revert-1', 40)
        self.assertEqual(self.r.merge_request_event('g', '7', 'reverted', self.t + 30, 'fix', 'revert-1'), 'applied')
        self.assertEqual(self.row(), ('unknown', 'merge_time_unknown'))
        rev = self.rev()
        self.assertEqual(self.r.merge_request_event('g', '7', 'merged', self.t + 10, 'fix'), 'evidence')
        self.assertGreater(self.rev(), rev)
        self.assertEqual(self.row(), ('rolled_back', None))
        code = [x for x in self.r.axes(self.bug) if x['axis'] == 'code_change'][0]
        self.assertEqual(code['state'], 'reverted')

    def test_merged_re_emitted_after_revert_is_a_conflict_and_changes_nothing(self):
        self.r.link_merge_request(self.bug, 'g', '7', 'test', 'link')
        self.r.merge_request_event('g', '7', 'merged', self.t + 10, 'fix')
        self.r.merge_request_event('g', '7', 'reverted', self.t + 20, 'fix', 'revert-1', merged_at=self.t + 10)
        with self.assertRaisesRegex(ValueError, 'merge request changed'):
            self.r.merge_request_event('g', '7', 'merged', self.t + 30, 'fix')
        self.assertEqual(self.r.merge_request_event('g', '7', 'merged', self.t + 10, 'fix'), 'duplicate')
        self.assertEqual([x['state'] for x in self.r.axes(self.bug) if x['axis'] == 'code_change'], ['reverted'])

    def test_late_older_opened_does_not_reopen_and_closed_after_merge_keeps_it(self):
        self.r.link_merge_request(self.bug, 'g', '8', 'test', 'link')
        self.r.merge_request_event('g', '8', 'closed', self.t + 20)
        self.assertEqual(self.r.merge_request_event('g', '8', 'opened', self.t + 10), 'evidence')
        self.assertEqual([x['state'] for x in self.r.axes(self.bug) if x['axis'] == 'code_change'], ['closed_unmerged'])
        self.r.merge_request_event('g', '9', 'merged', self.t + 30, 'fix')
        self.r.link_merge_request(self.bug, 'g', '9', 'test', 'link')
        self.assertEqual(self.r.merge_request_event('g', '9', 'closed', self.t + 40), 'evidence')
        with self.r.connect() as db:
            self.assertEqual(db.execute("SELECT state FROM merge_requests WHERE tenant_id=%s AND project_id=%s AND mr_id='9'", (self.tenant, self.project)).fetchone()['state'], 'merged')

    def test_invalid_events(self):
        for args in (('g', '1', 'merged', self.t), ('g', '1', 'reverted', self.t, 'fix'), ('', '1', 'opened', self.t), ('g', '1', 'gone', self.t)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.r.merge_request_event(*args)
        with self.assertRaisesRegex(ValueError, 'event_time_in_future'):
            self.r.merge_request_event('g', '1', 'opened', time.time() + 3600)

    def test_set_merge_time_repairs_a_reverted_without_merged_at(self):
        self.r.link_merge_request(self.bug, 'g', '7', 'test', 'link')
        self.deploy('1', 'release-2', 20)
        self.deploy('2', 'revert-1', 40)
        self.r.merge_request_event('g', '7', 'reverted', self.t + 30, 'fix', 'revert-1')
        # A re-emission that adds merged_at is a conflict; the operator repairs the merge time instead.
        with self.assertRaisesRegex(ValueError, 'merge request changed'):
            self.r.merge_request_event('g', '7', 'reverted', self.t + 30, 'fix', 'revert-1', merged_at=self.t + 10)
        repairs = containment.counter('merge_time_repairs_total')
        self.r.set_merge_time('g', '7', self.t + 10, 'operator-a', 'GitLab merged_at read by hand')
        self.assertEqual(self.row(), ('rolled_back', None))
        self.assertEqual(containment.counter('merge_time_repairs_total'), repairs + 1)
        with self.r.connect() as db:
            audit = db.execute("SELECT actor,reason,after FROM mr_audit WHERE tenant_id=%s AND project_id=%s AND action='set_merge_time'", (self.tenant, self.project)).fetchall()
        self.assertEqual([(a['actor'], a['after']['merged_at']) for a in audit], [('operator-a', self.t + 10)])
        self.r.merge_request_event('g', '8', 'merged', self.t + 5, 'fix')
        with self.assertRaisesRegex(ValueError, 'gitlab merge time exists'):
            self.r.set_merge_time('g', '8', self.t + 1, 'operator-a', 'not allowed')

    def test_merge_or_link_after_the_deployment_turns_the_row_deployed(self):
        self.deploy('1', 'release-2', 20)
        self.r.link_merge_request(self.bug, 'g', '7', 'test', 'link')
        self.assertIsNone(self.row())
        self.r.merge_request_event('g', '7', 'merged', self.t + 10, 'fix')
        self.assertEqual(self.row(), ('deployed', None))
        other = new_bug(self.r, 'other')
        self.r.link_merge_request(other, 'g', '7', 'test', 'link')
        self.assertEqual(self.row(bug=other), ('deployed', None))

    def test_revert_deploy_and_revert_of_revert_chains(self):
        for mr, commit, revert, at in (('1', 'fix', 'revert-1', 10), ('2', 'fix-2', 'revert-2', 50), ('3', 'fix-3', None, 70)):
            self.r.link_merge_request(self.bug, 'g', mr, 'test', 'link')
            self.r.merge_request_event('g', mr, 'merged', self.t + at, commit)
            if revert:
                self.r.merge_request_event('g', mr, 'reverted', self.t + at + 5, commit, revert, merged_at=self.t + at)
        self.deploy('1', 'release-2', 20)
        self.deploy('2', 'revert-1', 40)
        self.r.supersede_merge_request(self.bug, 'g', '2', '3', 'test', 'revert of revert')
        self.r.supersede_merge_request(self.bug, 'g', '1', '2', 'test', 'revert of revert')
        # Only MR3 counts now, and the deployed revert-1 lacks it.
        self.assertEqual(self.row(), ('not_deployed', None))
        self.deploy('3', 'fix-3', 80)
        self.assertEqual(self.row(), ('deployed', None))

    def test_deploy_of_the_revert_commit_is_rolled_back_though_the_merge_is_an_ancestor(self):
        self.r.link_merge_request(self.bug, 'g', '1', 'test', 'link')
        self.r.merge_request_event('g', '1', 'merged', self.t + 10, 'fix')
        self.deploy('1', 'release-2', 20)
        self.assertEqual(self.row(), ('deployed', None))
        self.r.merge_request_event('g', '1', 'reverted', self.t + 30, 'fix', 'revert-1', merged_at=self.t + 10)
        self.deploy('2', 'revert-1', 40)
        self.assertEqual(self.row(), ('rolled_back', None))
        ev = self.r.get(self.bug)['deployments'][0]['evidence']
        self.assertEqual((ev['containment'], ev['contained_revert_commit']), ('not_effective', 'revert-1'))


class SupersessionTests(Case):
    def setUp(self):
        super().setUp()
        for mr, commit in (('1', 'fix'), ('2', 'fix-2')):
            self.r.link_merge_request(self.bug, 'g', mr, 'test', 'link')
            self.r.merge_request_event('g', mr, 'merged', self.t + 10, commit)

    def test_supersede_bumps_revision_shows_in_view_and_audits(self):
        rev = self.rev()
        sets = containment.counter('mr_supersessions_total', source='operator', action='set')
        self.assertTrue(self.r.supersede_merge_request(self.bug, 'g', '1', '2', 'op', 'revert of revert'))
        self.assertGreater(self.rev(), rev)
        view = {m['mr_id']: m for m in self.r.get(self.bug)['merge_requests']}
        self.assertEqual((view['1']['superseded_by'], view['2']['superseded_by']), ('2', None))
        self.assertIsNotNone(view['1']['superseded_at'])
        self.assertEqual([e['state'] for e in view['1']['events']], ['merged'])
        self.assertEqual(containment.counter('mr_supersessions_total', source='operator', action='set'), sets + 1)
        with self.r.connect() as db:
            audit = db.execute("SELECT before,after,actor FROM mr_audit WHERE tenant_id=%s AND project_id=%s AND action='supersession'", (self.tenant, self.project)).fetchall()
        self.assertEqual([(a['before'], a['after'], a['actor']) for a in audit], [({'superseded_by': None}, {'superseded_by': '2'}, 'op')])

    def test_refusals(self):
        self.r.merge_request_event('h', '5', 'merged', self.t + 10, 'x')
        self.r.link_merge_request(self.bug, 'h', '5', 'test', 'link')
        self.r.supersede_merge_request(self.bug, 'g', '1', '2', 'op', 'set')
        for args, reason in ((('g', '2', '1'), 'cycle'), (('g', '1', '1'), 'cycle'), (('g', '1', '99'), 'not_linked'), (('g', '1', '5'), 'project_mismatch')):
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, reason):
                self.r.supersede_merge_request(self.bug, *args, 'op', 'refused')

    def test_unlink_clears_supersession_and_an_empty_set_removes_the_row(self):
        self.deploy('1', 'release-2', 20)
        self.r.supersede_merge_request(self.bug, 'g', '1', '2', 'op', 'set')
        self.assertEqual(self.row(), ('not_deployed', None))  # only fix-2 counts and release-2 lacks it
        cleared = containment.counter('mr_supersessions_total', source='operator', action='cleared_by_unlink')
        self.r.unlink_merge_request(self.bug, 'g', '2', 'op', 'wrong MR')
        self.assertEqual(containment.counter('mr_supersessions_total', source='operator', action='cleared_by_unlink'), cleared + 1)
        self.assertEqual([m['superseded_by'] for m in self.r.get(self.bug)['merge_requests']], [None])
        self.assertEqual(self.row(), ('deployed', None))  # MR1 counts again
        self.r.unlink_merge_request(self.bug, 'g', '1', 'op', 'wrong MR')
        self.assertIsNone(self.row())


class PairTests(Case):
    def test_two_pairs_of_one_bug_keep_their_own_rows(self):
        self.r.link_merge_request(self.bug, 'g', '1', 'test', 'link')
        self.r.merge_request_event('g', '1', 'merged', self.t + 10, 'fix')
        self.deploy('1', 'release-2', 20, env='production')
        self.deploy('2', 'hotfix', 30, env='production')
        self.deploy('3', 'release-2', 25, env='staging')
        self.assertEqual((self.row('production'), self.row('staging')), (('rolled_back', None), ('deployed', None)))
        view = self.r.get(self.bug)
        self.assertEqual([d['environment'] for d in view['deployments']], ['production', 'staging'])
        self.assertNotIn('deployment', [x['axis'] for x in self.r.axes(self.bug)])

    def test_triggers_for_two_pairs_coalesce_into_one_job(self):
        self.r.link_merge_request(self.bug, 'g', '1', 'test', 'link')
        self.r.merge_request_event('g', '1', 'merged', self.t + 10, 'fix')
        self.deploy('1', 'release-2', 20, env='production', registry=self.queued)
        self.deploy('2', 'hotfix', 20, env='staging', registry=self.queued)
        # Both fan-outs run first; they queue one job for the bug, not two.
        for _ in range(2):
            f = self.c.claim_fanout('w')
            self.c.run_fanout(f)
        self.assertEqual(len(self.jobs('pending')), 1)
        self.c.drain()
        self.assertEqual((self.row('production'), self.row('staging')), (('deployed', None), ('not_deployed', None)))

    def test_ten_deployments_leave_one_job_and_one_compare_per_commit_pair(self):
        self.r.link_merge_request(self.bug, 'g', '1', 'test', 'link')
        self.r.merge_request_event('g', '1', 'merged', self.t + 10, 'fix')
        coalesced = containment.counter('containment_triggers_coalesced_total', trigger='deployment')
        for i in range(10):
            self.deploy(str(i + 1), 'release-2' if i % 2 else 'hotfix', 20 + i, registry=self.queued)
        self.assertEqual(containment.counter('containment_triggers_coalesced_total', trigger='deployment'), coalesced + 9)
        self.c.drain()
        self.assertEqual(len(self.jobs('done')), 1 + 2)  # link, merge, then the one deployment job
        self.assertEqual(sorted(set(self.compare.calls)), sorted(self.compare.calls))
        self.assertEqual(self.row(), ('deployed', None))


class FenceTests(Case):
    def test_reverse_finishing_jobs_end_with_the_row_of_the_final_inputs(self):
        self.r.link_merge_request(self.bug, 'g', '1', 'test', 'link')
        self.r.merge_request_event('g', '1', 'merged', self.t + 10, 'fix')
        late = []
        test = self

        class Late(StubCompare):
            def __call__(self, ancestor, descendant):
                if not late:
                    late.append(1)
                    # J reads the window {D2}; D1 (older, with the fix) is stored while J compares.
                    test.deploy('1', 'release-2', 20, registry=test.queued)
                return super().__call__(ancestor, descendant)
        r = Registry(DSN, self.tenant, self.project, Late(self.HISTORY), 'stub')
        r.record_deployment('g', 'prod', '2', 'v2', 'hotfix', 'deployed', self.t + 30, 'success')
        self.assertEqual(self.row(), ('rolled_back', None))
        self.assertEqual(model.derive_row([{'mr_id': '1', 'merge_commit': 'fix', 'merged_event_time': 10}],
                                          [{'deployment_id': '1', 'commit': 'c1', 'event_time': 20}, {'deployment_id': '2', 'commit': 'c2', 'event_time': 30}],
                                          {('c1', 'fix'): True, ('c2', 'fix'): False}), ('rolled_back', None))

    def test_a_job_that_lost_its_lease_writes_nothing(self):
        self.r.link_merge_request(self.bug, 'g', '1', 'test', 'link')
        self.r.merge_request_event('g', '1', 'merged', self.t + 10, 'fix')
        self.deploy('1', 'release-2', 20)
        before = self.r.deployments(self.bug)
        self.deploy('2', 'hotfix', 30, registry=self.queued)
        self.c.run_fanout(self.c.claim_fanout('w'))
        job = self.c.claim_job('w1')
        self.expire()
        self.assertEqual(self.c.reclaim_expired(), ['pending'])
        stale = containment.counter('containment_stale_fence_total')
        with self.assertRaises(containment.StaleFence):
            self.c.run_job(job)
        self.assertGreater(containment.counter('containment_stale_fence_total'), stale)
        self.assertEqual([x['state'] for x in self.r.deployments(self.bug)], [x['state'] for x in before])
        self.c.drain()
        self.assertEqual(self.row(), ('rolled_back', None))

    def test_a_stale_job_that_dead_letters_keeps_a_newer_row(self):
        self.r.link_merge_request(self.bug, 'g', '1', 'test', 'link')
        self.r.merge_request_event('g', '1', 'merged', self.t + 10, 'fix')
        self.deploy('1', 'release-2', 20)
        with self.r.connect() as db:
            self.c.enqueue(db, self.bug, self.rev(), 'test')
            db.execute("UPDATE containment_jobs SET attempts=%s WHERE tenant_id=%s AND project_id=%s AND state='pending'", (MAX_ATTEMPTS - 1, self.tenant, self.project))
        job = self.c.claim_job('w')
        # A newer bug-side change lands while the job runs, then the job fails for the last time.
        self.queued.link_merge_request(self.bug, 'g', '2', 'test', 'another MR, not merged yet')
        self.assertEqual(self.c.fail_job(job, 'RuntimeError'), 'dead_letter')
        self.assertEqual(self.row(), ('deployed', None))
        self.assertEqual(len(self.jobs('pending')), 0)


class DeadLetterTests(Case):
    def setUp(self):
        super().setUp()
        self.r.link_merge_request(self.bug, 'g', '1', 'test', 'link')
        self.r.merge_request_event('g', '1', 'merged', self.t + 10, 'fix')
        self.deploy('1', 'release-2', 20)

    def trigger(self):
        with self.r.connect() as db:
            return self.c.enqueue(db, self.bug, self.rev(), 'test')

    def test_worker_killed_while_running_is_reclaimed(self):
        self.trigger()
        self.c.claim_job('dead-worker')
        self.expire()
        reclaimed = containment.counter('containment_leases_reclaimed_total')
        self.assertEqual(self.c.reclaim_expired(), ['pending'])
        self.assertEqual(containment.counter('containment_leases_reclaimed_total'), reclaimed + 1)
        self.assertEqual(self.c.drain(), 1)

    def test_reclaim_with_a_pending_row_abandons_and_carries_the_attempts(self):
        self.trigger()
        self.c.claim_job('dead-worker')
        self.trigger()
        self.expire()
        self.assertEqual(self.c.reclaim_expired(), ['abandoned'])
        self.assertEqual([(j['state'], j['attempts']) for j in self.jobs() if j['state'] in ('abandoned', 'pending')], [('abandoned', 1), ('pending', 1)])
        self.c.drain()
        self.assertEqual(self.row(), ('deployed', None))

    def test_a_key_triggered_on_every_claim_reaches_dead_letter_and_parks_later_triggers(self):
        outcomes = []
        for _ in range(MAX_ATTEMPTS):
            self.trigger()
            self.assertIsNotNone(self.c.claim_job('dead-worker'))
            self.trigger()
            self.expire()
            outcomes += self.c.reclaim_expired()
        self.assertEqual(outcomes, ['abandoned'] * (MAX_ATTEMPTS - 1) + ['dead_letter'])
        self.assertEqual(self.row(), ('unknown', 'containment_dead_letter'))
        view = self.r.get(self.bug)['deployments'][0]['evidence']
        self.assertEqual((view['stale'], view['recheck_pending']), (True, False))
        self.assertIsNotNone(view['fresh_until'])
        # Later triggers park on the one open dead letter instead of starting a new cycle.
        parked = containment.counter('containment_triggers_parked_total', trigger='test')
        self.assertEqual([self.trigger() for _ in range(3)], ['parked'] * 3)
        self.assertEqual(containment.counter('containment_triggers_parked_total', trigger='test'), parked + 3)
        self.assertEqual((len(self.jobs('pending')), len(self.jobs('dead_letter'))), (0, 1))
        gauges = self.c.gauges()
        self.assertEqual((gauges['containment_dead_letter_backlog'], gauges['containment_parked_triggers']), (1, 4))
        self.assertEqual(self.c.scheduled_recheck(dead_letter_age=3600), 0)
        dead = self.jobs('dead_letter')[0]
        self.assertTrue(self.c.replay_dead_letter(dead['id'], 'operator-a', 'compare fixed'))
        self.assertFalse(self.c.replay_dead_letter(dead['id'], 'operator-a', 'again'))
        self.c.drain()
        self.assertEqual(self.row(), ('deployed', None))
        self.assertEqual(self.c.gauges()['containment_dead_letter_backlog'], 0)

    def test_scheduled_recheck_replays_an_old_dead_letter(self):
        self.trigger()
        with psycopg.connect(DSN) as db:
            db.execute("UPDATE containment_jobs SET attempts=%s WHERE tenant_id=%s AND project_id=%s AND state='pending'", (MAX_ATTEMPTS - 1, self.tenant, self.project))
        self.c.claim_job('w')
        self.expire()
        self.assertEqual(self.c.reclaim_expired(), ['dead_letter'])
        self.assertEqual(self.c.scheduled_recheck(dead_letter_age=0), 1)
        self.c.drain()
        self.assertEqual(self.row(), ('deployed', None))

    def test_failed_attempts_back_off_then_dead_letter(self):
        self.trigger()
        for attempt in range(1, MAX_ATTEMPTS + 1):
            job = self.c.claim_job('w')
            self.assertEqual(job['attempts'], attempt)
            self.assertEqual(self.c.fail_job(job, 'RuntimeError'), 'pending' if attempt < MAX_ATTEMPTS else 'dead_letter')
        self.assertEqual(self.row(), ('unknown', 'containment_dead_letter'))


class FanoutTests(Case):
    def test_fanout_dead_letters_halfway_leaves_unreached_rows_stale_and_replay_finishes(self):
        # Seven bugs, one per batch: five claims reach five of them before the fan-out dead-letters.
        bugs = [self.bug] + [new_bug(self.r, 'b%d' % i) for i in range(6)]
        for b in bugs:
            self.r.link_merge_request(b, 'g', '1', 'test', 'link')
        self.r.merge_request_event('g', '1', 'merged', self.t + 10, 'fix')
        self.deploy('1', 'release-2', 20)
        c = Containment(DSN, self.tenant, self.project, self.compare, 'stub', backoff_max=0, fanout_batch=1)
        self.deploy('2', 'hotfix', 30, registry=self.queued)
        rows = {b: self.r.deployments(b)[0] for b in bugs}
        self.assertTrue(all(r['recheck_pending'] and r['unchecked_since'] for r in rows.values()))
        resumed = []
        for attempt in range(MAX_ATTEMPTS):
            f = c.claim_fanout('dead-worker')
            resumed.append(f['last_bug_id'])
            c.run_fanout(f, stop_after_batches=1)
            self.expire('containment_fanouts')
            c.reclaim_expired('containment_fanouts')
        # The cursor was committed with each batch, so every reclaim resumed one bug further.
        self.assertEqual(resumed[0], None)
        self.assertEqual(len(set(resumed)), len(resumed))
        self.assertEqual(c.gauges()['containment_fanout_dead_letter_backlog'], 1)
        # Bugs whose jobs were queued are settled by the job worker; the rest stay stale.
        c.drain()
        states = [self.r.deployments(b)[0] for b in sorted(bugs)]
        self.assertEqual([s['recheck_pending'] for s in states], [False] * 5 + [True] * 2)
        self.assertTrue(all(s['unchecked_since'] for s in states[5:]))
        with self.r.connect() as db:
            fan = db.execute("SELECT id FROM containment_fanouts WHERE tenant_id=%s AND project_id=%s AND state='dead_letter'", (self.tenant, self.project)).fetchone()
        self.assertTrue(c.replay_dead_letter(fan['id'], 'operator-a', 'database fixed', 'containment_fanouts'))
        c.drain()
        self.assertEqual([self.r.deployments(b)[0]['state'] for b in bugs], ['rolled_back'] * len(bugs))
        self.assertEqual(c.gauges()['containment_fanout_dead_letter_backlog'], 0)


class OperatorCliTests(Case):
    def cli(self, *args):
        import contextlib
        import io
        import operator_cli
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = operator_cli.main([args[0], '--tenant', self.tenant, '--project', self.project, '--actor', 'operator-a', '--reason', 'test', *args[1:]], dsn=DSN)
        return code, err.getvalue()

    def test_commands_and_refusals(self):
        for mr, commit in (('1', 'fix'), ('2', 'fix-2')):
            self.r.link_merge_request(self.bug, 'g', mr, 'test', 'link')
        self.r.merge_request_event('g', '2', 'merged', self.t + 10, 'fix-2')
        self.r.merge_request_event('g', '1', 'reverted', self.t + 20, 'fix', 'revert-1')
        self.assertEqual(self.cli('supersede-mr', '--bug-id', self.bug, '--gitlab-project-id', 'g', '--mr-id', '1', '--superseded-by', '2')[0], 0)
        self.assertEqual(self.cli('supersede-mr', '--bug-id', self.bug, '--gitlab-project-id', 'g', '--mr-id', '2', '--superseded-by', '1'), (2, 'refused: cycle\n'))
        self.assertEqual(self.cli('supersede-mr', '--bug-id', self.bug, '--gitlab-project-id', 'g', '--mr-id', '1', '--clear')[0], 0)
        self.assertEqual(self.cli('set-merge-time', '--gitlab-project-id', 'g', '--mr-id', '1', '--merged-at', '2026-11-20T10:00:00Z')[0], 0)
        self.assertEqual(self.cli('set-merge-time', '--gitlab-project-id', 'g', '--mr-id', '2', '--merged-at', '2026-11-20T10:00:00Z'), (2, 'refused: gitlab merge time exists\n'))
        self.assertEqual(self.cli('replay-containment-dead-letter', '--job-id', '999999999')[0], 3)
        self.assertEqual(self.cli('replay-containment-fanout-dead-letter', '--fanout-id', '999999999')[0], 3)


class ScopeTests(Case):
    def test_another_tenant_sees_no_rows_jobs_or_facts(self):
        self.r.link_merge_request(self.bug, 'g', '1', 'test', 'link')
        self.r.merge_request_event('g', '1', 'merged', self.t + 10, 'fix')
        self.deploy('1', 'release-2', 20)
        other = Registry(DSN, 'other-' + self.tenant, self.project, self.compare, 'stub')
        self.assertEqual(other.deployments(self.bug), [])
        with self.assertRaises(ValueError):
            other.link_merge_request(self.bug, 'g', '1', 'test', 'cross tenant')
        self.assertEqual(other.containment.gauges()['containment_backlog'], 0)
        with other.connect() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM ancestry_facts WHERE tenant_id=%s', (other.tenant_id,)).fetchone())
        self.assertEqual(other.containment.drain(), 0)
        self.assertEqual(self.row(), ('deployed', None))


if __name__ == '__main__':
    unittest.main()


class FlightCleanupTests(unittest.TestCase):
    def test_flight_is_removed_after_use(self):
        import containment
        with containment.compare_flight(('test', 'pair')):
            self.assertIn(('test', 'pair'), containment._INFLIGHT)
        self.assertNotIn(('test', 'pair'), containment._INFLIGHT)


class ClockTests(unittest.TestCase):
    def test_enqueue_uses_database_clock_for_unchecked_age(self):
        from unittest.mock import patch
        tenant, project = scope()
        r = Registry(DSN, tenant, project, StubCompare({'deploy':['fix']}), 'stub')
        bug = new_bug(r)
        r.merge_request_event('g', '1', 'merged', time.time()-100, 'fix')
        r.link_merge_request(bug, 'g', '1', 'test', 'link')
        r.record_deployment('g', 'prod', 'd', 'v', 'deploy', 'deployed', time.time()-20, 'success')
        with r.connect() as db:
            db.execute('UPDATE bug_deployments SET unchecked_since=NULL WHERE tenant_id=%s AND project_id=%s', (tenant,project))
            revision=db.execute('SELECT revision FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s', (tenant,project,bug)).fetchone()['revision']
            with patch('containment.time.time', return_value=1):
                r.containment.enqueue(db, bug, revision, 'test')
            row=db.execute('SELECT unchecked_since,extract(epoch from now()) AS db_now FROM bug_deployments WHERE tenant_id=%s AND project_id=%s', (tenant,project)).fetchone()
        self.assertLess(abs(float(row['unchecked_since'])-float(row['db_now'])), 2)
