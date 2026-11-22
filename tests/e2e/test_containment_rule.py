"""The deployment containment rule, checked on its reference model and truth table.

The registry is held to the same truth table by the end-to-end suite; these tests pin the rule itself so
that a change to the runbook text has to change a case here as well.
"""
import itertools
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import containment_model as model  # noqa: E402

CASES = json.loads((HERE / 'containment_cases.json').read_text(encoding='utf8'))['cases']


def facts_of(case):
    return {(d, c): v for d, c, v in case['facts']}


def expected(case):
    return None if case['expect'] is None else tuple(case['expect'])


MR = {'mr_id': '1', 'gitlab_project_id': 'g', 'merge_commit': 'm', 'merged_event_time': 0}


def series(n, effective_at=()):
    """n successful deployments after the merge; those at the given indexes contain the fix."""
    deployments = [{'deployment_id': str(i + 1), 'commit': 'c%d' % i, 'event_time': i + 1} for i in range(n)]
    facts = {('c%d' % i, 'm'): i in effective_at for i in range(n)}
    return deployments, facts


class TruthTableTest(unittest.TestCase):
    def test_every_case(self):
        names = [c['name'] for c in CASES]
        self.assertEqual(len(names), len(set(names)))
        for case in CASES:
            with self.subTest(case=case['name']):
                self.assertEqual(model.derive_row(case['links'], case['deployments'], facts_of(case)), expected(case))

    def test_arrival_order_does_not_change_the_row(self):
        for case in CASES:
            if len(case['deployments']) > 4:
                continue
            for order in itertools.permutations(case['deployments']):
                with self.subTest(case=case['name'], order=[d['deployment_id'] for d in order]):
                    self.assertEqual(model.derive_row(case['links'], list(order), facts_of(case)), expected(case))

    def test_reasons_are_the_contract_enum(self):
        for case in CASES:
            if case['expect'] and case['expect'][1] is not None:
                self.assertIn(case['expect'][1], model.REASONS)


class WindowCapTest(unittest.TestCase):
    def test_rolled_back_concludes_inside_the_most_recent_hundred(self):
        deployments, facts = series(150, effective_at={120})
        self.assertEqual(model.derive_row([MR], deployments, facts), ('rolled_back', None))

    def test_not_deployed_needs_the_full_window(self):
        deployments, facts = series(150)
        self.assertEqual(model.derive_row([MR], deployments, facts), ('unknown', 'window_cap_exceeded'))

    def test_effective_only_beyond_the_hundred_is_unknown(self):
        deployments, facts = series(150, effective_at={10})
        self.assertEqual(model.derive_row([MR], deployments, facts), ('unknown', 'window_cap_exceeded'))

    def test_bug_linked_after_a_hundred_deployments_reaches_not_deployed(self):
        deployments, facts = series(100)
        self.assertEqual(model.derive_row([MR], deployments, facts), ('not_deployed', None))

    def test_current_deployment_101_effective_is_deployed(self):
        deployments, facts = series(101, effective_at={100})
        self.assertEqual(model.derive_row([MR], deployments, facts), ('deployed', None))

    def test_pre_merge_deployments_do_not_count_against_the_cap(self):
        deployments, facts = series(150)
        mr = {**MR, 'merged_event_time': 51}
        self.assertEqual(model.derive_row([mr], deployments, facts), ('not_deployed', None))


class SupersessionTest(unittest.TestCase):
    LINKS = [
        {'mr_id': '1', 'gitlab_project_id': 'g', 'merge_commit': 'm1', 'revert_commit': 'r1', 'merged_event_time': 10, 'superseded_by': '2'},
        {'mr_id': '2', 'gitlab_project_id': 'g', 'merge_commit': 'm2', 'merged_event_time': 20},
        {'mr_id': '3', 'gitlab_project_id': 'other', 'merge_commit': 'm3', 'merged_event_time': 20},
    ]

    def test_target_must_be_linked_in_the_same_project_and_acyclic(self):
        self.assertEqual(model.validate_supersede(self.LINKS, '2', '9'), 'not_linked')
        self.assertEqual(model.validate_supersede(self.LINKS, '2', '3'), 'project_mismatch')
        self.assertEqual(model.validate_supersede(self.LINKS, '2', '1'), 'cycle')
        self.assertEqual(model.validate_supersede(self.LINKS, '2', '2'), 'cycle')

    def test_chains_and_fan_in_are_allowed(self):
        links = self.LINKS[:2] + [{'mr_id': '4', 'gitlab_project_id': 'g', 'merge_commit': 'm4', 'merged_event_time': 30}]
        self.assertIsNone(model.validate_supersede(links, '2', '4'))
        fan_in = [{**links[0], 'superseded_by': '4'}, links[1], links[2]]
        self.assertIsNone(model.validate_supersede(fan_in, '2', '4'))

    def test_unlinking_the_superseding_mr_counts_the_old_mr_again(self):
        links, cleared = model.unlink(self.LINKS, '2')
        self.assertEqual(cleared, ['1'])
        self.assertEqual([m['mr_id'] for m in model.counted(links)], ['1', '3'])
        deployments = [{'deployment_id': '1', 'commit': 'c1', 'event_time': 30}, {'deployment_id': '2', 'commit': 'c2', 'event_time': 40}]
        facts = {('c1', 'm1'): True, ('c1', 'r1'): False, ('c2', 'm1'): True, ('c2', 'r1'): True}
        self.assertEqual(model.derive_row(links[:1], deployments, facts), ('rolled_back', None))


class ContainmentJobTest(unittest.TestCase):
    KEY = ('t', 'p', 'bug')

    def target(self, n):
        return {'deployment_id': str(n), 'event_time': n, 'deployment_set_version': n, 'bug_revision': 1}

    def test_ten_deploys_leave_one_pending_job_with_the_newest_target(self):
        queue = model.ContainmentQueue()
        for n in range(1, 11):
            queue.enqueue(self.KEY, self.target(n), enqueued_at=n)
        self.assertEqual(len(queue.pending), 1)
        self.assertEqual(queue.coalesced, 9)
        job = queue.pending[self.KEY]
        self.assertEqual((job['deployment_id'], job['enqueued_at']), ('10', 1))

    def test_running_job_is_fenced_by_a_newer_trigger(self):
        queue = model.ContainmentQueue()
        queue.enqueue(self.KEY, self.target(1), enqueued_at=1)
        running = queue.take(self.KEY)
        queue.enqueue(self.KEY, self.target(2), enqueued_at=2)
        self.assertFalse(model.cas_allows(running, self.target(2)))
        self.assertTrue(model.cas_allows(queue.take(self.KEY), self.target(2)))

    def test_revision_bump_alone_fences(self):
        job = self.target(1)
        self.assertFalse(model.cas_allows(job, {**job, 'bug_revision': 2}))


    def test_worker_killed_while_running_is_reclaimed(self):
        q = model.ContainmentQueue(lease_ttl=30, max_attempts=5)
        key = ('t1', 'p1', 'bug-1')
        q.enqueue(key, {'deployment_id': '1', 'event_time': 10, 'deployment_set_version': 1, 'bug_revision': 1}, 10)
        claimed = q.claim(key, 'worker-1', now=10)
        self.assertEqual(claimed['fence_generation'], 1)
        self.assertEqual(q.reclaim_expired(now=39), [])
        self.assertEqual(q.reclaim_expired(now=40), [(key, 'pending')])
        self.assertEqual(q.leases_reclaimed, 1)
        reclaimed = q.claim(key, 'worker-2', now=40)
        self.assertEqual(reclaimed['fence_generation'], 2)
        self.assertEqual(reclaimed['attempts'], 2)

    def test_reclaim_while_pending_exists_abandons_expired_and_runs_pending(self):
        q = model.ContainmentQueue(lease_ttl=30, max_attempts=5)
        key = ('t1', 'p1', 'bug-1')
        q.enqueue(key, {'deployment_id': '1', 'event_time': 10, 'deployment_set_version': 1, 'bug_revision': 1}, 10)
        q.claim(key, 'worker-1', now=10)
        q.enqueue(key, {'deployment_id': '2', 'event_time': 20, 'deployment_set_version': 2, 'bug_revision': 2}, 20)
        self.assertEqual(q.reclaim_expired(now=40), [(key, 'abandoned')])
        self.assertEqual(len(q.abandoned), 1)
        self.assertEqual(q.pending[key]['deployment_id'], '2')
        next_job = q.claim(key, 'worker-2', now=40)
        self.assertEqual(next_job['deployment_id'], '2')

    def test_lease_expiries_reach_dead_letter_after_five_attempts(self):
        q = model.ContainmentQueue(lease_ttl=30, max_attempts=5)
        key = ('t1', 'p1', 'bug-1')
        q.enqueue(key, {'deployment_id': '1', 'event_time': 10, 'deployment_set_version': 1, 'bug_revision': 1}, 10)
        now = 10
        for attempt in range(1, 5):
            q.claim(key, f'worker-{attempt}', now=now)
            now += 30
            self.assertEqual(q.reclaim_expired(now=now), [(key, 'pending')])
        q.claim(key, 'worker-5', now=now)
        now += 30
        self.assertEqual(q.reclaim_expired(now=now), [(key, 'dead_letter')])
        self.assertEqual(len(q.dead_letter), 1)
        self.assertEqual(q.dead_letter[key]['attempts'], 5)

    def fanout_claim(self, fq, key, worker, now):
        return fq.claim(key, worker, now=now)['fence_generation']

    def test_fanout_resumes_from_committed_cursor(self):
        q = model.ContainmentQueue()
        fq = model.ContainmentQueue(cursor_field='last_bug_id')
        key = ('t1', 'p1', 10, 'production')
        bugs = ['bug-1', 'bug-2', 'bug-3', 'bug-4', 'bug-5']
        target = lambda b: {'bug_revision': 1}
        fq.enqueue(key, {'ver': 1}, enqueued_at=10)
        fence = self.fanout_claim(fq, key, 'worker-1', 10)
        outcome = model.run_fanout(fq, key, 'worker-1', fence, bugs, q, lambda b: ('t1', 'p1', b), target, now=10, batch_size=2, stop_after_batches=2)
        self.assertEqual(outcome, 'stopped')
        self.assertEqual(fq.running[key]['last_bug_id'], 'bug-4')
        self.assertEqual(len(q.pending), 4)
        # The worker died; the expired row returns to pending with its committed cursor and resumes.
        self.assertEqual(fq.reclaim_expired(now=40), [(key, 'pending')])
        self.assertEqual(fq.pending[key]['last_bug_id'], 'bug-4')
        fence = self.fanout_claim(fq, key, 'worker-2', 40)
        self.assertEqual(model.run_fanout(fq, key, 'worker-2', fence, bugs, q, lambda b: ('t1', 'p1', b), target, now=40, batch_size=2), 'done')
        self.assertEqual(fq.running[key]['last_bug_id'], 'bug-5')
        self.assertEqual(len(q.pending), 5)
        self.assertEqual(q.coalesced, 0)

    def test_abandoned_fanout_resets_the_cursor_of_the_coalesced_pending_one(self):
        q = model.ContainmentQueue()
        fq = model.ContainmentQueue(cursor_field='last_bug_id')
        key = ('t1', 'p1', 10, 'production')
        bugs = ['bug-1', 'bug-2', 'bug-3']
        fq.enqueue(key, {'ver': 1}, enqueued_at=10)
        fence = self.fanout_claim(fq, key, 'worker-1', 10)
        model.run_fanout(fq, key, 'worker-1', fence, bugs, q, lambda b: ('t1', 'p1', b), lambda b: {'bug_revision': 1}, now=10, batch_size=1, stop_after_batches=2)
        self.assertEqual(fq.running[key]['last_bug_id'], 'bug-2')
        # A newer deployment of P enqueues a pending fan-out while the first one is running.
        self.assertEqual(fq.enqueue(key, {'ver': 2}, enqueued_at=20), 'enqueued')
        self.assertEqual(fq.reclaim_expired(now=40), [(key, 'abandoned')])
        self.assertIsNone(fq.pending[key]['last_bug_id'])
        self.assertEqual(fq.pending[key]['attempts'], 1)
        fence = self.fanout_claim(fq, key, 'worker-2', 40)
        before = q.coalesced
        self.assertEqual(model.run_fanout(fq, key, 'worker-2', fence, bugs, q, lambda b: ('t1', 'p1', b), lambda b: {'bug_revision': 2}, now=40, batch_size=1), 'done')
        # It restarted from the beginning: bug-1 and bug-2 coalesced into their pending keys, bug-3 is new.
        self.assertEqual(q.coalesced - before, 2)
        self.assertEqual(len(q.pending), 3)

    def test_fanout_with_a_lost_lease_writes_no_batch(self):
        q = model.ContainmentQueue()
        fq = model.ContainmentQueue(cursor_field='last_bug_id')
        key = ('t1', 'p1', 10, 'production')
        fq.enqueue(key, {'ver': 1}, enqueued_at=10)
        stale = self.fanout_claim(fq, key, 'worker-1', 10)
        fq.reclaim_expired(now=40)
        self.fanout_claim(fq, key, 'worker-2', 40)
        self.assertEqual(model.run_fanout(fq, key, 'worker-1', stale, ['bug-1'], q, lambda b: ('t1', 'p1', b), lambda b: {}, now=41), 'lease_lost')
        self.assertEqual(q.pending, {})
        self.assertIsNone(fq.running[key]['last_bug_id'])

    LINKS = [{'mr_id': 1, 'gitlab_project_id': 10, 'merge_commit': 'm1', 'revert_commit': None, 'merged_event_time': 10, 'superseded_by': None}]

    def view(self, deployments, versions, revision):
        return {'deployments': deployments, 'versions': versions, 'bug_revision': revision}

    def test_two_pairs_of_one_bug_coalesce_and_both_rows_match_derive_row(self):
        q = model.ContainmentQueue()
        key = ('t1', 'p1', 'bug-1')
        q.enqueue(key, {'bug_revision': 1}, enqueued_at=10)
        q.enqueue(key, {'bug_revision': 2}, enqueued_at=20)
        self.assertEqual(len(q.pending), 1)
        self.assertEqual(q.coalesced, 1)
        job = q.claim(key, 'worker-1', now=20)
        deployments = {
            (10, 'staging'): [{'deployment_id': 's1', 'event_time': 20, 'commit': 'c1', 'native_status': 'success'}],
            (10, 'production'): [{'deployment_id': 'p1', 'event_time': 20, 'commit': 'c2', 'native_status': 'success'}],
        }
        facts = {('c1', 'm1'): True, ('c2', 'm1'): False}
        read = self.view(deployments, {(10, 'staging'): 1, (10, 'production'): 1}, job['bug_revision'])
        # Only ver(staging) moved between the read and the write.
        current = self.view(deployments, {(10, 'staging'): 2, (10, 'production'): 1}, job['bug_revision'])
        derived = model.derive_bug_pairs(self.LINKS, read, current, set(), facts)
        self.assertTrue(q.complete(key, 'worker-1', job['fence_generation']))
        for pair, deps in deployments.items():
            self.assertEqual(derived[pair]['row'], model.derive_row(self.LINKS, deps, facts))
        self.assertEqual(derived[(10, 'staging')]['row'], ('deployed', None))
        self.assertTrue(derived[(10, 'staging')]['fenced'])
        self.assertEqual(derived[(10, 'production')]['row'], ('not_deployed', None))
        self.assertFalse(derived[(10, 'production')]['fenced'])

    def test_only_a_change_of_the_current_deployment_fences(self):
        pair = (10, 'production')
        d1 = {'deployment_id': '1', 'event_time': 20, 'commit': 'c1', 'native_status': 'success'}
        d2 = {'deployment_id': '2', 'event_time': 30, 'commit': 'c2', 'native_status': 'success'}
        facts = {('c1', 'm1'): True, ('c2', 'm1'): False}
        read = self.view({pair: [d1]}, {pair: 1}, 1)
        # Same ver(P) and rev(bug), but cur(P) is D2 now: the job's row for D1 must not be written.
        current = self.view({pair: [d1, d2]}, {pair: 1}, 1)
        derived = model.derive_bug_pairs(self.LINKS, read, current, set(), facts)
        self.assertEqual(derived[pair], {'row': ('deployed', None), 'fenced': True})
        self.assertFalse(model.derive_bug_pairs(self.LINKS, read, read, set(), facts)[pair]['fenced'])
        # Same cur(P) id with a rewritten event_time also fences.
        moved = self.view({pair: [{**d1, 'event_time': 21}]}, {pair: 1}, 1)
        self.assertTrue(model.derive_bug_pairs(self.LINKS, read, moved, set(), facts)[pair]['fenced'])

    def test_bug_pairs_use_the_same_successful_rule_as_derive_row(self):
        pair = (10, 'production')
        # No native_status given: derive_row treats it as successful, so the pair must exist too.
        plain = [{'deployment_id': '1', 'event_time': 20, 'commit': 'c1'}]
        facts = {('c1', 'm1'): True}
        derived = model.derive_bug_pairs(self.LINKS, self.view({pair: plain}, {}, 1), self.view({pair: plain}, {}, 1), set(), facts)
        self.assertEqual(derived[pair]['row'], model.derive_row(self.LINKS, plain, facts))
        self.assertEqual(derived[pair]['row'], ('deployed', None))
        # A running deployment, even with native_status success, is not successful and never becomes cur(P).
        good = {'deployment_id': '1', 'event_time': 20, 'commit': 'c1', 'native_status': 'success'}
        running = {'deployment_id': '2', 'event_time': 30, 'commit': 'c2', 'state': 'running', 'native_status': 'success'}
        self.assertIs(model.current_deployment([good, running]), good)
        view = self.view({pair: [good, running]}, {pair: 1}, 1)
        derived = model.derive_bug_pairs(self.LINKS, view, self.view({pair: [good]}, {pair: 1}, 1), set(), {('c1', 'm1'): True, ('c2', 'm1'): False})
        self.assertEqual(derived[pair], {'row': ('deployed', None), 'fenced': False})
        # Only failed deployments: no pair, unless a row exists, which is then removed (row None).
        failed = [{'deployment_id': '3', 'event_time': 40, 'commit': 'c1', 'state': 'unknown', 'native_status': 'failed'}]
        self.assertEqual(model.derive_bug_pairs(self.LINKS, self.view({pair: failed}, {}, 1), self.view({pair: failed}, {}, 1), set(), facts), {})
        self.assertIsNone(model.derive_bug_pairs(self.LINKS, self.view({pair: failed}, {}, 1), self.view({pair: failed}, {}, 1), {pair}, facts)[pair]['row'])

    def test_poison_key_under_triggers_reaches_dead_letter_after_five_expiries(self):
        q = model.ContainmentQueue(lease_ttl=30, max_attempts=5)
        key = ('t1', 'p1', 'bug-poison')
        now = 10
        q.enqueue(key, {'bug_revision': 1}, enqueued_at=now)
        for attempt in range(1, 6):
            q.claim(key, f'worker-{attempt}', now=now)
            q.enqueue(key, {'bug_revision': attempt + 1}, enqueued_at=now + 5)
            now += 30
            reclaimed = q.reclaim_expired(now=now)
            if attempt < 5:
                self.assertEqual(reclaimed, [(key, 'abandoned')])
                self.assertEqual(q.pending[key]['attempts'], attempt)
            else:
                self.assertEqual(reclaimed, [(key, 'dead_letter')])
                self.assertNotIn(key, q.pending)
        self.assertEqual(len(q.dead_letter), 1)
        self.assertEqual(q.dead_letter[key]['attempts'], 5)
        # The dead-letter carries the newest requested revision.
        self.assertEqual(q.dead_letter[key]['bug_revision'], 6)

    def test_dead_lettered_key_is_parked_until_replay(self):
        q = model.ContainmentQueue(lease_ttl=30, max_attempts=5)
        key = ('t1', 'p1', 'bug-poison')
        q.enqueue(key, {'bug_revision': 1}, enqueued_at=10)
        now = 10
        for _ in range(5):
            q.claim(key, 'w', now=now)
            now += 30
            q.reclaim_expired(now=now)
        self.assertIn(key, q.dead_letter)
        # A burst of triggers after the dead-letter starts no new attempt cycle.
        for revision in range(2, 12):
            self.assertEqual(q.enqueue(key, {'bug_revision': revision}, enqueued_at=now), 'parked')
        self.assertNotIn(key, q.pending)
        self.assertEqual(q.parked_triggers, 10)
        self.assertEqual(len(q.dead_letter_history), 1)
        self.assertEqual(q.dead_letter[key]['bug_revision'], 11)
        # Replay (operator or scheduled recheck) runs the newest target with a fresh attempt count.
        q.replay(key, now=now)
        self.assertNotIn(key, q.dead_letter)
        self.assertEqual((q.pending[key]['bug_revision'], q.pending[key]['attempts']), (11, 0))
        self.assertEqual(q.enqueue(key, {'bug_revision': 12}, enqueued_at=now + 1), 'coalesced')

    def test_reclaim_dead_letter_fences_on_the_bug_revision_only(self):
        job = {'bug_revision': 3}
        self.assertTrue(model.dead_letter_write_allowed(job, 3))
        self.assertFalse(model.dead_letter_write_allowed(job, 4))

    def test_fanout_dead_letter_leaves_unreached_rows_pending_until_replay(self):
        pair = (10, 'production')
        q = model.ContainmentQueue(lease_ttl=30, max_attempts=5)
        fq = model.ContainmentQueue(lease_ttl=30, max_attempts=5, cursor_field='last_bug_id')
        fanout_key = ('t1', 'p1') + pair
        rows = {
            ('bug-1', pair): {'state': 'deployed', 'recheck_pending': False, 'unchecked_since': None},
            ('bug-2', pair): {'state': 'deployed', 'recheck_pending': False, 'unchecked_since': None},
            ('bug-3', (10, 'staging')): {'state': 'deployed', 'recheck_pending': False, 'unchecked_since': None},
        }
        versions = {}
        # Storing a new successful deployment of P bumps ver(P) and marks the rows of P in the same step.
        version, marked = model.bump_pair_version(versions, rows, pair, now=10)
        self.assertEqual((version, marked), (1, ['bug-1', 'bug-2']))
        self.assertFalse(rows[('bug-3', (10, 'staging'))]['recheck_pending'])
        fq.enqueue(fanout_key, {'ver': version}, enqueued_at=10)
        now = 10
        for attempt in range(1, 6):
            fence = fq.claim(fanout_key, f'worker-{attempt}', now=now)['fence_generation']
            if attempt == 1:
                model.run_fanout(fq, fanout_key, 'worker-1', fence, ['bug-1', 'bug-2'], q, lambda b: ('t1', 'p1', b), lambda b: {'bug_revision': 1}, now=now, batch_size=1, stop_after_batches=1)
            now += 30
            fq.reclaim_expired(now=now)
        self.assertEqual(len(fq.dead_letter), 1)
        self.assertIn(('t1', 'p1', 'bug-1'), q.pending)
        self.assertNotIn(('t1', 'p1', 'bug-2'), q.pending)
        # The unreached row is still stale, with the unchecked_since of the bump.
        self.assertEqual((rows[('bug-2', pair)]['recheck_pending'], rows[('bug-2', pair)]['unchecked_since']), (True, 10))
        # A second bump while the row is still pending keeps the first unchecked_since.
        model.bump_pair_version(versions, rows, pair, now=50)
        self.assertEqual(rows[('bug-2', pair)]['unchecked_since'], 10)
        # Replay resumes from the cursor committed on the dead-lettered row and finishes the rest.
        fq.replay(fanout_key, now=now)
        self.assertEqual(fq.pending[fanout_key]['last_bug_id'], 'bug-1')
        fence = fq.claim(fanout_key, 'worker-replay', now=now)['fence_generation']
        self.assertEqual(model.run_fanout(fq, fanout_key, 'worker-replay', fence, ['bug-1', 'bug-2'], q, lambda b: ('t1', 'p1', b), lambda b: {'bug_revision': 1}, now=now), 'done')
        self.assertTrue(fq.complete(fanout_key, 'worker-replay', fence))
        self.assertIn(('t1', 'p1', 'bug-2'), q.pending)

    def test_stale_generation_completion_is_refused(self):
        q = model.ContainmentQueue(lease_ttl=30, max_attempts=5)
        key = ('t1', 'p1', 'bug-1')
        q.enqueue(key, {'bug_revision': 1}, enqueued_at=10)
        stale = q.claim(key, 'worker-1', now=10)
        q.reclaim_expired(now=40)
        fresh = q.claim(key, 'worker-2', now=40)
        self.assertFalse(q.complete(key, 'worker-1', stale['fence_generation']))
        self.assertEqual(q.stale_fence, 1)
        self.assertTrue(q.complete(key, 'worker-2', fresh['fence_generation']))


if __name__ == '__main__':
    unittest.main()
